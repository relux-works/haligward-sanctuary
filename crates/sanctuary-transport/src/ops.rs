//! Fleet operations: `list`, `doctor`, `up`, `guide`, fleet freeze, the
//! supervise daemon and `runtime-provider/v1` delegation.

use crate::{
    ControlClient, DoctorOptions, QuarantineSkipped, TransportError, UpOptions, UpSeatResult,
    ipc::{SocketProbe, probe_socket},
    seat_files::{
        PLAN_FILE, clear_resume, load_headless_plan, load_runtime, read_seat_file,
        require_json_object,
    },
    startup_attachments,
    util::{self, coded},
};
use sanctuary_wire::{
    DoctorFinding, DoctorReport, DoctorSessionStatus, GoRawJson, GoSlice, LAUNCH_MODE_HEADLESS,
    LaunchSpec, MAX_FRAME_BYTES, MAX_RUNTIME_PROVIDER_RESPONSE, Request, RunnerPlan,
    RuntimeSnapshot, SessionSummary, StandaloneTmuxFreezeRecord, StartupAttachments, State, WireMode,
    format_degraded_attachments_banner, is_degraded_attachments,
};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::AsyncReadExt;

pub(crate) const DEFAULT_RUNTIME_PROVIDER: &str = "haligward-pantheon";

fn status_req() -> Request {
    Request {
        op: "status".to_owned(),
        ..Request::default()
    }
}

struct SessionProbe {
    execution: String,
    socket_exists: bool,
    host_alive: bool,
    host_code: Option<String>,
    state: Option<State>,
    state_error: Option<&'static str>,
    /// `state.json` modification time (unix seconds) from the same open FD as the
    /// decoded snapshot; dates legacy state that carries no `runner_started_at`.
    state_mtime_secs: Option<i64>,
    /// File owner UID of `state.json` (so cross-UID `sudo doctor` checks the
    /// session owner's UID rather than root's euid).
    state_owner_uid: Option<u32>,
}

impl SessionProbe {
    /// Recorded runner PID (0 when no state is known).
    fn runner_pid(&self) -> i64 {
        self.state.as_ref().map_or(0, |s| s.runner_pid)
    }

    /// Three-valued identity-checked runner liveness.
    async fn runner_liveness(&self) -> util::RunnerLiveness {
        let Some(s) = self.state.as_ref() else {
            return util::RunnerLiveness::Dead;
        };
        util::runner_liveness_async(
            s.runner_pid,
            s.runner_started_at.clone(),
            self.state_owner_uid,
            self.state_mtime_secs,
            self.host_alive,
        )
        .await
    }
}

/// Opens `state.json` once with `O_NOFOLLOW | O_NONBLOCK` and reads both its
/// metadata (mtime, owner UID, regular-file check) and bounded contents from
/// the same file descriptor so FIFOs cannot block and snapshot skew is avoided.
fn read_state_snapshot(
    path: &Path,
) -> (Option<State>, Option<&'static str>, Option<i64>, Option<u32>) {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, None, None, None),
        Err(_) => return (None, Some("unreadable_state_json"), None, None),
    };
    let meta = file.metadata().ok();
    if meta.as_ref().is_some_and(|m| !m.is_file()) {
        return (None, Some("unreadable_state_json"), None, None);
    }
    let mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    let owner_uid = meta.as_ref().map(MetadataExt::uid);
    let mut raw = Vec::new();
    const MAX_STATE_BYTES: u64 = 1024 * 1024;
    if file.take(MAX_STATE_BYTES + 1).read_to_end(&mut raw).is_err() {
        return (None, Some("unreadable_state_json"), mtime, owner_uid);
    }
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_STATE_BYTES {
        return (None, Some("corrupt_state_json"), mtime, owner_uid);
    }
    match serde_json::from_slice::<State>(&raw) {
        Ok(s) => (Some(s), None, mtime, owner_uid),
        Err(_) => (None, Some("corrupt_state_json"), mtime, owner_uid),
    }
}

/// Sorted `(name, path)` of the real (non-symlink) directories under
/// `<home>/sessions`. Only a missing `sessions` directory is empty; any other
/// error (`sessions` is not a directory, permission denied, an unreadable
/// entry or entry type) propagates as `sessions_unreadable` instead of
/// looking empty or silently dropping a seat.
fn session_dirs(home: &Path) -> Result<Vec<(String, PathBuf)>, TransportError> {
    let root = home.join("sessions");
    let unreadable =
        |e: std::io::Error| TransportError::coded("sessions_unreadable", format!("{}: {e}", root.display()));
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        if !entry.file_type().map_err(unreadable)?.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            out.push((name.to_owned(), entry.path()));
        }
    }
    out.sort();
    Ok(out)
}

async fn probe_session(execution: String, dir: PathBuf, timeout: Duration) -> SessionProbe {
    let socket = dir.join("host.sock");
    let socket_exists = std::fs::symlink_metadata(&socket).is_ok();
    let (mut host_alive, mut host_code, mut live) = (false, None, None);
    if socket_exists {
        match ControlClient::unix(&socket, timeout).request(&status_req()).await {
            Ok(resp) if resp.code == "ok" => {
                host_alive = true;
                live = Some(resp.state);
            }
            Ok(resp) => host_code = Some(resp.code),
            Err(e) => host_code = Some(e.code().to_owned()),
        }
    }
    let state_path = dir.join("state.json");
    let (file_state, state_error, state_mtime_secs, state_owner_uid) =
        read_state_snapshot(&state_path);
    SessionProbe {
        execution,
        socket_exists,
        host_alive,
        host_code,
        state: live.or(file_state),
        state_error,
        state_mtime_secs,
        state_owner_uid,
    }
}

fn observed_attachments(state: Option<&State>) -> Option<StartupAttachments> {
    state?.startup_attachments.as_ref().cloned()
        .and_then(|summary| startup_attachments::checked(summary).ok())
}

fn log_attachments(dir: &Path, seat: &str) -> Option<StartupAttachments> {
    startup_attachments::read_log(dir, seat, None)?.1
}

fn summary(p: &SessionProbe, runner_alive: bool) -> Option<SessionSummary> {
    let s = p.state.as_ref()?;
    Some(SessionSummary {
        execution: p.execution.clone(),
        adapter: s.adapter.clone(),
        mode: s.mode.unwrap_or(WireMode::Headless),
        interactive_backend: s.interactive_backend,
        tmux_session: s.tmux_session.clone(),
        input_state: s.input_state,
        fence: s.fence,
        epoch: s.epoch,
        bg_children: s.background_work,
        goal_status: s.goal.as_ref().map(|g| g.state),
        goal_objective: s
            .goal
            .as_ref()
            .map(|g| g.active_objective().to_owned())
            .unwrap_or_default(),
        native_session: s.native_session.clone(),
        runner_alive,
        host_alive: p.host_alive,
        runner_pid: s.runner_pid,
        unstuck_count: i64::try_from(s.unstuck_events.len()).unwrap_or(i64::MAX),
        frozen: s.frozen,
        freeze_reason: s.freeze_reason.clone(),
    })
}

pub(crate) async fn list_sessions(
    home: &Path,
    active_only: bool,
    timeout: Duration,
) -> Result<Vec<SessionSummary>, TransportError> {
    let mut out = Vec::new();
    for (execution, dir) in session_dirs(home)? {
        let probe = probe_session(execution, dir, timeout).await;
        if active_only && !probe.host_alive {
            continue;
        }
        if probe.state.is_none() {
            continue;
        }
        let runner_alive = match probe.runner_liveness().await {
            util::RunnerLiveness::Alive => true,
            util::RunnerLiveness::Dead => false,
            util::RunnerLiveness::Unverifiable(_) => probe.host_alive,
        };
        if let Some(s) = summary(&probe, runner_alive) {
            out.push(s);
        }
    }
    Ok(out)
}

fn finding(code: &str, severity: &str, execution: &str, subject: &str, detail: &str, hint: &str) -> DoctorFinding {
    DoctorFinding {
        code: code.to_owned(),
        severity: severity.to_owned(),
        execution: execution.to_owned(),
        subject: subject.to_owned(),
        detail: detail.to_owned(),
        hint: hint.to_owned(),
    }
}

fn broken_symlinks(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            if std::fs::metadata(&path).is_err() {
                out.push(path);
            }
        } else if kind.is_dir() && depth > 0 {
            broken_symlinks(&path, depth - 1, out);
        }
    }
}

async fn socket_reachable(path: &Path) -> bool {
    matches!(probe_socket(path).await, Ok(SocketProbe::Live))
}

pub(crate) async fn run_doctor(opts: DoctorOptions) -> Result<DoctorReport, TransportError> {
    if let Some(id) = opts.execution.as_deref() {
        sanctuary_wire::ExecutionId::parse(id).map_err(crate::util::coded)?;
    }
    let timeout = if opts.timeout.is_zero() {
        Duration::from_secs(2)
    } else {
        opts.timeout
    };
    let mut findings = Vec::new();
    let mut sessions = Vec::new();
    let dirs: Vec<_> = session_dirs(&opts.home_dir)?
        .into_iter()
        .filter(|(e, _)| opts.execution.as_deref().is_none_or(|x| x == e))
        .collect();
    let total = dirs.len();
    let mut active = 0;
    for (execution, dir) in dirs {
        let p = probe_session(execution.clone(), dir.clone(), timeout).await;
        if p.host_alive {
            active += 1;
        } else if opts.active_only {
            continue;
        }
        let before = findings.len();
        if let Some(code) = p.state_error {
            findings.push(finding(code, "error", &execution, "state.json", "state.json cannot be decoded", "inspect or restore state.json"));
        }
        if let Some(summary) =
            observed_attachments(p.state.as_ref()).or_else(|| log_attachments(&dir, &execution))
        {
            if is_degraded_attachments(&summary) && summary.attachments.iter().all(|slot| slot.status == "ok") {
                findings.push(finding(
                    "degraded_attachment",
                    "warn",
                    &execution,
                    "attachments",
                    &format!("overall_status={}", summary.overall_status),
                    "inspect startup.log",
                ));
            }
            for slot in summary.attachments.iter().filter(|slot| slot.status != "ok") {
                let mut detail = slot.status.clone();
                if !slot.provider.is_empty() {
                    detail.push_str(&format!(" (provider={})", slot.provider));
                }
                let mut hints = Vec::new();
                for diagnostic in slot.diagnostics() {
                    for part in [&diagnostic.code, &diagnostic.message] {
                        if !part.is_empty() {
                            detail.push_str(&format!("; {part}"));
                        }
                    }
                    if !diagnostic.hint.is_empty() {
                        hints.push(diagnostic.hint.as_str());
                    }
                }
                findings.push(finding(
                    "degraded_attachment",
                    "warn",
                    &execution,
                    &slot.slot,
                    &detail,
                    &hints.join("; "),
                ));
            }
        }
        let runner_pid = p.runner_pid();
        let runner_liveness = p.runner_liveness().await;
        let runner_alive = matches!(runner_liveness, util::RunnerLiveness::Alive);
        if p.socket_exists && !p.host_alive {
            let socket = dir.join("host.sock");
            match probe_socket(&socket).await {
                Ok(SocketProbe::Live) => findings.push(finding(
                    "host_unhealthy_status",
                    "error",
                    &execution,
                    "host.sock",
                    p.host_code.as_deref().unwrap_or("status failed"),
                    "restart the session host",
                )),
                _ => findings.push(finding(
                    "stale_host_socket",
                    "warn",
                    &execution,
                    "host.sock",
                    "socket file without a live listener",
                    "restart the session; the stale socket is reclaimed under host.lock",
                )),
            }
        }
        if !p.host_alive {
            match &runner_liveness {
                util::RunnerLiveness::Alive => findings.push(finding(
                    "host_dead_runner_alive",
                    "error",
                    &execution,
                    &format!("pid {runner_pid}"),
                    "runner process outlived its host",
                    "restart the session to reclaim the runner",
                )),
                util::RunnerLiveness::Unverifiable(reason) => findings.push(finding(
                    "runner_identity_unverifiable",
                    "error",
                    &execution,
                    &format!("pid {runner_pid}"),
                    &format!("runner process exists but identity could not be verified ({reason})"),
                    "inspect runner_started_at or process-probe availability on this host",
                )),
                util::RunnerLiveness::Dead => {}
            }
        }
        if let Some(st) = p.state.as_ref().and_then(|s| s.starvation.as_ref()) {
            let mut detail = format!(
                "episode={} oldest_age_ms={} reason={}",
                st.episode_id, st.oldest_age_ms, st.blocking_reason
            );
            if !st.last_escalation_error.is_empty() {
                detail.push_str(&format!(" escalation_error={}", st.last_escalation_error));
            }
            findings.push(finding(
                "QUEUE_STARVATION",
                "error",
                &execution,
                "pending_interactive",
                &detail,
                "inspect pending_interactive, drain/wait, or clear blocking guard",
            ));
        }
        let hooks = p.state.as_ref().map(|s| s.wake_hooks.as_slice().to_vec()).unwrap_or_default();
        for hook in &hooks {
            if !hook.last_delivery_error.is_empty() {
                findings.push(finding("wakehook_delivery_error", "warn", &execution, &hook.id, &hook.last_delivery_error, "check the hook target"));
            }
            if hook.target_execution.is_empty() && hook.target_socket.is_empty() {
                continue;
            }
            if (!hook.target_execution.is_empty()
                && sanctuary_wire::ExecutionId::parse(&hook.target_execution).is_err())
                || (!hook.target_socket.is_empty()
                    && sanctuary_store::SocketPath::parse(Path::new(&hook.target_socket)).is_err())
            {
                findings.push(finding("wakehook_invalid_target", "warn", &execution, &hook.id,
                    "invalid hook destination", "correct or remove the hook"));
                continue;
            }
            let mut candidates = Vec::new();
            if !hook.target_socket.is_empty() {
                candidates.push(PathBuf::from(&hook.target_socket));
            } else {
                let local = opts.home_dir.join("sessions").join(&hook.target_execution);
                if !local.is_dir()
                    && sanctuary_store::shared_run_socket_path(&hook.target_execution)
                        .ok()
                        .flatten()
                        .is_none_or(|p| !p.exists())
                {
                    findings.push(finding("wakehook_missing_target", "warn", &execution, &hook.id, &hook.target_execution, "register or remove the hook"));
                    continue;
                }
                candidates.push(local.join("host.sock"));
                if let Ok(Some(shared)) = sanctuary_store::shared_run_socket_path(&hook.target_execution) {
                    candidates.push(shared);
                }
            }
            let mut reachable = false;
            for c in &candidates {
                if socket_reachable(c).await {
                    reachable = true;
                    break;
                }
            }
            if !reachable {
                findings.push(finding("wakehook_target_unreachable", "warn", &execution, &hook.id, &candidates.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", "), "start the target session"));
            }
        }
        let mut broken = Vec::new();
        broken_symlinks(&dir, 3, &mut broken);
        for link in &broken {
            findings.push(finding("broken_symlink", "warn", &execution, &link.display().to_string(), "symlink target missing", "remove the dangling link"));
        }
        let ingress = p
            .state
            .as_ref()
            .map(|s| s.ingress.clone())
            .unwrap_or_default();
        if p.host_alive {
            for bridge in ingress.iter() {
                if bridge.state != "running" {
                    let mut detail = format!("state={}", bridge.state);
                    if !bridge.provider.is_empty() {
                        detail.push_str(&format!(" provider={}", bridge.provider));
                    }
                    if bridge.restarts > 0 {
                        detail.push_str(&format!(" restarts={}", bridge.restarts));
                    }
                    if !bridge.last_error.is_empty() {
                        detail.push_str(&format!(" error={}", bridge.last_error));
                    }
                    findings.push(finding(
                        &format!("ingress_{}", bridge.state),
                        "warn",
                        &execution,
                        &bridge.slot,
                        &detail,
                        "inspect host.log",
                    ));
                } else if !bridge.last_error.is_empty() {
                    findings.push(finding(
                        "ingress_error",
                        "warn",
                        &execution,
                        &bridge.slot,
                        &bridge.last_error,
                        "inspect host.log",
                    ));
                }
            }
        }
        sessions.push(DoctorSessionStatus {
            execution: execution.clone(),
            host_socket_exists: p.socket_exists,
            host_alive: p.host_alive,
            runner_alive,
            runner_pid,
            wake_hook_count: i64::try_from(hooks.len()).unwrap_or(i64::MAX),
            broken_symlinks: i64::try_from(broken.len()).unwrap_or(i64::MAX),
            finding_count: i64::try_from(findings.len() - before).unwrap_or(i64::MAX),
            ingress,
        });
    }
    let clis = if opts.check_clis {
        let provider = resolve_runtime_provider(opts.runtime_provider.as_deref());
        let found = which(&provider).is_some();
        GoRawJson::new(serde_json::json!({ "runtime_provider": provider, "found": found }).to_string()).ok()
    } else {
        None
    };
    let error_count = findings.iter().filter(|f| f.severity == "error").count();
    let warn_count = findings.iter().filter(|f| f.severity == "warn").count();
    Ok(DoctorReport {
        home_dir: opts.home_dir.display().to_string(),
        checked_at: util::now_rfc3339(),
        sessions_total: i64::try_from(total).unwrap_or(i64::MAX),
        active_sessions: active,
        healthy: error_count == 0,
        error_count: i64::try_from(error_count).unwrap_or(i64::MAX),
        warn_count: i64::try_from(warn_count).unwrap_or(i64::MAX),
        findings: GoSlice::from(findings),
        sessions: GoSlice::from(sessions),
        clis,
    })
}

// ---------------------------------------------------------------------------
// runtime-provider/v1
// ---------------------------------------------------------------------------

fn which(binary: &str) -> Option<PathBuf> {
    if binary.contains('/') {
        let p = PathBuf::from(binary);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(binary))
        .find(|p| p.is_file())
}

/// Explicit `configured` override > `HALIGWARD_RUNTIME_PROVIDER` >
/// `ARCHON_RUNTIME_PROVIDER` > `CURATOR_RUNTIME_PROVIDER` > `haligward-pantheon`
/// (`SPEC-009` Section 4).
pub fn resolve_runtime_provider(configured: Option<&str>) -> String {
    resolve_runtime_provider_with(configured, |key| std::env::var(key).ok())
}

fn resolve_runtime_provider_with(
    configured: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> String {
    configured
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            [
                "HALIGWARD_RUNTIME_PROVIDER",
                "ARCHON_RUNTIME_PROVIDER",
                "CURATOR_RUNTIME_PROVIDER",
            ]
            .into_iter()
            .find_map(|key| env(key).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()))
        })
        .unwrap_or_else(|| DEFAULT_RUNTIME_PROVIDER.to_owned())
}

/// Invokes `<provider> <args...>` with zero shell interpolation; the JSON
/// response is capped at 256 KiB (`runtime-provider/v1`).
pub async fn runtime_provider_call(
    provider: &str,
    args: &[String],
    timeout: Duration,
) -> Result<serde_json::Value, TransportError> {
    let binary = which(provider).ok_or_else(|| coded("runtime_provider_unavailable"))?;
    let mut child = tokio::process::Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| coded("runtime_provider_unavailable"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| coded("runtime_provider_unavailable"))?;
    let run = async {
        let mut buf = Vec::new();
        let cap = u64::try_from(MAX_RUNTIME_PROVIDER_RESPONSE + 1).unwrap_or(u64::MAX);
        (&mut stdout).take(cap).read_to_end(&mut buf).await?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((buf, status))
    };
    let (buf, status) = tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| coded("runtime_provider_failed"))?
        .map_err(|_| coded("runtime_provider_failed"))?;
    if buf.len() > MAX_RUNTIME_PROVIDER_RESPONSE {
        return Err(coded("runtime_provider_invalid_response"));
    }
    if !status.success() {
        return Err(coded("runtime_provider_failed"));
    }
    serde_json::from_slice(&buf).map_err(|_| coded("runtime_provider_invalid_response"))
}

// ---------------------------------------------------------------------------
// up
// ---------------------------------------------------------------------------

/// Environment override for the `haligward` executable used by `up`.
pub const HALIGWARD_BIN_ENV: &str = "HALIGWARD_BIN";
/// tmux user option tagging a session created by `up` with the canonical
/// Sanctuary home that owns it.
pub const TMUX_HOME_OPTION: &str = "@sanctuary_home";
/// Variables a headless runner plan forwards from the `up` process, in this
/// order; no other ambient variable (tokens, keys, agent state) reaches the
/// harness.
pub const RUNNER_PLAN_ENV_ALLOWLIST: [&str; 13] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "HALIGWARD_HOME",
    "HALIGWARD_SANCTUARY_HOME",
    "HALIGWARD_CONFIG_DIR",
    "HALIGWARD_STATE_DIR",
    "ARCHON_SANCTUARY_HOME",
    "CURATOR_SESSION_HOST_HOME",
];
/// `up` always lets the relaunched host clear an ordinary stop latch.
const RESUME_STOPPED_ARG: &str = "--resume-stopped=true";
/// The headless runner refuses plans with more arguments than this.
const MAX_RUNNER_PLAN_ARGS: usize = 32;
/// Bytes of child stdout/stderr kept by `up`.
const MAX_UP_STDERR: usize = 4096;
/// After a child exits, how long `up` still drains pipes a descendant may
/// hold open.
const UP_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(500);
/// Bound for each `tmux` call made by `up`.
const UP_TMUX_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound for one `start --detach` child.
const UP_START_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a restart waits for the stopped host to release socket and lock.
const UP_STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `up` waits for another `up` holding a seat's `up.lock` (its
/// stop, tmux setup, start and rollback).
const UP_LOCK_TIMEOUT: Duration = Duration::from_secs(60);

/// `KEY=value` entries for the [`RUNNER_PLAN_ENV_ALLOWLIST`] variables that
/// `lookup` reports, in allowlist order.
pub fn runner_plan_env_with(lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    RUNNER_PLAN_ENV_ALLOWLIST
        .iter()
        .filter_map(|key| lookup(key).map(|value| format!("{key}={value}")))
        .collect()
}

/// [`runner_plan_env_with`] over the current process environment; a
/// non-UTF-8 value is skipped.
pub fn runner_plan_env() -> Vec<String> {
    runner_plan_env_with(|key| std::env::var(key).ok())
}

fn shell_bare(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/@:+=,-".contains(&b))
}

fn single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// POSIX single-quoting: a value is left bare only when it is non-empty and
/// every byte is in `[A-Za-z0-9._/@:+=,-]`; otherwise it is wrapped in `'...'`
/// with each `'` written as `'\''`. The result is read back as exactly one
/// word by `/bin/sh -c` and by the Go host's `splitCommandArgs`.
pub fn shell_quote_arg(value: &str) -> String {
    if shell_bare(value) {
        value.to_owned()
    } else {
        single_quote(value)
    }
}

/// Joins argv into one shell command line. The command word is also quoted
/// when it contains `=`, so `sh` never reads it as a variable assignment.
/// No `exec ` prefix is ever added.
pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .enumerate()
        .map(|(i, arg)| {
            if i == 0 && arg.contains('=') {
                single_quote(arg)
            } else {
                shell_quote_arg(arg)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Canonical `haligward run` argv (without the binary) for a validated,
/// normalized LaunchSpec. `runtime` must already be checked with
/// [`RuntimeSnapshot::validate_for`].
pub fn build_haligward_run_args(spec: &LaunchSpec, runtime: Option<&RuntimeSnapshot>) -> Vec<String> {
    haligward_args_with_resume(spec, sanctuary_wire::resume_args(spec, runtime))
}

fn haligward_args_with_resume(spec: &LaunchSpec, resume: Vec<String>) -> Vec<String> {
    let mut args = vec!["run".to_owned(), spec.harness.clone()];
    for (flag, value) in [
        ("--profile", &spec.environment),
        ("--model", &spec.model),
        ("--reasoning", &spec.effort),
        ("--workspace", &spec.cwd),
    ] {
        if !value.is_empty() {
            args.extend([flag.to_owned(), value.clone()]);
        }
    }
    args.extend(["--seat".to_owned(), spec.seat.clone()]);
    if !spec.permissions.is_empty() {
        args.extend(["--permissions".to_owned(), spec.permissions.clone()]);
    }
    args.extend(resume);
    args.push("--no-save".to_owned());
    if !spec.extra_args.is_empty() {
        args.push("--".to_owned());
        args.extend(spec.extra_args.iter().cloned());
    }
    args
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn which_executable(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(binary))
        .find(|p| is_executable_file(p))
}

fn invalid_bin(message: String) -> TransportError {
    TransportError::coded("invalid_haligward_bin", message)
}

/// Control characters are refused on the raw value, before trimming, so a
/// trailing newline is never laundered into an accepted path.
fn checked_haligward_bin(value: &str, source: &str) -> Result<String, TransportError> {
    if sanctuary_wire::has_ascii_control(value) {
        return Err(invalid_bin(format!("{source} contains control characters")));
    }
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid_bin(format!("{source} is empty")));
    }
    if value.starts_with('-') {
        return Err(invalid_bin(format!("{source} must not start with '-'")));
    }
    Ok(value.to_owned())
}

/// A discovered candidate gets the same checks as an explicit value.
fn checked_haligward_path(path: &Path, source: &str) -> Result<String, TransportError> {
    let value = path
        .to_str()
        .ok_or_else(|| invalid_bin(format!("{source} candidate is not valid UTF-8")))?;
    checked_haligward_bin(value, source)
}

/// `haligward` executable for `up`: explicit `--haligward-bin` >
/// `HALIGWARD_BIN` > `haligward` on `PATH` > `$HOME/.local/bin/haligward`
/// (when executable) > bare `haligward`. The explicit flag is checked before
/// the environment is read. A value from any source that is empty, contains
/// a control character, starts with `-` (or, when discovered, is not UTF-8)
/// fails closed with `invalid_haligward_bin`.
pub fn resolve_haligward_bin(explicit: Option<&str>) -> Result<String, TransportError> {
    if let Some(value) = explicit {
        return checked_haligward_bin(value, "--haligward-bin");
    }
    let env = match std::env::var(HALIGWARD_BIN_ENV) {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(invalid_bin(format!("{HALIGWARD_BIN_ENV} is not valid UTF-8")));
        }
    };
    resolve_haligward_bin_with(
        None,
        env.as_deref(),
        which_executable,
        std::env::var_os("HOME").map(PathBuf::from).as_deref(),
    )
}

fn resolve_haligward_bin_with(
    explicit: Option<&str>,
    env: Option<&str>,
    lookup: impl Fn(&str) -> Option<PathBuf>,
    home: Option<&Path>,
) -> Result<String, TransportError> {
    if let Some(value) = explicit {
        return checked_haligward_bin(value, "--haligward-bin");
    }
    if let Some(value) = env {
        return checked_haligward_bin(value, HALIGWARD_BIN_ENV);
    }
    if let Some(found) = lookup("haligward") {
        return checked_haligward_path(&found, "PATH");
    }
    if let Some(home) = home.filter(|h| h.is_absolute()) {
        let local = home.join(".local").join("bin").join("haligward");
        if is_executable_file(&local) {
            return checked_haligward_path(&local, "$HOME/.local/bin/haligward");
        }
    }
    Ok("haligward".to_owned())
}

/// Name tmux gives a session created with `-s seat`: tmux replaces `.` (and
/// `:`) with `_`, so a dotted seat such as `team.one` lives in tmux session
/// `team_one` (Go `TmuxSessionName` parity).
pub fn tmux_session_name(seat: &str) -> String {
    seat.replace(['.', ':'], "_")
}

/// The single POSIX-quoted shell command a tmux seat runs: the harness argv,
/// preceded by `cd <quoted cwd> && ` when `cwd` is set. The working
/// directory travels inside the quoted shell string, never as tmux `-c`
/// (which tmux format-expands, e.g. `#{session_name}`).
pub fn tmux_shell_command(cwd: &str, harness: &[String]) -> String {
    let line = shell_join(harness);
    if cwd.is_empty() {
        line
    } else {
        format!("cd {} && {line}", shell_quote_arg(cwd))
    }
}

/// One seat's resolved launch: Sanctuary argv plus, per mode, the tmux
/// bootstrap argv (interactive tmux) or the runner plan piped to `start`
/// (headless).
#[derive(Clone, Debug, PartialEq)]
pub struct UpLaunch {
    pub quarantine_skipped: Option<QuarantineSkipped>,
    pub mode: String,
    pub backend: String,
    pub sanctuary_args: Vec<String>,
    pub haligward_args: Vec<String>,
    pub tmux_command: Vec<String>,
    pub runner_plan: Option<RunnerPlan>,
}

/// `--workspace`, `--supervisor`/`--auto-supervisor-hook` and
/// `--resume-stopped=true`, shared by every mode.
fn push_seat_flags(args: &mut Vec<String>, spec: &LaunchSpec) {
    if !spec.cwd.is_empty() {
        args.extend(["--workspace".to_owned(), spec.cwd.clone()]);
    }
    let sup = spec.supervisor.trim();
    args.extend([
        "--supervisor".to_owned(),
        sup.to_owned(),
        format!("--auto-supervisor-hook={}", !sup.is_empty()),
        RESUME_STOPPED_ARG.to_owned(),
    ]);
}

/// Sanctuary launch for one validated, normalized seat (Go
/// `BuildUpLaunch` parity). `backend` is ignored for headless seats.
/// `plan_cwd` is the runner working directory used when the spec has no
/// `cwd`; `plan_env` is the headless runner environment (see
/// [`runner_plan_env`]). Every mode starts with `start` and
/// `--resume-stopped=true` and never passes `--fresh`, so persisted goals,
/// reminders and WakeHooks survive a restart. The tmux bootstrap passes the
/// harness as ONE POSIX-quoted shell command string (the working directory
/// as a quoted `cd`, never tmux `-c`), so no argument (for example a trailing
/// `;`) is read by tmux as a command separator and no `#{...}` is
/// format-expanded; `-P -F '#{session_id}'` prints the new session's
/// immutable ID, which `up` tags and (on failure) removes.
pub fn build_up_launch(
    home: &Path,
    haligward_bin: &str,
    spec: &LaunchSpec,
    backend: &str,
    runtime: Option<&RuntimeSnapshot>,
    plan_cwd: &Path,
    _plan_env: &[String],
) -> UpLaunch {
    build_up_launch_with_plan(home, haligward_bin, spec, backend, runtime, plan_cwd, None)
}

pub fn build_up_launch_with_plan(
    home: &Path,
    haligward_bin: &str,
    spec: &LaunchSpec,
    backend: &str,
    runtime: Option<&RuntimeSnapshot>,
    plan_cwd: &Path,
    headless_plan: Option<RunnerPlan>,
) -> UpLaunch {
    let home = home.display().to_string();
    let seat = spec.seat.as_str();
    let mode = spec.effective_mode();
    let mut args: Vec<String> = ["start", "--detach", "--home", &home, "--execution", seat]
        .map(str::to_owned)
        .to_vec();
    let mut tmux_command = Vec::new();
    let mut runner_plan = None;
    let (backend, haligward_args, quarantine_skipped) = if mode == LAUNCH_MODE_HEADLESS {
        args.extend(
            ["--mode", "headless", "--adapter", "json-fixture", "--input-state", "idle"].map(str::to_owned),
        );
        push_seat_flags(&mut args, spec);
        runner_plan = headless_plan.map(|mut plan| {
            if plan.cwd.is_empty() {
                plan.cwd = if spec.cwd.is_empty() {
                    plan_cwd.display().to_string()
                } else {
                    spec.cwd.clone()
                };
            }
            plan
        });
        (String::new(), Vec::new(), None)
    } else {
        let resume = sanctuary_wire::resume_args(spec, runtime);
        let quarantine_skipped = runtime
            .filter(|rt| {
                rt.is_quarantined()
                    && resume.as_slice() == ["--resume", "new"]
                    && !spec.resume.trim().is_empty()
                    && !spec.resume.trim().eq_ignore_ascii_case("new")
            })
            .map(|rt| QuarantineSkipped {
                conversation_id: rt.quarantined_conversation_id.clone(),
                reason: rt.quarantined_reason.clone(),
                quarantined_at: rt.quarantined_at.clone(),
            });
        let run_args = haligward_args_with_resume(spec, resume);
        let mut harness_argv = vec![haligward_bin.to_owned()];
        harness_argv.extend(run_args.iter().cloned());
        let backend = if backend == "tmux" {
            let tmux_name = tmux_session_name(seat);
            tmux_command.extend(
                ["tmux", "new-session", "-d", "-P", "-F", "#{session_id}", "-s"].map(str::to_owned),
            );
            tmux_command.push(tmux_name.clone());
            tmux_command.push(tmux_shell_command(&spec.cwd, &harness_argv));
            args.extend(
                [
                    "--mode",
                    "interactive",
                    "--interactive-backend",
                    "tmux",
                    "--adapter",
                    "json-fixture",
                    "--input-state",
                    "idle",
                    "--tmux-session",
                ]
                .map(str::to_owned),
            );
            args.push(tmux_name);
            push_seat_flags(&mut args, spec);
            if !spec.interactive_delivery.is_empty() {
                args.extend([
                    "--interactive-delivery".to_owned(),
                    spec.interactive_delivery.clone(),
                ]);
            }
            "tmux".to_owned()
        } else {
            args.extend(["--mode", "interactive", "--interactive-backend", "native"].map(str::to_owned));
            push_seat_flags(&mut args, spec);
            if !spec.interactive_delivery.is_empty() {
                args.extend([
                    "--interactive-delivery".to_owned(),
                    spec.interactive_delivery.clone(),
                ]);
            }
            args.extend(["--cmd".to_owned(), shell_join(&harness_argv)]);
            "native".to_owned()
        };
        (backend, run_args, quarantine_skipped)
    };
    UpLaunch {
        quarantine_skipped,
        mode: mode.to_owned(),
        backend,
        sanctuary_args: args,
        haligward_args,
        tmux_command,
        runner_plan,
    }
}

/// Human-readable dry-run line for one launch.
fn describe_launch(launch: &UpLaunch) -> String {
    let mut text = String::new();
    if !launch.tmux_command.is_empty() {
        text.push_str(&shell_join(&launch.tmux_command));
        text.push_str(" && ");
    }
    text.push_str(&shell_join(&launch.sanctuary_args));
    if let Some(plan) = &launch.runner_plan {
        let mut argv = vec![plan.binary.clone()];
        argv.extend(plan.args.iter().cloned());
        text.push_str(" <<< runner: ");
        text.push_str(&shell_join(&argv));
    }
    text
}

fn result(seat: &str, action: &str, ok: bool, code: &str, message: impl Into<String>) -> UpSeatResult {
    UpSeatResult {
        seat: seat.to_owned(),
        action: action.to_owned(),
        ok,
        code: code.to_owned(),
        message: message.into(),
        ..UpSeatResult::default()
    }
}

fn with_launch(mut r: UpSeatResult, launch: &UpLaunch) -> UpSeatResult {
    r.quarantine_skipped = launch.quarantine_skipped.clone();
    r.mode = launch.mode.clone();
    r.sanctuary_args = launch.sanctuary_args.clone();
    r.haligward_args = launch.haligward_args.clone();
    r.tmux_command = launch.tmux_command.clone();
    r.runner_plan = launch.runner_plan.clone();
    r
}

/// `Ok(false)` when `sessions/<seat>` is absent; an error unless it is a real
/// (non-symlink) directory.
fn seat_dir_present(dir: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => Ok(true),
        Ok(m) if m.file_type().is_symlink() => Err("seat directory is a symlink".to_owned()),
        Ok(_) => Err("seat directory is not a directory".to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("seat directory cannot be inspected: {e}")),
    }
}

/// Drains `reader`, keeping at most `cap` bytes in `out`; true when bytes
/// beyond `cap` were discarded.
async fn drain_capped<R: tokio::io::AsyncRead + Unpin>(mut reader: R, cap: usize, out: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(out.len()).min(n);
                truncated |= room < n;
                if let Some(chunk) = buf.get(..room) {
                    out.extend_from_slice(chunk);
                }
            }
        }
    }
    truncated
}

/// Exit status plus at most `MAX_UP_STDERR` bytes of trimmed stderr and of
/// untrimmed stdout; `stdout_truncated` reports stdout bytes beyond the cap,
/// so exact values (tmux options, session IDs) are never read from cut
/// output.
struct Captured {
    status: std::process::ExitStatus,
    stderr: String,
    stdout_raw: Vec<u8>,
    stdout_truncated: bool,
}

/// Runs a child within `limit`, optionally feeding `stdin`. Child exit is
/// observed concurrently with the bounded pipe drain: once the child has
/// exited, pipes still held open by a descendant are drained for at most
/// `UP_PIPE_DRAIN_GRACE`. A child still running at `limit` is killed and
/// reaped.
async fn run_captured(
    mut command: tokio::process::Command,
    stdin: Option<Vec<u8>>,
    limit: Duration,
) -> Result<Captured, String> {
    use tokio::io::AsyncWriteExt;
    command
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    let pipe = child.stdin.take();
    let stdout = child.stdout.take().ok_or("stdout pipe unavailable")?;
    let stderr = child.stderr.take().ok_or("stderr pipe unavailable")?;
    let deadline = tokio::time::Instant::now() + limit;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut out_truncated = false;
    let waited = {
        let drain = async {
            let feed = async {
                if let (Some(mut pipe), Some(data)) = (pipe, stdin) {
                    // A child that exits before reading reports why on stderr.
                    let _ = pipe.write_all(&data).await;
                    let _ = pipe.shutdown().await;
                }
            };
            let ((), truncated, _) = tokio::join!(
                feed,
                drain_capped(stdout, MAX_UP_STDERR, &mut out),
                drain_capped(stderr, MAX_UP_STDERR, &mut err)
            );
            out_truncated = truncated;
        };
        tokio::pin!(drain);
        let mut drained = false;
        let waited = loop {
            tokio::select! {
                status = child.wait() => break Some(status),
                () = &mut drain, if !drained => drained = true,
                () = tokio::time::sleep_until(deadline) => break None,
            }
        };
        if waited.is_some() && !drained {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let _ = tokio::time::timeout(UP_PIPE_DRAIN_GRACE.min(left), &mut drain).await;
        }
        waited
    };
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).trim().to_owned();
    match waited {
        Some(Ok(status)) => Ok(Captured {
            status,
            stderr: text(&err),
            stdout_raw: out,
            stdout_truncated: out_truncated,
        }),
        Some(Err(e)) => Err(e.to_string()),
        None => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(format!("did not complete within {}s", limit.as_secs()))
        }
    }
}

/// Status text for a failed child: its stderr, else its exit status.
fn failure_text(c: &Captured) -> String {
    if c.stderr.is_empty() {
        c.status.to_string()
    } else {
        c.stderr.clone()
    }
}

/// Epoch-matched `stop`, then waits until the old host has really exited.
/// Success needs BOTH a positively absent or refusing `host.sock` (an
/// accepting, unresponsive or indeterminate socket is not gone) AND a
/// positively free `host.lock`; anything else is retried until
/// `UP_STOP_TIMEOUT` and then reported.
async fn stop_for_restart(paths: &sanctuary_store::SessionPaths, state: &State) -> Result<(), String> {
    let stop = Request {
        op: "stop".to_owned(),
        execution: state.execution.clone(),
        epoch: state.epoch,
        ..Request::default()
    };
    let response = ControlClient::unix(&paths.host_socket, UP_STOP_TIMEOUT)
        .request(&stop)
        .await
        .map_err(|e| format!("stop failed: {e}"))?;
    if response.code != "ok" {
        return Err(format!("stop refused: {}", response.code));
    }
    let deadline = std::time::Instant::now() + UP_STOP_TIMEOUT;
    loop {
        let socket = match probe_socket(&paths.host_socket).await {
            Ok(SocketProbe::Absent | SocketProbe::Stale) => None,
            Ok(SocketProbe::Live) => Some("host.sock still accepts connections".to_owned()),
            Err(e) => Some(format!("host.sock state is indeterminate: {e}")),
        };
        let lock = match host_lock_held(&paths.state_dir) {
            Ok(false) => None,
            Ok(true) => Some("host.lock is still held".to_owned()),
            Err(e) => Some(format!("host.lock state is indeterminate: {e}")),
        };
        if socket.is_none() && lock.is_none() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let why: Vec<String> = [socket, lock].into_iter().flatten().collect();
            return Err(format!(
                "host did not exit within {}s: {}",
                UP_STOP_TIMEOUT.as_secs(),
                why.join("; ")
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// One bounded `tmux` call.
async fn tmux_call(args: &[&str]) -> Result<Captured, String> {
    let mut command = tokio::process::Command::new("tmux");
    command.args(args);
    run_captured(command, None, UP_TMUX_TIMEOUT).await
}

/// Best-effort removal of the tmux session this `up` call created,
/// addressed by its immutable `$session_id`.
async fn kill_tmux_session(session_id: &str) {
    let _ = tmux_call(&["kill-session", "-t", session_id]).await;
}

/// The `$N` session ID `new-session -P -F '#{session_id}'` printed: exactly
/// one line ending in one `\n`, from untruncated output.
fn parse_tmux_session_id(c: &Captured) -> Result<String, String> {
    if c.stdout_truncated {
        return Err("tmux session id output was truncated".to_owned());
    }
    let id = c
        .stdout_raw
        .strip_suffix(b"\n")
        .and_then(|id| std::str::from_utf8(id).ok())
        .filter(|id| {
            id.strip_prefix('$')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        });
    id.map(str::to_owned).ok_or_else(|| {
        format!(
            "tmux printed no session id: {:?}",
            String::from_utf8_lossy(&c.stdout_raw)
        )
    })
}

/// A `show-option -qv` value: the output with only ONE trailing `\n`
/// removed and nothing else trimmed (so a value differing only in spaces
/// never matches); truncated or non-UTF-8 output is refused.
fn tmux_option_value(c: &Captured) -> Result<String, String> {
    if c.stdout_truncated {
        return Err("tmux option output was truncated".to_owned());
    }
    let raw = c.stdout_raw.strip_suffix(b"\n").unwrap_or(&c.stdout_raw);
    String::from_utf8(raw.to_vec()).map_err(|_| "tmux option output is not UTF-8".to_owned())
}

/// Runs the tmux bootstrap and returns the new session's `$session_id`.
/// Killing a seat's last session makes its tmux server exit asynchronously,
/// and a bootstrap racing that shutdown fails ("server exited
/// unexpectedly"); a failed attempt is therefore retried until
/// `UP_TMUX_TIMEOUT`, but only while the seat session is positively absent,
/// so an existing or indeterminate session is never replaced.
async fn create_tmux_session(tmux_name: &str, program: &str, args: &[String], home: &Path) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + UP_TMUX_TIMEOUT;
    let session = format!("={tmux_name}");
    loop {
        let mut command = tokio::process::Command::new(program);
        command.args(args).env("HALIGWARD_SANCTUARY_HOME", home);
        let why = match run_captured(command, None, UP_TMUX_TIMEOUT).await {
            Ok(created) if created.status.success() => {
                let parsed = parse_tmux_session_id(&created);
                if parsed.is_err() {
                    // The session exists but cannot be addressed exactly:
                    // remove it by name while it is still the one just made.
                    let _ = tmux_call(&["kill-session", "-t", &session]).await;
                }
                return parsed;
            }
            Ok(created) => failure_text(&created),
            Err(e) => e,
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(why);
        }
        match tmux_call(&["has-session", "-t", &session]).await {
            Ok(present) if !present.status.success() => {}
            _ => return Err(why),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Prepares the managed tmux session and returns the `$session_id` of a
/// session this call created (`None` when it adopted an existing one). The
/// session is looked up by the name tmux gives the seat
/// ([`tmux_session_name`]: a dotted `team.one` lives in `team_one`). An
/// existing session is used only when its [`TMUX_HOME_OPTION`] is exactly
/// the canonical `home` (else `tmux_session_not_owned`, untouched); with
/// `restart` that owned session is killed and recreated. A new session is
/// tagged through its `$session_id` right after creation; one that cannot be
/// tagged is removed the same way.
async fn ensure_tmux_session(
    seat: &str,
    tmux_command: &[String],
    home: &Path,
    restart: bool,
) -> Result<Option<String>, (&'static str, String)> {
    let failed = |message: String| ("tmux_start_failed", message);
    let canonical = std::fs::canonicalize(home)
        .map_err(|e| failed(format!("home cannot be resolved: {e}")))?;
    let canonical = canonical
        .to_str()
        .ok_or_else(|| failed("home is not valid UTF-8".to_owned()))?
        .to_owned();
    let (program, rest) = tmux_command
        .split_first()
        .ok_or_else(|| failed("empty tmux command".to_owned()))?;
    let tmux_name = tmux_session_name(seat);
    let session = format!("={tmux_name}");
    let options = format!("={tmux_name}:");
    let present = tmux_call(&["has-session", "-t", &session])
        .await
        .map_err(|e| failed(format!("has-session: {e}")))?
        .status
        .success();
    if present {
        let owner = tmux_call(&["show-option", "-t", &options, "-qv", TMUX_HOME_OPTION])
            .await
            .map_err(|e| failed(format!("show-option: {e}")))?;
        let owned = owner.status.success() && tmux_option_value(&owner).is_ok_and(|v| v == canonical);
        if !owned {
            return Err((
                "tmux_session_not_owned",
                format!("tmux session {tmux_name:?} exists but is not tagged {TMUX_HOME_OPTION}={canonical}"),
            ));
        }
        if !restart {
            return Ok(None);
        }
        let killed = tmux_call(&["kill-session", "-t", &session])
            .await
            .map_err(|e| failed(format!("kill-session: {e}")))?;
        if !killed.status.success() {
            return Err(failed(format!("kill-session: {}", failure_text(&killed))));
        }
    }
    let id = create_tmux_session(&tmux_name, program, rest, home).await.map_err(failed)?;
    match tmux_call(&["set-option", "-t", &id, TMUX_HOME_OPTION, &canonical]).await {
        Ok(tagged) if tagged.status.success() => Ok(Some(id)),
        Ok(tagged) => {
            kill_tmux_session(&id).await;
            Err(failed(format!("cannot tag tmux session: {}", failure_text(&tagged))))
        }
        Err(e) => {
            kill_tmux_session(&id).await;
            Err(failed(format!("cannot tag tmux session: {e}")))
        }
    }
}

/// Three-state liveness of one seat host (Go `HostProbe` parity). Only
/// `Gone` may be cold-started.
enum HostProbe {
    /// `status` answered `ok`.
    Live(Box<State>),
    /// `host.sock` is absent or a socket inode refusing connections, AND
    /// `host.lock` is free.
    Gone,
    /// Anything else: a status failure on an accepting socket, a non-socket
    /// file at `host.sock`, a held lock behind a closed socket, a probe error.
    Indeterminate(String),
}

/// Classifies the host of `paths`; the status call is bounded by `timeout`.
async fn probe_host(paths: &sanctuary_store::SessionPaths, timeout: Duration, request: &Request) -> HostProbe {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(&paths.host_socket) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return HostProbe::Indeterminate(format!("host.sock cannot be inspected: {e}")),
        Ok(m) if !m.file_type().is_socket() => {
            return HostProbe::Indeterminate("host.sock is not a socket".to_owned());
        }
        Ok(_) => {
            let detail = match ControlClient::unix(&paths.host_socket, timeout).request(request).await {
                Ok(r) if r.code == "ok" => return HostProbe::Live(Box::new(r.state)),
                Ok(r) => format!("status answered {}", r.code),
                Err(e) => format!("status failed: {e}"),
            };
            match probe_socket(&paths.host_socket).await {
                Ok(SocketProbe::Absent | SocketProbe::Stale) => {}
                Ok(SocketProbe::Live) => {
                    return HostProbe::Indeterminate(format!("{detail}; host.sock still accepts connections"));
                }
                Err(e) => {
                    return HostProbe::Indeterminate(format!("{detail}; host.sock state is indeterminate: {e}"));
                }
            }
        }
    }
    match host_lock_held(&paths.state_dir) {
        Ok(false) => HostProbe::Gone,
        Ok(true) => HostProbe::Indeterminate("host.lock is held while host.sock is closed".to_owned()),
        Err(e) => HostProbe::Indeterminate(format!("host.lock state is indeterminate: {e}")),
    }
}

/// Whether a host holds `<state_dir>/host.lock`, probed with a non-blocking
/// shared flock on a read-only, non-following descriptor (Go `HostLockHeld`
/// parity): `Ok(false)` when absent or lockable, `Ok(true)` while held. A
/// symlinked or non-regular lock is an error. Unlike the store's lock
/// helpers it asks only "is it held", never whether the directory is
/// private; the host start itself enforces privacy.
fn host_lock_held(state_dir: &Path) -> Result<bool, String> {
    use nix::fcntl::{Flock, FlockArg};
    use std::os::unix::fs::OpenOptionsExt;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(state_dir.join("host.lock"))
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("host.lock cannot be opened: {e}")),
    };
    use std::os::unix::fs::MetadataExt;
    if !file.metadata().is_ok_and(|m| {
        m.is_file() && m.uid() == nix::unistd::geteuid().as_raw()
            && m.nlink() == 1 && m.mode() & 0o7777 == 0o600
    }) {
        return Err("host.lock is not a private regular file".to_owned());
    }
    match Flock::lock(file, FlockArg::LockSharedNonblock) {
        Ok(_probe) => Ok(false),
        Err((_, nix::errno::Errno::EWOULDBLOCK)) => Ok(true),
        Err((_, e)) => Err(format!("host.lock cannot be probed: {e}")),
    }
}

/// Exclusive advisory lock on `<session_dir>/up.lock` (created `0600`, never
/// through a symlink, regular file only, close-on-exec so no started host
/// inherits it), waiting at most `limit` for another `up`. Held across a
/// seat's stop, tmux setup, start and rollback, so a concurrent `up` can
/// neither adopt a tmux session this call is about to roll back nor roll
/// back one it did not create. Released on drop.
async fn lock_seat_for_up(
    session_dir: &Path,
    limit: Duration,
) -> Result<nix::fcntl::Flock<std::fs::File>, (&'static str, String)> {
    use nix::fcntl::{Flock, FlockArg};
    use std::os::unix::fs::MetadataExt;
    let mut file = crate::seat_files::open_seat_lock(session_dir, "up.lock")
        .map_err(|e| ("up_lock_failed", format!("up.lock cannot be opened: {e}")))?;
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => {
                let current = std::fs::symlink_metadata(session_dir.join("up.lock"));
                let same = current.and_then(|m| {
                    let held = lock.metadata()?;
                    Ok(m.is_file() && m.dev() == held.dev() && m.ino() == held.ino()
                        && m.uid() == nix::unistd::geteuid().as_raw()
                        && m.nlink() == 1 && m.mode() & 0o077 == 0)
                });
                if !matches!(same, Ok(true)) {
                    return Err(("up_lock_failed", "up.lock changed while waiting".into()));
                }
                return Ok(lock);
            }
            Err((busy, nix::errno::Errno::EWOULDBLOCK)) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(("up_in_progress", "another up holds the seat's up.lock".to_owned()));
                }
                file = busy;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err((_, e)) => return Err(("up_lock_failed", format!("up.lock cannot be locked: {e}"))),
        }
    }
}

fn checked_up_plan(launch: &UpLaunch) -> Result<Option<Vec<u8>>, (&'static str, String)> {
    let Some(plan) = &launch.runner_plan else {
        if launch.mode == LAUNCH_MODE_HEADLESS {
            return Err((
                "headless_plan_not_found",
                format!("headless seat requires a valid {PLAN_FILE}"),
            ));
        }
        return Ok(None);
    };
    if !Path::new(&plan.binary).is_absolute() {
        return Err(("invalid_seat_launch_spec", format!("{PLAN_FILE}: binary must be an absolute path, got {:?}", plan.binary)));
    }
    if plan.args.len() > MAX_RUNNER_PLAN_ARGS {
        return Err(("invalid_seat_launch_spec", format!("headless runner plans allow at most {MAX_RUNNER_PLAN_ARGS} arguments")));
    }
    let encoded = serde_json::to_vec(plan).map_err(|e| ("invalid_seat_launch_spec", e.to_string()))?;
    if encoded.len() > MAX_FRAME_BYTES {
        return Err(("invalid_seat_launch_spec", format!("headless runner plan is {} bytes (at most {MAX_FRAME_BYTES})", encoded.len())));
    }
    Ok(Some(encoded))
}

pub(crate) async fn run_up(opts: UpOptions) -> Result<Vec<UpSeatResult>, TransportError> {
    let tag = opts.tag.as_deref().map(str::trim).filter(|t| !t.is_empty());
    if !opts.seats.is_empty() && (opts.all || tag.is_some()) {
        return Err(TransportError::coded("invalid_request", "cannot combine a seat name with --all or --tag"));
    }
    if opts.seats.is_empty() && !opts.all && tag.is_none() {
        return Err(TransportError::coded("invalid_request", "specify <seat>, --all, or --tag <tag>"));
    }
    let haligward_bin = resolve_haligward_bin(opts.haligward_bin.as_deref())?;
    let timeout = if opts.timeout.is_zero() {
        Duration::from_millis(500)
    } else {
        opts.timeout
    };
    let names: Vec<String> = if opts.seats.is_empty() {
        session_dirs(&opts.home_dir)?.into_iter().map(|(n, _)| n).collect()
    } else {
        opts.seats.clone()
    };
    let explicit = !opts.seats.is_empty();
    let current_dir = std::env::current_dir()?;
    let effective_restart = opts.restart || opts.fresh;
    // Selector-free hook.list returns a snapshot without refreshing startup.log.
    let probe = if opts.dry_run {
        Request { op: "hook.list".into(), ..Request::default() }
    } else {
        status_req()
    };
    let mut out = Vec::new();
    for name in names {
        if !sanctuary_wire::valid_seat_name(&name) {
            if explicit {
                return Err(TransportError::coded(
                    "invalid_seat_name",
                    format!("{name:?} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ without '..'"),
                ));
            }
            continue;
        }
        let paths = sanctuary_store::resolve_session_paths(Some(&opts.home_dir), &name, None, None, None)?;
        let spec_path = paths.session_dir.join("launch.json");
        let present = match seat_dir_present(&paths.session_dir) {
            Ok(present) => present,
            Err(why) => {
                out.push(result(&name, "error", false, "invalid_seat_launch_spec", why));
                continue;
            }
        };
        let raw = match if present { read_seat_file(&spec_path) } else { Ok(None) } {
            Ok(Some(raw)) => raw,
            Ok(None) if !explicit => continue,
            Ok(None) => {
                out.push(result(&name, "error", false, "seat_launch_spec_not_found", spec_path.display().to_string()));
                continue;
            }
            Err(why) => {
                out.push(result(&name, "error", false, "invalid_seat_launch_spec", why));
                continue;
            }
        };
        let mut spec = match require_json_object(&raw, "launch.json")
            .and_then(|()| serde_json::from_slice::<LaunchSpec>(&raw).map_err(|e| e.to_string()))
            .and_then(|s| s.validate().map_err(|e| e.to_string()))
        {
            Ok(spec) => spec,
            Err(e) => {
                out.push(result(&name, "error", false, "invalid_seat_launch_spec", e));
                continue;
            }
        };
        if spec.seat != name {
            out.push(result(&name, "error", false, "invalid_seat_launch_spec", format!("launch.json seat {:?} does not match directory {name:?}", spec.seat)));
            continue;
        }
        if tag.is_some_and(|t| !spec.tags.iter().any(|x| x.to_lowercase() == t.to_lowercase())) {
            continue;
        }
        let runtime = match load_runtime(&paths.session_dir, &name) {
            Ok(runtime) => runtime,
            Err(why) => {
                out.push(result(&name, "error", false, "invalid_seat_launch_spec", why));
                continue;
            }
        };
        if opts.fresh {
            spec.resume = "new".to_owned();
        }
        let backend = opts
            .backend
            .map(|b| b.as_str().to_owned())
            .or_else(|| (!spec.backend.is_empty()).then(|| spec.backend.clone()))
            .unwrap_or_else(|| "native".to_owned());
        if !matches!(backend.as_str(), "native" | "tmux") {
            out.push(result(&name, "error", false, "invalid_interactive_backend", backend));
            continue;
        }
        let load_plan = |session_dir: &Path| -> Result<Option<RunnerPlan>, (&'static str, String)> {
            if spec.effective_mode() != LAUNCH_MODE_HEADLESS {
                return Ok(None);
            }
            match load_headless_plan(session_dir) {
                Ok(Some(plan)) => Ok(Some(plan)),
                Ok(None) => Err((
                    "headless_plan_not_found",
                    format!(
                        "headless seat {name:?} requires {}",
                        session_dir.join(PLAN_FILE).display()
                    ),
                )),
                Err(why) => Err(("invalid_seat_launch_spec", why)),
            }
        };
        let headless_plan = match load_plan(&paths.session_dir) {
            Ok(plan) => plan,
            Err((code, why)) => {
                out.push(result(&name, "error", false, code, why));
                continue;
            }
        };
        let build_launch = |runtime: Option<&RuntimeSnapshot>, headless_plan: Option<RunnerPlan>| {
            build_up_launch_with_plan(
                &opts.home_dir,
                &haligward_bin,
                &spec,
                &backend,
                runtime.filter(|_| !opts.fresh),
                &current_dir,
                headless_plan,
            )
        };
        let planned = build_launch(runtime.as_ref(), headless_plan);
        // Every planning check runs before anything is stopped or spawned.
        if let Err((code, why)) = checked_up_plan(&planned) {
            out.push(with_launch(result(&name, "error", false, code, why), &planned));
            continue;
        }
        // A real run holds the seat's up.lock from this probe through stop,
        // tmux setup, start and rollback; a dry run has no side effects.
        let _seat_lock = if opts.dry_run {
            None
        } else {
            match lock_seat_for_up(&paths.session_dir, UP_LOCK_TIMEOUT).await {
                Ok(lock) => Some(lock),
                Err((code, why)) => {
                    out.push(with_launch(result(&name, "error", false, code, why), &planned));
                    continue;
                }
            }
        };
        // A waiter may have planned against an earlier launch specification.
        // Require the same validated bytes and rebuild from current runtime
        // and plan data. No runtime lock spans the stop RPC.
        let revalidate = || {
            let invalid = |why| ("invalid_seat_launch_spec", why);
            if read_seat_file(&spec_path).map_err(invalid)?.as_deref() != Some(raw.as_slice()) {
                return Err(invalid("launch.json changed during up".to_owned()));
            }
            let runtime = load_runtime(&paths.session_dir, &name).map_err(invalid)?;
            let plan = load_plan(&paths.session_dir)?;
            let launch = build_launch(runtime.as_ref(), plan);
            let stdin = checked_up_plan(&launch)?;
            Ok((launch, stdin))
        };
        // Three-state probe: only a positively gone host is cold-started;
        // an indeterminate one fails this seat closed.
        let live = match probe_host(&paths, timeout, &probe).await {
            HostProbe::Live(state) => Some(state),
            HostProbe::Gone => None,
            HostProbe::Indeterminate(why) => {
                let code = if effective_restart { "restart_stop_failed" } else { "host_unavailable" };
                out.push(with_launch(result(&name, "error", false, code, why), &planned));
                continue;
            }
        };
        let with_live = |r, launch: &UpLaunch| {
            let mut r = with_launch(r, launch);
            r.startup_attachments = observed_attachments(live.as_deref());
            r
        };
        let planned = if opts.dry_run {
            planned
        } else {
            match revalidate() {
                Ok((launch, _)) => launch,
                Err((code, why)) => {
                    out.push(result(&name, "error", false, code, why));
                    continue;
                }
            }
        };
        if live.is_some() && !effective_restart {
            out.push(with_live(result(&name, "already_running", true, "", ""), &planned));
            continue;
        }
        if opts.dry_run {
            out.push(with_live(result(&name, "dry_run", true, "", describe_launch(&planned)), &planned));
            continue;
        }
        let action = if live.is_some() { "restarted" } else { "started" };
        if let Some(state) = &live
            && let Err(e) = stop_for_restart(&paths, state).await
        {
            out.push(with_live(result(&name, action, false, "restart_stop_failed", e), &planned));
            continue;
        }
        if opts.fresh {
            let dir = paths.session_dir.clone();
            let seat = name.clone();
            let reset = tokio::task::spawn_blocking(move || clear_resume(&dir, &seat))
                .await
                .map_err(|e| e.to_string())
                .and_then(|res| res);
            if let Err(e) = reset {
                out.push(with_live(result(&name, action, false, "runtime_reset_failed", e), &planned));
                continue;
            }
        }
        let (launch, stdin) = match revalidate() {
            Ok(current) => current,
            Err((code, why)) => {
                out.push(result(&name, action, false, code, why));
                continue;
            }
        };
        let mut created_tmux = None;
        if launch.backend == "tmux" {
            match ensure_tmux_session(&name, &launch.tmux_command, &opts.home_dir, effective_restart).await {
                Ok(created) => created_tmux = created,
                Err((code, e)) => {
                    out.push(with_live(result(&name, action, false, code, e), &launch));
                    continue;
                }
            }
        }
        let exe = match std::env::var_os("HALIGWARD_SANCTUARY_BIN") {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe()?,
        };
        let mut command = tokio::process::Command::new(exe);
        command
            .args(&launch.sanctuary_args)
            .env("HALIGWARD_SANCTUARY_HOME", &opts.home_dir)
            .env(HALIGWARD_BIN_ENV, &haligward_bin);
        let started = match run_captured(command, stdin, UP_START_TIMEOUT).await {
            Ok(c) if c.status.success() => Ok(()),
            Ok(c) => Err(failure_text(&c)),
            Err(e) => Err(e),
        };
        if started.is_err()
            && let Some(id) = &created_tmux
        {
            // Never leave a harness session behind for a host that failed;
            // only the exact session this call created goes.
            kill_tmux_session(id).await;
        }
        match started {
            Ok(()) => {
                let mut report = with_launch(result(&name, action, true, "", ""), &launch);
                if let HostProbe::Live(state) = probe_host(&paths, timeout, &probe).await {
                    report.startup_attachments = observed_attachments(Some(&state));
                }
                out.push(report);
            }
            Err(e) => out.push(with_live(result(&name, action, false, "daemon_start_failed", e), &launch)),
        }
    }
    for report in &mut out {
        if report.startup_attachments.is_none() {
            let dir = opts.home_dir.join("sessions").join(&report.seat);
            if seat_dir_present(&dir) == Ok(true) {
                let (state, _, _, _) = read_state_snapshot(&dir.join("state.json"));
                report.startup_attachments = observed_attachments(state.as_ref())
                    .or_else(|| log_attachments(&dir, &report.seat));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// guide
// ---------------------------------------------------------------------------

pub(crate) fn render_guide(state: Option<&State>, home: &Path, execution: &str) -> String {
    let mut b = String::new();
    b.push_str(&format!("# Sanctuary Session Guide: `{execution}`\n\n"));
    b.push_str(&format!("- **Home**: `{}`\n", home.display()));
    let Some(s) = state else {
        b.push_str("- **Status**: no live host or state for this execution.\n\n");
        b.push_str("Start it with `haligward-sanctuary start --execution <id>`.\n\n");
        b.push_str("## Delivery\n\n");
        b.push_str("- Tier 1: `haligward-sanctuary wait` receives queued prompts out-of-band over `host.sock` with atomic ACK.\n");
        b.push_str("- Tier 2: in `interactive` mode, reminders, WakeHooks and nudges wait in `PendingInteractive` until the input box is empty.\n");
        b.push_str("- Preemption: `haligward-sanctuary enqueue --urgent [--interrupt]` prioritizes urgent notices.\n");
        return b;
    };
    let f = s.features.clone().unwrap_or_default();
    if let Some(summary) = observed_attachments(Some(s)) {
        let seat = if s.execution.is_empty() { execution } else { &s.execution };
        b.push_str(&format!("- **Attachments**: `{}`\n", summary.overall_status));
        if let Some(banner) = format_degraded_attachments_banner(seat, &summary) {
            b.push_str(&format!("\n{banner}\n\n"));
        }
    }
    let opt = |v: Option<String>| v.unwrap_or_else(|| "unknown".to_owned());
    b.push_str(&format!(
        "- **Mode**: `{}` | **Access**: `{}` | **Epoch**: `{}` | **Sequence**: `{}`\n",
        opt(s.mode.map(|m| m.to_string())),
        opt(s.access_mode.map(|m| m.to_string())),
        s.epoch,
        s.sequence
    ));
    b.push_str(&format!(
        "- **Fence**: `{}` | **Input**: `{}` | **Frozen**: `{}`\n",
        opt(s.fence.map(|m| m.to_string())),
        opt(s.input_state.map(|m| m.to_string())),
        s.frozen
    ));
    b.push_str(&format!(
        "- **Selection**: `{}/{}/{}`\n",
        s.selection.vendor, s.selection.model, s.selection.reasoning
    ));
    b.push_str(&format!(
        "- **WakeHooks**: `{}` (registered: {}) | **Reminders**: `{}` (active: {}) | **ModelSwitch**: `{}` | **Pending Interactive Queue**: `{}` | **Wait Subscribers**: `{}`\n",
        f.wake_hooks,
        s.wake_hooks.len(),
        f.reminders,
        s.reminders.len(),
        f.model_switch,
        s.pending_interactive.len(),
        s.wait_subscribers
    ));
    if let Some(goal) = &s.goal {
        let total = goal.steps.len().max(1);
        let step_num = usize::try_from(goal.current_index)
            .ok()
            .map_or(1, |i| i.saturating_add(1))
            .clamp(1, total);
        let objective = goal.active_objective();
        if goal.completed {
            b.push_str(&format!(
                "- **Goal**: `{}` (completed, step {}/{}): {}\n",
                goal.state, step_num, total, objective
            ));
        } else {
            b.push_str(&format!(
                "- **Goal**: `{}` step {}/{}: {}\n",
                goal.state, step_num, total, objective
            ));
        }
    }
    b.push_str("\n## Delivery\n\n");
    b.push_str("- Tier 1: `haligward-sanctuary wait` receives queued prompts out-of-band over `host.sock` and must ACK them.\n");
    b.push_str("- Tier 2: in `interactive` mode, reminders, WakeHooks and nudges wait in `PendingInteractive` until the input box is empty.\n");
    b.push_str("- Preemption: `haligward-sanctuary enqueue --urgent [--interrupt]` prioritizes urgent notices.\n");
    b.push_str("- Headless: notices are delivered through the runner in monotonic sequence order.\n");
    b
}

// ---------------------------------------------------------------------------
// Fleet freeze / supervise
// ---------------------------------------------------------------------------

const FLEET_OP_CONCURRENCY: usize = 32;
const TMUX_LIST_TIMEOUT: Duration = Duration::from_secs(3);

enum FleetOutcome {
    Done(String, Option<String>),
    Skipped(String, Option<String>),
    Failed(String, String, Option<String>),
}

struct FleetRun {
    report: serde_json::Value,
    live_tmux_sessions: std::collections::HashSet<String>,
}

async fn fleet_op(
    home: &Path,
    except: &[String],
    op: &str,
    reason: &str,
    timeout: Duration,
    excluded_pids: Option<&std::collections::HashSet<i64>>,
) -> Result<FleetRun, TransportError> {
    let mut done = Vec::new();
    let mut skipped = Vec::new();
    let mut failed_pairs: Vec<(String, String)> = Vec::new();
    let mut live_tmux_sessions = std::collections::HashSet::new();
    let mut candidates = Vec::new();
    let mut except_live_probe = Vec::new();

    for (execution, dir) in session_dirs(home)? {
        let socket = dir.join("host.sock");
        let has_sock = std::fs::symlink_metadata(&socket).is_ok();
        if except.iter().any(|e| e == &execution) {
            skipped.push(execution.clone());
            if has_sock {
                except_live_probe.push((execution, socket));
            }
            continue;
        }
        // Fast skip historical/dead session directories that have no host.sock.
        if !has_sock {
            skipped.push(execution);
            continue;
        }
        candidates.push((execution, socket));
    }

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(FLEET_OP_CONCURRENCY));
    let excluded = excluded_pids.cloned().map(std::sync::Arc::new);
    let mut set = tokio::task::JoinSet::new();
    let mut task_execs = std::collections::HashMap::new();

    for (execution, socket) in candidates {
        let sem = std::sync::Arc::clone(&sem);
        let op = op.to_owned();
        let reason = reason.to_owned();
        let excluded = excluded.clone();
        let exec_name = execution.clone();
        let handle = set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return FleetOutcome::Failed(execution, "semaphore_closed".to_owned(), None);
            };
            let client = ControlClient::unix(&socket, timeout);
            let state = match client.request(&status_req()).await {
                Ok(r) if r.code == "ok" => r.state,
                Ok(r) => return FleetOutcome::Failed(execution, r.code, None),
                Err(e) if e.code() == "host_unavailable" => {
                    return FleetOutcome::Skipped(execution, None);
                }
                Err(e) => return FleetOutcome::Failed(execution, e.code().to_owned(), None),
            };
            let tmux = (!state.tmux_session.is_empty()).then(|| state.tmux_session.clone());
            // Never freeze the managed session whose workload encloses this CLI caller.
            if op == "freeze"
                && state.runner_pid > 1
                && excluded
                    .as_ref()
                    .is_some_and(|set| set.contains(&state.runner_pid))
            {
                return FleetOutcome::Skipped(execution, tmux);
            }
            let req = Request {
                op,
                execution: state.execution.clone(),
                epoch: state.epoch,
                reason,
                ..Request::default()
            };
            match client.request(&req).await {
                Ok(r) if r.code == "ok" => FleetOutcome::Done(execution, tmux),
                Ok(r) => FleetOutcome::Failed(execution, r.code, tmux),
                Err(e) => FleetOutcome::Failed(execution, e.code().to_owned(), tmux),
            }
        });
        task_execs.insert(handle.id(), exec_name);
    }

    // Also probe live excluded sessions' tmux_session names concurrently so
    // relocated `--state` excluded sessions are never treated as standalone.
    let mut except_set = tokio::task::JoinSet::new();
    for (_, socket) in except_live_probe {
        let sem = std::sync::Arc::clone(&sem);
        except_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            match ControlClient::unix(&socket, timeout).request(&status_req()).await {
                Ok(r) if r.code == "ok" && !r.state.tmux_session.is_empty() => {
                    Some(r.state.tmux_session)
                }
                _ => None,
            }
        });
    }

    while let Some(res) = set.join_next_with_id().await {
        match res {
            Ok((_, FleetOutcome::Done(execution, tmux))) => {
                if let Some(t) = tmux {
                    live_tmux_sessions.insert(t);
                }
                done.push(execution);
            }
            Ok((_, FleetOutcome::Skipped(execution, tmux))) => {
                if let Some(t) = tmux {
                    live_tmux_sessions.insert(t);
                }
                skipped.push(execution);
            }
            Ok((_, FleetOutcome::Failed(execution, code, tmux))) => {
                if let Some(t) = tmux {
                    live_tmux_sessions.insert(t);
                }
                failed_pairs.push((execution, code));
            }
            Err(err) => {
                if let Some(execution) = task_execs.remove(&err.id()) {
                    failed_pairs.push((execution, "internal_task_failed".to_owned()));
                }
            }
        }
    }
    while let Some(res) = except_set.join_next().await {
        if let Ok(Some(t)) = res {
            live_tmux_sessions.insert(t);
        }
    }
    done.sort();
    skipped.sort();
    failed_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let failed: Vec<serde_json::Value> = failed_pairs
        .into_iter()
        .map(|(execution, code)| serde_json::json!({"execution": execution, "code": code}))
        .collect();
    Ok(FleetRun {
        report: serde_json::json!({ "op": op, "done": done, "skipped": skipped, "failed": failed }),
        live_tmux_sessions,
    })
}

/// Collects managed tmux session names from `state.json` snapshots (non-blocking)
/// merged with live `status` mappings collected during `fleet_op`.
fn managed_tmux_sessions(
    home: &Path,
    live: &std::collections::HashSet<String>,
) -> Result<std::collections::HashSet<String>, TransportError> {
    let mut out = live.clone();
    for (_, dir) in session_dirs(home)? {
        let (state, _, _, _) = read_state_snapshot(&dir.join("state.json"));
        if let Some(s) = state
            && !s.tmux_session.is_empty()
        {
            out.insert(s.tmux_session);
        }
    }
    Ok(out)
}

enum TmuxPanesResult {
    Panes(Vec<(String, i64)>),
    Unavailable,
    TimedOut,
}

async fn tmux_panes() -> TmuxPanesResult {
    let Ok(bin) = crate::tmux::tmux_binary() else {
        return TmuxPanesResult::Unavailable;
    };
    let out = match tokio::time::timeout(
        TMUX_LIST_TIMEOUT,
        tokio::process::Command::new(bin)
            .args(["list-panes", "-a", "-F", "#{session_name}\t#{pane_pid}"])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) => out,
        Ok(Err(_)) => return TmuxPanesResult::Unavailable,
        Err(_) => return TmuxPanesResult::TimedOut,
    };
    let panes = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (s, p) = l.split_once('\t')?;
            Some((s.to_owned(), p.trim().parse().ok()?))
        })
        .collect();
    TmuxPanesResult::Panes(panes)
}

fn signal_pid(pid: i64, sig: nix::sys::signal::Signal) {
    let me = i64::from(std::process::id());
    if pid <= 1 || pid == me {
        return;
    }
    if let Ok(raw) = i32::try_from(pid) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), sig);
    }
}

/// Merges a standalone tmux freeze record into `records` by unioning PIDs so
/// repeated freeze calls never drop previously recorded recovery PIDs.
fn merge_tmux_freeze_record(
    records: &mut GoSlice<StandaloneTmuxFreezeRecord>,
    session: String,
    pane: i64,
    new_pids: Vec<i64>,
    frozen_at: String,
    reason: String,
) {
    let items = records.make_mut();
    let mut merged_pids = new_pids;
    let mut kept = Vec::with_capacity(items.len());
    for rec in items.drain(..) {
        if rec.session == session && rec.pane_pid == pane {
            merged_pids.extend(rec.pids.iter().copied());
        } else {
            kept.push(rec);
        }
    }
    merged_pids.sort_unstable();
    merged_pids.dedup();
    kept.push(StandaloneTmuxFreezeRecord {
        session,
        pane_pid: pane,
        pids: GoSlice::from(merged_pids),
        frozen_at,
        reason,
    });
    *items = kept;
}

pub(crate) async fn freeze_fleet(
    home: &Path,
    except: &[String],
    reason: &str,
    include_tmux: bool,
    timeout: Duration,
) -> Result<serde_json::Value, TransportError> {
    // Pre-flight home ledger validation BEFORE sending any freeze RPCs so a
    // non-private symlinked home or leaf symlink refuses with zero side effects.
    let mut records = if include_tmux {
        let existing = sanctuary_store::load_frozen_tmux(home)?;
        // Verify home writability/privacy up front before mutating live sessions.
        sanctuary_store::save_frozen_tmux(home, &existing)?;
        Some(existing)
    } else {
        None
    };

    let ancestry = util::caller_and_ancestor_pids_async().await;
    let run = fleet_op(
        home,
        except,
        "freeze",
        reason,
        timeout,
        ancestry.as_ref().ok(),
    )
    .await?;
    let mut report = run.report;

    if let Some(ref mut records) = records {
        match tmux_panes().await {
            TmuxPanesResult::TimedOut => {
                report["tmux_error"] = serde_json::json!("tmux_list_timeout");
            }
            TmuxPanesResult::Unavailable => {}
            TmuxPanesResult::Panes(panes) if panes.is_empty() => {}
            TmuxPanesResult::Panes(panes) => match &ancestry {
                Err(_) => {
                    report["tmux_error"] = serde_json::json!("ancestry_unknown");
                }
                // Without the managed-session list no pane is provably
                // standalone, so none is frozen.
                Ok(excluded) => match managed_tmux_sessions(home, &run.live_tmux_sessions) {
                    Err(_) => {
                        report["tmux_error"] = serde_json::json!("sessions_unreadable");
                    }
                    Ok(managed) => {
                        for (session, pane) in panes {
                            if managed.contains(&session) || except.contains(&session) {
                                continue;
                            }
                            // Never freeze the pane that encloses the caller's own shell.
                            if excluded.contains(&pane) {
                                continue;
                            }
                            let mut pids = vec![pane];
                            pids.extend(util::descendant_pids(pane).await);
                            pids.sort_unstable();
                            pids.dedup();
                            pids.retain(|p| *p > 1 && !excluded.contains(p));
                            if pids.is_empty() {
                                continue;
                            }
                            for pid in &pids {
                                signal_pid(*pid, nix::sys::signal::Signal::SIGSTOP);
                            }
                            merge_tmux_freeze_record(
                                records,
                                session,
                                pane,
                                pids,
                                util::now_rfc3339(),
                                reason.to_owned(),
                            );
                        }
                    }
                },
            },
        }
        if let Err(err) = sanctuary_store::save_frozen_tmux(home, records) {
            report["tmux_error"] = serde_json::json!(err.as_code());
        }
        report["tmux_frozen"] = serde_json::json!(records.len());
    }
    Ok(report)
}

pub(crate) async fn unfreeze_fleet(
    home: &Path,
    except: &[String],
    include_tmux: bool,
    timeout: Duration,
) -> Result<serde_json::Value, TransportError> {
    // Pre-flight home ledger read before mutating live sessions.
    let records = if include_tmux {
        Some(sanctuary_store::load_frozen_tmux(home)?)
    } else {
        None
    };

    let run = fleet_op(home, except, "unfreeze", "", timeout, None).await?;
    let mut report = run.report;

    if let Some(records) = records {
        let mut remaining = Vec::new();
        let mut unfrozen = 0usize;
        for record in records.iter() {
            if except.iter().any(|e| e == &record.session) {
                remaining.push(record.clone());
                continue;
            }
            // Do not exclude ancestors from SIGCONT: resuming a stopped ancestor is required,
            // and SIGCONT on a running process is a harmless no-op.
            for pid in record.pids.iter() {
                if util::pid_alive(*pid) {
                    signal_pid(*pid, nix::sys::signal::Signal::SIGCONT);
                }
            }
            unfrozen += 1;
        }
        if remaining.is_empty() {
            sanctuary_store::remove_frozen_tmux(home)?;
        } else {
            sanctuary_store::save_frozen_tmux(home, &GoSlice::from(remaining))?;
        }
        report["tmux_unfrozen"] = serde_json::json!(unfrozen);
    }
    Ok(report)
}

/// Periodically pings `goal.status` on every live host until SIGINT/SIGTERM.
pub(crate) async fn run_supervise_daemon(home: PathBuf, interval: Duration) -> Result<(), TransportError> {
    use tokio::signal::unix::{SignalKind, signal};
    let interval = if interval.is_zero() {
        Duration::from_millis(500)
    } else {
        interval
    };
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    loop {
        tokio::select! {
            _ = term.recv() => return Ok(()),
            _ = int.recv() => return Ok(()),
            () = tokio::time::sleep(interval) => {}
        }
        // A transiently unreadable sessions directory skips one tick rather
        // than ending the daemon.
        let Ok(sessions) = list_sessions(&home, true, Duration::from_millis(200)).await else {
            continue;
        };
        for s in sessions {
            let socket = home.join("sessions").join(&s.execution).join("host.sock");
            let req = Request {
                op: "goal.status".to_owned(),
                ..Request::default()
            };
            let _ = ControlClient::unix(socket, Duration::from_millis(200)).request(&req).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Claim: resolve_runtime_provider_with enforces SPEC-009 precedence:
    // explicit configured value > HALIGWARD > ARCHON > CURATOR > default,
    // ignoring blank/whitespace entries.
    #[test]
    fn runtime_provider_precedence_matches_spec_009() {
        let all_env = |key: &str| match key {
            "HALIGWARD_RUNTIME_PROVIDER" => Some("  /env/haligward  ".to_owned()),
            "ARCHON_RUNTIME_PROVIDER" => Some("/env/archon".to_owned()),
            "CURATOR_RUNTIME_PROVIDER" => Some("/env/curator".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_runtime_provider_with(Some(" /cli/override "), all_env),
            "/cli/override"
        );
        assert_eq!(resolve_runtime_provider_with(Some("   "), all_env), "/env/haligward");
        assert_eq!(resolve_runtime_provider_with(None, all_env), "/env/haligward");

        let archon_and_curator = |key: &str| match key {
            "HALIGWARD_RUNTIME_PROVIDER" => Some("  ".to_owned()),
            "ARCHON_RUNTIME_PROVIDER" => Some("/env/archon".to_owned()),
            "CURATOR_RUNTIME_PROVIDER" => Some("/env/curator".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_runtime_provider_with(None, archon_and_curator),
            "/env/archon"
        );

        let curator_only = |key: &str| match key {
            "CURATOR_RUNTIME_PROVIDER" => Some("/env/curator".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_runtime_provider_with(None, curator_only),
            "/env/curator"
        );
        assert_eq!(
            resolve_runtime_provider_with(None, |_| None),
            DEFAULT_RUNTIME_PROVIDER
        );
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    // Claim: shell_quote_arg leaves only non-empty [A-Za-z0-9._/@:+=,-] words
    // bare and single-quotes everything else ('\'' for embedded quotes).
    #[test]
    fn shell_quote_arg_posix_rules() {
        for bare in ["run", "claude_code", "/usr/local/bin/haligward", "a.b-c_d", "x@y:z+1=2,3", "--no-save"] {
            assert_eq!(shell_quote_arg(bare), bare);
        }
        for (raw, quoted) in [
            ("", "''"),
            ("a b", "'a b'"),
            ("it's", r"'it'\''s'"),
            ("$(touch m)", "'$(touch m)'"),
            ("; touch m", "'; touch m'"),
            ("`id`", "'`id`'"),
            ("a\\b", "'a\\b'"),
            ("~", "'~'"),
            ("*", "'*'"),
            ("\"q\"", "'\"q\"'"),
            ("é", "'é'"),
        ] {
            assert_eq!(shell_quote_arg(raw), quoted, "{raw:?}");
        }
        // The command word is quoted when sh could read it as an assignment.
        assert_eq!(shell_join(&strings(&["A=b", "A=b"])), "'A=b' A=b");
        assert!(!shell_join(&strings(&["/bin/haligward", "run"])).starts_with("exec "));
    }

    // Claim: /bin/sh -c reads shell_join(argv) back as exactly argv, so shell
    // metacharacters in values are never evaluated (no marker file appears).
    // Limit: one fixed adversarial corpus, not an exhaustive grammar proof.
    #[test]
    fn shell_join_round_trips_through_sh() -> TestResult {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("marker");
        let m = marker.display().to_string();
        let argv = vec![
            "/usr/bin/printf".to_owned(),
            "%s\\0".to_owned(),
            format!("$(touch {m})"),
            format!("; touch {m}"),
            format!("`touch {m}`"),
            format!("| touch {m}"),
            "it's 'quoted' \"twice\"".to_owned(),
            "a  b\tc".to_owned(),
            String::new(),
            "--".to_owned(),
            "$HOME".to_owned(),
            "\\".to_owned(),
        ];
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(shell_join(&argv)).output()?;
        assert!(out.status.success());
        let mut fields: Vec<&[u8]> = out.stdout.split(|b| *b == 0).collect();
        assert_eq!(fields.pop(), Some(&b""[..]));
        let got: Vec<String> = fields.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect();
        assert_eq!(got.as_slice(), argv.get(2..).ok_or("short argv")?);
        assert!(!marker.exists(), "shell evaluated a quoted value");
        Ok(())
    }

    fn full_spec() -> LaunchSpec {
        LaunchSpec {
            version: "launch-spec/v1".into(),
            seat: "cto".into(),
            environment: "lead".into(),
            harness: "claude_code".into(),
            model: "model-x".into(),
            effort: "high".into(),
            permissions: "yolo".into(),
            cwd: "/work/repo".into(),
            resume: "last".into(),
            supervisor: "boss".into(),
            extra_args: GoSlice::from(strings(&["--verbose", "x y"])),
            ..LaunchSpec::default()
        }
    }

    // Claim: build_haligward_run_args emits the canonical flag order with the
    // resume flags resolved from a valid runtime snapshot, `--no-save` always,
    // and extra_args only after `--`; optional flags vanish when empty.
    #[test]
    fn haligward_run_args_canonical_order() {
        let spec = full_spec();
        let rt = RuntimeSnapshot {
            version: "seat-runtime/v1".into(),
            seat: "cto".into(),
            last_conversation_id: "conv-1".into(),
            ..RuntimeSnapshot::default()
        };
        assert_eq!(
            build_haligward_run_args(&spec, Some(&rt)),
            strings(&[
                "run", "claude_code", "--profile", "lead", "--model", "model-x", "--reasoning", "high",
                "--workspace", "/work/repo", "--seat", "cto", "--permissions", "yolo", "--resume",
                "conv-1", "--no-save", "--", "--verbose", "x y",
            ])
        );
        assert_eq!(
            build_haligward_run_args(&spec, None).get(14..17),
            Some(strings(&["--continue", "--no-save", "--"]).as_slice())
        );
        let minimal = LaunchSpec { seat: "w".into(), harness: "codex_cli".into(), ..LaunchSpec::default() };
        assert_eq!(build_haligward_run_args(&minimal, None), strings(&["run", "codex_cli", "--seat", "w", "--no-save"]));

        // Explicit resume="new" and quarantined runtimes emit ["--resume", "new"]
        // so `haligward run --seat` cannot fall back to saved `launch.json` resume.
        let fresh_spec = LaunchSpec { resume: "new".into(), ..minimal.clone() };
        assert_eq!(
            build_haligward_run_args(&fresh_spec, None),
            strings(&["run", "codex_cli", "--seat", "w", "--resume", "new", "--no-save"])
        );
        let quarantined = RuntimeSnapshot {
            version: "seat-runtime/v1".into(),
            seat: "cto".into(),
            quarantined_conversation_id: "conv-bad".into(),
            quarantined_reason: "content_safety_poisoned".into(),
            quarantined_at: "2026-12-08T00:00:00Z".into(),
            ..RuntimeSnapshot::default()
        };
        for resume_mode in ["last", "continue", "conv-bad"] {
            let mut s = spec.clone();
            s.resume = resume_mode.into();
            let args = build_haligward_run_args(&s, Some(&quarantined));
            assert!(
                args.windows(2).any(|w| w == ["--resume", "new"]),
                "expected --resume new for {resume_mode}: {args:?}"
            );
            assert!(!args.iter().any(|a| a == "--continue" || a == "conv-bad"));
            let up = build_up_launch(
                Path::new("/tmp/h"),
                "haligward",
                &s,
                "native",
                Some(&quarantined),
                Path::new("/tmp"),
                &[],
            );
            assert_eq!(
                up.quarantine_skipped.as_ref().map(|q| q.conversation_id.as_str()),
                Some("conv-bad")
            );
        }
        // Negative control: unquarantined runtime resumes normally with no quarantine_skipped.
        let unquarantined_up = build_up_launch(
            Path::new("/tmp/h"),
            "haligward",
            &spec,
            "native",
            Some(&rt),
            Path::new("/tmp"),
            &[],
        );
        assert!(unquarantined_up.quarantine_skipped.is_none());
        assert!(unquarantined_up.haligward_args.windows(2).any(|w| w == ["--resume", "conv-1"]));
    }

    // Claim: haligward binary precedence is explicit > HALIGWARD_BIN > PATH >
    // executable ~/.local/bin/haligward > bare name, and an explicit or set
    // env value that is empty, blank, control-bearing or option-like fails
    // closed with invalid_haligward_bin (never falling through to PATH).
    #[test]
    fn haligward_bin_precedence_and_fail_closed() -> TestResult {
        let found = |_: &str| Some(PathBuf::from("/path/haligward"));
        let none = |_: &str| None;
        assert_eq!(resolve_haligward_bin_with(Some(" /x/hw "), Some("/env/hw"), found, None)?, "/x/hw");
        assert_eq!(resolve_haligward_bin_with(None, Some("/env/hw"), found, None)?, "/env/hw");
        assert_eq!(resolve_haligward_bin_with(None, None, found, None)?, "/path/haligward");
        let home = tempfile::tempdir()?;
        let local = home.path().join(".local/bin");
        std::fs::create_dir_all(&local)?;
        let bin = local.join("haligward");
        std::fs::write(&bin, "#!/bin/sh\n")?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(resolve_haligward_bin_with(None, None, none, Some(home.path()))?, "haligward");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700))?;
        assert_eq!(resolve_haligward_bin_with(None, None, none, Some(home.path()))?, bin.display().to_string());
        for bad in ["", "   ", "-x", "--haligward", "/x/a\nb", "/x/\u{7f}", "/x/hw\n", "\t/x/hw", " -x"] {
            for (explicit, env) in [(Some(bad), None), (None, Some(bad))] {
                let err = resolve_haligward_bin_with(explicit, env, found, Some(home.path()))
                    .err()
                    .ok_or(format!("accepted {bad:?}"))?;
                assert_eq!(err.code(), "invalid_haligward_bin", "{bad:?}");
            }
        }
        // A discovered candidate is validated like an explicit value.
        for bad in ["/p\nq/haligward", "-p/haligward"] {
            let lookup = |_: &str| Some(PathBuf::from(bad));
            let err = resolve_haligward_bin_with(None, None, lookup, None).err().ok_or(format!("accepted PATH {bad:?}"))?;
            assert_eq!(err.code(), "invalid_haligward_bin", "{bad:?}");
        }
        let odd_home = tempfile::tempdir()?;
        let odd = odd_home.path().join("bad\u{1b}dir");
        std::fs::create_dir_all(odd.join(".local/bin"))?;
        let odd_bin = odd.join(".local/bin/haligward");
        std::fs::write(&odd_bin, "#!/bin/sh\n")?;
        std::fs::set_permissions(&odd_bin, std::fs::Permissions::from_mode(0o700))?;
        let err = resolve_haligward_bin_with(None, None, none, Some(&odd)).err().ok_or("accepted control home")?;
        assert_eq!(err.code(), "invalid_haligward_bin");
        Ok(())
    }

    // Claim: the headless runner plan forwards only allowlisted variables in
    // allowlist order (HOME and PATH reach the harness) and never an ambient
    // secret such as SECRET_TOKEN; an empty environment yields no entries.
    #[test]
    fn runner_plan_env_is_allowlisted() {
        let env = |key: &str| match key {
            "PATH" => Some("/usr/bin:/bin".to_owned()),
            "HOME" => Some("/home/u".to_owned()),
            "HALIGWARD_STATE_DIR" => Some("/s".to_owned()),
            "SECRET_TOKEN" | "AWS_SECRET_ACCESS_KEY" | "SSH_AUTH_SOCK" => Some("leak".to_owned()),
            _ => None,
        };
        let got = runner_plan_env_with(env);
        assert_eq!(got, strings(&["PATH=/usr/bin:/bin", "HOME=/home/u", "HALIGWARD_STATE_DIR=/s"]));
        assert!(!got.iter().any(|e| e.contains("leak") || e.starts_with("SECRET_TOKEN=")));
        assert!(runner_plan_env_with(|_| None).is_empty());
        assert!(!RUNNER_PLAN_ENV_ALLOWLIST.contains(&"SECRET_TOKEN"));
    }

    // Claim: build_up_launch shapes each mode correctly: native passes one
    // quoted `--cmd` (no `exec `); tmux bootstraps `tmux new-session -P -F
    // '#{session_id}'` (never `-c`) with ONE shell command carrying the cwd
    // as a `cd` (a trailing `;` stays inside quotes) and `start`s; headless pipes a runner plan with the run argv and exactly the
    // given env, passes `--input-state idle` and ignores any backend. Every
    // mode passes `--resume-stopped=true` and none passes `--fresh`.
    #[test]
    fn up_launch_modes() {
        let home = Path::new("/h");
        let spec = full_spec();
        let env = strings(&["PATH=/usr/bin", "HOME=/home/u"]);
        let native = build_up_launch(home, "/bin/hw", &spec, "native", None, Path::new("/cur"), &env);
        assert_eq!(native.sanctuary_args.first().map(String::as_str), Some("start"));
        let cmd = native.sanctuary_args.last().cloned().unwrap_or_default();
        assert!(cmd.starts_with("/bin/hw run claude_code ") && cmd.contains(" -- --verbose 'x y'"), "{cmd}");
        assert!(native.sanctuary_args.windows(2).any(|w| w == ["--supervisor", "boss"]));
        assert!(native.sanctuary_args.contains(&"--auto-supervisor-hook=true".to_owned()));
        assert!(native.tmux_command.is_empty() && native.runner_plan.is_none());

        let mut semi = spec.clone();
        semi.extra_args = GoSlice::from(strings(&["x;", ";", "a b"]));
        let tmux = build_up_launch(home, "/bin/hw", &semi, "tmux", None, Path::new("/cur"), &env);
        assert_eq!(tmux.sanctuary_args.first().map(String::as_str), Some("start"));
        assert!(tmux.sanctuary_args.windows(2).any(|w| w == ["--tmux-session", "cto"]));
        assert!(tmux.sanctuary_args.windows(2).any(|w| w == ["--input-state", "idle"]));
        assert_eq!(
            tmux.tmux_command.get(..8),
            Some(strings(&["tmux", "new-session", "-d", "-P", "-F", "#{session_id}", "-s", "cto"]).as_slice())
        );
        assert_eq!(tmux.tmux_command.len(), 9, "{:?}", tmux.tmux_command);
        assert!(!tmux.tmux_command.iter().any(|a| a == "-c"), "{:?}", tmux.tmux_command);
        let shell = tmux.tmux_command.last().cloned().unwrap_or_default();
        let mut argv = strings(&["/bin/hw"]);
        argv.extend(tmux.haligward_args.iter().cloned());
        assert_eq!(shell, format!("cd /work/repo && {}", shell_join(&argv)));
        assert!(shell.ends_with(" 'x;' ';' 'a b'"), "{shell}");
        assert!(!tmux.tmux_command.iter().any(|a| a.ends_with(';')));

        let mut headless = spec.clone();
        headless.mode = "headless".into();
        headless.cwd = String::new();
        headless.supervisor = String::new();
        let disk_plan = RunnerPlan {
            binary: "/bin/bash".into(),
            args: GoSlice::from(strings(&["/tmp/run_lead.sh"])),
            cwd: String::new(),
            env: GoSlice::from(env.clone()),
        };
        let h = build_up_launch_with_plan(
            home,
            "/bin/hw",
            &headless,
            "tmux",
            None,
            Path::new("/cur"),
            Some(disk_plan),
        );
        assert_eq!(h.mode, "headless");
        assert_eq!(h.backend, "");
        assert!(h.sanctuary_args.windows(2).any(|w| w == ["--mode", "headless"]));
        assert!(h.sanctuary_args.windows(2).any(|w| w == ["--input-state", "idle"]));
        assert!(!h.sanctuary_args.iter().any(|a| a == "--cmd" || a == "--interactive-backend"));
        assert!(h.sanctuary_args.windows(2).any(|w| w == ["--supervisor", ""]));
        let plan = h.runner_plan.clone().unwrap_or_default();
        assert_eq!((plan.binary.as_str(), plan.cwd.as_str()), ("/bin/bash", "/cur"));
        assert_eq!(plan.args.as_slice(), strings(&["/tmp/run_lead.sh"]).as_slice());
        assert_eq!(plan.env.as_slice(), env.as_slice());
        assert!(h.haligward_args.is_empty());
        let missing_plan = build_up_launch(home, "/bin/hw", &headless, "tmux", None, Path::new("/cur"), &env);
        assert!(missing_plan.runner_plan.is_none());
        assert_eq!(
            checked_up_plan(&missing_plan).err().map(|(c, _)| c),
            Some("headless_plan_not_found")
        );
        for launch in [&native, &tmux, &h] {
            assert_eq!(launch.sanctuary_args.first().map(String::as_str), Some("start"));
            assert!(launch.sanctuary_args.contains(&"--resume-stopped=true".to_owned()));
            assert!(!launch.sanctuary_args.iter().any(|a| a == "--fresh" || a.starts_with("exec ")));
        }
        for launch in [&native, &tmux] {
            assert_eq!(launch.haligward_args.first().map(String::as_str), Some("run"));
        }
    }

    // Claim: read_seat_file returns Ok(None) only for an absent file, reads a
    // bounded regular file (positive control), and refuses a symlink (even to
    // a valid file), a FIFO (without blocking) and an oversized file before
    // reading it; seat_dir_present refuses a symlinked or non-directory seat.
    #[test]
    fn seat_files_are_regular_bounded_and_unfollowed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let good = dir.path().join("launch.json");
        std::fs::write(&good, b"{}")?;
        assert_eq!(read_seat_file(&good)?, Some(b"{}".to_vec()));
        assert_eq!(read_seat_file(&dir.path().join("absent.json"))?, None);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&good, &link)?;
        assert!(read_seat_file(&link).is_err_and(|e| e.contains("symlink")));
        let fifo = dir.path().join("fifo.json");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
        let started = std::time::Instant::now();
        assert!(read_seat_file(&fifo).is_err_and(|e| e.contains("regular")));
        assert!(started.elapsed() < Duration::from_secs(2));
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_RUNTIME_PROVIDER_RESPONSE + 1])?;
        assert!(read_seat_file(&big).is_err_and(|e| e.contains("exceeds")));
        std::fs::write(&big, vec![b' '; MAX_RUNTIME_PROVIDER_RESPONSE])?;
        assert!(read_seat_file(&big)?.is_some());

        assert_eq!(seat_dir_present(&dir.path().join("none")), Ok(false));
        assert_eq!(seat_dir_present(dir.path()), Ok(true));
        let seat_link = dir.path().join("seat-link");
        std::os::unix::fs::symlink(dir.path(), &seat_link)?;
        assert!(seat_dir_present(&seat_link).is_err());
        assert!(seat_dir_present(&good).is_err());
        Ok(())
    }

    // Claim: load_runtime is Ok(None) only when runtime.json is absent and
    // Ok(Some) for a valid snapshot (positive controls, also after leading
    // JSON whitespace); corrupt JSON, a positional JSON array (which serde's
    // derived struct decoding would accept), a wrong version or seat, an
    // option-like conversation ID, an unknown field and a symlink are all
    // errors (fail closed, never "absent").
    #[test]
    fn load_runtime_distinguishes_absent_from_invalid() -> TestResult {
        let dir = tempfile::tempdir()?;
        let rt = dir.path().join("runtime.json");
        assert_eq!(load_runtime(dir.path(), "s")?, None);
        std::fs::write(&rt, r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c1"}"#)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(load_runtime(dir.path(), "s")?.map(|r| r.last_conversation_id), Some("c1".to_owned()));
        std::fs::write(&rt, " \n\t{\"version\":\"seat-runtime/v1\",\"seat\":\"s\"}")?;
        assert!(load_runtime(dir.path(), "s")?.is_some(), "leading JSON whitespace is fine");
        for bad in [
            "{not json",
            r#"["seat-runtime/v1","s","c1"]"#,
            " \n [\"seat-runtime/v1\",\"s\"]",
            r#"{"version":"seat-runtime/v2","seat":"s"}"#,
            r#"{"version":" seat-runtime/v1","seat":"s"}"#,
            r#"{"version":"seat-runtime/v1","seat":"other"}"#,
            r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"-x"}"#,
            r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c\u0001"}"#,
            r#"{"version":"seat-runtime/v1","seat":"s","extra":1}"#,
        ] {
            std::fs::write(&rt, bad)?;
            assert!(load_runtime(dir.path(), "s").is_err(), "{bad}");
        }
        std::fs::remove_file(&rt)?;
        let target = dir.path().join("elsewhere.json");
        std::fs::write(&target, r#"{"version":"seat-runtime/v1","seat":"s"}"#)?;
        std::os::unix::fs::symlink(&target, &rt)?;
        assert!(load_runtime(dir.path(), "s").is_err());
        Ok(())
    }

    // Claim: run_captured returns promptly once the child exits even when a
    // backgrounded grandchild keeps stdout/stderr open (bounded drain), still
    // keeps the child's own stderr, and kills a child that outlives `limit`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_captured_does_not_wait_for_inherited_pipes() -> TestResult {
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", "/bin/sleep 20 & echo $!; echo early >&2; exit 3"]);
        let started = std::time::Instant::now();
        let c = run_captured(command, None, Duration::from_secs(15)).await?;
        let elapsed = started.elapsed();
        if let Ok(pid) = String::from_utf8_lossy(&c.stdout_raw).trim().parse::<i32>()
            && pid > 1
        {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
        }
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert_eq!((c.status.code(), c.stderr.as_str()), (Some(3), "early"));
        let mut slow = tokio::process::Command::new("/bin/sleep");
        slow.arg("20");
        let started = std::time::Instant::now();
        let err = run_captured(slow, None, Duration::from_millis(300)).await.err();
        assert!(err.is_some_and(|e| e.contains("did not complete")));
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    // Claim: require_json_object accepts only a document whose first
    // non-whitespace byte is `{` (the launch.json gate in run_up uses it):
    // a positional array, a scalar and an empty document are refused.
    #[test]
    fn seat_documents_must_be_json_objects() {
        for ok in [&b"{}"[..], b" \r\n\t{\"seat\":\"s\"}"] {
            assert!(require_json_object(ok, "launch.json").is_ok());
        }
        for bad in [&b"[\"launch-spec/v1\",\"s\",\"codex\"]"[..], b"  [", b"\"x\"", b"", b"   ", b"\x0c{}"] {
            assert!(require_json_object(bad, "launch.json").is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let positional: Result<LaunchSpec, _> = serde_json::from_slice(br#"["launch-spec/v1","s"]"#);
        assert!(positional.is_ok(), "control: serde alone accepts a positional array");
    }

    // Claim: tmux names a dotted seat with `_` (team.one -> team_one) and the
    // tmux shell command carries a cwd holding `;`, `#{session_name}` and a
    // quote as one quoted `cd` that /bin/sh enters literally (no cd without
    // a cwd).
    #[test]
    fn tmux_name_and_shell_command() -> TestResult {
        assert_eq!(tmux_session_name("team.one"), "team_one");
        assert_eq!(tmux_session_name("plain-seat_1"), "plain-seat_1");
        let dir = tempfile::tempdir()?;
        let work = dir.path().join("w;#{session_name} 'q'");
        std::fs::create_dir_all(&work)?;
        let work_str = work.to_str().ok_or("utf8")?;
        let line = tmux_shell_command(work_str, &strings(&["/bin/pwd"]));
        assert!(line.starts_with("cd '") && line.ends_with(" && /bin/pwd"), "{line}");
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(&line).output()?;
        let got = String::from_utf8(out.stdout)?;
        let real = std::fs::canonicalize(&work)?;
        let got = got.strip_suffix('\n').unwrap_or(&got);
        assert!(got == work_str || Path::new(got) == real, "pwd {got:?}");
        assert_eq!(tmux_shell_command("", &strings(&["/bin/hw", "x;"])), "/bin/hw 'x;'");
        Ok(())
    }

    fn captured(raw: &[u8], truncated: bool) -> Result<Captured, Box<dyn std::error::Error>> {
        let status = std::process::Command::new("/usr/bin/true").status()?;
        Ok(Captured {
            status,
            stderr: String::new(),
            stdout_raw: raw.to_vec(),
            stdout_truncated: truncated,
        })
    }

    // Claim: the tmux session ID is accepted only as exactly one `$N` line
    // ending in one newline from untruncated output, and a show-option value
    // loses only ONE trailing newline: spaces are kept (" /h" never equals
    // "/h") and truncated output is refused.
    #[tokio::test]
    async fn tmux_output_parsing_is_exact() -> TestResult {
        for (raw, want) in [(&b"$0\n"[..], "$0"), (b"$12\n", "$12")] {
            assert_eq!(parse_tmux_session_id(&captured(raw, false)?)?, want);
        }
        for raw in [&b""[..], b"$1", b"$\n", b"1\n", b"$1\n\n", b" $1\n", b"$1 \n", b"$1\n$2\n", b"team_one\n"] {
            assert!(parse_tmux_session_id(&captured(raw, false)?).is_err(), "{:?}", String::from_utf8_lossy(raw));
        }
        assert!(parse_tmux_session_id(&captured(b"$1\n", true)?).is_err());
        for (raw, want) in [(&b"/h\n"[..], "/h"), (b"/h", "/h"), (b" /h \n", " /h "), (b"/h\n\n", "/h\n"), (b"", "")] {
            assert_eq!(tmux_option_value(&captured(raw, false)?)?, want);
        }
        assert!(tmux_option_value(&captured(b"/h\n", true)?).is_err());
        let mut out = Vec::new();
        assert!(!drain_capped(&b"abcd"[..], 4, &mut out).await, "exactly full is not truncated");
        let mut out = Vec::new();
        assert!(drain_capped(&b"abcde"[..], 4, &mut out).await);
        assert_eq!(out, b"abcd");
        Ok(())
    }

    /// Leaves a refusing socket inode at `path`, bound by a short-lived
    /// separate process. Binding in this test process would race with
    /// sibling tests' forks: Rust std on macOS sets `FD_CLOEXEC` after
    /// `socket()`, so a concurrently forked child can keep the listener open
    /// and the "stale" socket keeps accepting.
    fn stale_socket(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let status = std::process::Command::new("python3")
            .args(["-c", "import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])"])
            .arg(path)
            .stdin(std::process::Stdio::null())
            .status()?;
        if !status.success() {
            return Err(format!("stale socket helper failed: {status}").into());
        }
        Ok(())
    }

    /// Renders a probe outcome so a failing assertion shows the variant and
    /// its detail.
    async fn probe(paths: &sanctuary_store::SessionPaths, timeout: Duration) -> String {
        match probe_host(paths, timeout, &status_req()).await {
            HostProbe::Live(state) => format!("live:{}", state.execution),
            HostProbe::Gone => "gone".to_owned(),
            HostProbe::Indeterminate(why) => format!("indeterminate: {why}"),
        }
    }

    /// Serves `socket` with a fixed status answer (`answer` false: accept
    /// and never reply).
    fn status_listener(socket: &Path, answer: bool) -> std::io::Result<tokio::task::JoinHandle<()>> {
        let listener = tokio::net::UnixListener::bind(socket)?;
        Ok(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
                    let (r, mut w) = stream.into_split();
                    let mut line = String::new();
                    if tokio::io::BufReader::new(r).read_line(&mut line).await.is_err() {
                        return;
                    }
                    if answer {
                        let _ = w.write_all(b"{\"code\":\"ok\",\"state\":{\"execution\":\"p\"}}\n").await;
                    } else {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                });
            }
        }))
    }

    // Claim: probe_host is Gone only for an absent socket, or a refusing
    // socket inode, together with a free host.lock (positive controls, also
    // in a non-private 0755 seat directory); it is Live for a socket
    // answering status ok; and Indeterminate (never Gone) for a regular file
    // at host.sock, a symlinked host.lock, a refusing socket while host.lock
    // is held, and a socket that accepts but never answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_host_has_three_states() -> TestResult {
        let dir = tempfile::Builder::new().prefix("probe-").tempdir_in("/tmp")?;
        let home = dir.path().to_path_buf();
        let paths = sanctuary_store::resolve_session_paths(Some(&home), "p", None, None, None)?;
        std::fs::create_dir_all(&paths.session_dir)?;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(&paths.session_dir, std::fs::Permissions::from_mode(0o700))?;
        let t = Duration::from_millis(300);
        assert_eq!(probe(&paths, t).await, "gone");
        // A non-private seat directory with a free lock is still Gone: the
        // probe asks only whether the lock is held.
        std::fs::set_permissions(&paths.session_dir, std::fs::Permissions::from_mode(0o755))?;
        std::fs::write(paths.state_dir.join("host.lock"), b"")?;
        std::fs::set_permissions(paths.state_dir.join("host.lock"), std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(probe(&paths, t).await, "gone", "0755 seat dir");
        std::fs::remove_file(paths.state_dir.join("host.lock"))?;
        std::os::unix::fs::symlink("/dev/null", paths.state_dir.join("host.lock"))?;
        let got = probe(&paths, t).await;
        assert!(got.starts_with("indeterminate:") && got.contains("host.lock"), "{got}");
        std::fs::remove_file(paths.state_dir.join("host.lock"))?;
        std::fs::set_permissions(&paths.session_dir, std::fs::Permissions::from_mode(0o700))?;

        std::fs::write(&paths.host_socket, b"x")?;
        let got = probe(&paths, t).await;
        assert!(got.starts_with("indeterminate:") && got.contains("not a socket"), "{got}");
        std::fs::remove_file(&paths.host_socket)?;

        stale_socket(&paths.host_socket)?;
        assert_eq!(probe(&paths, t).await, "gone", "stale socket, free lock");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(paths.state_dir.join("host.lock"))?;
        let held = nix::fcntl::Flock::lock(lock, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(|(_, e)| e)?;
        let got = probe(&paths, t).await;
        assert!(got.starts_with("indeterminate:") && got.contains("host.lock is held"), "{got}");
        drop(held);
        std::fs::remove_file(&paths.host_socket)?;

        let silent = status_listener(&paths.host_socket, false)?;
        let got = probe(&paths, t).await;
        assert!(got.starts_with("indeterminate:") && got.contains("still accepts"), "{got}");
        silent.abort();
        std::fs::remove_file(&paths.host_socket)?;

        let live = status_listener(&paths.host_socket, true)?;
        assert_eq!(probe(&paths, t).await, "live:p");
        live.abort();
        Ok(())
    }

    // Claim: up.lock is exclusive per seat: while one holder has it a second
    // lock_seat_for_up waits and then fails with up_in_progress after its
    // limit; after release it is acquired at once (positive control); a
    // symlinked up.lock is refused with up_lock_failed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn up_lock_is_exclusive() -> TestResult {
        let dir = tempfile::tempdir()?;
        let first = lock_seat_for_up(dir.path(), Duration::from_secs(1)).await.map_err(|(c, w)| format!("{c}: {w}"))?;
        let began = std::time::Instant::now();
        let busy = lock_seat_for_up(dir.path(), Duration::from_millis(300)).await;
        assert!(matches!(busy, Err(("up_in_progress", _))));
        assert!(began.elapsed() >= Duration::from_millis(300));
        drop(first);
        let again = lock_seat_for_up(dir.path(), Duration::from_millis(300)).await;
        assert!(again.is_ok(), "released lock not acquired");
        drop(again);
        let linked = tempfile::tempdir()?;
        std::os::unix::fs::symlink(dir.path().join("up.lock"), linked.path().join("up.lock"))?;
        assert!(matches!(
            lock_seat_for_up(linked.path(), Duration::from_millis(100)).await,
            Err(("up_lock_failed", _))
        ));
        Ok(())
    }

    // Claim: merge_tmux_freeze_record unions PIDs across repeated freezes and
    // coalesces duplicate (session, pane_pid) records so recovery PIDs are never lost.
    #[test]
    fn merge_tmux_freeze_record_unions_recovery_pids() {
        let mut records = GoSlice::from(vec![
            StandaloneTmuxFreezeRecord {
                session: "work".into(),
                pane_pid: 100,
                pids: GoSlice::from(vec![100, 101, 102]),
                frozen_at: "t1".into(),
                reason: "r1".into(),
            },
            StandaloneTmuxFreezeRecord {
                session: "work".into(),
                pane_pid: 100,
                pids: GoSlice::from(vec![100, 103]),
                frozen_at: "t2".into(),
                reason: "r2".into(),
            },
            StandaloneTmuxFreezeRecord {
                session: "other".into(),
                pane_pid: 200,
                pids: GoSlice::from(vec![200]),
                frozen_at: "t1".into(),
                reason: "r1".into(),
            },
        ]);
        merge_tmux_freeze_record(&mut records, "work".into(), 100, vec![100], "t3".into(), "r3".into());
        assert_eq!(records.len(), 2);
        let work = records.iter().find(|r| r.session == "work").map(|r| r.pids.as_slice());
        assert_eq!(work, Some([100, 101, 102, 103].as_slice()));
    }

    // Claim: render_guide displays the active GoalChain step's objective on
    // steps 1/3, 2/3, 3/3, and completed/satisfied (never pinning to Step 1),
    // and falls back safely to spec.objective when steps is empty or out of bounds.
    #[test]
    fn render_guide_displays_active_goal_step_objective_and_fallbacks() {
        use sanctuary_wire::{GoalSpec, GoalStatus, GoalStep, WireGoalState, WireGoalStepState};
        let steps = GoSlice::from(vec![
            GoalStep {
                id: "step-1".into(),
                objective: "ALPHA_STEP_ONE".into(),
                state: Some(WireGoalStepState::Active),
                ..Default::default()
            },
            GoalStep {
                id: "step-2".into(),
                objective: "BETA_STEP_TWO".into(),
                state: Some(WireGoalStepState::Pending),
                ..Default::default()
            },
            GoalStep {
                id: "step-3".into(),
                objective: "GAMMA_STEP_THREE".into(),
                state: Some(WireGoalStepState::Pending),
                ..Default::default()
            },
        ]);
        let make_state = |current_index: i64, state: WireGoalState, completed: bool| State {
            execution: "seat-a".into(),
            goal: Some(GoalStatus {
                spec: GoalSpec {
                    id: "g1".into(),
                    objective: "ALPHA_STEP_ONE".into(),
                    ..Default::default()
                },
                steps: steps.clone(),
                current_index,
                state,
                completed,
                ..Default::default()
            }),
            ..Default::default()
        };

        let g1 = render_guide(Some(&make_state(0, WireGoalState::Active, false)), Path::new("/tmp"), "seat-a");
        assert!(g1.contains("- **Goal**: `active` step 1/3: ALPHA_STEP_ONE\n"), "{g1}");

        let g2 = render_guide(Some(&make_state(1, WireGoalState::Active, false)), Path::new("/tmp"), "seat-a");
        assert!(g2.contains("- **Goal**: `active` step 2/3: BETA_STEP_TWO\n"), "{g2}");
        assert!(!g2.contains("ALPHA_STEP_ONE"), "step 2 must not print stale step 1: {g2}");

        let g3 = render_guide(Some(&make_state(2, WireGoalState::Active, false)), Path::new("/tmp"), "seat-a");
        assert!(g3.contains("- **Goal**: `active` step 3/3: GAMMA_STEP_THREE\n"), "{g3}");
        assert!(!g3.contains("ALPHA_STEP_ONE"), "step 3 must not print stale step 1: {g3}");
        assert!(!g3.contains("BETA_STEP_TWO"), "step 3 must not print stale step 2: {g3}");

        let g_done = render_guide(Some(&make_state(2, WireGoalState::Satisfied, true)), Path::new("/tmp"), "seat-a");
        assert!(g_done.contains("- **Goal**: `satisfied` (completed, step 3/3): GAMMA_STEP_THREE\n"), "{g_done}");
        assert!(!g_done.contains("ALPHA_STEP_ONE"), "completed must not print stale step 1: {g_done}");

        // Negative / edge control: empty steps and out-of-bounds active index fall back cleanly without panic.
        let empty_steps = State {
            execution: "seat-a".into(),
            goal: Some(GoalStatus {
                spec: GoalSpec {
                    id: "g2".into(),
                    objective: "FALLBACK_SPEC_OBJ".into(),
                    ..Default::default()
                },
                steps: GoSlice::default(),
                current_index: 0,
                state: WireGoalState::Active,
                completed: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        let g_empty = render_guide(Some(&empty_steps), Path::new("/tmp"), "seat-a");
        assert!(g_empty.contains("- **Goal**: `active` step 1/1: FALLBACK_SPEC_OBJ\n"), "{g_empty}");

        let oob = make_state(99, WireGoalState::Active, false);
        let g_oob = render_guide(Some(&oob), Path::new("/tmp"), "seat-a");
        assert!(g_oob.contains("- **Goal**: `active` step 3/3: ALPHA_STEP_ONE\n"), "{g_oob}");
    }
}
