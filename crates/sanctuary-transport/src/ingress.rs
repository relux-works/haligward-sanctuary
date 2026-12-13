//! Product-agnostic `attachment-ingress/v1` resolution and bridge supervision
//! (`ADR-004` / `DIR-078`).

use crate::{HostConfig, TransportError, host::Host, ops, server::error_code, util};
use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use sanctuary_wire::{
    IngressAck, IngressEvent, IngressStatus, MAX_INGRESS_LINE_BYTES, ResolvedAttachments,
    ResolvedIngressEntry, sanitize_startup_attachments, validate_ingress_event,
    validate_resolved_attachments,
};
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::watch,
    time::Instant,
};

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESOLVE_STDOUT: usize = 128 * 1024;
const MAX_RESOLVE_STDERR: usize = 16 * 1024;
const MAX_STDERR_LINE_BYTES: usize = 4096;
const STOP_STDIN_GRACE: Duration = Duration::from_millis(500);
const STOP_TERM_GRACE: Duration = Duration::from_millis(1000);
const MANAGER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(30);
pub(crate) const HEALTHY_RESET_UPTIME: Duration = Duration::from_secs(30);

const BASE_BRIDGE_ENV: [&str; 5] = ["PATH", "HOME", "USER", "TMPDIR", "LANG"];
const RESOLVE_BASE_ENV: [&str; 7] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
];

pub(crate) fn next_backoff(
    current: Duration,
    uptime: Duration,
    initial: Duration,
    max: Duration,
    healthy_reset: Duration,
) -> (Duration, Duration) {
    let delay = if uptime >= healthy_reset {
        initial
    } else {
        current
    };
    let next = delay.saturating_mul(2).min(max);
    (delay, next)
}

fn is_config_tier_dir(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(OsStr::to_str),
        Some(".haligward" | ".archon")
    )
}

fn sanctuary_operator_home(sanctuary_home: &Path) -> Option<PathBuf> {
    if sanctuary_home.file_name() == Some(OsStr::new("sanctuary")) {
        sanctuary_home
            .parent()
            .filter(|tier| is_config_tier_dir(tier))
            .and_then(Path::parent)
            .filter(|op| op.is_absolute())
            .map(Path::to_path_buf)
    } else {
        None
    }
}

/// Derives the operator user home for `haligward`'s global `--home <DIR>`
/// (which expects `<DIR>/.haligward/config.json`, NEVER `<DIR>/.haligward`
/// itself!).
///
/// Priority:
/// 1. If `sanctuary_home` ends with `<operator_home>/.haligward/sanctuary` or
///    `<operator_home>/.archon/sanctuary`, return `<operator_home>` (2 parents
///    up).
/// 2. Else if `HALIGWARD_HOME` is an absolute path, strip any trailing
///    `.haligward` / `.archon` segment so `<x>/.haligward` is never passed as
///    global `--home`.
/// 3. Omit global `--home` when the resolved operator home equals `$HOME`.
pub(crate) fn operator_user_home(
    sanctuary_home: &Path,
    haligward_home_env: Option<&OsStr>,
    user_home_env: Option<&OsStr>,
) -> Option<PathBuf> {
    let from_sanctuary = sanctuary_operator_home(sanctuary_home);

    let candidate = from_sanctuary.or_else(|| {
        let raw = haligward_home_env?;
        let path = PathBuf::from(raw);
        if !path.is_absolute() {
            return None;
        }
        if is_config_tier_dir(&path) {
            path.parent()
                .filter(|p| p.is_absolute())
                .map(Path::to_path_buf)
        } else {
            Some(path)
        }
    })?;

    if is_config_tier_dir(&candidate) {
        return None;
    }
    if user_home_env.is_some_and(|h| Path::new(h) == candidate.as_path()) {
        return None;
    }
    Some(candidate)
}

/// Builds the exact `haligward` argv for startup attachment resolution:
/// `[--home <operator_home>] attachment resolve --seat <seat> [--home <sanctuary_home>] --json`.
pub(crate) fn build_resolve_args(
    sanctuary_home: &Path,
    execution: &str,
    haligward_home_env: Option<&OsStr>,
    user_home_env: Option<&OsStr>,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(op_home) = operator_user_home(sanctuary_home, haligward_home_env, user_home_env) {
        args.push(OsString::from("--home"));
        args.push(op_home.into_os_string());
    }
    args.push(OsString::from("attachment"));
    args.push(OsString::from("resolve"));
    args.push(OsString::from("--seat"));
    args.push(OsString::from(execution));
    if !sanctuary_home.as_os_str().is_empty() {
        args.push(OsString::from("--home"));
        args.push(sanctuary_home.as_os_str().to_os_string());
    }
    args.push(OsString::from("--json"));
    args
}

fn clean_log_text(raw: &str, max_chars: usize, redact: &[&str]) -> String {
    let mut text: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    for secret in redact {
        if secret.len() >= 4 {
            text = text.replace(secret, "<redacted>");
        }
    }
    text.trim().to_owned()
}

fn executable_available(bin: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let is_exec = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if bin.contains('/') {
        return is_exec(Path::new(bin));
    }
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .any(|d| is_exec(&d.join(bin)))
    })
}

async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut limited = (&mut reader).take(u64::try_from(cap.saturating_add(1)).unwrap_or(u64::MAX));
    let _ = limited.read_to_end(&mut buf).await;
    buf
}

fn kill_group(pgid: Option<i32>, sig: Signal) {
    if let Some(raw) = pgid.filter(|&p| p > 1) {
        let _ = killpg(Pid::from_raw(raw), sig);
    }
}

async fn terminate_child_group(child: &mut Child, stdin: Option<ChildStdin>, pgid: Option<i32>) {
    drop(stdin);
    if tokio::time::timeout(STOP_STDIN_GRACE, child.wait())
        .await
        .is_ok()
    {
        kill_group(pgid, Signal::SIGKILL);
        return;
    }
    kill_group(pgid, Signal::SIGTERM);
    if tokio::time::timeout(STOP_TERM_GRACE, child.wait())
        .await
        .is_ok()
    {
        kill_group(pgid, Signal::SIGKILL);
        return;
    }
    kill_group(pgid, Signal::SIGKILL);
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Best-effort startup resolution via `<haligward_bin> attachment resolve --seat <seat> --json`.
/// Never fails seat boot unless a `required: true` attachment is confirmed unavailable.
pub(crate) async fn resolve_seat_attachments(
    cfg: &HostConfig,
    host: &Host,
) -> Result<Option<ResolvedAttachments>, TransportError> {
    let launch_path = cfg.seat_dir().join("launch.json");
    let raw = match crate::seat_files::read_seat_file(&launch_path) {
        Ok(Some(raw)) => raw,
        result => {
            let reason = if result.is_err() { "launch_spec_rejected" } else { "launch_spec_absent" };
            host.append_host_log(&format!(
                "attachment_resolve event=skipped execution={} reason={reason}",
                cfg.execution
            ));
            return Ok(None);
        }
    };
    if let Ok(spec) = serde_json::from_slice::<sanctuary_wire::LaunchSpec>(&raw)
        && spec.attachments.is_empty()
    {
        host.append_host_log(&format!(
            "attachment_resolve event=skipped execution={} reason=no_attachments_declared",
            cfg.execution
        ));
        return Ok(None);
    }
    let bin = match ops::resolve_haligward_bin(cfg.haligward_bin.as_deref()) {
        Ok(bin) if executable_available(&bin) => bin,
        _ => {
            host.append_host_log(&format!(
                "attachment_resolve event=skipped execution={} reason=haligward_unavailable",
                cfg.execution
            ));
            return Ok(None);
        }
    };
    let mut command = Command::new(&bin);
    command
        .process_group(0)
        .kill_on_drop(true)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in RESOLVE_BASE_ENV {
        if let Some(val) = std::env::var_os(key) {
            command.env(key, val);
        }
    }
    if !cfg.home_dir.as_os_str().is_empty() {
        command.env("HALIGWARD_SANCTUARY_HOME", &cfg.home_dir);
        command.env("ARCHON_SANCTUARY_HOME", &cfg.home_dir);
    }
    let hw_env = std::env::var_os("HALIGWARD_HOME");
    let user_home_env = std::env::var_os("HOME");
    // Only forward ambient HALIGWARD_HOME when `cfg.home_dir` does not itself
    // specify `<operator_home>/.haligward/sanctuary` (or `.archon/sanctuary`),
    // because real `haligward` lets `HALIGWARD_HOME` override global `--home`
    // when locating `config.json`.
    if sanctuary_operator_home(&cfg.home_dir).is_none()
        && let Some(val) = hw_env.as_deref()
    {
        command.env("HALIGWARD_HOME", val);
    }
    command.args(build_resolve_args(
        &cfg.home_dir,
        &cfg.execution,
        hw_env.as_deref(),
        user_home_env.as_deref(),
    ));
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            host.append_host_log(&format!(
                "attachment_resolve event=skipped execution={} reason=spawn_failed detail={}",
                cfg.execution,
                clean_log_text(&err.to_string(), 160, &[])
            ));
            return Ok(None);
        }
    };
    let pgid = child.id().and_then(|id| i32::try_from(id).ok());
    let stdout_task = child
        .stdout
        .take()
        .map(|out| tokio::spawn(read_capped(out, MAX_RESOLVE_STDOUT)));
    let stderr_task = child
        .stderr
        .take()
        .map(|err| tokio::spawn(read_capped(err, MAX_RESOLVE_STDERR)));
    let status = match tokio::time::timeout(RESOLVE_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => {
            kill_group(pgid, Signal::SIGKILL);
            host.append_host_log(&format!(
                "attachment_resolve event=skipped execution={} reason=wait_failed detail={}",
                cfg.execution,
                clean_log_text(&err.to_string(), 160, &[])
            ));
            return Ok(None);
        }
        Err(_) => {
            terminate_child_group(&mut child, None, pgid).await;
            host.append_host_log(&format!(
                "attachment_resolve event=skipped execution={} reason=timeout",
                cfg.execution
            ));
            return Ok(None);
        }
    };
    kill_group(pgid, Signal::SIGKILL);
    let stdout = match stdout_task {
        Some(t) => t.await.unwrap_or_default(),
        None => Vec::new(),
    };
    let stderr = match stderr_task {
        Some(t) => t.await.unwrap_or_default(),
        None => Vec::new(),
    };
    if stdout.len() > MAX_RESOLVE_STDOUT {
        host.append_host_log(&format!(
            "attachment_resolve event=skipped execution={} reason=output_too_large",
            cfg.execution
        ));
        return Ok(None);
    }
    if let Ok(mut resolved) = serde_json::from_slice::<ResolvedAttachments>(&stdout) {
        if let Some(sa) = resolved.startup_attachments.as_mut() {
            sanitize_startup_attachments(sa);
        }
        if validate_resolved_attachments(&resolved, &cfg.execution).is_ok() {
            let required_failed: Vec<&str> = resolved
                .startup_attachments
                .as_ref()
                .map(|sa| {
                    sa.attachments
                        .iter()
                        .filter(|a| a.required && a.status == "unavailable")
                        .map(|a| a.slot.as_str())
                        .collect()
                })
                .unwrap_or_default();
            if !required_failed.is_empty() {
                if let Some(sa) = resolved.startup_attachments.clone() {
                    host.apply_resolved_startup_attachments(sa);
                }
                let slots = required_failed.join(",");
                host.append_host_log(&format!(
                    "attachment_resolve event=required_failed execution={} slots={slots}",
                    cfg.execution
                ));
                return Err(TransportError::coded(
                    "required_attachment_unavailable",
                    format!("required_attachment_unavailable: {slots}"),
                ));
            }
            if !status.success() {
                host.append_host_log(&format!(
                    "attachment_resolve event=skipped execution={} reason=exit_nonzero code={}",
                    cfg.execution,
                    status.code().unwrap_or(-1)
                ));
                return Ok(None);
            }
            let overall = resolved
                .startup_attachments
                .as_ref()
                .map_or("none", |sa| sa.overall_status.as_str());
            host.append_host_log(&format!(
                "attachment_resolve event=ok execution={} overall={overall} ingress_count={}",
                cfg.execution,
                resolved.ingress.len()
            ));
            return Ok(Some(resolved));
        }
    }
    if !status.success() {
        let combined_out = String::from_utf8_lossy(&stdout);
        let combined_err = String::from_utf8_lossy(&stderr);
        if combined_out.contains("required_attachment_unavailable")
            || combined_err.contains("required_attachment_unavailable")
        {
            host.append_host_log(&format!(
                "attachment_resolve event=required_failed execution={} code={}",
                cfg.execution,
                status.code().unwrap_or(-1)
            ));
            return Err(TransportError::coded(
                "required_attachment_unavailable",
                "required_attachment_unavailable",
            ));
        }
    }
    host.append_host_log(&format!(
        "attachment_resolve event=skipped execution={} reason=invalid_output exit={}",
        cfg.execution,
        status.code().unwrap_or(-1)
    ));
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Reads one `\n`-delimited line up to `max_bytes` without ever allocating
/// unbounded memory on a malformed stream lacking newlines.
async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(if overflow {
                BoundedLine::TooLong
            } else if line.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line(line)
            });
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if !overflow && line.len().saturating_add(pos) <= max_bytes {
                line.extend_from_slice(&buf[..pos]);
            } else {
                overflow = true;
            }
            reader.consume(pos + 1);
            return Ok(if overflow {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(line)
            });
        }
        let n = buf.len();
        if !overflow && line.len().saturating_add(n) <= max_bytes {
            line.extend_from_slice(buf);
        } else {
            overflow = true;
            line.clear();
        }
        reader.consume(n);
    }
}

fn extract_fallback_id(raw: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let id = val.get("id")?.as_str()?;
    if !id.trim().is_empty() && id.len() <= 128 && !id.chars().any(char::is_control) {
        Some(id.to_owned())
    } else {
        None
    }
}

async fn write_ack(stdin: &mut ChildStdin, ack: &IngressAck) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(ack)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    encoded.push(b'\n');
    stdin.write_all(&encoded).await?;
    stdin.flush().await
}

pub(crate) struct IngressManager {
    stop_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl IngressManager {
    pub(crate) fn spawn(host: std::sync::Arc<Host>, entries: Vec<ResolvedIngressEntry>) -> Self {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(entries.len());
        for entry in entries {
            host.upsert_ingress_status(IngressStatus {
                slot: entry.slot.clone(),
                provider: entry.provider.clone(),
                state: "restarting".to_owned(),
                ..IngressStatus::default()
            });
            let h = host.clone();
            let rx = stop_rx.clone();
            tasks.push(tokio::spawn(supervise_bridge(h, entry, rx)));
        }
        Self { stop_tx, tasks }
    }

    pub(crate) async fn shutdown(&mut self) {
        let _ = self.stop_tx.send(true);
        let handles = std::mem::take(&mut self.tasks);
        let join_all = async {
            for handle in handles {
                let _ = handle.await;
            }
        };
        let _ = tokio::time::timeout(MANAGER_SHUTDOWN_TIMEOUT, join_all).await;
    }
}

async fn wait_stop_or_shutdown(
    stop: &mut watch::Receiver<bool>,
    shutdown: &mut watch::Receiver<bool>,
) {
    tokio::select! {
        () = util::until_true(stop) => {}
        () = util::until_true(shutdown) => {}
    }
}

async fn supervise_bridge(
    host: std::sync::Arc<Host>,
    entry: ResolvedIngressEntry,
    mut stop: watch::Receiver<bool>,
) {
    let mut shutdown = host.shutdown_rx();
    let mut backoff = BACKOFF_INITIAL;
    let mut restarts: u64 = 0;
    let mut last_event_at = String::new();
    let redact_owned: Vec<String> = entry.env.values().cloned().collect();

    loop {
        if *stop.borrow() || *shutdown.borrow() {
            break;
        }
        let started_at = Instant::now();
        let mut cmd = Command::new(&entry.executable);
        cmd.args(&entry.args)
            .process_group(0)
            .kill_on_drop(true)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in BASE_BRIDGE_ENV {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in &entry.env {
            cmd.env(k, v);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                restarts = restarts.saturating_add(1);
                let redacts: Vec<&str> = redact_owned.iter().map(String::as_str).collect();
                let msg = clean_log_text(&format!("spawn_failed:{err}"), 160, &redacts);
                let (delay, next) = next_backoff(
                    backoff,
                    Duration::ZERO,
                    BACKOFF_INITIAL,
                    BACKOFF_MAX,
                    HEALTHY_RESET_UPTIME,
                );
                backoff = next;
                host.upsert_ingress_status(IngressStatus {
                    slot: entry.slot.clone(),
                    provider: entry.provider.clone(),
                    state: "restarting".to_owned(),
                    pid: 0,
                    restarts,
                    last_event_at: last_event_at.clone(),
                    last_error: msg.clone(),
                });
                host.append_host_log(&format!(
                    "ingress event=spawn_failed slot={} provider={} restarts={restarts} backoff_ms={} error={msg}",
                    entry.slot,
                    entry.provider,
                    delay.as_millis()
                ));
                tokio::select! {
                    () = tokio::time::sleep(delay) => continue,
                    () = wait_stop_or_shutdown(&mut stop, &mut shutdown) => break,
                }
            }
        };

        let raw_pid = child.id().and_then(|id| i32::try_from(id).ok());
        let pid_i64 = raw_pid.map_or(0, i64::from);
        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        host.upsert_ingress_status(IngressStatus {
            slot: entry.slot.clone(),
            provider: entry.provider.clone(),
            state: "running".to_owned(),
            pid: pid_i64,
            restarts,
            last_event_at: last_event_at.clone(),
            last_error: String::new(),
        });
        host.append_host_log(&format!(
            "ingress event=started slot={} provider={} pid={pid_i64} restarts={restarts}",
            entry.slot, entry.provider
        ));

        let stderr_task = stderr.map(|err_pipe| {
            let h = host.clone();
            let slot = entry.slot.clone();
            let provider = entry.provider.clone();
            let redacts = redact_owned.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(err_pipe);
                let refs: Vec<&str> = redacts.iter().map(String::as_str).collect();
                while let Ok(line) = read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES).await {
                    match line {
                        BoundedLine::Eof => break,
                        BoundedLine::TooLong => {
                            h.append_host_log(&format!(
                                "ingress_stderr slot={slot} provider={provider} msg=<truncated_line>"
                            ));
                        }
                        BoundedLine::Line(raw) => {
                            let text = clean_log_text(&String::from_utf8_lossy(&raw), 240, &refs);
                            if !text.is_empty() {
                                h.append_host_log(&format!(
                                    "ingress_stderr slot={slot} provider={provider} msg={text}"
                                ));
                            }
                        }
                    }
                }
            })
        });

        let mut reader = stdout.map(BufReader::new);
        let mut stopping = false;
        let mut last_error = String::new();

        while let Some(out_reader) = reader.as_mut() {
            let line = tokio::select! {
                () = wait_stop_or_shutdown(&mut stop, &mut shutdown) => {
                    stopping = true;
                    break;
                }
                res = read_bounded_line(out_reader, MAX_INGRESS_LINE_BYTES) => res,
            };
            match line {
                Ok(BoundedLine::Eof) => break,
                Err(err) => {
                    last_error = clean_log_text(&format!("stdout_read_err:{err}"), 160, &[]);
                    break;
                }
                Ok(BoundedLine::TooLong) => {
                    last_error = "line_too_large".to_owned();
                    host.append_host_log(&format!(
                        "ingress event=invalid_line slot={} provider={} reason=line_too_large",
                        entry.slot, entry.provider
                    ));
                    host.upsert_ingress_status(IngressStatus {
                        slot: entry.slot.clone(),
                        provider: entry.provider.clone(),
                        state: "running".to_owned(),
                        pid: pid_i64,
                        restarts,
                        last_event_at: last_event_at.clone(),
                        last_error: last_error.clone(),
                    });
                }
                Ok(BoundedLine::Line(raw)) => {
                    let trimmed = raw
                        .strip_suffix(b"\r")
                        .unwrap_or(&raw);
                    if trimmed.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    let ack = match serde_json::from_slice::<IngressEvent>(trimmed) {
                        Ok(event) if validate_ingress_event(&event).is_ok() => {
                            let id = event.id.clone();
                            match host
                                .enqueue_ingress_event(&entry.slot, &entry.provider, event)
                                .await
                            {
                                Ok(()) => {
                                    last_event_at = util::now_rfc3339();
                                    last_error.clear();
                                    IngressAck {
                                        id,
                                        ok: true,
                                        error: String::new(),
                                    }
                                }
                                Err(err) => {
                                    let code = error_code(&err);
                                    last_error = code.clone();
                                    host.append_host_log(&format!(
                                        "ingress event=enqueue_failed slot={} provider={} id={} error={code}",
                                        entry.slot, entry.provider, id
                                    ));
                                    IngressAck {
                                        id,
                                        ok: false,
                                        error: code,
                                    }
                                }
                            }
                        }
                        _ => {
                            last_error = "invalid_ingress_event".to_owned();
                            host.append_host_log(&format!(
                                "ingress event=invalid_line slot={} provider={} reason=invalid_ingress_event",
                                entry.slot, entry.provider
                            ));
                            if let Some(id) = extract_fallback_id(trimmed) {
                                IngressAck {
                                    id,
                                    ok: false,
                                    error: "invalid_ingress_event".to_owned(),
                                }
                            } else {
                                host.upsert_ingress_status(IngressStatus {
                                    slot: entry.slot.clone(),
                                    provider: entry.provider.clone(),
                                    state: "running".to_owned(),
                                    pid: pid_i64,
                                    restarts,
                                    last_event_at: last_event_at.clone(),
                                    last_error: last_error.clone(),
                                });
                                continue;
                            }
                        }
                    };
                    host.upsert_ingress_status(IngressStatus {
                        slot: entry.slot.clone(),
                        provider: entry.provider.clone(),
                        state: "running".to_owned(),
                        pid: pid_i64,
                        restarts,
                        last_event_at: last_event_at.clone(),
                        last_error: last_error.clone(),
                    });
                    if let Some(stdin_pipe) = stdin.as_mut()
                        && let Err(err) = write_ack(stdin_pipe, &ack).await
                    {
                        last_error = clean_log_text(&format!("ack_write_err:{err}"), 160, &[]);
                        break;
                    }
                }
            }
        }

        if stopping || *stop.borrow() || *shutdown.borrow() {
            terminate_child_group(&mut child, stdin.take(), raw_pid).await;
            if let Some(t) = stderr_task {
                let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
            }
            break;
        }

        drop(stdin.take());
        let exit_status = tokio::time::timeout(STOP_STDIN_GRACE, child.wait())
            .await
            .ok()
            .and_then(Result::ok);
        if exit_status.is_none() {
            terminate_child_group(&mut child, None, raw_pid).await;
        } else {
            kill_group(raw_pid, Signal::SIGKILL);
        }
        if let Some(t) = stderr_task {
            let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
        }

        let uptime = started_at.elapsed();
        let (delay, next) = next_backoff(
            backoff,
            uptime,
            BACKOFF_INITIAL,
            BACKOFF_MAX,
            HEALTHY_RESET_UPTIME,
        );
        backoff = next;
        restarts = restarts.saturating_add(1);
        let exit_detail = match exit_status {
            Some(st) => format!("exited:{}", st.code().unwrap_or(-1)),
            None => "exited:terminated".to_owned(),
        };
        let err_msg = if last_error.is_empty() {
            exit_detail.clone()
        } else {
            last_error
        };
        host.upsert_ingress_status(IngressStatus {
            slot: entry.slot.clone(),
            provider: entry.provider.clone(),
            state: "restarting".to_owned(),
            pid: 0,
            restarts,
            last_event_at: last_event_at.clone(),
            last_error: err_msg.clone(),
        });
        host.append_host_log(&format!(
            "ingress event=exited slot={} provider={} status={exit_detail} restarts={restarts} backoff_ms={}",
            entry.slot,
            entry.provider,
            delay.as_millis()
        ));
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = wait_stop_or_shutdown(&mut stop, &mut shutdown) => break,
        }
    }

    host.upsert_ingress_status(IngressStatus {
        slot: entry.slot.clone(),
        provider: entry.provider.clone(),
        state: "stopped".to_owned(),
        pid: 0,
        restarts,
        last_event_at,
        last_error: String::new(),
    });
    host.append_host_log(&format!(
        "ingress event=stopped slot={} provider={} restarts={restarts}",
        entry.slot, entry.provider
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_caps_at_30s_and_resets_after_healthy_uptime() {
        let mut cur = BACKOFF_INITIAL;
        let expected = [1, 2, 4, 8, 16, 30, 30];
        for secs in expected {
            let (delay, next) = next_backoff(
                cur,
                Duration::from_secs(2),
                BACKOFF_INITIAL,
                BACKOFF_MAX,
                HEALTHY_RESET_UPTIME,
            );
            assert_eq!(delay, Duration::from_secs(secs));
            cur = next;
        }
        let (reset_delay, next_after_reset) = next_backoff(
            cur,
            HEALTHY_RESET_UPTIME,
            BACKOFF_INITIAL,
            BACKOFF_MAX,
            HEALTHY_RESET_UPTIME,
        );
        assert_eq!(reset_delay, Duration::from_secs(1));
        assert_eq!(next_after_reset, Duration::from_secs(2));
    }

    #[tokio::test]
    async fn read_bounded_line_caps_oversized_lines_and_recovers_next_line()
    -> Result<(), Box<dyn std::error::Error>> {
        let data = b"ok1\n12345678901234567890\nok2\n";
        let mut reader = BufReader::new(&data[..]);
        assert_eq!(read_bounded_line(&mut reader, 8).await?, BoundedLine::Line(b"ok1".to_vec()));
        assert_eq!(read_bounded_line(&mut reader, 8).await?, BoundedLine::TooLong);
        assert_eq!(read_bounded_line(&mut reader, 8).await?, BoundedLine::Line(b"ok2".to_vec()));
        assert_eq!(read_bounded_line(&mut reader, 8).await?, BoundedLine::Eof);
        Ok(())
    }

    #[test]
    fn clean_log_text_strips_controls_and_redacts_env_values() {
        let out = clean_log_text("err\nline\twith /secret/path!", 64, &["/secret/path"]);
        assert_eq!(out, "err line with <redacted>!");
    }

    #[test]
    fn resolve_args_pass_operator_home_two_levels_up_and_subcommand_sanctuary_home() {
        let os = |s: &str| OsString::from(s);

        // 1. Standard isolated `<tmp>/op/.haligward/sanctuary` layout with different $HOME:
        //    global `--home` is `<tmp>/op` (2 parents up), subcommand `--home` is sanctuary home.
        let args = build_resolve_args(
            Path::new("/tmp/dir082/op/.haligward/sanctuary"),
            "s1",
            None,
            Some(OsStr::new("/home/other")),
        );
        assert_eq!(
            args,
            vec![
                os("--home"),
                os("/tmp/dir082/op"),
                os("attachment"),
                os("resolve"),
                os("--seat"),
                os("s1"),
                os("--home"),
                os("/tmp/dir082/op/.haligward/sanctuary"),
                os("--json"),
            ]
        );

        // 2. Legacy `.archon/sanctuary` layout also resolves 2 parents up.
        let args_archon = build_resolve_args(
            Path::new("/tmp/dir082/op/.archon/sanctuary"),
            "s2",
            None,
            Some(OsStr::new("/home/other")),
        );
        assert_eq!(
            args_archon,
            vec![
                os("--home"),
                os("/tmp/dir082/op"),
                os("attachment"),
                os("resolve"),
                os("--seat"),
                os("s2"),
                os("--home"),
                os("/tmp/dir082/op/.archon/sanctuary"),
                os("--json"),
            ]
        );

        // 3. Production layout matching $HOME omits redundant global `--home`,
        //    still passes subcommand `--home <sanctuary_home>`.
        let args_prod = build_resolve_args(
            Path::new("/home/op/.haligward/sanctuary"),
            "lead-a",
            Some(OsStr::new("/home/op/.haligward")),
            Some(OsStr::new("/home/op")),
        );
        assert_eq!(
            args_prod,
            vec![
                os("attachment"),
                os("resolve"),
                os("--seat"),
                os("lead-a"),
                os("--home"),
                os("/home/op/.haligward/sanctuary"),
                os("--json"),
            ]
        );

        // 4. Negative regression: HALIGWARD_HOME ending in `.haligward` or `.archon`
        //    must NEVER be emitted as global `--home <x>/.haligward`!
        for (sanctuary, hw_env, user_home) in [
            ("/tmp/custom-sanctuary", Some("/home/op/.haligward"), Some("/home/other")),
            ("/tmp/custom-sanctuary", Some("/home/op/.archon"), Some("/home/other")),
            ("/tmp/dir082/op/.haligward/sanctuary", Some("/home/other/.haligward"), Some("/home/other")),
            ("/tmp/sanctuary", None, Some("/home/other")),
        ] {
            let built = build_resolve_args(
                Path::new(sanctuary),
                "seat-neg",
                hw_env.map(OsStr::new),
                user_home.map(OsStr::new),
            );
            let cmd_pos = built.iter().position(|a| a == "attachment").unwrap_or(0);
            if cmd_pos >= 2 && built[0] == "--home" {
                let global_home = Path::new(&built[1]);
                assert!(
                    !is_config_tier_dir(global_home),
                    "global --home must never be .haligward/.archon: {built:?}"
                );
            }
            assert!(
                built[cmd_pos..]
                    .windows(2)
                    .any(|w| w[0] == "--home" && w[1] == sanctuary),
                "subcommand --home missing: {built:?}"
            );
        }
    }
}
