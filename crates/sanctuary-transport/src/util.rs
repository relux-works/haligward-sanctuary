//! Small shared helpers: core-verdict error mapping, RFC 3339 time, process probes.

use crate::TransportError;
use sanctuary_core::CoreError;
use sanctuary_wire::{GO_ZERO_TIME, RefusalCode};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Maps a verified-core refusal onto the closed wire refusal code (no parallel map).
pub(crate) fn core_err(error: CoreError) -> TransportError {
    let code = RefusalCode::from(error).as_code();
    TransportError::coded(code, "sanctuary-core refused the transition")
}

pub(crate) fn coded(code: &str) -> TransportError {
    TransportError::coded(code, code)
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Go `time.RFC3339` rendering (second precision, `Z` suffix) of a unix-ms instant.
pub(crate) fn rfc3339_from_ms(ms: u64) -> String {
    let nanos = i128::from(ms / 1000) * 1_000_000_000;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| GO_ZERO_TIME.to_owned())
}

pub(crate) fn now_rfc3339() -> String {
    rfc3339_from_ms(now_ms())
}

/// Parses an RFC 3339 timestamp into unix milliseconds; Go zero time and
/// pre-epoch instants map to `None`.
pub(crate) fn ms_from_rfc3339(value: &str) -> Option<u64> {
    if value.is_empty() || value == GO_ZERO_TIME {
        return None;
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339).ok()?;
    let ms = parsed.unix_timestamp_nanos() / 1_000_000;
    u64::try_from(ms).ok()
}

pub(crate) fn random_hex(bytes: usize) -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = vec![0u8; bytes];
    if SystemRandom::new().fill(&mut buf).is_err() {
        // Fallback keeps uniqueness (not secrecy) when the OS RNG is unavailable.
        let seed = now_nanos().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed[i % seed.len()] ^ (i as u8);
        }
    }
    hex::encode(buf)
}

/// `kill(pid, 0)` liveness probe; never signals pid <= 1.
pub(crate) fn pid_alive(pid: i64) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 1 {
        return false;
    }
    matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
        Ok(()) | Err(nix::errno::Errno::EPERM)
    )
}

/// Returns `true` iff `pid` is currently an unreaped zombie (`SZOMB` on macOS,
/// `'Z'` in Linux `/proc/<pid>/stat`), allowing a parent to sweep the child's
/// kernel-pinned process group strictly before calling `waitpid`.
pub(crate) fn pid_is_zombie(pid: i64) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 1 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        use libproc::{bsd_info::BSDInfo, proc_pid};
        if let Ok(info) = proc_pid::pidinfo::<BSDInfo>(raw, 0) {
            return i32::try_from(info.pbi_status).ok() == Some(DARWIN_SZOMB);
        }
        proc_pid::kproc_info(raw)
            .ok()
            .is_some_and(|info| info.status == DARWIN_SZOMB)
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{raw}/stat"))
            .ok()
            .and_then(|stat| parse_linux_proc_stat_row_bytes(&stat))
            .is_some_and(|(state, _, _)| state == 'Z')
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Live non-zombie `(pid, ppid, pgid)` rows from the OS process table without
/// spawning external subprocesses (`0` forks/execs).
#[cfg(target_os = "macos")]
const DARWIN_SZOMB: i32 = 5;

/// Reads `(state, ppid, pgid)` from raw Linux `/proc/<pid>/stat` bytes,
/// locating the last `)` byte so arbitrary non-UTF-8 or parenthesized `comm`
/// names never fail UTF-8 decoding or field splitting.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat_row_bytes(stat: &[u8]) -> Option<(char, i64, i64)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<i64>().ok()?;
    let pgid = fields.next()?.parse::<i64>().ok()?;
    Some((state, ppid, pgid))
}

/// String wrapper over [`parse_linux_proc_stat_row_bytes`].
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat_row(stat: &str) -> Option<(char, i64, i64)> {
    parse_linux_proc_stat_row_bytes(stat.as_bytes())
}

#[cfg(target_os = "macos")]
fn macos_proc_row(raw_pid: i32) -> Option<(i64, i64, i64)> {
    use libproc::{bsd_info::BSDInfo, proc_pid};
    if raw_pid <= 0 {
        return None;
    }
    if let Ok(info) = proc_pid::pidinfo::<BSDInfo>(raw_pid, 0) {
        if i32::try_from(info.pbi_status).ok() == Some(DARWIN_SZOMB) {
            return None;
        }
        return Some((
            i64::from(info.pbi_pid),
            i64::from(info.pbi_ppid),
            i64::from(info.pbi_pgid),
        ));
    }
    let info = proc_pid::kproc_info(raw_pid).ok()?;
    if info.status == DARWIN_SZOMB {
        return None;
    }
    Some((
        i64::from(info.pid),
        i64::from(info.ppid),
        i64::from(info.pgid),
    ))
}

#[cfg(target_os = "macos")]
fn macos_parent_pid(raw_pid: i32) -> Option<i64> {
    use libproc::{bsd_info::BSDInfo, proc_pid};
    if raw_pid <= 1 {
        return None;
    }
    if let Ok(info) = proc_pid::pidinfo::<BSDInfo>(raw_pid, 0) {
        return Some(i64::from(info.pbi_ppid));
    }
    proc_pid::kproc_info(raw_pid)
        .ok()
        .map(|info| i64::from(info.ppid))
}

#[cfg(target_os = "macos")]
pub(crate) fn process_table_snapshot() -> Result<Vec<(i64, i64, i64)>, String> {
    use libproc::processes::{ProcFilter, pids_by_type};
    let pids = pids_by_type(ProcFilter::All)
        .map_err(|e| format!("libproc_listpids_failed:{e}"))?;
    let mut rows = Vec::with_capacity(pids.len());
    for raw in pids {
        let Ok(pid) = i32::try_from(raw) else {
            continue;
        };
        if let Some(row) = macos_proc_row(pid) {
            rows.push(row);
        }
    }
    Ok(rows)
}

#[cfg(target_os = "linux")]
pub(crate) fn process_table_snapshot() -> Result<Vec<(i64, i64, i64)>, String> {
    let entries = std::fs::read_dir("/proc").map_err(|e| format!("proc_read_dir_failed:{e}"))?;
    let mut rows = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = text.parse::<i64>() else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let Ok(stat) = std::fs::read(entry.path().join("stat")) else {
            continue;
        };
        let Some((state, ppid, pgid)) = parse_linux_proc_stat_row_bytes(&stat) else {
            continue;
        };
        if matches!(state, 'Z' | 'z' | 'X' | 'x') {
            continue;
        }
        rows.push((pid, ppid, pgid));
    }
    Ok(rows)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn process_table_snapshot() -> Result<Vec<(i64, i64, i64)>, String> {
    Err("unsupported_platform_proc_probe".to_owned())
}

fn collect_descendants_from_rows(root: i64, rows: &[(i64, i64, i64)]) -> Vec<(i64, i64)> {
    if root <= 1 {
        return Vec::new();
    }
    let mut children: std::collections::HashMap<i64, Vec<(i64, i64)>> = Default::default();
    for &(pid, ppid, pgid) in rows {
        children.entry(ppid).or_default().push((pid, pgid));
    }
    let mut out = Vec::new();
    let mut queue: std::collections::VecDeque<(i64, i64)> =
        children.get(&root).cloned().unwrap_or_default().into();
    let mut seen = std::collections::HashSet::from([root]);
    while let Some((pid, pgid)) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        out.push((pid, pgid));
        if let Some(next) = children.get(&pid) {
            queue.extend(next.iter().copied());
        }
    }
    out
}

/// Synchronous native zero-fork process table snapshot (zombies excluded).
/// Returns non-zombie `(pid, pgid)` pairs that EITHER belong to the PTY
/// session (`getsid(pid) == root_sid`, which survives wrapper exit and
/// reparenting to PID 1) OR, when `include_ppid_tree` is true, descend from
/// `root_sid` via `ppid`.
pub(crate) fn session_members_sync(
    root_sid: i64,
    include_ppid_tree: bool,
) -> Result<Vec<(i64, i64)>, String> {
    if root_sid <= 1 {
        return Ok(Vec::new());
    }
    let Ok(root_raw) = i32::try_from(root_sid) else {
        return Ok(Vec::new());
    };
    let rows = process_table_snapshot()?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let root_pid_nix = nix::unistd::Pid::from_raw(root_raw);
    for &(pid, _, pgid) in &rows {
        if let Ok(raw_pid) = i32::try_from(pid)
            && raw_pid > 1
            && nix::unistd::getsid(Some(nix::unistd::Pid::from_raw(raw_pid))) == Ok(root_pid_nix)
            && seen.insert(pid)
        {
            out.push((pid, pgid));
        }
    }
    if include_ppid_tree {
        for (pid, pgid) in collect_descendants_from_rows(root_sid, &rows) {
            if seen.insert(pid) {
                out.push((pid, pgid));
            }
        }
    }
    Ok(out)
}

/// Live identity of a local process: owning uid, UTC start instant, and on
/// Linux an optional clock-step-immune `linux:<boot_id>:<start_ticks>` token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcessIdentity {
    pub(crate) uid: u32,
    pub(crate) start_epoch_secs: i64,
    pub(crate) linux_boot_token: Option<String>,
}

/// Three-valued result of probing a local PID so probe failures never collapse
/// silently into confirmed process death.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProcessProbe {
    Dead,
    Alive(ProcessIdentity),
    Unavailable(String),
}

/// Three-valued runner liveness verdict used by `doctor` and `list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RunnerLiveness {
    Alive,
    Dead,
    Unverifiable(String),
}

/// Allowed skew between a recorded start instant and the live one (seconds).
const START_TOLERANCE_SECS: i64 = 2;
const START_TOLERANCE_ABS: u64 = 2;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINUX_USER_HZ: u64 = 100;

/// Parses raw Linux `/proc/<pid>/stat` bytes into `(state_char, starttime_ticks)`,
/// locating the last `)` byte so non-UTF-8 or parenthesized `comm` names never break parsing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat_bytes(stat: &[u8]) -> Option<(char, u64)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 is `state` (index 0 after ')'); field 22 (`starttime`) is index 19.
    let starttime = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, starttime))
}

/// String wrapper over [`parse_linux_proc_stat_bytes`].
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat(stat: &str) -> Option<(char, u64)> {
    parse_linux_proc_stat_bytes(stat.as_bytes())
}

/// Extracts effective UID (second column of `Uid:`) from `/proc/<pid>/status`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_status_euid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _ruid = cols.next()?;
            return cols.next()?.parse::<u32>().ok();
        }
    }
    None
}

/// Extracts `btime <unix_secs>` from `/proc/stat`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_btime(proc_stat: &str) -> Option<i64> {
    for line in proc_stat.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

/// Formats a clock-step-immune Linux process start token from boot_id + ticks.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn format_linux_boot_token(boot_id: &str, start_ticks: u64) -> Option<String> {
    let boot = boot_id.trim();
    if boot.is_empty() || !boot.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(format!("linux:{boot}:{start_ticks}"))
}

#[cfg(target_os = "linux")]
fn probe_linux_proc(raw: i32) -> ProcessProbe {
    let confirm_esrch = || {
        matches!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
            Err(nix::errno::Errno::ESRCH)
        )
    };
    let stat_path = format!("/proc/{raw}/stat");
    let stat = match std::fs::read(&stat_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if confirm_esrch() {
                return ProcessProbe::Dead;
            }
            return ProcessProbe::Unavailable("proc_stat_hidden_while_pid_exists".to_owned());
        }
        Err(e) => return ProcessProbe::Unavailable(format!("proc_stat_read:{e}")),
    };
    let Some((state, start_ticks)) = parse_linux_proc_stat_bytes(&stat) else {
        return ProcessProbe::Unavailable("proc_stat_parse_failed".to_owned());
    };
    if matches!(state, 'Z' | 'z' | 'X' | 'x') {
        return ProcessProbe::Dead;
    }
    let status = match std::fs::read_to_string(format!("/proc/{raw}/status")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if confirm_esrch() {
                return ProcessProbe::Dead;
            }
            return ProcessProbe::Unavailable("proc_status_hidden_while_pid_exists".to_owned());
        }
        Err(e) => return ProcessProbe::Unavailable(format!("proc_status_read:{e}")),
    };
    let Some(uid) = parse_linux_proc_status_euid(&status) else {
        return ProcessProbe::Unavailable("proc_status_uid_missing".to_owned());
    };
    let boot_id = match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        Ok(s) => s,
        Err(e) => return ProcessProbe::Unavailable(format!("proc_boot_id_read:{e}")),
    };
    let Some(linux_boot_token) = format_linux_boot_token(&boot_id, start_ticks) else {
        return ProcessProbe::Unavailable("proc_boot_id_invalid".to_owned());
    };
    let btime = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_linux_btime(&s));
    let Some(btime) = btime else {
        return ProcessProbe::Unavailable("proc_btime_missing".to_owned());
    };
    let start_offset = i64::try_from(start_ticks / LINUX_USER_HZ).unwrap_or(0);
    ProcessProbe::Alive(ProcessIdentity {
        uid,
        start_epoch_secs: btime.saturating_add(start_offset),
        linux_boot_token: Some(linux_boot_token),
    })
}

/// Bounded 3-state identity probe of a local process: distinguishes confirmed
/// death (`Dead`), verified live identity (`Alive`), and probe failure
/// (`Unavailable`) so `doctor` never certifies health when verification fails.
pub(crate) fn probe_process_identity(pid: i64) -> ProcessProbe {
    let Ok(raw) = i32::try_from(pid) else {
        return ProcessProbe::Dead;
    };
    if raw <= 1 {
        return ProcessProbe::Dead;
    }
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None) {
        Ok(()) => {}
        Err(nix::errno::Errno::ESRCH) => return ProcessProbe::Dead,
        Err(nix::errno::Errno::EPERM) => {
            return ProcessProbe::Unavailable("kill_probe_eperm".to_owned());
        }
        Err(other) => return ProcessProbe::Unavailable(format!("kill_probe_failed:{other}")),
    }
    #[cfg(target_os = "linux")]
    {
        probe_linux_proc(raw)
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos_proc(raw)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessProbe::Unavailable("unsupported_platform_proc_probe".to_owned())
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_proc(raw: i32) -> ProcessProbe {
    use libproc::{bsd_info::BSDInfo, proc_pid};
    match proc_pid::pidinfo::<BSDInfo>(raw, 0) {
        Ok(info) => {
            if i32::try_from(info.pbi_status).ok() == Some(DARWIN_SZOMB) {
                return ProcessProbe::Dead;
            }
            let Ok(start_epoch_secs) = i64::try_from(info.pbi_start_tvsec) else {
                return ProcessProbe::Unavailable("libproc_start_time_overflow".to_owned());
            };
            ProcessProbe::Alive(ProcessIdentity {
                uid: info.pbi_uid,
                start_epoch_secs,
                linux_boot_token: None,
            })
        }
        Err(err) => {
            if let Ok(k) = proc_pid::kproc_info_raw(raw) {
                if i32::from(k.kp_proc.p_stat) == DARWIN_SZOMB {
                    return ProcessProbe::Dead;
                }
                return ProcessProbe::Alive(ProcessIdentity {
                    uid: k.kp_eproc.e_ucred.cr_uid,
                    start_epoch_secs: k.kp_proc.p_un.tv_sec,
                    linux_boot_token: None,
                });
            }
            if matches!(
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
                Err(nix::errno::Errno::ESRCH)
            ) {
                ProcessProbe::Dead
            } else {
                ProcessProbe::Unavailable(format!("libproc_probe_failed:{err}"))
            }
        }
    }
}

/// Pure three-valued verdict: distinguishes confirmed alive, confirmed dead /
/// PID-wraparound mismatch, and unverifiable probe / corrupt timestamp.
pub(crate) fn runner_identity_verdict(
    probe: ProcessProbe,
    expected_uid: u32,
    recorded_started_at: &str,
    state_mtime_secs: Option<i64>,
    host_alive: bool,
) -> RunnerLiveness {
    let live = match probe {
        ProcessProbe::Dead => return RunnerLiveness::Dead,
        ProcessProbe::Unavailable(reason) => return RunnerLiveness::Unverifiable(reason),
        ProcessProbe::Alive(id) => id,
    };
    if live.uid != expected_uid {
        return RunnerLiveness::Dead;
    }
    if recorded_started_at.starts_with("linux:") {
        return if live.linux_boot_token.as_deref() == Some(recorded_started_at) {
            RunnerLiveness::Alive
        } else {
            RunnerLiveness::Dead
        };
    }
    if let Some(recorded_ms) = ms_from_rfc3339(recorded_started_at) {
        let recorded_secs = i64::try_from(recorded_ms / 1000).unwrap_or(i64::MAX);
        return if live.start_epoch_secs.abs_diff(recorded_secs) <= START_TOLERANCE_ABS {
            RunnerLiveness::Alive
        } else {
            RunnerLiveness::Dead
        };
    }
    if !recorded_started_at.is_empty() && recorded_started_at != GO_ZERO_TIME {
        return RunnerLiveness::Unverifiable("invalid_runner_started_at".to_owned());
    }
    if !host_alive
        && let Some(mtime) = state_mtime_secs
        && live.start_epoch_secs > mtime.saturating_add(START_TOLERANCE_SECS)
    {
        return RunnerLiveness::Dead;
    }
    RunnerLiveness::Alive
}

/// Identity-checked runner liveness (blocking; see [`probe_process_identity`]).
pub(crate) fn runner_liveness(
    pid: i64,
    recorded_started_at: &str,
    expected_uid: Option<u32>,
    state_mtime_secs: Option<i64>,
    host_alive: bool,
) -> RunnerLiveness {
    if pid <= 1 {
        return RunnerLiveness::Dead;
    }
    let uid = expected_uid.unwrap_or_else(|| nix::unistd::geteuid().as_raw());
    runner_identity_verdict(
        probe_process_identity(pid),
        uid,
        recorded_started_at,
        state_mtime_secs,
        host_alive,
    )
}

/// [`runner_liveness`] on the blocking pool so Tokio workers never wait on `ps`/proc.
pub(crate) async fn runner_liveness_async(
    pid: i64,
    recorded_started_at: String,
    expected_uid: Option<u32>,
    state_mtime_secs: Option<i64>,
    host_alive: bool,
) -> RunnerLiveness {
    if pid <= 1 {
        return RunnerLiveness::Dead;
    }
    tokio::task::spawn_blocking(move || {
        runner_liveness(pid, &recorded_started_at, expected_uid, state_mtime_secs, host_alive)
    })
    .await
    .unwrap_or_else(|e| RunnerLiveness::Unverifiable(format!("probe_task_failed:{e}")))
}

/// Authoritative process-group liveness probe: returns `Ok(true)` if any live
/// non-zombie member belongs to `pgid`, `Ok(false)` ONLY when every enumerated
/// member is positively verified dead/zombie, and `Err(...)` whenever ANY member
/// cannot be probed authoritatively (never silently skipping unreadable members!).
pub(crate) fn pgid_has_live_members_authoritative(pgid: i64) -> Result<bool, String> {
    if pgid <= 1 {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    {
        use libproc::{
            bsd_info::BSDInfo,
            proc_pid,
            processes::{ProcFilter, pids_by_type},
        };
        let pgrpid = u32::try_from(pgid).map_err(|_| "pgid_out_of_range".to_owned())?;
        let pids = pids_by_type(ProcFilter::ByProgramGroup { pgrpid })
            .map_err(|e| format!("libproc_pgrp_list_failed:{e}"))?;
        for raw in pids {
            let pid = i32::try_from(raw).map_err(|_| "pgid_member_pid_overflow".to_owned())?;
            if pid <= 0 {
                continue;
            }
            let status = if let Ok(info) = proc_pid::pidinfo::<BSDInfo>(pid, 0) {
                i32::try_from(info.pbi_status).ok()
            } else if let Ok(info) = proc_pid::kproc_info(pid) {
                Some(info.status)
            } else {
                // Only skip if the kernel positively confirms ESRCH (already exited).
                if matches!(
                    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
                    Err(nix::errno::Errno::ESRCH)
                ) {
                    continue;
                }
                return Err(format!("pgid_member_unreadable:{pid}"));
            };
            if status == Some(DARWIN_SZOMB) {
                continue;
            }
            return Ok(true);
        }
        Ok(false)
    }
    #[cfg(target_os = "linux")]
    {
        let entries =
            std::fs::read_dir("/proc").map_err(|e| format!("proc_read_dir_failed:{e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("proc_dir_entry_failed:{e}"))?;
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = text.parse::<i64>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            let stat = match std::fs::read(entry.path().join("stat")) {
                Ok(s) => s,
                Err(e) => {
                    if let Ok(raw) = i32::try_from(pid)
                        && matches!(
                            nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
                            Err(nix::errno::Errno::ESRCH)
                        )
                    {
                        continue;
                    }
                    return Err(format!("proc_stat_unreadable:{pid}:{e}"));
                }
            };
            let Some((state, _ppid, row_pgid)) = parse_linux_proc_stat_row_bytes(&stat) else {
                return Err(format!("proc_stat_parse_failed:{pid}"));
            };
            if row_pgid != pgid {
                continue;
            }
            if matches!(state, 'Z' | 'z' | 'X' | 'x') {
                continue;
            }
            return Ok(true);
        }
        Ok(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err("unsupported_platform_pgid_probe".to_owned())
    }
}

/// Three-valued start-identity probe distinguishing provably dead processes
/// from transient/permission probe unavailability so stale-holder eviction
/// fails closed when OS birth evidence is unavailable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StartedAtProbe {
    Alive(String),
    Dead,
    Unavailable,
}

/// Stable start identity token of a live local process: on Linux uses the
/// clock-step-immune `linux:<boot_id>:<start_ticks>` token; elsewhere RFC 3339 UTC.
pub(crate) fn probe_process_started_at(pid: i64) -> StartedAtProbe {
    if pid <= 1 {
        return StartedAtProbe::Dead;
    }
    match probe_process_identity(pid) {
        ProcessProbe::Dead => StartedAtProbe::Dead,
        ProcessProbe::Unavailable(_) => StartedAtProbe::Unavailable,
        ProcessProbe::Alive(identity) => {
            if pid_is_zombie(pid) {
                return StartedAtProbe::Dead;
            }
            if let Some(token) = identity.linux_boot_token {
                return StartedAtProbe::Alive(token);
            }
            match OffsetDateTime::from_unix_timestamp(identity.start_epoch_secs)
                .ok()
                .and_then(|dt| dt.format(&Rfc3339).ok())
            {
                Some(token) => StartedAtProbe::Alive(token),
                None => StartedAtProbe::Unavailable,
            }
        }
    }
}

/// [`probe_process_started_at`] on the blocking pool.
pub(crate) async fn probe_process_started_at_async(pid: i64) -> StartedAtProbe {
    if pid <= 1 {
        return StartedAtProbe::Dead;
    }
    tokio::task::spawn_blocking(move || probe_process_started_at(pid))
        .await
        .unwrap_or(StartedAtProbe::Unavailable)
}

/// Convenience helper returning `Some(token)` only when `probe_process_started_at`
/// positively confirms a live non-zombie process with a formatted start token.
#[cfg(test)]
pub(crate) fn process_started_at_token(pid: i64) -> Option<String> {
    match probe_process_started_at(pid) {
        StartedAtProbe::Alive(token) => Some(token),
        StartedAtProbe::Dead | StartedAtProbe::Unavailable => None,
    }
}

/// Async [`process_started_at_token`] on the blocking pool.
pub(crate) async fn process_started_at_token_async(pid: i64) -> Option<String> {
    match probe_process_started_at_async(pid).await {
        StartedAtProbe::Alive(token) => Some(token),
        StartedAtProbe::Dead | StartedAtProbe::Unavailable => None,
    }
}

/// Collects `start` and every ancestor PID up to (excluding) PID 1 from
/// `(pid, ppid)` rows, with cycle protection.
pub(crate) fn ancestor_pids_from_rows(
    start: i64,
    rows: &[(i64, i64)],
) -> std::collections::HashSet<i64> {
    let mut parents: std::collections::HashMap<i64, i64> = Default::default();
    for &(pid, ppid) in rows {
        if pid > 1 {
            parents.insert(pid, ppid);
        }
    }
    let mut out = std::collections::HashSet::new();
    let mut cur = start;
    while cur > 1 && out.insert(cur) {
        let Some(&next) = parents.get(&cur) else {
            break;
        };
        cur = next;
    }
    out
}

/// Returns the current process PID and all ancestor PIDs up to (excluding) PID 1
/// via native zero-fork kernel queries. Fails closed (`Err`) if the process-table
/// probe fails so callers never risk SIGSTOPing an enclosing shell or tmux pane.
pub(crate) fn caller_and_ancestor_pids() -> Result<std::collections::HashSet<i64>, String> {
    let me = i64::from(std::process::id());
    let ppid = i64::from(nix::unistd::getppid().as_raw());
    #[cfg(target_os = "macos")]
    {
        let mut out = std::collections::HashSet::from([me]);
        let mut cur = ppid;
        while cur > 1 && out.insert(cur) {
            let Ok(raw) = i32::try_from(cur) else {
                break;
            };
            match macos_parent_pid(raw) {
                Some(next) => cur = next,
                None => {
                    // Fallback to full table snapshot if an ancestor raced or
                    // direct lookup returned an error; fail closed if that fails.
                    let rows: Vec<(i64, i64)> = process_table_snapshot()?
                        .into_iter()
                        .map(|(p, pp, _)| (p, pp))
                        .collect();
                    out.extend(ancestor_pids_from_rows(cur, &rows));
                    break;
                }
            }
        }
        Ok(out)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let rows: Vec<(i64, i64)> = process_table_snapshot()?
            .into_iter()
            .map(|(p, pp, _)| (p, pp))
            .collect();
        let mut out = ancestor_pids_from_rows(me, &rows);
        out.insert(me);
        if ppid > 1 {
            out.extend(ancestor_pids_from_rows(ppid, &rows));
        }
        Ok(out)
    }
}

/// [`caller_and_ancestor_pids`] on the blocking pool.
pub(crate) async fn caller_and_ancestor_pids_async()
-> Result<std::collections::HashSet<i64>, String> {
    tokio::task::spawn_blocking(caller_and_ancestor_pids)
        .await
        .map_err(|e| format!("ancestry_task_failed:{e}"))?
}

/// Synchronous native zero-fork descendant PIDs of `root` (zombies excluded).
pub(crate) fn descendant_pids_sync(root: i64) -> Vec<i64> {
    if root <= 1 {
        return Vec::new();
    }
    let Ok(rows) = process_table_snapshot() else {
        return Vec::new();
    };
    collect_descendants_from_rows(root, &rows)
        .into_iter()
        .map(|(pid, _)| pid)
        .collect()
}

/// Native zero-fork descendant PIDs of `root` (zombies excluded) on the blocking pool.
pub(crate) async fn descendant_pids(root: i64) -> Vec<i64> {
    if root <= 1 {
        return Vec::new();
    }
    tokio::task::spawn_blocking(move || descendant_pids_sync(root))
        .await
        .unwrap_or_default()
}

/// Last `max` bytes of a log file, lossily decoded.
pub(crate) fn file_tail(path: &Path, max: usize) -> String {
    match std::fs::read(path) {
        Ok(bytes) => {
            let start = bytes.len().saturating_sub(max);
            String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
        }
        Err(_) => String::new(),
    }
}

/// Clamps an `i64` count into `u32` for core counters.
pub(crate) fn clamp_u32(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

/// Stable 64-bit trigger-key fingerprint for the core dedupe guard.
pub(crate) fn trigger_fingerprint(key: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

/// Resolves once the watched flag becomes `true` (or its sender is dropped).
pub(crate) async fn until_true(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 2026-12-04T21:54:50Z.
    const FRI_EPOCH: i64 = 1_796_421_290;
    const ME: u32 = 501;

    fn live(start: i64) -> ProcessProbe {
        ProcessProbe::Alive(ProcessIdentity {
            uid: ME,
            start_epoch_secs: start,
            linux_boot_token: None,
        })
    }

    // Claim: Linux /proc parsers handle comm names containing spaces/parens,
    // extract state/ppid/pgid, euid, btime, and clock-step-immune boot tokens,
    // and reject garbage.
    #[test]
    fn parse_linux_proc_helpers_handle_parens_and_boot_tokens() {
        let stat = "12345 (my (weird) proc) S 1 12345 12345 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654 100 10\n";
        assert_eq!(parse_linux_proc_stat(stat), Some(('S', 987_654)));
        assert_eq!(parse_linux_proc_stat_row(stat), Some(('S', 1, 12345)));
        assert_eq!(parse_linux_proc_stat("12345 (bad"), None);
        assert_eq!(parse_linux_proc_stat_row("12345 (bad"), None);
        let status = "Name:\tsh\nUid:\t1000\t501\t501\t501\nGid:\t1000\t1000\n";
        assert_eq!(parse_linux_proc_status_euid(status), Some(501));
        assert_eq!(parse_linux_proc_status_euid("Name:\tsh\n"), None);
        assert_eq!(parse_linux_btime("cpu 1 2\nbtime 1700000000\n"), Some(1_700_000_000));
        assert_eq!(parse_linux_btime("cpu 1 2\n"), None);
        assert_eq!(
            format_linux_boot_token("550e8400-e29b-41d4-a716-446655440000\n", 987_654).as_deref(),
            Some("linux:550e8400-e29b-41d4-a716-446655440000:987654")
        );
        assert_eq!(format_linux_boot_token("bad boot id!", 1), None);
    }

    // Claim: with a recorded start (RFC 3339 or Linux boot token), only a live
    // process of expected_uid matching the identity is Alive; probe failure and
    // corrupt non-empty timestamps classify as Unverifiable (never silently Dead).
    #[test]
    fn identity_with_recorded_start_and_unverifiable_fail_closed() {
        let recorded = "2026-12-04T21:54:50Z";
        for skew in [-2, -1, 0, 1, 2] {
            assert_eq!(
                runner_identity_verdict(live(FRI_EPOCH + skew), ME, recorded, None, false),
                RunnerLiveness::Alive,
                "skew {skew}"
            );
        }
        for skew in [-3600, -3, 3, 3600] {
            assert_eq!(
                runner_identity_verdict(live(FRI_EPOCH + skew), ME, recorded, None, false),
                RunnerLiveness::Dead,
                "skew {skew}"
            );
            assert_eq!(
                runner_identity_verdict(live(FRI_EPOCH + skew), ME, recorded, Some(FRI_EPOCH + 9999), true),
                RunnerLiveness::Dead,
                "skew {skew}"
            );
        }
        assert_eq!(runner_identity_verdict(live(FRI_EPOCH), ME + 1, recorded, None, false), RunnerLiveness::Dead);
        assert_eq!(runner_identity_verdict(live(i64::MIN), ME, recorded, None, false), RunnerLiveness::Dead);
        assert_eq!(runner_identity_verdict(live(i64::MAX), ME, recorded, None, false), RunnerLiveness::Dead);
        assert_eq!(runner_identity_verdict(ProcessProbe::Dead, ME, recorded, None, false), RunnerLiveness::Dead);
        assert_eq!(
            runner_identity_verdict(ProcessProbe::Unavailable("ps_timeout".into()), ME, recorded, None, false),
            RunnerLiveness::Unverifiable("ps_timeout".into())
        );
        // Corrupt non-empty timestamp fails closed as Unverifiable.
        assert_eq!(
            runner_identity_verdict(live(FRI_EPOCH), ME, "not-a-time", Some(FRI_EPOCH), false),
            RunnerLiveness::Unverifiable("invalid_runner_started_at".into())
        );
        // Clock-step-immune Linux boot token ignores wall-clock drift completely.
        let linux_live = ProcessProbe::Alive(ProcessIdentity {
            uid: ME,
            start_epoch_secs: FRI_EPOCH + 86_400,
            linux_boot_token: Some("linux:boot-abc:4200".into()),
        });
        assert_eq!(
            runner_identity_verdict(linux_live.clone(), ME, "linux:boot-abc:4200", None, false),
            RunnerLiveness::Alive
        );
        assert_eq!(
            runner_identity_verdict(linux_live, ME, "linux:boot-abc:4201", None, false),
            RunnerLiveness::Dead
        );
    }

    // Claim: legacy state (empty or Go zero time) of a dead host rejects a
    // process that started more than 2s after state.json was last written
    // (PID wraparound) and accepts one that started before or at it; with a
    // live host or unknown mtime the legacy record keeps uid-checked liveness.
    #[test]
    fn identity_legacy_mtime_fallback() {
        let mtime = Some(FRI_EPOCH);
        for recorded in ["", GO_ZERO_TIME] {
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH - 3600), ME, recorded, mtime, false), RunnerLiveness::Alive);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH + 2), ME, recorded, mtime, false), RunnerLiveness::Alive);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH + 3), ME, recorded, mtime, false), RunnerLiveness::Dead);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH + 3600), ME, recorded, mtime, false), RunnerLiveness::Dead);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH + 3600), ME, recorded, mtime, true), RunnerLiveness::Alive);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH + 3600), ME, recorded, None, false), RunnerLiveness::Alive);
            assert_eq!(runner_identity_verdict(live(FRI_EPOCH - 3600), ME + 1, recorded, mtime, false), RunnerLiveness::Dead);
            assert_eq!(runner_identity_verdict(ProcessProbe::Dead, ME, recorded, mtime, true), RunnerLiveness::Dead);
        }
    }

    fn now_secs() -> i64 {
        i64::try_from(now_ms() / 1000).unwrap_or(i64::MAX)
    }

    // Claim: the real probe of this test process reports the current euid and
    // a start instant no later than now; its identity token matches itself
    // through runner_liveness and rejects a stale recorded timestamp.
    #[test]
    fn process_identity_probes_self() -> TestResult {
        let pid = i64::from(std::process::id());
        let ProcessProbe::Alive(id) = probe_process_identity(pid) else {
            return Err("self probe did not return Alive".into());
        };
        assert_eq!(id.uid, nix::unistd::geteuid().as_raw());
        assert!(id.start_epoch_secs <= now_secs() + 1);
        let started = process_started_at_token(pid).ok_or("self start missing")?;
        assert_eq!(runner_liveness(pid, &started, None, None, false), RunnerLiveness::Alive);
        assert_eq!(runner_liveness(pid, "2000-01-01T00:00:00Z", None, None, false), RunnerLiveness::Dead);
        Ok(())
    }

    // Claim: pid <= 1, an out-of-range pid, a zombie child and a reaped child
    // always probe as Dead; the same child while running probes Alive (control).
    #[test]
    fn process_identity_rejects_dead_zombie_and_reserved_pids() -> TestResult {
        for pid in [-1, 0, 1, i64::MAX] {
            assert_eq!(probe_process_identity(pid), ProcessProbe::Dead, "{pid}");
            assert_eq!(runner_liveness(pid, "", None, None, true), RunnerLiveness::Dead, "{pid}");
        }
        let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
        let pid = i64::from(child.id());
        let running = probe_process_identity(pid);
        child.kill()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while matches!(probe_process_identity(pid), ProcessProbe::Alive(_))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let zombie = probe_process_identity(pid);
        // Still in the process table (unreaped), so the rejection came from the zombie state.
        let zombie_in_table = pid_alive(pid);
        child.wait()?;
        assert!(matches!(running, ProcessProbe::Alive(_)));
        assert!(zombie_in_table);
        assert_eq!(zombie, ProcessProbe::Dead);
        assert_eq!(probe_process_identity(pid), ProcessProbe::Dead);
        assert_eq!(runner_liveness(pid, "", None, None, true), RunnerLiveness::Dead);
        Ok(())
    }

    // Claim: ancestor_pids_from_rows walks the full ppid chain up to (excluding)
    // PID 1, handles cycles without looping, and caller_and_ancestor_pids always
    // includes self and getppid().
    #[test]
    fn ancestor_pids_walk_and_cycle_guard() -> TestResult {
        let rows = [(500, 400), (400, 300), (300, 1), (999, 888)];
        let chain = ancestor_pids_from_rows(500, &rows);
        assert_eq!(chain, std::collections::HashSet::from([500, 400, 300]));
        let cyclic = [(10, 20), (20, 10)];
        assert_eq!(
            ancestor_pids_from_rows(10, &cyclic),
            std::collections::HashSet::from([10, 20])
        );
        let mine = caller_and_ancestor_pids().map_err(|e| format!("ancestry failed: {e}"))?;
        assert!(mine.contains(&i64::from(std::process::id())));
        let parent = i64::from(nix::unistd::getppid().as_raw());
        if parent > 1 {
            assert!(mine.contains(&parent));
            let rows = process_table_snapshot().map_err(|e| format!("snapshot failed: {e}"))?;
            if let Some(&(_, gp, _)) = rows.iter().find(|&&(p, _, _)| p == parent)
                && gp > 1
            {
                assert!(mine.contains(&gp), "grandparent {gp} missing from {mine:?}");
            }
        }
        Ok(())
    }

    // Claim: native process probes find a live child in descendant_pids and
    // session_members_sync, exclude zombies/reaped children, and spawn zero
    // `/bin/ps` subprocesses.
    #[test]
    fn native_probes_find_descendants_without_spawning_ps() -> TestResult {
        // Source-level guardrail: production code in util.rs must never invoke `ps`.
        let src = include_str!("util.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains("Command::new(\"ps\")") && !prod.contains("\"/bin/ps\""),
            "util.rs production code must never spawn external ps subprocesses"
        );
        let me = i64::from(std::process::id());
        let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
        let cpid = i64::from(child.id());
        let found = descendant_pids_sync(me);
        let members = session_members_sync(me, true).map_err(|e| format!("members failed: {e}"))?;
        child.kill()?;
        child.wait()?;
        assert!(found.contains(&cpid), "child {cpid} missing from descendants {found:?}");
        assert!(
            members.iter().any(|&(p, _)| p == cpid),
            "child {cpid} missing from session_members {members:?}"
        );
        assert!(!descendant_pids_sync(me).contains(&cpid));
        // Non-UTF-8 Linux `comm` bytes must parse cleanly without UTF-8 failure.
        let mut raw_stat = b"42 (bad\xff\xfe)comm) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 98765 0".to_vec();
        assert_eq!(parse_linux_proc_stat_row_bytes(&raw_stat), Some(('S', 1, 42)));
        assert_eq!(parse_linux_proc_stat_bytes(&raw_stat), Some(('S', 98765)));
        raw_stat.clear();
        assert_eq!(parse_linux_proc_stat_row_bytes(&raw_stat), None);
        Ok(())
    }
}
