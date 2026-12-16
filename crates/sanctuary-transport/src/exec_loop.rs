//! Stateless durable `exec-loop` consumer (`HS-RSHELL-018`, `HS-RSHELL-019`).
//!
//! Runs strictly against a same-UID local native interactive `wait_only`
//! Sanctuary session, persists every accepted item atomically before sending
//! `WaitAck`, reconciles ambiguous ACKs atomically via `consumer.reconcile`,
//! executes one fresh process-group-isolated child per turn under a single
//! absolute `--turn-timeout` deadline with scrubbed allowlisted environment,
//! drops exhausted keyed frames so they never starve urgent controls, and
//! dead-letters + durably escalates exhausted unkeyed control notices.

use crate::{
    ControlEndpoint, TransportError, client,
    util::{self, coded},
};
use nix::{
    errno::Errno,
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use sanctuary_store::{PrivateStateDir, StoreError};
use sanctuary_wire::{
    Notice, Request, State, WireFence, WireInteractiveBackend, WireInteractiveDelivery, WireMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    signal::unix::{SignalKind, signal},
    sync::watch,
};

const EXEC_LOCK_NAME: &str = "exec-loop.lock";
const INFLIGHT_FILE_NAME: &str = "inflight-notice.json";
const STATS_FILE_NAME: &str = "exec-loop-stats.json";
const DEAD_LETTER_DIR_NAME: &str = "dead-letter";
const MAX_STATE_FILE_BYTES: usize = 131_072;
const CHILD_PIPE_TAIL_CAP: usize = 8_192;
const KEYED_MAX_ATTEMPTS: u32 = 2;
const UNKEYED_MAX_ATTEMPTS: u32 = 4;
const KILL_GRACE: Duration = Duration::from_millis(500);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const GUARD_POLL_INTERVAL: Duration = Duration::from_millis(250);
const RECONNECT_MIN_BACKOFF: Duration = Duration::from_millis(250);
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Minimal trusted environment allowlist forwarded after `env_clear()`.
pub const EXEC_LOOP_ENV_ALLOWLIST: [&str; 18] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "HALIGWARD_HOME",
    "HALIGWARD_SANCTUARY_HOME",
    "HALIGWARD_CONFIG_DIR",
    "HALIGWARD_STATE_DIR",
];

/// Validates one explicit `--pass-env` variable name (`HS-RSHELL-019`).
pub fn validate_pass_env_name(name: &str) -> Result<(), TransportError> {
    let valid_ident = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid_ident {
        return Err(coded("invalid_pass_env"));
    }
    let forbidden = name.starts_with("ARCHON_")
        || name.starts_with("CURATOR_")
        || name.starts_with("DYLD_")
        || name.starts_with("LD_")
        || name.starts_with("HALIGWARD_SESSION_")
        || matches!(
            name,
            "BASH_ENV" | "ENV" | "IFS" | "HALIGWARD_SANCTUARY_DETACHED"
        );
    if forbidden {
        return Err(coded("invalid_pass_env"));
    }
    Ok(())
}

/// Configuration for [`run_exec_loop`] and [`flush_dead_letters`].
#[derive(Clone, Debug)]
pub struct ExecLoopConfig {
    pub execution: String,
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub command: Vec<String>,
    pub turn_timeout: Duration,
    pub wait_timeout: Duration,
    pub io_timeout: Duration,
    pub supervisor_execution: Option<String>,
    pub supervisor_socket: Option<PathBuf>,
    pub pass_env: Vec<String>,
    pub home_dir: PathBuf,
    pub retry_base_delay: Duration,
}

impl ExecLoopConfig {
    pub fn validate_for_run(&self) -> Result<(), TransportError> {
        sanctuary_wire::ExecutionId::parse(&self.execution).map_err(coded)?;
        sanctuary_store::SocketPath::parse(&self.socket_path)?;
        if !self.state_dir.is_absolute() {
            return Err(coded("invalid_state_directory"));
        }
        if self.command.is_empty() || self.command[0].is_empty() {
            return Err(coded("invalid_exec_loop_command"));
        }
        if self.turn_timeout.is_zero() || self.wait_timeout.is_zero() {
            return Err(coded("invalid_request"));
        }
        for name in &self.pass_env {
            validate_pass_env_name(name)?;
        }
        Ok(())
    }

    fn endpoint(&self) -> ControlEndpoint {
        ControlEndpoint::Unix(self.socket_path.clone())
    }

    fn supervisor_destination(&self) -> Option<(String, PathBuf)> {
        let exec = self
            .supervisor_execution
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let sock = match &self.supervisor_socket {
            Some(path) => path.clone(),
            None => sanctuary_store::resolve_session_paths(Some(&self.home_dir), exec, None, None, None)
                .ok()?
                .host_socket,
        };
        Some((exec.to_owned(), sock))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledDelivery {
    pub delivery_id: String,
    pub id: String,
    pub rev: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecLoopStats {
    pub schema: String,
    pub execution: String,
    pub session_id: String,
    pub consumer_id: String,
    pub dropped_failed_frames: u64,
    pub dead_lettered_controls: u64,
    pub completed_turns: u64,
    pub failed_turns: u64,
    pub timed_out_turns: u64,
    pub uncertain_attempts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_settled_delivery: Option<SettledDelivery>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InflightNotice {
    pub schema: String,
    pub execution: String,
    pub session_id: String,
    pub epoch: u64,
    pub delivery_id: String,
    pub id: String,
    pub rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coalesce_key: String,
    #[serde(default)]
    pub coalesced_count: u64,
    #[serde(default)]
    pub urgent: bool,
    pub prompt: String,
    pub attempts: u32,
    pub ack_confirmed: bool,
    pub attempt_state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attempt_outcome: String,
    #[serde(default)]
    pub active_child_pid: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_child_started_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeadLetterEscalation {
    pub id: String,
    pub target_execution: String,
    pub target_socket: String,
    pub prompt: String,
    pub state: String,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeadLetterRecord {
    pub schema: String,
    pub execution: String,
    pub session_id: String,
    pub delivery_id: String,
    pub id: String,
    pub rev: u64,
    pub reason: String,
    pub prompt: String,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    pub escalation: DeadLetterEscalation,
}

/// Stdin JSON payload delivered to one fresh `exec-loop` child (`sanctuary-exec-item/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecChildItem {
    pub schema: String,
    pub id: String,
    pub rev: u64,
    pub coalesce_key: String,
    pub coalesced_count: u64,
    pub urgent: bool,
    pub prompt: String,
}

/// Summary returned by [`flush_dead_letters`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterFlushSummary {
    pub total: usize,
    pub delivered: usize,
    pub pending: usize,
    pub no_destination: usize,
}

enum GuardStatus {
    Admitted(Box<State>),
    Hold(u64),
    Stop(u64),
}

enum ChildOutcome {
    Succeeded,
    Failed(String),
    TimedOut,
    Interrupted,
    Uncertain(String),
}

fn map_store_lock_err(err: StoreError) -> TransportError {
    match err {
        StoreError::HostAlreadyActive => coded("exec_loop_already_active"),
        other => TransportError::Store(other),
    }
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn load_stats(dir: &PrivateStateDir) -> Result<Option<ExecLoopStats>, TransportError> {
    let Some(bytes) = dir.read_file(STATS_FILE_NAME, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let stats: ExecLoopStats =
        serde_json::from_slice(&bytes).map_err(|_| coded("state_corrupt"))?;
    Ok(Some(stats))
}

fn save_stats(dir: &PrivateStateDir, stats: &ExecLoopStats) -> Result<(), TransportError> {
    dir.write_atomic(STATS_FILE_NAME, &encode_json(stats)?)?;
    Ok(())
}

fn load_inflight(dir: &PrivateStateDir) -> Result<Option<InflightNotice>, TransportError> {
    let Some(bytes) = dir.read_file(INFLIGHT_FILE_NAME, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let slot: InflightNotice =
        serde_json::from_slice(&bytes).map_err(|_| coded("state_corrupt"))?;
    Ok(Some(slot))
}

fn save_inflight(dir: &PrivateStateDir, slot: &InflightNotice) -> Result<(), TransportError> {
    dir.write_atomic(INFLIGHT_FILE_NAME, &encode_json(slot)?)?;
    Ok(())
}

fn dead_letter_digest(execution: &str, session_id: &str, id: &str, rev: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(execution.as_bytes());
    hasher.update(b"\0");
    hasher.update(session_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(id.as_bytes());
    hasher.update(b"\0");
    hasher.update(rev.to_le_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn dead_letter_filename(execution: &str, session_id: &str, id: &str, rev: u64) -> String {
    format!("{}-r{rev}.json", dead_letter_digest(execution, session_id, id, rev))
}

fn escalation_notice_id(execution: &str, session_id: &str, id: &str, rev: u64) -> String {
    format!("exec-dl-{}-r{rev}", dead_letter_digest(execution, session_id, id, rev))
}

fn persist_dead_letter(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
    slot: &InflightNotice,
    reason: &str,
) -> Result<String, TransportError> {
    let sub = dir.open_subdir(DEAD_LETTER_DIR_NAME)?;
    let filename = dead_letter_filename(&slot.execution, &slot.session_id, &slot.id, slot.rev);
    let esc_id = escalation_notice_id(&slot.execution, &slot.session_id, &slot.id, slot.rev);
    // Preserve an existing deterministic record's escalation receipt/destination
    // so repeated restarts on the same uncertain attempt can NEVER overwrite a
    // delivered or in-progress escalation!
    if let Some(existing_bytes) = sub.read_file(&filename, MAX_STATE_FILE_BYTES)?
        && let Ok(mut existing) = serde_json::from_slice::<DeadLetterRecord>(&existing_bytes)
        && existing.execution == slot.execution
        && existing.session_id == slot.session_id
        && existing.id == slot.id
        && existing.rev == slot.rev
    {
        if existing.escalation.state == "no_destination"
            && let Some((exec, sock)) = cfg.supervisor_destination()
        {
            existing.escalation.target_execution = exec;
            existing.escalation.target_socket = sock.to_string_lossy().into_owned();
            existing.escalation.state = "pending".to_owned();
            sub.write_atomic(&filename, &encode_json(&existing)?)?;
        }
        return Ok(filename);
    }
    let (target_execution, target_socket, esc_state) = match cfg.supervisor_destination() {
        Some((exec, sock)) => (exec, sock.to_string_lossy().into_owned(), "pending"),
        None => (String::new(), String::new(), "no_destination"),
    };
    let preview: String = slot.prompt.chars().take(240).collect();
    let esc_prompt = format!(
        "[exec-loop intervention_needed] execution={} session_id={} reason={} item_id={} rev={} attempts={} last_error={} dead_letter={} prompt_preview={}",
        slot.execution,
        slot.session_id,
        reason,
        slot.id,
        slot.rev,
        slot.attempts,
        slot.last_error,
        sub.path().join(&filename).display(),
        preview.replace(['\r', '\n'], " "),
    );
    let record = DeadLetterRecord {
        schema: "sanctuary-exec-dead-letter/v1".to_owned(),
        execution: slot.execution.clone(),
        session_id: slot.session_id.clone(),
        delivery_id: slot.delivery_id.clone(),
        id: slot.id.clone(),
        rev: slot.rev,
        reason: reason.to_owned(),
        prompt: slot.prompt.clone(),
        attempts: slot.attempts,
        last_error: slot.last_error.clone(),
        escalation: DeadLetterEscalation {
            id: esc_id,
            target_execution,
            target_socket,
            prompt: esc_prompt,
            state: esc_state.to_owned(),
            attempts: 0,
            last_error: String::new(),
        },
    };
    sub.write_atomic(&filename, &encode_json(&record)?)?;
    Ok(filename)
}

async fn flush_dead_letters_in_dir(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
) -> Result<DeadLetterFlushSummary, TransportError> {
    let sub = dir.open_subdir(DEAD_LETTER_DIR_NAME)?;
    let names = sub.list_names()?;
    let mut summary = DeadLetterFlushSummary::default();
    let override_dest = cfg.supervisor_destination();
    for name in names {
        if !name.ends_with(".json") {
            continue;
        }
        let Some(bytes) = sub.read_file(&name, MAX_STATE_FILE_BYTES)? else {
            continue;
        };
        let Ok(mut rec) = serde_json::from_slice::<DeadLetterRecord>(&bytes) else {
            continue;
        };
        summary.total += 1;
        if rec.escalation.state == "delivered" {
            summary.delivered += 1;
            continue;
        }
        if rec.escalation.state == "no_destination"
            && let Some((exec, sock)) = &override_dest
        {
            rec.escalation.target_execution = exec.clone();
            rec.escalation.target_socket = sock.to_string_lossy().into_owned();
            rec.escalation.state = "pending".to_owned();
        }
        if rec.escalation.target_execution.is_empty() || rec.escalation.target_socket.is_empty() {
            rec.escalation.state = "no_destination".to_owned();
            sub.write_atomic(&name, &encode_json(&rec)?)?;
            summary.no_destination += 1;
            continue;
        }
        let target_endpoint = ControlEndpoint::Unix(PathBuf::from(&rec.escalation.target_socket));
        let status_req = Request {
            op: "status".to_owned(),
            execution: rec.escalation.target_execution.clone(),
            ..Request::default()
        };
        let delivered =
            match client::request_same_uid(&target_endpoint, cfg.io_timeout, &status_req).await {
                Ok(st) if st.code == "ok" => {
                    if st.state.execution != rec.escalation.target_execution {
                        Err("supervisor_execution_mismatch".to_owned())
                    } else {
                        let enq = Request {
                            op: "enqueue".to_owned(),
                            execution: rec.escalation.target_execution.clone(),
                            epoch: st.state.epoch,
                            notice: Notice {
                                id: rec.escalation.id.clone(),
                                prompt: rec.escalation.prompt.clone(),
                                urgent: true,
                                ..Notice::default()
                            },
                            ..Request::default()
                        };
                        match client::request_same_uid(&target_endpoint, cfg.io_timeout, &enq).await
                        {
                            Ok(resp) if resp.code == "ok" => Ok(()),
                            Ok(resp) => Err(resp.code),
                            Err(e) => Err(e.code().to_owned()),
                        }
                    }
                }
                Ok(st) => Err(st.code),
                Err(e) => Err(e.code().to_owned()),
            };
        rec.escalation.attempts = rec.escalation.attempts.saturating_add(1);
        match delivered {
            Ok(()) => {
                rec.escalation.state = "delivered".to_owned();
                rec.escalation.last_error.clear();
                sub.write_atomic(&name, &encode_json(&rec)?)?;
                summary.delivered += 1;
            }
            Err(err) => {
                rec.escalation.state = "pending".to_owned();
                rec.escalation.last_error = err;
                sub.write_atomic(&name, &encode_json(&rec)?)?;
                summary.pending += 1;
            }
        }
    }
    Ok(summary)
}

/// Flushes pending (or previously `no_destination`) dead-letter escalations
/// independently of source-session availability (`HS-RSHELL-019`).
pub async fn flush_dead_letters(
    cfg: &ExecLoopConfig,
) -> Result<DeadLetterFlushSummary, TransportError> {
    if !cfg.state_dir.is_absolute() {
        return Err(coded("invalid_state_directory"));
    }
    let dir = PrivateStateDir::open_locked(&cfg.state_dir, EXEC_LOCK_NAME)
        .map_err(map_store_lock_err)?;
    flush_dead_letters_in_dir(&dir, cfg).await
}

async fn query_status(cfg: &ExecLoopConfig) -> Result<State, TransportError> {
    let req = Request {
        op: "status".to_owned(),
        execution: cfg.execution.clone(),
        ..Request::default()
    };
    let resp = client::request_same_uid(&cfg.endpoint(), cfg.io_timeout, &req).await?;
    if resp.code != "ok" {
        return Err(TransportError::coded(resp.code.clone(), resp.code));
    }
    Ok(resp.state)
}

fn is_valid_exec_loop_session(s: &State) -> bool {
    s.mode == Some(WireMode::Interactive)
        && s.interactive_backend == Some(WireInteractiveBackend::Native)
        && s.interactive_delivery == Some(WireInteractiveDelivery::WaitOnly)
}

async fn preflight_live_guards(
    cfg: &ExecLoopConfig,
    expected_session_id: &str,
) -> Result<GuardStatus, TransportError> {
    let state = query_status(cfg).await?;
    if state.execution != cfg.execution {
        return Err(coded("stale_session"));
    }
    if !expected_session_id.is_empty() && state.session_id != expected_session_id {
        return Err(coded("exec_loop_session_mismatch"));
    }
    if !is_valid_exec_loop_session(&state) {
        return Err(coded("invalid_exec_loop_session"));
    }
    if state.security_stopped || state.stop_requested {
        return Ok(GuardStatus::Stop(state.epoch));
    }
    if state.frozen || state.fence != Some(WireFence::Open) {
        return Ok(GuardStatus::Hold(state.epoch));
    }
    Ok(GuardStatus::Admitted(Box::new(state)))
}

async fn consumer_acquire(
    cfg: &ExecLoopConfig,
    consumer_id: &str,
    epoch: u64,
    expected_session_id: &str,
) -> Result<State, TransportError> {
    let req = Request {
        op: "consumer.acquire".to_owned(),
        execution: cfg.execution.clone(),
        epoch,
        consumer_id: consumer_id.to_owned(),
        expected_session_id: expected_session_id.to_owned(),
        ..Request::default()
    };
    let resp = client::request_same_uid(&cfg.endpoint(), cfg.io_timeout, &req).await?;
    if resp.code != "ok" {
        return Err(TransportError::coded(resp.code.clone(), resp.code));
    }
    Ok(resp.state)
}

async fn consumer_reconcile(
    cfg: &ExecLoopConfig,
    consumer_id: &str,
    epoch: u64,
    expected_session_id: &str,
    slot: &InflightNotice,
) -> Result<bool, TransportError> {
    let req = Request {
        op: "consumer.reconcile".to_owned(),
        execution: cfg.execution.clone(),
        epoch,
        consumer_id: consumer_id.to_owned(),
        expected_session_id: expected_session_id.to_owned(),
        delivery_id: slot.delivery_id.clone(),
        item_id: slot.id.clone(),
        item_rev: slot.rev,
        ..Request::default()
    };
    let resp = client::request_same_uid(&cfg.endpoint(), cfg.io_timeout, &req).await?;
    match resp.code.as_str() {
        "acked" => Ok(true),
        "unacked" => Ok(false),
        other => Err(TransportError::coded(other, other)),
    }
}

async fn consumer_complete(
    cfg: &ExecLoopConfig,
    consumer_id: &str,
    epoch: u64,
    expected_session_id: &str,
    delivery_id: &str,
    item_id: &str,
    item_rev: u64,
) -> Result<(), TransportError> {
    let req = Request {
        op: "consumer.complete".to_owned(),
        execution: cfg.execution.clone(),
        epoch,
        consumer_id: consumer_id.to_owned(),
        expected_session_id: expected_session_id.to_owned(),
        delivery_id: delivery_id.to_owned(),
        item_id: item_id.to_owned(),
        item_rev,
        ..Request::default()
    };
    let resp = client::request_same_uid(&cfg.endpoint(), cfg.io_timeout, &req).await?;
    if resp.code != "ok" {
        return Err(TransportError::coded(resp.code.clone(), resp.code));
    }
    Ok(())
}

struct TurnReceipt<'a> {
    delivery_id: &'a str,
    item_id: &'a str,
    item_rev: u64,
}

/// Retries idempotent `consumer.complete` across transient outages or host
/// restarts (re-binding same-lineage epoch via `consumer.acquire`) until the
/// host confirms completion or shutdown fires. Never returns `Ok(false)` until
/// the host has committed completion!
async fn complete_turn_durable(
    cfg: &ExecLoopConfig,
    consumer_id: &str,
    expected_session_id: &str,
    mut epoch: u64,
    receipt: TurnReceipt<'_>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, TransportError> {
    let mut backoff = RECONNECT_MIN_BACKOFF;
    loop {
        match consumer_complete(
            cfg,
            consumer_id,
            epoch,
            expected_session_id,
            receipt.delivery_id,
            receipt.item_id,
            receipt.item_rev,
        )
        .await
        {
            Ok(()) => return Ok(false),
            Err(e)
                if matches!(
                    e.code(),
                    "exec_loop_session_mismatch"
                        | "invalid_exec_loop_session"
                        | "claim_not_owned"
                        | "exclusive_consumer_active"
                        | "exec_loop_already_active"
                        | "host_peer_refused"
                        | "peer_refused"
                ) =>
            {
                return Err(e);
            }
            Err(e) if e.code() == "stale_session" => {
                if let Ok(st) = query_status(cfg).await {
                    if st.execution != cfg.execution {
                        return Err(coded("stale_session"));
                    }
                    if !expected_session_id.is_empty() && st.session_id != expected_session_id {
                        return Err(coded("exec_loop_session_mismatch"));
                    }
                    epoch = st.epoch;
                    let _ =
                        consumer_acquire(cfg, consumer_id, epoch, expected_session_id).await;
                    continue;
                }
            }
            Err(_) => {}
        }
        if sleep_interruptible(backoff, shutdown).await {
            return Ok(true);
        }
        backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
    }
}

async fn consumer_release(
    cfg: &ExecLoopConfig,
    consumer_id: &str,
    mut epoch: u64,
    expected_session_id: &str,
) {
    for attempt in 0..2 {
        let req = Request {
            op: "consumer.release".to_owned(),
            execution: cfg.execution.clone(),
            epoch,
            consumer_id: consumer_id.to_owned(),
            expected_session_id: expected_session_id.to_owned(),
            ..Request::default()
        };
        match client::request_same_uid(&cfg.endpoint(), cfg.io_timeout, &req).await {
            Ok(resp) if resp.code == "ok" => return,
            Ok(resp) if resp.code == "stale_session" && attempt == 0 => {
                if let Ok(st) = query_status(cfg).await
                    && st.execution == cfg.execution
                    && (expected_session_id.is_empty() || st.session_id == expected_session_id)
                {
                    epoch = st.epoch;
                    continue;
                }
                return;
            }
            _ => return,
        }
    }
}

async fn drain_bounded<R: AsyncRead + Unpin>(mut reader: R) -> Vec<u8> {
    let mut tail = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > CHILD_PIPE_TAIL_CAP {
                    let drop_n = tail.len() - CHILD_PIPE_TAIL_CAP;
                    tail.drain(..drop_n);
                }
            }
        }
    }
    tail
}

async fn sleep_interruptible(duration: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(duration) => false,
        () = util::until_true(shutdown) => true,
    }
}

fn signal_group_checked(pgid: i32, sig: Signal) -> Result<(), String> {
    if pgid <= 1 {
        return Err("invalid_child_pgid".to_owned());
    }
    match killpg(Pid::from_raw(pgid), sig) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        #[cfg(target_os = "macos")]
        Err(Errno::EPERM) => match util::pgid_has_live_members_authoritative(i64::from(pgid)) {
            Ok(false) => Ok(()),
            Ok(true) => Err("EPERM:live_pgid_member_refused_signal".to_owned()),
            Err(probe_err) => Err(format!("EPERM:{probe_err}")),
        },
        // On Linux and other POSIX hosts, `killpg` NEVER returns `EPERM` for
        // an own-UID zombie group; `EPERM` always proves an unkillable live
        // member (including under `hidepid=2`), so fail closed unconditionally!
        #[cfg(not(target_os = "macos"))]
        Err(Errno::EPERM) => Err("EPERM:live_pgid_member_refused_signal".to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

fn kill_group_pid_best_effort(pgid: i32, sig: Signal) {
    let _ = signal_group_checked(pgid, sig);
}

enum CleanupResult {
    ConfirmedDead(std::process::ExitStatus),
    Uncertain(String),
}

async fn bounded_reap(
    child: &mut tokio::process::Child,
    sigchld: &mut tokio::signal::unix::Signal,
    deadline: tokio::time::Instant,
) -> Result<std::process::ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(e) => return Err(format!("child_reap_failed:{e}")),
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("child_reap_timed_out".to_owned());
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(15));
        tokio::select! {
            _ = sigchld.recv() => {}
            () = tokio::time::sleep(step) => {}
        }
    }
}

/// Destructive process-group `SIGKILL` sweep executed STRICTLY WHILE the
/// process-group leader remains unreaped (pinning `pgid` against reuse).
async fn sweep_pinned_group_until_empty(
    pgid: i32,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if pgid <= 1 {
        return Err("invalid_child_pgid".to_owned());
    }
    loop {
        if let Err(e) = signal_group_checked(pgid, Signal::SIGKILL) {
            return Err(format!("killpg_sigkill_failed:{e}"));
        }
        if !util::pgid_has_live_members_authoritative(i64::from(pgid))? {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("process_group_survived_sigkill".to_owned());
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(15));
        tokio::time::sleep(step).await;
    }
}

/// Strictly observation-only post-reap verification (NEVER sends any signal
/// after the leader has been reaped, so a reused PGID can NEVER be killed!).
/// On Linux/POSIX, requires kernel `killpg(pgid, 0) == ESRCH` directly (zero
/// `/proc` trust, immune to `hidepid=2`). On macOS, handles Darwin XNU's
/// zombie-pgrp `EPERM` strictly via kernel `ProcFilter::ByProgramGroup`.
async fn observe_group_gone_readonly(
    pgid: i32,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if pgid <= 1 {
        return Err("invalid_child_pgid".to_owned());
    }
    loop {
        match killpg(Pid::from_raw(pgid), None) {
            Err(Errno::ESRCH) => return Ok(()),
            #[cfg(target_os = "macos")]
            Ok(()) | Err(Errno::EPERM) => {
                if !util::pgid_has_live_members_authoritative(i64::from(pgid))? {
                    return Ok(());
                }
            }
            #[cfg(not(target_os = "macos"))]
            Err(Errno::EPERM) => {
                return Err("killpg_probe_failed:EPERM:live_member".to_owned());
            }
            #[cfg(not(target_os = "macos"))]
            Ok(()) => {}
            Err(e) => return Err(format!("killpg_probe_failed:{e}")),
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("process_group_still_observed_after_reap".to_owned());
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(15));
        tokio::time::sleep(step).await;
    }
}

/// Terminates and reaps an unreaped process-group leader under a bounded
/// `CLEANUP_TIMEOUT`: performs ALL destructive `SIGKILL` sweeps strictly while
/// the leader remains unreaped (pinning `pgid`), reaps the leader, and runs
/// observation-only confirmation afterward. Any error or timeout returns
/// `CleanupResult::Uncertain` so ownership is retained and blind retry is blocked.
async fn cleanup_unreaped_bounded(
    child: &mut tokio::process::Child,
    child_pid: i64,
    sigchld: &mut tokio::signal::unix::Signal,
    send_sigterm_first: bool,
) -> CleanupResult {
    let Ok(pgid) = i32::try_from(child_pid) else {
        return CleanupResult::Uncertain("invalid_child_pgid".to_owned());
    };
    if pgid <= 1 {
        return CleanupResult::Uncertain("invalid_child_pgid".to_owned());
    }
    let cleanup_deadline = tokio::time::Instant::now() + CLEANUP_TIMEOUT;
    if send_sigterm_first {
        let _ = signal_group_checked(pgid, Signal::SIGTERM);
        let grace_deadline = (tokio::time::Instant::now() + KILL_GRACE).min(cleanup_deadline);
        loop {
            if util::pid_is_zombie(child_pid) {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= grace_deadline {
                break;
            }
            let step = grace_deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(20));
            tokio::select! {
                _ = sigchld.recv() => {}
                () = tokio::time::sleep(step) => {}
            }
        }
    }
    // Sweep the entire process group with SIGKILL strictly while the leader
    // remains unreaped (pinning the PGID against PID reuse).
    if let Err(reason) = sweep_pinned_group_until_empty(pgid, cleanup_deadline).await {
        return CleanupResult::Uncertain(reason);
    }
    let status = match bounded_reap(child, sigchld, cleanup_deadline).await {
        Ok(st) => st,
        Err(reason) => return CleanupResult::Uncertain(reason),
    };
    if let Err(reason) = observe_group_gone_readonly(pgid, cleanup_deadline).await {
        return CleanupResult::Uncertain(reason);
    }
    CleanupResult::ConfirmedDead(status)
}

/// Runs one fresh process-group-isolated child attempt under ONE absolute
/// `turn_deadline` covering stdin feed, child exit, and stdout/stderr drain,
/// with separate bounded cleanup that escalates uncertainty rather than
/// discarding killpg/reap failures.
async fn run_child_attempt(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
    slot: &mut InflightNotice,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<ChildOutcome, TransportError> {
    slot.attempts = slot.attempts.saturating_add(1);
    slot.attempt_state = "spawning".to_owned();
    slot.attempt_outcome.clear();
    slot.active_child_pid = 0;
    slot.active_child_started_at.clear();
    save_inflight(dir, slot)?;

    let mut sigchld = signal(SignalKind::child())
        .map_err(|e| TransportError::coded("signal_setup_failed", e.to_string()))?;

    let mut cmd = Command::new(&cfg.command[0]);
    cmd.args(&cfg.command[1..])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for key in EXEC_LOOP_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for key in &cfg.pass_env {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            slot.attempt_state = "exited".to_owned();
            slot.attempt_outcome = "failed".to_owned();
            slot.last_error = format!("spawn_failed:{e}");
            save_inflight(dir, slot)?;
            return Ok(ChildOutcome::Failed(slot.last_error.clone()));
        }
    };
    let turn_deadline = tokio::time::Instant::now() + cfg.turn_timeout;
    let child_pid = child.id().map(i64::from).unwrap_or(0);
    let started_at = util::process_started_at_token_async(child_pid)
        .await
        .unwrap_or_default();
    if child_pid <= 1 || started_at.is_empty() {
        // Stdin has NOT been written yet; sweep unreaped group and require confirmed cleanup.
        match cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, false).await {
            CleanupResult::ConfirmedDead(_) => {
                slot.attempt_state = "exited".to_owned();
                slot.attempt_outcome = "failed".to_owned();
                slot.last_error = "child_birth_unavailable".to_owned();
                save_inflight(dir, slot)?;
                return Ok(ChildOutcome::Failed("child_birth_unavailable".to_owned()));
            }
            CleanupResult::Uncertain(reason) => {
                return Ok(ChildOutcome::Uncertain(format!(
                    "child_birth_and_cleanup_failed:{reason}"
                )));
            }
        }
    }

    // Persist `(child_pid, started_at)` durably BEFORE writing stdin bytes!
    // If persistence fails after spawn, ALWAYS sweep & reap the child group first!
    slot.attempt_state = "running".to_owned();
    slot.active_child_pid = child_pid;
    slot.active_child_started_at = started_at;
    if let Err(e) = save_inflight(dir, slot) {
        return match cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, false).await {
            CleanupResult::ConfirmedDead(_) => Err(e),
            CleanupResult::Uncertain(reason) => Ok(ChildOutcome::Uncertain(format!(
                "running_persist_and_cleanup_failed:{e}:{reason}"
            ))),
        };
    }

    let item_payload = ExecChildItem {
        schema: "sanctuary-exec-item/v1".to_owned(),
        id: slot.id.clone(),
        rev: slot.rev,
        coalesce_key: slot.coalesce_key.clone(),
        coalesced_count: slot.coalesced_count,
        urgent: slot.urgent,
        prompt: slot.prompt.clone(),
    };
    let mut stdin_bytes = match serde_json::to_vec(&item_payload) {
        Ok(b) => b,
        Err(e) => {
            return match cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, false).await
            {
                CleanupResult::ConfirmedDead(_) => Err(e.into()),
                CleanupResult::Uncertain(reason) => Ok(ChildOutcome::Uncertain(format!(
                    "payload_encode_and_cleanup_failed:{e}:{reason}"
                ))),
            };
        }
    };
    stdin_bytes.push(b'\n');

    // Enforce the absolute `turn_deadline` BEFORE starting stdin feed so slow
    // birth probing or persistence can never launch late payload delivery!
    if tokio::time::Instant::now() >= turn_deadline {
        let outcome = match cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, true).await
        {
            CleanupResult::ConfirmedDead(_) => ChildOutcome::TimedOut,
            CleanupResult::Uncertain(reason) => ChildOutcome::Uncertain(reason),
        };
        if let ChildOutcome::Uncertain(reason) = outcome {
            slot.last_error = reason.clone();
            let _ = save_inflight(dir, slot);
            return Ok(ChildOutcome::Uncertain(reason));
        }
        slot.attempt_state = "exited".to_owned();
        slot.attempt_outcome = "timed_out".to_owned();
        slot.active_child_pid = 0;
        slot.active_child_started_at.clear();
        slot.last_error = "turn_timeout".to_owned();
        save_inflight(dir, slot)?;
        return Ok(ChildOutcome::TimedOut);
    }

    let stdin_handle = child.stdin.take();
    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();

    let feed_task = tokio::spawn(async move {
        let res = async move {
            if tokio::time::Instant::now() >= turn_deadline {
                return Err("turn_timeout");
            }
            let Some(mut stdin) = stdin_handle else {
                return Err("stdin_pipe_missing");
            };
            if stdin.write_all(&stdin_bytes).await.is_err() {
                return Err("stdin_write_failed");
            }
            if stdin.flush().await.is_err() {
                return Err("stdin_flush_failed");
            }
            if stdin.shutdown().await.is_err() {
                return Err("stdin_shutdown_failed");
            }
            drop(stdin);
            Ok(())
        }
        .await;
        (res, tokio::time::Instant::now())
    });
    let stdout_task = tokio::spawn(async move {
        let out = match stdout_handle {
            Some(r) => drain_bounded(r).await,
            None => Vec::new(),
        };
        (out, tokio::time::Instant::now())
    });
    let stderr_task = tokio::spawn(async move {
        let err = match stderr_handle {
            Some(r) => drain_bounded(r).await,
            None => Vec::new(),
        };
        (err, tokio::time::Instant::now())
    });

    enum LoopExit {
        Zombie,
        TimedOut,
        Interrupted,
    }

    let exit_reason = loop {
        if *shutdown.borrow() {
            break LoopExit::Interrupted;
        }
        // Check expiration BEFORE accepting a zombie so delayed polling never
        // admits a turn that already exceeded its absolute `turn_deadline`.
        let now = tokio::time::Instant::now();
        if now >= turn_deadline {
            break LoopExit::TimedOut;
        }
        if util::pid_is_zombie(child_pid) {
            if tokio::time::Instant::now() >= turn_deadline {
                break LoopExit::TimedOut;
            }
            break LoopExit::Zombie;
        }
        let step = turn_deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(25));
        tokio::select! {
            () = util::until_true(shutdown) => break LoopExit::Interrupted,
            _ = sigchld.recv() => {}
            () = tokio::time::sleep(step) => {}
        }
    };

    let outcome = match exit_reason {
        LoopExit::Zombie => {
            // Leader is an unreaped zombie (PGID kernel-pinned): sweep any
            // stray descendants, reap under bounded cleanup, and verify group
            // disappearance BEFORE evaluating exit or allowing retry!
            match cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, false).await {
                CleanupResult::Uncertain(reason) => {
                    feed_task.abort();
                    stdout_task.abort();
                    stderr_task.abort();
                    ChildOutcome::Uncertain(reason)
                }
                CleanupResult::ConfirmedDead(st) => {
                    // Apply ONE shared `turn_deadline` across stdin feed and
                    // stdout/stderr pipe drains, verifying EVERY task's actual
                    // completion timestamp `<= turn_deadline` (immune to Tokio
                    // `timeout_at` immediately-ready future bias!).
                    let feed_abort = feed_task.abort_handle();
                    let out_abort = stdout_task.abort_handle();
                    let err_abort = stderr_task.abort_handle();
                    let io_res = tokio::time::timeout_at(turn_deadline, async move {
                        tokio::join!(feed_task, stdout_task, stderr_task)
                    })
                    .await;
                    match io_res {
                        Err(_) => {
                            feed_abort.abort();
                            out_abort.abort();
                            err_abort.abort();
                            ChildOutcome::TimedOut
                        }
                        Ok((feed_join, out_join, err_join)) => {
                            let feed_ts = feed_join.as_ref().ok().map(|(_, ts)| *ts);
                            let out_ts = out_join.as_ref().ok().map(|(_, ts)| *ts);
                            let err_ts = err_join.as_ref().ok().map(|(_, ts)| *ts);
                            let exceeded = [feed_ts, out_ts, err_ts]
                                .into_iter()
                                .flatten()
                                .any(|ts| ts > turn_deadline);
                            if exceeded {
                                ChildOutcome::TimedOut
                            } else {
                                let feed_res = match feed_join {
                                    Ok((r, _)) => r,
                                    Err(_) => Err("stdin_feed_incomplete"),
                                };
                                let stderr_tail =
                                    err_join.ok().map(|(v, _)| v).unwrap_or_default();
                                match feed_res {
                                    Ok(()) if st.success() => ChildOutcome::Succeeded,
                                    Err(feed_err) => ChildOutcome::Failed(feed_err.to_owned()),
                                    Ok(()) => {
                                        let code = st.code().unwrap_or(-1);
                                        let snippet = String::from_utf8_lossy(&stderr_tail);
                                        let snippet = snippet.trim();
                                        if snippet.is_empty() {
                                            ChildOutcome::Failed(format!("child_exit_{code}"))
                                        } else {
                                            let short: String =
                                                snippet.chars().take(160).collect();
                                            ChildOutcome::Failed(format!(
                                                "child_exit_{code}:{short}"
                                            ))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        LoopExit::TimedOut => {
            feed_task.abort();
            let cleaned = cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, true).await;
            stdout_task.abort();
            stderr_task.abort();
            match cleaned {
                CleanupResult::ConfirmedDead(_) => ChildOutcome::TimedOut,
                CleanupResult::Uncertain(reason) => ChildOutcome::Uncertain(reason),
            }
        }
        LoopExit::Interrupted => {
            feed_task.abort();
            let cleaned = cleanup_unreaped_bounded(&mut child, child_pid, &mut sigchld, true).await;
            stdout_task.abort();
            stderr_task.abort();
            match cleaned {
                CleanupResult::ConfirmedDead(_) => ChildOutcome::Interrupted,
                CleanupResult::Uncertain(reason) => ChildOutcome::Uncertain(reason),
            }
        }
    };

    if let ChildOutcome::Uncertain(reason) = outcome {
        // Retain `attempt_state = "running"` + ownership on uncertain cleanup!
        slot.last_error = reason.clone();
        let _ = save_inflight(dir, slot);
        return Ok(ChildOutcome::Uncertain(reason));
    }

    slot.attempt_state = "exited".to_owned();
    slot.active_child_pid = 0;
    slot.active_child_started_at.clear();
    match &outcome {
        ChildOutcome::Succeeded => {
            slot.attempt_outcome = "succeeded".to_owned();
            slot.last_error.clear();
        }
        ChildOutcome::Failed(err) => {
            slot.attempt_outcome = "failed".to_owned();
            slot.last_error = err.clone();
        }
        ChildOutcome::TimedOut => {
            slot.attempt_outcome = "timed_out".to_owned();
            slot.last_error = "turn_timeout".to_owned();
        }
        ChildOutcome::Interrupted => {
            slot.attempt_outcome = "interrupted".to_owned();
            slot.last_error = "interrupted".to_owned();
        }
        ChildOutcome::Uncertain(_) => {}
    }
    save_inflight(dir, slot)?;
    Ok(outcome)
}

async fn settle_inflight(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
    stats: &mut ExecLoopStats,
    slot: &mut InflightNotice,
    settlement: SettlementKind,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, TransportError> {
    let already_counted = slot.attempt_state == "completed"
        || stats.last_settled_delivery.as_ref().is_some_and(|s| {
            s.delivery_id == slot.delivery_id && s.id == slot.id && s.rev == slot.rev
        });
    if !already_counted {
        match settlement {
            SettlementKind::Succeeded => {
                stats.completed_turns = stats.completed_turns.saturating_add(1);
            }
            SettlementKind::DroppedKeyed => {
                stats.dropped_failed_frames = stats.dropped_failed_frames.saturating_add(1);
            }
            SettlementKind::DeadLetteredControl => {
                let _ = persist_dead_letter(dir, cfg, slot, "retries_exhausted")?;
                stats.dead_lettered_controls = stats.dead_lettered_controls.saturating_add(1);
            }
        }
        stats.last_settled_delivery = Some(SettledDelivery {
            delivery_id: slot.delivery_id.clone(),
            id: slot.id.clone(),
            rev: slot.rev,
        });
        save_stats(dir, stats)?;
    }
    // Persist settled completion receipt BEFORE contacting host so transient
    // `consumer.complete` failure can NEVER strand the consumer on restart!
    if slot.attempt_state != "completed" {
        slot.attempt_state = "completed".to_owned();
        slot.active_child_pid = 0;
        slot.active_child_started_at.clear();
        slot.attempt_outcome = match settlement {
            SettlementKind::Succeeded => "succeeded".to_owned(),
            SettlementKind::DroppedKeyed => "dropped".to_owned(),
            SettlementKind::DeadLetteredControl => "dead_lettered".to_owned(),
        };
        save_inflight(dir, slot)?;
    }
    let stopped = complete_turn_durable(
        cfg,
        &stats.consumer_id,
        &stats.session_id,
        slot.epoch,
        TurnReceipt {
            delivery_id: &slot.delivery_id,
            item_id: &slot.id,
            item_rev: slot.rev,
        },
        shutdown,
    )
    .await?;
    if stopped {
        // Keep `inflight-notice.json` with `attempt_state = "completed"` so
        // restart finishes idempotent `consumer.complete` cleanly.
        return Ok(true);
    }
    dir.unlink_if_exists(INFLIGHT_FILE_NAME)?;
    if matches!(settlement, SettlementKind::DeadLetteredControl) {
        let _ = flush_dead_letters_in_dir(dir, cfg).await;
    }
    Ok(false)
}

enum SettlementKind {
    Succeeded,
    DroppedKeyed,
    DeadLetteredControl,
}

async fn escalate_uncertain_child(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
    stats: &mut ExecLoopStats,
    slot: &mut InflightNotice,
    reason: String,
) -> Result<(), TransportError> {
    slot.last_error = reason;
    let _ = save_inflight(dir, slot);
    let _ = persist_dead_letter(dir, cfg, slot, "uncertain_child")?;
    stats.uncertain_attempts = stats.uncertain_attempts.saturating_add(1);
    save_stats(dir, stats)?;
    let _ = flush_dead_letters_in_dir(dir, cfg).await;
    Err(coded("exec_loop_uncertain_child"))
}

async fn execute_inflight_slot(
    dir: &PrivateStateDir,
    cfg: &ExecLoopConfig,
    stats: &mut ExecLoopStats,
    slot: &mut InflightNotice,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, TransportError> {
    if slot.attempt_state == "completed" {
        let kind = match slot.attempt_outcome.as_str() {
            "dropped" => SettlementKind::DroppedKeyed,
            "dead_lettered" => SettlementKind::DeadLetteredControl,
            _ => SettlementKind::Succeeded,
        };
        return settle_inflight(dir, cfg, stats, slot, kind, shutdown).await;
    }
    // Recover already-succeeded exit BEFORE retry accounting so crash between
    // child exit persistence and stats commit never causes false exhaustion.
    if slot.attempt_state == "exited" && slot.attempt_outcome == "succeeded" {
        return settle_inflight(dir, cfg, stats, slot, SettlementKind::Succeeded, shutdown).await;
    }

    let keyed = !slot.coalesce_key.is_empty();
    let max_attempts = if keyed {
        KEYED_MAX_ATTEMPTS
    } else {
        UNKEYED_MAX_ATTEMPTS
    };

    loop {
        if *shutdown.borrow() {
            return Ok(true);
        }
        if slot.attempts >= max_attempts {
            let kind = if keyed {
                SettlementKind::DroppedKeyed
            } else {
                SettlementKind::DeadLetteredControl
            };
            return settle_inflight(dir, cfg, stats, slot, kind, shutdown).await;
        }
        // Live delivery guards checked before EVERY attempt/retry.
        loop {
            match preflight_live_guards(cfg, &stats.session_id).await {
                Ok(GuardStatus::Admitted(st)) => {
                    if slot.epoch != st.epoch {
                        slot.epoch = st.epoch;
                        save_inflight(dir, slot)?;
                    }
                    break;
                }
                Ok(GuardStatus::Stop(_)) => return Ok(true),
                Ok(GuardStatus::Hold(_)) => {
                    if sleep_interruptible(GUARD_POLL_INTERVAL, shutdown).await {
                        return Ok(true);
                    }
                }
                Err(e)
                    if matches!(
                        e.code(),
                        "exec_loop_session_mismatch"
                            | "invalid_exec_loop_session"
                            | "stale_session"
                            | "host_peer_refused"
                            | "peer_refused"
                    ) =>
                {
                    return Err(e);
                }
                Err(_) => {
                    if sleep_interruptible(RECONNECT_MIN_BACKOFF, shutdown).await {
                        return Ok(true);
                    }
                }
            }
        }

        match run_child_attempt(dir, cfg, slot, shutdown).await? {
            ChildOutcome::Succeeded => {
                return settle_inflight(dir, cfg, stats, slot, SettlementKind::Succeeded, shutdown)
                    .await;
            }
            ChildOutcome::Interrupted => {
                // Preserve inflight & exclusive active_turn cleanly for restart.
                return Ok(true);
            }
            ChildOutcome::Uncertain(reason) => {
                escalate_uncertain_child(dir, cfg, stats, slot, reason).await?;
                return Err(coded("exec_loop_uncertain_child"));
            }
            ChildOutcome::TimedOut => {
                stats.timed_out_turns = stats.timed_out_turns.saturating_add(1);
                stats.failed_turns = stats.failed_turns.saturating_add(1);
                save_stats(dir, stats)?;
            }
            ChildOutcome::Failed(_) => {
                stats.failed_turns = stats.failed_turns.saturating_add(1);
                save_stats(dir, stats)?;
            }
        }
        if slot.attempts < max_attempts {
            let shift = slot.attempts.saturating_sub(1).min(2);
            let factor = if keyed { 1 } else { 1u32 << shift };
            let delay = cfg.retry_base_delay.saturating_mul(factor);
            if !delay.is_zero() && sleep_interruptible(delay, shutdown).await {
                return Ok(true);
            }
        }
    }
}

/// Runs the stateless durable `exec-loop` consumer until `shutdown` fires,
/// `SIGTERM`/`SIGINT` arrives, the host stops (`session_stopped` /
/// `security_stopped`), or a fail-closed custody/lineage refusal occurs.
pub async fn run_exec_loop(
    cfg: ExecLoopConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<ExecLoopStats, TransportError> {
    cfg.validate_for_run()?;
    let dir = PrivateStateDir::open_locked(&cfg.state_dir, EXEC_LOCK_NAME)
        .map_err(map_store_lock_err)?;

    // Flush any previously persisted dead-letter escalations FIRST so pending
    // escalations are delivered even if the source session changed or conflicts.
    let _ = flush_dead_letters_in_dir(&dir, &cfg).await;

    let mut stats = match load_stats(&dir)? {
        Some(existing) => {
            if !existing.execution.is_empty() && existing.execution != cfg.execution {
                return Err(coded("exec_loop_state_mismatch"));
            }
            existing
        }
        None => ExecLoopStats {
            schema: "sanctuary-exec-stats/v1".to_owned(),
            execution: cfg.execution.clone(),
            consumer_id: format!("el-{}", util::random_hex(16)),
            ..ExecLoopStats::default()
        },
    };
    if stats.consumer_id.is_empty() {
        stats.consumer_id = format!("el-{}", util::random_hex(16));
    }

    let initial_inflight = load_inflight(&dir)?;
    if let Some(slot) = &initial_inflight
        && (slot.execution != cfg.execution
            || (!stats.session_id.is_empty() && slot.session_id != stats.session_id))
    {
        return Err(coded("exec_loop_state_mismatch"));
    }

    let expected_session_id = if !stats.session_id.is_empty() {
        stats.session_id.clone()
    } else if let Some(slot) = &initial_inflight {
        slot.session_id.clone()
    } else {
        String::new()
    };

    // Acquire exclusive consumer lease on the target same-UID wait_only seat,
    // binding returning directories to `expected_session_id` INSIDE the host
    // transaction so `--fresh` mismatches fail closed without mutating the lease.
    let initial_state = query_status(&cfg).await?;
    if initial_state.execution != cfg.execution {
        return Err(coded("stale_session"));
    }
    if !is_valid_exec_loop_session(&initial_state) {
        return Err(coded("invalid_exec_loop_session"));
    }
    let acquired_state = consumer_acquire(
        &cfg,
        &stats.consumer_id,
        initial_state.epoch,
        &expected_session_id,
    )
    .await?;
    if acquired_state.session_id.is_empty() {
        return Err(coded("state_corrupt"));
    }
    if !expected_session_id.is_empty() && expected_session_id != acquired_state.session_id {
        return Err(coded("exec_loop_session_mismatch"));
    }
    stats.session_id = acquired_state.session_id.clone();
    let mut current_epoch = acquired_state.epoch;
    save_stats(&dir, &stats)?;

    // Startup recovery of any unfinished `inflight-notice.json` or active turn.
    if let Some(mut slot) = initial_inflight {
        slot.epoch = current_epoch;
        if slot.attempt_state == "completed"
            || stats.last_settled_delivery.as_ref().is_some_and(|s| {
                s.delivery_id == slot.delivery_id && s.id == slot.id && s.rev == slot.rev
            })
        {
            let stopped = complete_turn_durable(
                &cfg,
                &stats.consumer_id,
                &stats.session_id,
                current_epoch,
                TurnReceipt {
                    delivery_id: &slot.delivery_id,
                    item_id: &slot.id,
                    item_rev: slot.rev,
                },
                &mut shutdown,
            )
            .await?;
            if stopped {
                return Ok(stats);
            }
            dir.unlink_if_exists(INFLIGHT_FILE_NAME)?;
        } else {
            if !slot.ack_confirmed {
                let acked = consumer_reconcile(
                    &cfg,
                    &stats.consumer_id,
                    current_epoch,
                    &stats.session_id,
                    &slot,
                )
                .await?;
                if acked {
                    slot.ack_confirmed = true;
                    save_inflight(&dir, &slot)?;
                } else {
                    dir.unlink_if_exists(INFLIGHT_FILE_NAME)?;
                    // Reconciled as definitively unacked; skip execution.
                    slot.ack_confirmed = false;
                }
            }
            if slot.ack_confirmed {
                // Abrupt parent death during `spawning` or `running`: cannot
                // prove orphan containment on POSIX without cgroups -> best-
                // effort terminate matching PID, record durable uncertain_child
                // escalation (preserving any existing receipt), keep active_turn
                // held, and fail closed!
                if matches!(slot.attempt_state.as_str(), "spawning" | "running") {
                    if slot.active_child_pid > 1
                        && !slot.active_child_started_at.is_empty()
                        && util::process_started_at_token_async(slot.active_child_pid)
                            .await
                            .as_deref()
                            == Some(slot.active_child_started_at.as_str())
                        && let Ok(pgid) = i32::try_from(slot.active_child_pid)
                    {
                        kill_group_pid_best_effort(pgid, Signal::SIGTERM);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        if util::process_started_at_token_async(slot.active_child_pid)
                            .await
                            .as_deref()
                            == Some(slot.active_child_started_at.as_str())
                        {
                            kill_group_pid_best_effort(pgid, Signal::SIGKILL);
                        }
                    }
                    let reason = format!("abrupt_parent_death_during_{}", slot.attempt_state);
                    escalate_uncertain_child(&dir, &cfg, &mut stats, &mut slot, reason).await?;
                    return Err(coded("exec_loop_uncertain_child"));
                }
                let stopped =
                    execute_inflight_slot(&dir, &cfg, &mut stats, &mut slot, &mut shutdown).await?;
                if stopped {
                    return Ok(stats);
                }
            }
        }
    } else if let Some(cur) = acquired_state.exclusive_consumer.as_ref()
        && cur.consumer_id == stats.consumer_id
        && cur.active_turn_rev != 0
    {
        if stats.last_settled_delivery.as_ref().is_some_and(|s| {
            s.delivery_id == cur.last_acked_delivery_id
                && s.id == cur.active_turn_id
                && s.rev == cur.active_turn_rev
        }) {
            let stopped = complete_turn_durable(
                &cfg,
                &stats.consumer_id,
                &stats.session_id,
                current_epoch,
                TurnReceipt {
                    delivery_id: &cur.last_acked_delivery_id,
                    item_id: &cur.active_turn_id,
                    item_rev: cur.active_turn_rev,
                },
                &mut shutdown,
            )
            .await?;
            if stopped {
                return Ok(stats);
            }
        } else {
            return Err(coded("exec_loop_state_mismatch"));
        }
    }

    // Main single-item durable wait -> persist -> ack -> execute loop.
    let mut backoff = RECONNECT_MIN_BACKOFF;
    loop {
        if *shutdown.borrow() {
            consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id).await;
            return Ok(stats);
        }
        let _ = flush_dead_letters_in_dir(&dir, &cfg).await;

        let live_state = match preflight_live_guards(&cfg, &stats.session_id).await {
            Ok(GuardStatus::Admitted(st)) => {
                backoff = RECONNECT_MIN_BACKOFF;
                current_epoch = st.epoch;
                st
            }
            Ok(GuardStatus::Stop(epoch)) => {
                current_epoch = epoch;
                consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id).await;
                return Ok(stats);
            }
            Ok(GuardStatus::Hold(epoch)) => {
                current_epoch = epoch;
                if sleep_interruptible(GUARD_POLL_INTERVAL, &mut shutdown).await {
                    consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id)
                        .await;
                    return Ok(stats);
                }
                continue;
            }
            Err(e)
                if matches!(
                    e.code(),
                    "exec_loop_session_mismatch"
                        | "invalid_exec_loop_session"
                        | "stale_session"
                        | "host_peer_refused"
                        | "peer_refused"
                ) =>
            {
                return Err(e);
            }
            Err(_) => {
                if sleep_interruptible(backoff, &mut shutdown).await {
                    consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id)
                        .await;
                    return Ok(stats);
                }
                backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                continue;
            }
        };

        // Re-bind peer PID if host restarted while we were idle.
        let need_reacquire = live_state
            .exclusive_consumer
            .as_ref()
            .is_none_or(|c| c.consumer_id != stats.consumer_id);
        if need_reacquire
            && let Err(e) = consumer_acquire(
                &cfg,
                &stats.consumer_id,
                live_state.epoch,
                &stats.session_id,
            )
            .await
        {
            if matches!(
                e.code(),
                "exec_loop_already_active"
                    | "consumer_conflict"
                    | "invalid_exec_loop_session"
                    | "exec_loop_session_mismatch"
                    | "peer_refused"
            ) {
                return Err(e);
            }
            if sleep_interruptible(backoff, &mut shutdown).await {
                consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id).await;
                return Ok(stats);
            }
            backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
            continue;
        }

        let ep = cfg.endpoint();
        let wait_fut = client::wait_begin_exclusive(
            &ep,
            cfg.io_timeout,
            &cfg.execution,
            live_state.epoch,
            &stats.consumer_id,
            &stats.session_id,
            cfg.wait_timeout,
        );
        let offer_res = tokio::select! {
            () = util::until_true(&mut shutdown) => {
                consumer_release(&cfg, &stats.consumer_id, live_state.epoch, &stats.session_id).await;
                return Ok(stats);
            }
            res = wait_fut => res,
        };

        let offer = match offer_res {
            Ok(Ok(offer)) => offer,
            Ok(Err(_timeout_state)) => {
                // Timeout: loop immediately re-checks `preflight_live_guards`.
                continue;
            }
            Err(e)
                if matches!(
                    e.code(),
                    "stale_session"
                        | "host_unavailable"
                        | "host_storage_unavailable"
                        | "host_response_unknown"
                ) =>
            {
                if sleep_interruptible(backoff, &mut shutdown).await {
                    consumer_release(&cfg, &stats.consumer_id, current_epoch, &stats.session_id)
                        .await;
                    return Ok(stats);
                }
                backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                continue;
            }
            Err(e) => return Err(e),
        };

        if offer.delivery.items.len() != 1 || offer.delivery.items[0].rev == 0 {
            drop(offer);
            return Err(coded("host_unsupported_single_item_offer"));
        }
        let item = offer.delivery.items[0].clone();
        let mut slot = InflightNotice {
            schema: "sanctuary-exec-inflight/v1".to_owned(),
            execution: cfg.execution.clone(),
            session_id: stats.session_id.clone(),
            epoch: live_state.epoch,
            delivery_id: offer.delivery.delivery_id.clone(),
            id: item.id.clone(),
            rev: item.rev,
            coalesce_key: item.coalesce_key.clone(),
            coalesced_count: item.coalesced_count,
            urgent: item.urgent,
            prompt: item.prompt.clone(),
            attempts: 0,
            ack_confirmed: false,
            attempt_state: "idle".to_owned(),
            attempt_outcome: String::new(),
            active_child_pid: 0,
            active_child_started_at: String::new(),
            last_error: String::new(),
        };

        // Two-phase durability: persist `inflight-notice.json` BEFORE `WaitAck`!
        save_inflight(&dir, &slot)?;
        let ack_res = offer.ack_exact(&slot.id, slot.rev).await;
        match ack_res {
            Ok(_acked_state) => {
                slot.ack_confirmed = true;
                save_inflight(&dir, &slot)?;
            }
            Err(_) => {
                // Ambiguous or refused ACK: offer stream is now dropped; resolve
                // definitively via atomic `consumer.reconcile` (which fails closed
                // on poisoned storage!). Retain inflight until authoritative recovery!
                let mut reconcile_epoch = live_state.epoch;
                loop {
                    match consumer_reconcile(
                        &cfg,
                        &stats.consumer_id,
                        reconcile_epoch,
                        &stats.session_id,
                        &slot,
                    )
                    .await
                    {
                        Ok(true) => {
                            slot.ack_confirmed = true;
                            slot.epoch = reconcile_epoch;
                            save_inflight(&dir, &slot)?;
                            break;
                        }
                        Ok(false) => {
                            dir.unlink_if_exists(INFLIGHT_FILE_NAME)?;
                            slot.ack_confirmed = false;
                            break;
                        }
                        Err(e) if e.code() == "exec_loop_session_mismatch" => {
                            return Err(e);
                        }
                        Err(e) if e.code() == "stale_session" => {
                            if let Ok(st) = query_status(&cfg).await {
                                if !stats.session_id.is_empty() && st.session_id != stats.session_id
                                {
                                    return Err(coded("exec_loop_session_mismatch"));
                                }
                                reconcile_epoch = st.epoch;
                                current_epoch = st.epoch;
                                let _ = consumer_acquire(
                                    &cfg,
                                    &stats.consumer_id,
                                    reconcile_epoch,
                                    &stats.session_id,
                                )
                                .await;
                                continue;
                            }
                            if sleep_interruptible(RECONNECT_MIN_BACKOFF, &mut shutdown).await {
                                return Ok(stats);
                            }
                        }
                        Err(_) => {
                            if sleep_interruptible(RECONNECT_MIN_BACKOFF, &mut shutdown).await {
                                // Retain inflight for restart reconciliation!
                                return Ok(stats);
                            }
                        }
                    }
                }
                if !slot.ack_confirmed {
                    continue;
                }
            }
        }

        let stopped =
            execute_inflight_slot(&dir, &cfg, &mut stats, &mut slot, &mut shutdown).await?;
        if stopped {
            return Ok(stats);
        }
    }
}

/// Resolves a socket path for `exec-loop` given explicit `--socket`, home, and execution.
pub fn resolve_exec_loop_socket(
    explicit_socket: Option<&Path>,
    home_dir: &Path,
    execution: &str,
) -> Result<PathBuf, TransportError> {
    match explicit_socket {
        Some(p) => Ok(p.to_path_buf()),
        None => Ok(sanctuary_store::resolve_session_paths(
            Some(home_dir),
            execution,
            None,
            None,
            None,
        )?
        .host_socket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn early_close_stdin_exceeding_pipe_buffer_fails_despite_exit_zero()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state_dir = tmp.path().join("el-state");
        let dir = PrivateStateDir::open_locked(&state_dir, EXEC_LOCK_NAME)?;
        let script = tmp.path().join("early-close.sh");
        // Sleep 150ms so the child is guaranteed alive through birth probing and
        // `save_inflight`, then close fd 0 while `write_all(131_072)` is blocked
        // mid-pipe (strictly exceeding 64 KiB kernel pipe buffers) and exit 0!
        std::fs::write(&script, "#!/bin/sh\nsleep 0.15\nexec 0<&-\nexit 0\n")?;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

        let cfg = ExecLoopConfig {
            execution: "epipe-test".to_owned(),
            socket_path: tmp.path().join("host.sock"),
            state_dir: state_dir.clone(),
            command: vec![script.to_string_lossy().into_owned()],
            turn_timeout: Duration::from_secs(5),
            wait_timeout: Duration::from_secs(1),
            io_timeout: Duration::from_secs(1),
            supervisor_execution: None,
            supervisor_socket: None,
            pass_env: Vec::new(),
            home_dir: tmp.path().to_path_buf(),
            retry_base_delay: Duration::from_millis(10),
        };
        // 131,072 bytes strictly exceeds macOS & Linux 64 KiB pipe buffers so
        // `write_all` CANNOT complete before the child closes fd 0 -> EPIPE!
        let mut slot = InflightNotice {
            schema: "sanctuary-exec-inflight/v1".to_owned(),
            execution: "epipe-test".to_owned(),
            session_id: "sid-epipe".to_owned(),
            epoch: 1,
            delivery_id: "wd-epipe".to_owned(),
            id: "ck-epipe".to_owned(),
            rev: 1,
            coalesce_key: "cam:epipe".to_owned(),
            prompt: "Z".repeat(131_072),
            ack_confirmed: true,
            attempt_state: "idle".to_owned(),
            ..InflightNotice::default()
        };
        let (_tx, mut rx) = watch::channel(false);
        let outcome = run_child_attempt(&dir, &cfg, &mut slot, &mut rx).await?;
        match outcome {
            ChildOutcome::Failed(reason) => {
                assert!(
                    reason.starts_with("stdin_"),
                    "expected stdin feeder failure, got: {reason}"
                );
            }
            ChildOutcome::Succeeded => {
                return Err("early stdin close with exit 0 MUST NOT settle as Succeeded".into());
            }
            ChildOutcome::TimedOut => return Err("unexpected TimedOut".into()),
            ChildOutcome::Interrupted => return Err("unexpected Interrupted".into()),
            ChildOutcome::Uncertain(r) => return Err(format!("unexpected Uncertain: {r}").into()),
        }
        assert_eq!(slot.attempt_state, "exited");
        assert_eq!(slot.attempt_outcome, "failed");
        Ok(())
    }
}
