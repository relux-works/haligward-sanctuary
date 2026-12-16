#![forbid(unsafe_code)]
//! Thin async transport, PTY/tmux backend, runner, UDS/TLS 1.3 control server,
//! zero FD-leak daemonizer, and supervision runtime (`SPEC-011`).

mod client;
mod detach;
mod exec_loop;
mod host;
mod ingress;
mod ipc;
mod ops;
mod pty;
mod runner;
mod seat_files;
mod server;
mod startup_attachments;
mod tls;
mod tmux;
mod unstuck;
mod util;
mod vt;

pub use detach::mark_inherited_fds_cloexec;
pub use exec_loop::{
    DeadLetterEscalation, DeadLetterFlushSummary, DeadLetterRecord, EXEC_LOOP_ENV_ALLOWLIST,
    ExecChildItem, ExecLoopConfig, ExecLoopStats, InflightNotice, SettledDelivery,
    flush_dead_letters, resolve_exec_loop_socket, run_exec_loop, validate_pass_env_name,
};
pub use host::{
    DEFAULT_ATTACH_INPUT_COOLDOWN, DEFAULT_BURST_COALESCE_IDLE, DEFAULT_BURST_COALESCE_MAX,
};
pub use startup_attachments::parse_startup_attachments;
pub use ops::{
    HALIGWARD_BIN_ENV, RUNNER_PLAN_ENV_ALLOWLIST, TMUX_HOME_OPTION, UpLaunch,
    build_haligward_run_args, build_up_launch, resolve_haligward_bin, resolve_runtime_provider,
    runner_plan_env, runner_plan_env_with, runtime_provider_call, shell_join, shell_quote_arg,
};
pub use tls::{
    AUTHORIZED_KEYS_FILE, HOST_KEY_FILE, HOST_PUB_FILE, HostKeyInfo, KNOWN_HOSTS_FILE, KnownHost,
    PinnedServerKeys, ServerPinSource, ed25519_fingerprint, format_authorized_key, generate_identity_file,
    host_key_info, known_host_keys, parse_known_hosts, parse_server_key, resolve_server_pins,
};
pub use unstuck::{
    INPUT_GUARD_ACTION_BLOCK, INPUT_GUARD_ACTION_WARN, InputGuardConfig, InputGuardEngine,
    InputGuardMatch, InputGuardRule, is_input_ready,
};

use sanctuary_store::StoreError;
use sanctuary_wire::{
    AttachFrame, DoctorReport, Request, Response, RunnerPlan, Selection, SessionSummary, StartupAttachments, State,
    WaitDelivery, WireAccessMode, WireInputState, WireInteractiveBackend, WireInteractiveDelivery,
    WireMode, WireScrollMode,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use thiserror::Error;

/// Closed transport & host runtime error surface (`SPEC-011`, `REG-001`).
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("{code}: {message}")]
    Coded { code: String, message: String },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("host_unavailable: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid_frame: {0}")]
    Json(#[from] serde_json::Error),
}

impl TransportError {
    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Coded { code, .. } => code.as_str(),
            Self::Store(e) => e.as_code(),
            Self::Io(_) => "host_unavailable",
            Self::Json(_) => "invalid_frame",
        }
    }
}

/// Optional cross-UID Unix socket ACL (`SPEC-008`: default `0600`, opt-in `0660` + group).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketAcl {
    pub socket_group: Option<String>,
    pub socket_mode: u32,
}

impl Default for SocketAcl {
    fn default() -> Self {
        Self {
            socket_group: None,
            socket_mode: 0o600,
        }
    }
}

/// Outcome of a Tier-1 `wait` two-phase ACK call (`SPEC-005`).
#[derive(Clone, Debug, PartialEq)]
pub enum WaitResult {
    Delivered {
        delivery: WaitDelivery,
        state: State,
    },
    Timeout {
        state: State,
    },
}

/// Outcome of a nonblocking `drain` call.
#[derive(Clone, Debug, PartialEq)]
pub enum DrainResult {
    Delivered {
        delivery: WaitDelivery,
        state: State,
    },
    Empty {
        state: State,
    },
}

/// Pending two-phase `drain` offer that lets the caller persist or flush
/// output BEFORE sending `WaitAck` to remove items from the host queue.
pub struct DrainOffer {
    _private: (),
    inner: client::DrainOfferInner,
}

impl DrainOffer {
    pub fn delivery(&self) -> &WaitDelivery {
        &self.inner.delivery
    }

    pub fn state(&self) -> &State {
        &self.inner.state
    }

    pub async fn ack(self) -> Result<State, TransportError> {
        self.inner.ack().await
    }
}

/// One event yielded by a persistent `wait --stream` subscription.
#[derive(Clone, Debug, PartialEq)]
pub enum WaitStreamEvent {
    Batch {
        delivery: WaitDelivery,
        state: State,
    },
    Timeout {
        state: State,
    },
}

/// Persistent Tier-1 `wait --stream` handle that is already armed on the host
/// before returning from [`ControlClient::wait_stream`].
pub struct WaitStream {
    _private: (),
    inner: client::WaitStreamInner,
}

impl WaitStream {
    pub fn armed_state(&self) -> &State {
        &self.inner.armed_state
    }

    pub async fn next_event(&mut self) -> Result<Option<WaitStreamEvent>, TransportError> {
        self.inner.next_event().await
    }

    pub async fn ack(&mut self, delivery_id: &str) -> Result<State, TransportError> {
        self.inner.ack(delivery_id).await
    }
}

/// Client endpoint for `host.sock` (UDS + anti-squatting PeerCred) or remote
/// TLS 1.3 mutual Ed25519 with a nonempty set of pinned host keys.
#[derive(Clone, Debug)]
pub enum ControlEndpoint {
    Unix(PathBuf),
    Tls {
        addr: String,
        identity_path: PathBuf,
        server_keys: PinnedServerKeys,
    },
}

#[derive(Clone, Debug)]
pub struct ControlClient {
    endpoint: ControlEndpoint,
    timeout: Duration,
}

impl ControlClient {
    pub fn unix(socket: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            endpoint: ControlEndpoint::Unix(socket.into()),
            timeout: client::effective_io_timeout(timeout),
        }
    }

    /// Remote TLS 1.3 client with pins from resolve_server_pins or parse_server_key.
    pub fn tls(
        addr: impl Into<String>,
        identity_path: impl Into<PathBuf>,
        server_keys: PinnedServerKeys,
        timeout: Duration,
    ) -> Self {
        Self {
            endpoint: ControlEndpoint::Tls {
                addr: addr.into(),
                identity_path: identity_path.into(),
                server_keys,
            },
            timeout: client::effective_io_timeout(timeout),
        }
    }

    pub fn endpoint(&self) -> &ControlEndpoint {
        &self.endpoint
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn request(&self, req: &Request) -> Result<Response, TransportError> {
        client::request(&self.endpoint, self.timeout, req).await
    }

    pub async fn raw_request(&self, json_line: &[u8]) -> Result<Response, TransportError> {
        client::raw_request(&self.endpoint, self.timeout, json_line).await
    }

    pub async fn wait(&self, execution: &str, timeout: Duration) -> Result<WaitResult, TransportError> {
        client::wait(&self.endpoint, self.timeout, execution, timeout).await
    }

    pub async fn drain_begin(
        &self,
        execution: &str,
    ) -> Result<Result<DrainOffer, State>, TransportError> {
        match client::drain_begin(&self.endpoint, self.timeout, execution).await? {
            Ok(inner) => Ok(Ok(DrainOffer {
                _private: (),
                inner,
            })),
            Err(state) => Ok(Err(state)),
        }
    }

    pub async fn drain(&self, execution: &str) -> Result<DrainResult, TransportError> {
        match self.drain_begin(execution).await? {
            Ok(offer) => {
                let delivery = offer.delivery().clone();
                let state = offer.ack().await?;
                Ok(DrainResult::Delivered { delivery, state })
            }
            Err(state) => Ok(DrainResult::Empty { state }),
        }
    }

    pub async fn wait_stream(
        &self,
        execution: &str,
        timeout: Duration,
    ) -> Result<WaitStream, TransportError> {
        let inner = client::wait_stream(&self.endpoint, self.timeout, execution, timeout).await?;
        Ok(WaitStream {
            _private: (),
            inner,
        })
    }

    pub async fn attach_stream(
        &self,
        execution: &str,
        rows: u16,
        cols: u16,
    ) -> Result<(Response, AttachClientStream), TransportError> {
        let (resp, inner) =
            client::attach(&self.endpoint, self.timeout, execution, rows, cols).await?;
        Ok((
            resp,
            AttachClientStream {
                _private: (),
                inner,
            },
        ))
    }
}

/// Bidirectional NDJSON streaming `attach` client handle (`SPEC-006`).
pub struct AttachClientStream {
    _private: (),
    inner: client::AttachInner,
}

impl AttachClientStream {
    pub async fn send_frame(&mut self, frame: &AttachFrame) -> Result<(), TransportError> {
        self.inner.writer.send(frame).await
    }

    /// Cancel-safe: dropping the future mid-frame keeps the partial bytes
    /// for the next call.
    pub async fn recv_frame(&mut self) -> Result<Option<AttachFrame>, TransportError> {
        self.inner.reader.recv().await
    }

    /// Splits into independently owned halves (e.g. a dedicated reader task
    /// next to an input-forwarding writer).
    pub fn into_split(self) -> (AttachClientWriter, AttachClientReader) {
        let client::AttachInner { reader, writer } = self.inner;
        (
            AttachClientWriter {
                _private: (),
                inner: writer,
            },
            AttachClientReader {
                _private: (),
                inner: reader,
            },
        )
    }
}

/// Write half of a split `attach` stream.
pub struct AttachClientWriter {
    _private: (),
    inner: client::AttachWriterInner,
}

impl AttachClientWriter {
    pub async fn send_frame(&mut self, frame: &AttachFrame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }
}

/// Read half of a split `attach` stream; `recv_frame` keeps partial frame
/// bytes in a persistent buffer, so it is cancel-safe (`select!`/timeouts).
pub struct AttachClientReader {
    _private: (),
    inner: client::AttachReaderInner,
}

impl AttachClientReader {
    pub async fn recv_frame(&mut self) -> Result<Option<AttachFrame>, TransportError> {
        self.inner.recv().await
    }
}

/// Zero FD-leak `--detach` launcher configuration (`HS-RSHELL-005`).
#[derive(Clone, Debug)]
pub struct DetachConfig {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub socket_path: PathBuf,
    pub log_path: PathBuf,
    pub stdin_plan: Option<Vec<u8>>,
    pub ready_timeout: Duration,
    pub extra_env: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetachReceipt {
    pub host_pid: u32,
    pub socket: PathBuf,
    pub status: Response,
}

pub async fn spawn_detached(cfg: DetachConfig) -> Result<DetachReceipt, TransportError> {
    detach::spawn_detached(cfg).await
}

/// Invoked at startup inside a detached daemon child: calls `setsid()` safely.
pub fn prepare_detached_child_process() -> Result<(), TransportError> {
    detach::prepare_detached_child_process()
}

/// Full configuration for `run_host` (`start` or `serve`).
#[derive(Clone, Debug)]
pub struct HostConfig {
    pub execution: String,
    pub home_dir: PathBuf,
    pub state_dir: PathBuf,
    pub seat_dir: PathBuf,
    pub host_socket: PathBuf,
    pub runner_socket: PathBuf,
    pub socket_acl: SocketAcl,
    pub adapter: String,
    pub mode: WireMode,
    pub interactive_backend: WireInteractiveBackend,
    pub scrollback_lines: i64,
    pub scroll_mode: WireScrollMode,
    pub detach_key: String,
    pub interactive_delivery: WireInteractiveDelivery,
    /// Minimum quiet window after the last attached client->PTY input write
    /// before Tier-2 `flush_interactive()` may paste in `auto` mode.
    pub attach_input_cooldown: Duration,
    /// Shared monotonic burst-coalescing idle window across Tier-1 & Tier-2
    /// (`min(last_arrival + idle, first_arrival + max)`). `Duration::ZERO`
    /// disables coalescing.
    pub burst_coalesce_idle: Duration,
    /// Maximum cap for the shared burst-coalescing window from first arrival.
    pub burst_coalesce_max: Duration,
    pub cmd: Option<String>,
    pub tmux_session: Option<String>,
    pub runner_pid: Option<i64>,
    pub access_mode: WireAccessMode,
    pub tls_listen: Option<String>,
    pub unstuck_config: Option<PathBuf>,
    pub notice_mode: String,
    pub selection: Selection,
    pub input_state: Option<WireInputState>,
    pub io_timeout: Duration,
    /// Per-frame write deadline for streaming interactive `attach` output
    /// (`Duration::ZERO` defaults to `max(io_timeout, 30s)` so momentary
    /// terminal backpressure never silently drops an attached session).
    pub attach_write_timeout: Duration,
    pub poll_interval: Duration,
    pub stop_signal: String,
    pub workspace: PathBuf,
    pub supervisor: Option<String>,
    pub supervisor_socket: Option<PathBuf>,
    pub auto_supervisor_hook: bool,
    pub fresh: bool,
    /// Opt-in (`--resume-stopped`, emitted by `up`): reopen a seat whose
    /// persisted state carries an ordinary `stop` latch. Never overrides a
    /// security stop or an unknown fence; `false` keeps the stop latch.
    pub resume_stopped: bool,
    pub plan: Option<RunnerPlan>,
    pub spawn_runner: bool,
    pub runtime_provider: Option<String>,
    pub haligward_bin: Option<String>,
    pub startup_attachments: Option<StartupAttachments>,
}

impl HostConfig {
    pub(crate) fn seat_dir(&self) -> &Path {
        if self.seat_dir.as_os_str().is_empty() {
            &self.state_dir
        } else {
            &self.seat_dir
        }
    }

    /// Defaults for a session under `home_dir/sessions/<execution>`:
    /// headless `json-fixture`, in-process runner, local access, `0600` ACL.
    pub fn for_session(home_dir: &Path, execution: &str) -> Result<Self, TransportError> {
        let paths =
            sanctuary_store::resolve_session_paths(Some(home_dir), execution, None, None, None)?;
        Ok(Self {
            execution: execution.to_owned(),
            home_dir: paths.home_dir,
            state_dir: paths.state_dir,
            seat_dir: paths.session_dir,
            host_socket: paths.host_socket,
            runner_socket: paths.runner_socket,
            socket_acl: SocketAcl::default(),
            adapter: "json-fixture".to_owned(),
            mode: WireMode::Headless,
            interactive_backend: WireInteractiveBackend::Native,
            scrollback_lines: 50_000,
            scroll_mode: WireScrollMode::Passthrough,
            detach_key: "ctrl-] d".to_owned(),
            interactive_delivery: WireInteractiveDelivery::Auto,
            attach_input_cooldown: DEFAULT_ATTACH_INPUT_COOLDOWN,
            burst_coalesce_idle: DEFAULT_BURST_COALESCE_IDLE,
            burst_coalesce_max: DEFAULT_BURST_COALESCE_MAX,
            cmd: None,
            tmux_session: None,
            runner_pid: None,
            access_mode: WireAccessMode::Local,
            tls_listen: None,
            unstuck_config: None,
            notice_mode: String::new(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            input_state: None,
            io_timeout: Duration::from_secs(5),
            attach_write_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(200),
            stop_signal: "term".to_owned(),
            workspace: PathBuf::new(),
            supervisor: None,
            supervisor_socket: None,
            auto_supervisor_hook: false,
            fresh: false,
            resume_stopped: false,
            plan: None,
            spawn_runner: true,
            runtime_provider: None,
            haligward_bin: None,
            startup_attachments: None,
        })
    }
}

pub async fn run_host(cfg: HostConfig) -> Result<(), TransportError> {
    server::run(cfg).await
}

pub async fn run_supervise_daemon(
    home_dir: PathBuf,
    interval: Duration,
) -> Result<(), TransportError> {
    ops::run_supervise_daemon(home_dir, interval).await
}

pub async fn list_sessions(
    home_dir: &Path,
    active_only: bool,
    timeout: Duration,
) -> Result<Vec<SessionSummary>, TransportError> {
    ops::list_sessions(home_dir, active_only, timeout).await
}

#[derive(Clone, Debug)]
pub struct DoctorOptions {
    pub home_dir: PathBuf,
    pub execution: Option<String>,
    pub active_only: bool,
    pub check_clis: bool,
    pub timeout: Duration,
    pub runtime_provider: Option<String>,
}

pub async fn run_doctor(opts: DoctorOptions) -> Result<DoctorReport, TransportError> {
    ops::run_doctor(opts).await
}

/// `up` selection and launch options. Seats launch the canonical
/// `haligward run` (see [`build_haligward_run_args`]).
#[derive(Clone, Debug, Default)]
pub struct UpOptions {
    pub home_dir: PathBuf,
    pub seats: Vec<String>,
    pub all: bool,
    pub tag: Option<String>,
    /// Interactive backend override; ignored for headless seats.
    pub backend: Option<WireInteractiveBackend>,
    pub restart: bool,
    pub fresh: bool,
    pub dry_run: bool,
    pub timeout: Duration,
    /// Explicit `--haligward-bin`; `Some("")` fails closed (see
    /// [`resolve_haligward_bin`]).
    pub haligward_bin: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineSkipped {
    pub conversation_id: String,
    pub reason: String,
    pub quarantined_at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpSeatResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_skipped: Option<QuarantineSkipped>,
    pub seat: String,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanctuary_args: Vec<String>,
    /// `haligward run ...` argv without the binary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub haligward_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tmux_command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_plan: Option<RunnerPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_attachments: Option<StartupAttachments>,
}

pub async fn run_up(opts: UpOptions) -> Result<Vec<UpSeatResult>, TransportError> {
    ops::run_up(opts).await
}

pub fn render_guide(state: Option<&State>, home_dir: &Path, execution: &str) -> String {
    ops::render_guide(state, home_dir, execution)
}

/// Auto-Unstuck rule schema (`SPEC-003`, `SPEC-004`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnstuckRule {
    pub id: String,
    pub harness: String,
    pub match_regex: String,
    pub action: String,
    pub payload: String,
    pub cooldown_ms: i64,
    pub max_retries: i64,
    pub notify_supervisor: bool,
    pub match_when_modal: bool,
    pub suggested_action: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnstuckMatch {
    pub rule_id: String,
    pub action: String,
    pub payload: String,
    pub exhausted: bool,
    pub notify_supervisor: bool,
}

pub fn builtin_unstuck_rules() -> Vec<UnstuckRule> {
    unstuck::builtin_rules()
}

pub fn load_unstuck_rules(config_path: Option<&Path>) -> Result<Vec<UnstuckRule>, TransportError> {
    unstuck::load_rules(config_path)
}

pub fn add_unstuck_rule(
    config_path: Option<&Path>,
    rule: UnstuckRule,
) -> Result<PathBuf, TransportError> {
    unstuck::add_rule(config_path, rule)
}

pub fn test_unstuck_text(
    config_path: Option<&Path>,
    harness: &str,
    text: &str,
) -> Result<Option<UnstuckMatch>, TransportError> {
    unstuck::test_text(config_path, harness, text)
}

pub fn load_input_guard(
    config_path: Option<&Path>,
) -> Result<InputGuardConfig, TransportError> {
    unstuck::load_input_guard(config_path)
}

pub fn test_input_guard(
    config_path: Option<&Path>,
    harness: &str,
    text: &str,
) -> Result<Option<InputGuardMatch>, TransportError> {
    unstuck::test_input_guard(config_path, harness, text)
}

pub async fn freeze_fleet(
    home_dir: &Path,
    except: &[String],
    reason: &str,
    include_tmux: bool,
    timeout: Duration,
) -> Result<serde_json::Value, TransportError> {
    ops::freeze_fleet(home_dir, except, reason, include_tmux, timeout).await
}

pub async fn unfreeze_fleet(
    home_dir: &Path,
    except: &[String],
    include_tmux: bool,
    timeout: Duration,
) -> Result<serde_json::Value, TransportError> {
    ops::unfreeze_fleet(home_dir, except, include_tmux, timeout).await
}

pub fn run_nop_runner() -> Result<(), TransportError> {
    runner::run_nop_runner()
}

pub fn run_tmux_attach(tmux_session: &str) -> Result<(), TransportError> {
    tmux::attach(tmux_session)
}
