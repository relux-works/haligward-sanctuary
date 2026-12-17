//! Session host runtime (`SPEC-001`..`SPEC-011`): canonical wire `State`,
//! atomic persistence, headless runner delivery, Tier-1 `wait` / Tier-2
//! interactive queue, GoalChain, WakeHooks, reminders, model switch, freeze.
//!
//! Every guard, mailbox, goal, hook and reminder transition is decided by a
//! `sanctuary_core` verdict; this module only translates wire state into the
//! core inputs and applies the verdict atomically through `SessionStore`.

use crate::{
    ControlClient, HostConfig, TransportError,
    ipc,
    pty::{NativeSession, PasteOutcome, StartSpec},
    runner::{RunnerClient, RunnerConfig, RunnerServer},
    seat_files::{quarantine_runtime, unquarantine_runtime},
    startup_attachments::{self, LogStamp},
    tmux::TmuxBackend,
    unstuck::{self, Engine},
    util::{self, coded, core_err},
};
use sanctuary_core::{
    self as core, ChildAuthority, DeliveryOutcome, DeliveryPolicy, Fence, GoalAction,
    GoalChainState, GoalState, InputState, InteractiveProbe, MailboxState, PromptEvidence,
    PtyAction, QuiescenceProbe, ReminderDecision, ReminderState, SessionGuardState,
    StarvationEpisode, StarvationStepAction, WakeDecision, WakeHookState,
};
use sanctuary_store::{SessionStore, StoreError, serialized_state_len};
use sanctuary_wire::{
    GO_ZERO_TIME, GoBytes, GoSlice, GoalControl, GoalSpec, GoalStatus, GoalStep, IngressEvent,
    IngressStatus, InteractiveQueueItem, MAX_FRAME_BYTES, MAX_RECORDS, ModelSwitchControl, Notice,
    PendingPtySubmit, PendingPtySubmitItem, PendingSubmitPhase, QueueStarvationFinding, Record, Reminder, Request,
    Response, RunnerRequest, RunnerResponse,
    Selection, StartupAttachments, State, UnstuckEvent, WaitDelivery, WakeEvent, WakeHook,
    WireAccessMode, WireFence, WireGoalState, WireGoalStepState, WireInputState,
    WireInteractiveBackend, WireInteractiveDelivery, WireMode, WireRecordState, digest_notice_mode,
    is_scalar, validate_notice, validate_selection,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

/// Bounded Tier-2 queue so `state.json` can never exceed its 64 KiB ceiling.
pub(crate) const MAX_PENDING_ITEMS: usize = 64;
pub(crate) const MAX_PENDING_BYTES: usize = 32 * 1024;
const MAX_ADMISSION_STATE_BYTES: usize = MAX_FRAME_BYTES - 4096;
const MAX_UNSTUCK_EVENTS: usize = 16;
const MAX_HOOKS: usize = 64;
const MAX_REMINDERS: usize = 64;
/// WakeHook transient retry backoff (`HS-RES-001`).
pub(crate) const HOOK_BACKOFF_MS: [u64; 5] = [250, 500, 1000, 2000, 4000];
const HOOK_TRANSIENT: [&str; 7] = [
    "host_unavailable",
    "stale_session",
    "host_request_unknown",
    "host_response_unknown",
    "epoch_mismatch",
    "ECONNREFUSED",
    "ENOENT",
];
/// Minimum spacing between automatic goal continuation nudges.
const NUDGE_MIN_INTERVAL: Duration = Duration::from_secs(30);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const OUTPUT_LOG_CAP: usize = 64 * 1024;
/// Maximum lifetime of child OSC 7501 `input_state` authority without a
/// refresh; after expiry, screen-scraping heuristics resume automatically so
/// a crashed child or untrusted terminal output cannot stall delivery forever.
const OSC_AUTHORITY_TTL: Duration = Duration::from_secs(300);
/// Minimum interval between child OSC 7501-triggered `intervention_needed`
/// WakeHooks (defeats A/B alternation floods).
const OSC_HOOK_MIN_INTERVAL: Duration = Duration::from_secs(5);
/// Token-bucket refill period for child OSC 7501 `input_state` commits
/// (allows bursts up to 4 immediate commits while capping rapid oscillation).
const OSC_COMMIT_REFILL_MS: u128 = 250;
const OSC_COMMIT_BURST: u8 = 4;
pub(crate) const DEFAULT_SUPERVISOR_EVENTS: [&str; 3] =
    ["intervention_needed", "goal_stalled", "goal_completed"];

/// Identity of the goal step a `CheckCmd` / advance was evaluated for. A
/// result is applied only while the active goal still has this id and index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GoalTag {
    pub id: String,
    pub index: i64,
}

impl GoalTag {
    fn of(goal: &GoalStatus) -> Self {
        Self {
            id: goal.spec.id.clone(),
            index: goal.current_index,
        }
    }

    fn matches(&self, goal: &GoalStatus) -> bool {
        goal.spec.id == self.id && goal.current_index == self.index
    }
}

/// Active interactive workload.
#[derive(Clone)]
pub(crate) enum Interactive {
    Native(Arc<NativeSession>),
    Tmux(TmuxBackend),
}

struct RunnerLink {
    client: RunnerClient,
    epoch: u64,
    offset: i64,
    partial: Vec<u8>,
    diagnostic_block: unstuck::ExampleBlock,
    truncated_line: bool,
}

/// Default shared monotonic burst-coalescing idle window across Tier-1 & Tier-2.
pub const DEFAULT_BURST_COALESCE_IDLE: Duration = Duration::from_millis(300);
/// Default maximum burst-coalescing cap from the first arrival in a burst.
pub const DEFAULT_BURST_COALESCE_MAX: Duration = Duration::from_millis(1_000);
/// Minimum spacing between disk refreshes of an already-persisted starvation finding
/// when `blocking_reason` has not changed.
const STARVATION_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimKind {
    Wait,
    Drain,
    Pty,
    Preempt,
}

#[derive(Clone, Debug)]
struct ActiveDeliveryClaim {
    token: u64,
    kind: ClaimKind,
    items: Vec<(String, u64)>,
    consumer_id: Option<String>,
    delivery_id: Option<String>,
    workload_epoch: u64,
    attach_input_seq: u64,
    program_status_seq: u64,
    revoked: bool,
}

/// The unique right to settle or release an active delivery claim.
pub(crate) struct DeliveryClaimToken(u64);

enum GoalAuthority {
    SelfToken,
    External,
}

struct LocalClaimGuard<'a> {
    host: &'a Host,
    token: Option<DeliveryClaimToken>,
}

impl<'a> LocalClaimGuard<'a> {
    fn new(host: &'a Host, token: DeliveryClaimToken) -> Self {
        Self {
            host,
            token: Some(token),
        }
    }

    fn disarm(&mut self) {
        self.token = None;
    }
}

impl Drop for LocalClaimGuard<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.host.release_claim(token);
        }
    }
}

#[derive(Clone, Debug)]
struct PromptObservation {
    ready: bool,
    reason: String,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub state: State,
    poisoned: bool,
    safety_poisoned: bool,
    safety_seen_busy_since_quarantine: bool,
    quarantine_pending: bool,
    unquarantine_pending: bool,
    waiters: HashMap<u64, Arc<Notify>>,
    wait_next: u64,
    active_claim: Option<ActiveDeliveryClaim>,
    claim_token_next: u64,
    wait_seq: u64,
    item_revs: HashMap<String, u64>,
    item_rev_next: u64,
    /// Monotonic age anchor `(anchored_at, prior_elapsed_ms)` per pending item id,
    /// preserved across reminder replacements and restored across host restarts.
    first_pending_origin: HashMap<String, (Instant, u64)>,
    burst_first_at: Option<Instant>,
    burst_last_at: Option<Instant>,
    /// Items whose PTY paste reached the terminal without confirmed Enter
    /// (suppresses Tier-2 re-paste while still allowing Tier-1 out-of-band `wait`).
    uncertain_items: HashSet<String>,
    /// Items whose Enter submission itself failed/timed out ambiguously
    /// (suppresses BOTH Tier-1 and Tier-2 blind replay).
    submit_uncertain_items: HashSet<String>,
    interactive: Option<Interactive>,
    last_prompt: Option<PromptObservation>,
    last_delivery_error: Option<String>,
    last_starvation_persist: Option<Instant>,
    starvation_escalation_inflight: Option<String>,
    starvation_sat_nonce: u64,
    hooks_inflight: HashSet<String>,
    /// Monotonic per-id hook generation, bumped by every external
    /// `hook.add` / removed by `hook.remove` / `hook.clear`. An in-flight
    /// delivery settles only the generation it was fired for, so a hook
    /// replaced under the same `id` is never mutated or removed by the old
    /// hook's delivery. Hooks loaded from disk are generation 0.
    hook_gen: HashMap<String, u64>,
    hook_gen_next: u64,
    reminders_inflight: HashSet<String>,
    background: i64,
    last_descendant_poll: Option<Instant>,
    last_descendant_pid: i64,
    idle_since: Option<Instant>,
    last_nudge: Option<Instant>,
    runner_writes: i64,
    check_running: bool,
    check_result: Option<(GoalTag, bool, String)>,
    pub attach_active: bool,
    program_status: Option<sanctuary_wire::ProgramStatus>,
    program_status_from_child: bool,
    program_status_at: Option<Instant>,
    program_status_seq: u64,
    osc_input_dirty: Option<InputState>,
    osc_commit_tokens: u8,
    osc_commit_refill: Option<Instant>,
    osc_blocked_episode: u64,
    osc_last_hook_at: Option<Instant>,
    /// `HS-WAKE-009` quiescence baseline: the previous supervision capture
    /// with the PTY output sequence and observation counters sampled before
    /// it. Cleared on attach input, on an interactive workload switch, while
    /// the child reports authoritative `working` and whenever a counter
    /// moved during a capture.
    last_unstuck: Option<UnstuckBaseline>,
    /// Bumped on every interactive workload start, stop and switch.
    workload_epoch: u64,
    /// Bumped on every attached-user input frame.
    attach_input_seq: u64,
    /// Monotonic timestamp of the most recent attached client->PTY input write.
    /// Used in `auto` mode to defer Tier-2 `flush_interactive()` while an
    /// attached human is actively typing (`DIR-078` P0 addendum).
    last_attach_input_at: Option<Instant>,
    /// Observation each queued `unstuck:*` interactive item was derived
    /// from, by item id (memory only: after a restart such an item has no
    /// binding and is discarded instead of pasted).
    unstuck_bindings: HashMap<String, UnstuckBinding>,
    output_log: Vec<u8>,
    output_base: i64,
    ingress_status: Vec<IngressStatus>,
    ingress_seen_order: VecDeque<String>,
    ingress_seen_digests: HashMap<String, String>,
}

/// `HS-WAKE-009` observation counters. An unstuck observation (a capture,
/// its stability baseline and any keystroke or paste derived from it) is
/// valid only while none of them moved since they were sampled before that
/// capture: a workload start/stop/switch, attached-user input or a newer
/// child OSC 7501 report invalidates it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UnstuckCounters {
    workload_epoch: u64,
    attach_input_seq: u64,
    program_status_seq: u64,
}

/// Previous supervision capture (`HS-WAKE-009` quiescence baseline).
/// `output_seq` is `None` for tmux, which falls back to screen equality;
/// `since` is when this exact observation was first captured.
struct UnstuckBaseline {
    screen: String,
    output_seq: Option<u64>,
    pane_id: Option<String>,
    counters: UnstuckCounters,
    since: Instant,
}

/// `HS-WAKE-009`: minimum time a capture must stay identical, with no PTY
/// output and no counter move, before it counts as quiescent. Comparing two
/// consecutive ticks alone is not enough: with a tick shorter than a child's
/// redraw period, two ticks can fall between identical redraws.
const UNSTUCK_QUIET_MIN: Duration = Duration::from_millis(750);

/// Maximum size of `sessions/<seat>/host.log` before trimming to its latest half.
const MAX_HOST_LOG_BYTES: u64 = 1024 * 1024;

pub(crate) fn append_bounded_log(
    path: &std::path::Path,
    line: &str,
    max_bytes: u64,
) -> std::io::Result<()> {
    use std::{
        fs::OpenOptions,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let clean: String = line
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect();
    let entry = format!("{} {}\n", util::now_rfc3339(), clean.trim());
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(entry.as_bytes())?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    drop(file);
    if max_bytes > 0
        && len > max_bytes
        && let Ok(bytes) = std::fs::read(path)
    {
        let keep = usize::try_from(max_bytes / 2).unwrap_or(512 * 1024);
        let mut start = bytes.len().saturating_sub(keep);
        if start > 0
            && let Some(nl) = bytes[start..].iter().position(|&b| b == b'\n')
        {
            start = (start + nl + 1).min(bytes.len());
        }
        if let Some(dir) = path.parent()
            && let Ok(mut tmp) = tempfile::Builder::new().prefix(".host-log-").tempfile_in(dir)
        {
            let _ = tmp
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600));
            if tmp.write_all(&bytes[start..]).is_ok() {
                let _ = tmp.persist(path);
            }
        }
    }
    Ok(())
}

/// Minimum quiet window after the last attached client->PTY input write
/// before Tier-2 `flush_interactive()` (or PTY keystroke injection) may write
/// to the PTY in `auto` mode (`DIR-078` P0 wait-only addendum).
pub const DEFAULT_ATTACH_INPUT_COOLDOWN: Duration = Duration::from_secs(15);

pub(crate) fn attach_input_cooling_down(
    last_attach_input_at: Option<Instant>,
    cooldown: Duration,
    now: Instant,
) -> bool {
    if cooldown.is_zero() {
        return false;
    }
    last_attach_input_at.is_some_and(|at| now.saturating_duration_since(at) < cooldown)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Canonical host-bound stream identity derived strictly from the host-approved
/// `ResolvedIngressEntry` (`slot`, `provider`).
pub(crate) fn ingress_stream_id(slot: &str, provider: &str) -> String {
    format!("ingress:{}:{}", slot.trim(), provider.trim())
}

/// Per-stream idempotency key separating `(slot, provider, event.id)` across
/// independent ingress streams.
pub(crate) fn ingress_seen_key(slot: &str, provider: &str, event_id: &str) -> String {
    format!("{}\0{}\0{event_id}", slot.trim(), provider.trim())
}

/// Derives a valid `is_scalar` `Notice.id` scoped strictly to
/// `(slot, provider, event_id)` so independent streams emitting the same
/// `event.id` never collide in `records` or `pending_interactive`.
pub(crate) fn ingress_notice_id(slot: &str, provider: &str, event_id: &str) -> String {
    let stream_id = ingress_stream_id(slot, provider);
    let direct = format!("{stream_id}/{event_id}");
    if is_scalar(&direct) {
        direct
    } else {
        let mut hasher = Sha256::new();
        hasher.update(slot.trim().as_bytes());
        hasher.update([0u8]);
        hasher.update(provider.trim().as_bytes());
        hasher.update([0u8]);
        hasher.update(event_id.as_bytes());
        let digest = hex::encode(&hasher.finalize()[..16]);
        let prefixed = format!("{stream_id}/h-{digest}");
        if is_scalar(&prefixed) {
            prefixed
        } else {
            format!("ing-{digest}")
        }
    }
}

/// Builds an authoritative host-stamped `reference` namespaced under
/// `ingress:<slot>:<provider>`, bounded to `MAX_INGRESS_REFERENCE_BYTES` (128 B).
/// Only strips a redundant leading `ingress:<slot>:<provider>` or
/// `<slot>:<provider>` prefix when it matches the host's own `(slot, provider)`.
pub(crate) fn ingress_reference(slot: &str, provider: &str, child_reference: &str) -> String {
    let stream_id = ingress_stream_id(slot, provider);
    let max_len = sanctuary_wire::MAX_INGRESS_REFERENCE_BYTES;
    let raw = child_reference.trim();
    if raw.is_empty() {
        return truncate_utf8_bytes(&stream_id, max_len).to_owned();
    }
    let short_prefix = format!("{}:{}", slot.trim(), provider.trim());
    fn strip_matching<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
        let rest = text.strip_prefix(prefix)?;
        if rest.is_empty() {
            Some("")
        } else {
            rest.strip_prefix('/').or_else(|| rest.strip_prefix(':'))
        }
    }
    let subref = strip_matching(raw, &stream_id)
        .or_else(|| strip_matching(raw, &short_prefix))
        .unwrap_or(raw)
        .trim_start_matches('/');
    if subref.is_empty() || stream_id.len() + 1 >= max_len {
        return truncate_utf8_bytes(&stream_id, max_len).to_owned();
    }
    let budget = max_len - stream_id.len() - 1;
    let clipped = truncate_utf8_bytes(subref, budget);
    if clipped.is_empty() {
        stream_id
    } else {
        format!("{stream_id}/{clipped}")
    }
}

/// Decouples descendant process-table scans in `supervise_tick` from the 50ms
/// loop so native kernel queries run at most once per second while active and
/// once every two seconds while idle (`DIR-074`).
const DESCENDANT_POLL_ACTIVE: Duration = Duration::from_millis(1000);
const DESCENDANT_POLL_IDLE: Duration = Duration::from_millis(2000);

pub(crate) fn should_poll_descendants(
    last_poll: Option<Instant>,
    last_pid: i64,
    runner_pid: i64,
    active: bool,
    now: Instant,
) -> bool {
    if runner_pid <= 1 {
        return false;
    }
    let Some(prev) = last_poll else {
        return true;
    };
    if last_pid != runner_pid {
        return true;
    }
    let interval = if active {
        DESCENDANT_POLL_ACTIVE
    } else {
        DESCENDANT_POLL_IDLE
    };
    now.saturating_duration_since(prev) >= interval
}

/// Observation a queued `unstuck:*` interactive item was derived from.
#[derive(Clone)]
struct UnstuckBinding {
    rule_id: String,
    workload_epoch: u64,
    attach_input_seq: u64,
}

/// Queue source prefix of unstuck-originated interactive items.
const UNSTUCK_SOURCE_PREFIX: &str = "unstuck:";

impl Inner {
    fn unstuck_counters(&self) -> UnstuckCounters {
        UnstuckCounters {
            workload_epoch: self.workload_epoch,
            attach_input_seq: self.attach_input_seq,
            program_status_seq: self.program_status_seq,
        }
    }

    /// `HS-WAKE-009` guard checked under the host lock right before an
    /// unstuck attempt is charged and again right before any keystroke or
    /// queued paste is dispatched: not security-stopped, not frozen, no stop
    /// requested, fence `Open`, and no observation counter moved since
    /// `counters` were sampled.
    fn unstuck_admitted(&self, counters: UnstuckCounters) -> bool {
        !self.poisoned
            && Host::wait_delivery_admitted(&self.state)
            && self.unstuck_counters() == counters
    }

    fn unstuck_injection_admitted(&self, counters: UnstuckCounters) -> bool {
        !self.safety_poisoned && self.unstuck_admitted(counters)
    }

    /// Whether the queued `unstuck:*` item `id` is still bound to the
    /// current workload and attach-input sequence; returns its rule id.
    fn unstuck_binding_current(&self, id: &str) -> Option<&str> {
        self.unstuck_bindings
            .get(id)
            .filter(|b| !self.safety_poisoned && b.workload_epoch == self.workload_epoch && b.attach_input_seq == self.attach_input_seq)
            .map(|b| b.rule_id.as_str())
    }

    fn bump_native_input_epoch_locked(&self) {
        if let Some(Interactive::Native(session)) = self.interactive.as_ref() {
            session.bump_input_epoch();
        }
    }

    fn revoke_pty_claim(&mut self) {
        if let Some(claim) = self.active_claim.as_mut()
            && claim.kind == ClaimKind::Pty
        {
            claim.revoked = true;
            self.bump_native_input_epoch_locked();
        }
    }

    fn revoke_all_claims(&mut self) {
        if let Some(claim) = self.active_claim.as_mut()
            && matches!(claim.kind, ClaimKind::Pty | ClaimKind::Preempt)
        {
            claim.revoked = true;
            self.bump_native_input_epoch_locked();
        }
    }

    fn next_item_rev(&mut self) -> Result<u64, TransportError> {
        let next = self
            .item_rev_next
            .checked_add(1)
            .ok_or_else(|| coded("sequence_exhausted"))?;
        self.item_rev_next = next;
        Ok(next)
    }

    fn checked_next_item_rev(state_seq: u64, inner_next: u64) -> Result<u64, TransportError> {
        state_seq
            .max(inner_next)
            .checked_add(1)
            .ok_or_else(|| coded("sequence_exhausted"))
    }

    fn next_claim_token(&mut self) -> Option<DeliveryClaimToken> {
        self.claim_token_next = self.claim_token_next.checked_add(1)?;
        Some(DeliveryClaimToken(self.claim_token_next))
    }

    /// Seeds monotonic age tracking and restart-stable item revisions for
    /// persisted pending items loaded across a host restart. Legacy starvation
    /// findings without an identifiable `oldest_item_id` never transfer their
    /// age floor onto unrelated surviving items (recovering instead from each
    /// item's own timestamp).
    ///
    /// Legacy `rev == 0` items are matched against BOTH `pending_pty_submit`
    /// and `pending_pty_submits` BEFORE assigning nonzero revisions so submit
    /// protection is migrated atomically alongside the item revision and high-
    /// water mark (`HS-RSHELL-017`). Unprotected duplicate entries sharing a
    /// `coalesce_key` are collapsed into the newest revision with exact count
    /// and age-floor preservation.
    fn seed_pending_tracking(&mut self, now_mono: Instant, now_wall_ms: u64) -> Result<(), TransportError> {
        self.item_rev_next = self.item_rev_next.max(self.state.item_rev_seq);
        let max_persisted_token = self
            .state
            .pending_pty_submit
            .iter()
            .chain(self.state.pending_pty_submits.iter())
            .map(|p| p.token)
            .max()
            .unwrap_or(0);
        self.claim_token_next = self.claim_token_next.max(max_persisted_token);
        for sub in self
            .state
            .pending_pty_submit
            .iter()
            .chain(self.state.pending_pty_submits.iter())
        {
            for entry in &sub.items {
                self.item_rev_next = self.item_rev_next.max(entry.rev);
            }
        }
        for item in self.state.pending_interactive.iter() {
            self.item_rev_next = self.item_rev_next.max(item.rev);
        }
        self.state.item_rev_seq = self.state.item_rev_seq.max(self.item_rev_next);

        // Migrate any legacy `rev == 0` pending items BEFORE evaluating markers
        // so persisted submit markers never lose identity match across upgrade.
        // Reconcile ALL matching markers across both legacy `pending_pty_submit`
        // and `pending_pty_submits`: strongest protection (`Submit` > `Pasted`,
        // then highest rev) wins, all matching entries normalize atomically, and
        // contradictory marker revisions fail closed into `submit_uncertain_items`.
        let pending_len = self.state.pending_interactive.len();
        for idx in 0..pending_len {
            let live = self.state.pending_interactive[idx].clone();
            if live.rev > 0 {
                continue;
            }
            let mut nonzero_revs = std::collections::BTreeSet::new();
            let mut max_submit_rev: Option<u64> = None;
            let mut max_any_rev: Option<u64> = None;
            let mut has_submit = false;
            for sub in self
                .state
                .pending_pty_submit
                .iter()
                .chain(self.state.pending_pty_submits.iter())
            {
                let sub_uncertain = !sub.phase.is_pasted();
                for entry in &sub.items {
                    if pending_submit_item_matches(entry, &live) {
                        if sub_uncertain {
                            has_submit = true;
                        }
                        if entry.rev > 0 {
                            nonzero_revs.insert(entry.rev);
                            max_any_rev = Some(max_any_rev.map_or(entry.rev, |m| m.max(entry.rev)));
                            if sub_uncertain {
                                max_submit_rev =
                                    Some(max_submit_rev.map_or(entry.rev, |m| m.max(entry.rev)));
                            }
                        }
                    }
                }
            }
            let assigned = match max_submit_rev.or(max_any_rev) {
                Some(rev) => rev,
                None => self.next_item_rev()?,
            };
            self.item_rev_next = self.item_rev_next.max(assigned);
            self.state.item_rev_seq = self.state.item_rev_seq.max(assigned);
            let contradictory = nonzero_revs.len() > 1;
            let needs_submit = has_submit || contradictory;
            let mut extracted_submit: Option<PendingPtySubmit> = None;
            let mut migrate = |sub: &mut PendingPtySubmit| {
                let matches_any = sub
                    .items
                    .iter()
                    .any(|entry| pending_submit_item_matches(entry, &live));
                if !matches_any {
                    return;
                }
                if needs_submit && sub.phase.is_pasted() {
                    // Normalize protection PER ITEM: extract only `live` from a
                    // mixed `Pasted` marker so unrelated items (e.g. `B:r9`) keep
                    // their `Pasted` phase and remain eligible for Tier-1 recovery!
                    let mut kept = Vec::with_capacity(sub.items.len());
                    for mut entry in std::mem::take(&mut sub.items) {
                        if pending_submit_item_matches(&entry, &live) {
                            entry.rev = assigned;
                            if extracted_submit.is_none() {
                                extracted_submit = Some(PendingPtySubmit {
                                    token: sub.token,
                                    created_at: sub.created_at.clone(),
                                    phase: sanctuary_wire::PendingSubmitPhase::Submit,
                                    items: vec![entry],
                                });
                            }
                        } else {
                            kept.push(entry);
                        }
                    }
                    sub.items = kept;
                } else {
                    for entry in &mut sub.items {
                        if pending_submit_item_matches(entry, &live) {
                            entry.rev = assigned;
                        }
                    }
                }
            };
            if let Some(legacy) = self.state.pending_pty_submit.as_mut() {
                migrate(legacy);
            }
            if self
                .state
                .pending_pty_submit
                .as_ref()
                .is_some_and(|p| p.items.is_empty())
            {
                self.state.pending_pty_submit = None;
            }
            for sub in &mut self.state.pending_pty_submits {
                migrate(sub);
            }
            self.state.pending_pty_submits.retain(|p| !p.items.is_empty());
            if let Some(promoted) = extracted_submit {
                let already_covered = self
                    .state
                    .pending_pty_submit
                    .iter()
                    .chain(self.state.pending_pty_submits.iter())
                    .any(|sub| {
                        !sub.phase.is_pasted()
                            && sub.items.iter().any(|e| {
                                e.rev == assigned && pending_submit_item_matches(e, &live)
                            })
                    });
                if !already_covered {
                    self.state.pending_pty_submits.push(promoted);
                }
            }
            if contradictory {
                self.uncertain_items.insert(live.id.clone());
                self.submit_uncertain_items.insert(live.id.clone());
            }
            self.state.pending_interactive.make_mut()[idx].rev = assigned;
        }

        let floor = self
            .state
            .starvation
            .as_ref()
            .filter(|f| !f.oldest_item_id.is_empty() && f.oldest_age_ms > 0)
            .map(|f| (f.oldest_item_id.clone(), f.oldest_age_ms));
        let items: Vec<(String, u64, String, String)> = self
            .state
            .pending_interactive
            .iter()
            .map(|i| {
                (
                    i.id.clone(),
                    i.rev,
                    i.first_pending_at.clone(),
                    i.created_at.clone(),
                )
            })
            .collect();
        for (id, rev, first_at, created_at) in items {
            self.item_revs.insert(id.clone(), rev);
            let mut prior_ms = util::ms_from_rfc3339(&first_at)
                .or_else(|| util::ms_from_rfc3339(&created_at))
                .map_or(0, |ts| now_wall_ms.saturating_sub(ts));
            if let Some((ref target_id, floor_ms)) = floor
                && target_id == &id
            {
                prior_ms = prior_ms.max(floor_ms);
            }
            self.first_pending_origin.insert(id, (now_mono, prior_ms));
        }
        // Reconcile every persisted in-flight PTY submission across crash/restart:
        // match strictly on restart-stable identity (`id`, persisted `rev`,
        // `created_at`, `prompt_digest`) so earlier ambiguous items remain
        // protected while newly replaced items are never poisoned.
        let mut unresolved = Vec::new();
        if let Some(legacy) = self.state.pending_pty_submit.as_ref() {
            unresolved.push(legacy);
        }
        for sub in &self.state.pending_pty_submits {
            unresolved.push(sub);
        }
        for pending in unresolved {
            let pasted_only = pending.phase.is_pasted();
            for item in &pending.items {
                if self
                    .state
                    .pending_interactive
                    .iter()
                    .any(|live| pending_submit_item_matches(item, live))
                {
                    self.uncertain_items.insert(item.id.clone());
                    if !pasted_only {
                        self.submit_uncertain_items.insert(item.id.clone());
                    }
                }
            }
        }
        let mut merged = Vec::new();
        if reconcile_keyed_duplicates_in_state(
            &mut self.state,
            None,
            &self.uncertain_items,
            &self.submit_uncertain_items,
            &mut merged,
        ) {
            apply_reconciled_tracking(self, &merged, now_mono);
        }
        Ok(())
    }

    /// Returns `(item_id, age_ms)` of the oldest pending item across the entire
    /// interactive queue (independent of urgent reordering or reminder replacements).
    fn oldest_pending_with_id(&self, now: Instant) -> Option<(String, u64)> {
        if self.state.pending_interactive.is_empty() {
            return None;
        }
        let mut best: Option<(String, u64)> = None;
        for item in self.state.pending_interactive.iter() {
            let age = self
                .first_pending_origin
                .get(&item.id)
                .map_or(0, |(anchor, prior_ms)| {
                    let delta = u64::try_from(now.saturating_duration_since(*anchor).as_millis())
                        .unwrap_or(u64::MAX);
                    prior_ms.saturating_add(delta)
                });
            if best.as_ref().is_none_or(|(_, best_age)| age > *best_age) {
                best = Some((item.id.clone(), age));
            }
        }
        best
    }

    /// Age (ms) of the oldest pending item across the entire interactive queue.
    fn oldest_pending_age_ms(&self, now: Instant) -> Option<u64> {
        self.oldest_pending_with_id(now).map(|(_, age)| age)
    }

    fn prune_tracking(&mut self) {
        let live: HashSet<&str> = self
            .state
            .pending_interactive
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        self.item_revs.retain(|id, _| live.contains(id.as_str()));
        self.first_pending_origin
            .retain(|id, _| live.contains(id.as_str()));
        self.uncertain_items
            .retain(|id| live.contains(id.as_str()));
        self.submit_uncertain_items
            .retain(|id| live.contains(id.as_str()));
        self.unstuck_bindings
            .retain(|id, _| live.contains(id.as_str()));
        if self.state.pending_interactive.is_empty() {
            self.burst_first_at = None;
            self.burst_last_at = None;
        }
    }

    fn child_authority(&self, now: Instant) -> ChildAuthority {
        if self.osc_input_dirty == Some(InputState::Busy) {
            return ChildAuthority::InhibitsInput;
        }
        let fresh = self.program_status_from_child
            && self
                .program_status_at
                .is_some_and(|t| now.saturating_duration_since(t) < OSC_AUTHORITY_TTL);
        if !fresh {
            return ChildAuthority::AbsentOrExpired;
        }
        match self.program_status.as_ref().map(|p| p.state) {
            Some(
                sanctuary_wire::Osc7501State::Idle
                | sanctuary_wire::Osc7501State::Done
                | sanctuary_wire::Osc7501State::Error,
            ) => ChildAuthority::AllowsIdle,
            Some(sanctuary_wire::Osc7501State::Working | sanctuary_wire::Osc7501State::Blocked) => {
                ChildAuthority::InhibitsInput
            }
            _ => ChildAuthority::AbsentOrExpired,
        }
    }
}

#[derive(Default)]
struct StartupLog {
    stamp: Option<LogStamp>,
    pending_boot: Option<(Option<LogStamp>, StartupAttachments)>,
}

pub(crate) struct Host {
    pub cfg: HostConfig,
    /// Taken (and the host.lock released) by `close()`.
    store: Mutex<Option<SessionStore>>,
    inner: Mutex<Inner>,
    runner: tokio::sync::Mutex<Option<RunnerLink>>,
    runner_server: Mutex<Option<RunnerServer>>,
    runner_exited: Mutex<Option<watch::Receiver<bool>>>,
    interactive_gen_tx: watch::Sender<u64>,
    pub wake: Notify,
    shutdown_tx: watch::Sender<bool>,
    unstuck: Mutex<Engine>,
    input_guard: Mutex<unstuck::InputGuardEngine>,
    startup_log: Mutex<StartupLog>,
    host_log: Arc<Mutex<()>>,
    ingress_mgr: tokio::sync::Mutex<Option<crate::ingress::IngressManager>>,
    quarantine_io: tokio::sync::Mutex<()>,
    self_token: Option<Zeroizing<String>>,
    self_ref: std::sync::Weak<Host>,
    /// `ssh-ed25519 <b64>` of the persistent host key once the remote TLS
    /// listener is active; reported by `status` so clients can pin it.
    tls_host_public_key: std::sync::OnceLock<String>,
    /// Monotonic suffix counter for host-generated keyed notice IDs.
    keyed_id_seq: std::sync::atomic::AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Wire <-> core projections
// ---------------------------------------------------------------------------

pub(crate) fn guard_of(s: &State) -> SessionGuardState {
    let fence: Fence = s.fence.unwrap_or(WireFence::Unknown).into();
    SessionGuardState {
        fence,
        pre_freeze_fence: s.pre_freeze_fence.map_or(fence, Into::into),
        input_state: s.input_state.unwrap_or(WireInputState::Unknown).into(),
        access_mode: s.access_mode.unwrap_or(WireAccessMode::Local).into(),
        frozen: s.frozen,
        stop_requested: s.stop_requested,
        security_stopped: s.security_stopped,
    }
}

/// `--resume-stopped`: clears an ordinary persisted `stop` latch so a
/// restarted seat accepts and delivers notices again. Goals, reminders,
/// WakeHooks, records and the sequence are untouched; the caller still
/// advances the epoch. A security stop (either field), an unknown fence or an
/// unknown pre-freeze fence is never overridden; a frozen seat stays frozen
/// and only its saved fence is reopened. Only fixture adapters reach this
/// (`Host::new` refuses others), so the synthetic input state is reset to
/// `idle`. Returns whether the latch was cleared.
pub(crate) fn resume_stopped_state(s: &mut State) -> bool {
    let fence = s.fence.unwrap_or(WireFence::Unknown);
    if !s.stop_requested
        || s.security_stopped
        || s.input_state == Some(WireInputState::SecurityStop)
        || fence == WireFence::Unknown
        || (s.frozen && s.pre_freeze_fence.unwrap_or(fence) == WireFence::Unknown)
    {
        return false;
    }
    s.stop_requested = false;
    if s.frozen {
        s.pre_freeze_fence = Some(WireFence::Open);
    } else {
        s.fence = Some(WireFence::Open);
    }
    s.input_state = Some(WireInputState::Idle);
    true
}

pub(crate) fn apply_guard(s: &mut State, g: SessionGuardState) {
    s.fence = Some(g.fence.into());
    s.pre_freeze_fence = g.frozen.then(|| g.pre_freeze_fence.into());
    s.input_state = Some(g.input_state.into());
    s.access_mode = Some(g.access_mode.into());
    s.frozen = g.frozen;
    s.stop_requested = g.stop_requested;
    s.security_stopped = g.security_stopped;
}

/// Production reconciliation mutation shared by `poll_runner_output` and
/// regression tests: promotes matched `Unknown` records to `Applied` via
/// total-applied `core::mark_applied`, and reopens the fence when zero unknown
/// records remain and the runner is healthy.
pub(crate) fn apply_reconciled_records(
    s: &mut State,
    matched_ids: &HashSet<String>,
    runner_healthy: bool,
) -> Result<bool, TransportError> {
    if s.frozen
        || s.stop_requested
        || s.security_stopped
        || s.fence != Some(WireFence::Unknown)
    {
        return Ok(false);
    }
    let indices: Vec<usize> = s
        .records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.state == WireRecordState::Unknown && matched_ids.contains(&r.notice.id))
        .map(|(i, _)| i)
        .collect();
    if indices.is_empty() {
        return Ok(false);
    }
    for idx in indices {
        let next = core::mark_applied(mailbox_applied_total_of(s)).map_err(core_err)?;
        s.records.make_mut()[idx].state = WireRecordState::Applied;
        s.sequence = next.sequence;
        let total_applied = u32::try_from(
            s.records
                .iter()
                .filter(|r| r.state == WireRecordState::Applied)
                .count(),
        )
        .unwrap_or(u32::MAX);
        if total_applied != next.applied_count {
            return Err(coded("state_corrupt"));
        }
    }
    let remaining = unknown_in_flight(s);
    if remaining == 0 && runner_healthy {
        let g = core::reconcile_fence(guard_of(s), true, 0).map_err(core_err)?;
        apply_guard(s, g);
        Ok(g.fence == Fence::Open)
    } else {
        Ok(false)
    }
}

/// The compactable prefix is what the core may evict: only *leading* applied
/// records that are not pinned by `protocol.pending` are ever dropped, so
/// compaction/eviction projects `applied_count` to that contiguous prefix.
pub(crate) fn mailbox_of(s: &State) -> MailboxState {
    let leading = s
        .records
        .iter()
        .take_while(|r| {
            r.state == WireRecordState::Applied
                && !s.protocol.as_ref().is_some_and(|p| {
                    p.pending
                        .iter()
                        .any(|action| !action.input_id.is_empty() && action.input_id == r.notice.id)
                })
        })
        .count();
    MailboxState {
        sequence: s.sequence,
        record_count: u32::try_from(s.records.len()).unwrap_or(u32::MAX),
        applied_count: u32::try_from(leading).unwrap_or(u32::MAX),
        max_records: u32::try_from(MAX_RECORDS).unwrap_or(32),
        notification_active: s.notification.is_some(),
    }
}

/// Total applied-record projection for `core::mark_applied`, which commutes
/// faithfully with out-of-order record reconciliation (e.g. `[Unknown, Applied]`
/// -> `[Applied, Applied]` increments total applied count by exactly `1`).
pub(crate) fn mailbox_applied_total_of(s: &State) -> MailboxState {
    let applied = s
        .records
        .iter()
        .filter(|r| r.state == WireRecordState::Applied)
        .count();
    MailboxState {
        sequence: s.sequence,
        record_count: u32::try_from(s.records.len()).unwrap_or(u32::MAX),
        applied_count: u32::try_from(applied).unwrap_or(u32::MAX),
        max_records: u32::try_from(MAX_RECORDS).unwrap_or(32),
        notification_active: s.notification.is_some(),
    }
}

fn compact_applied_to_fit(state: &mut State) -> bool {
    if fits_admission_budget(state) {
        return true;
    }
    let mailbox = mailbox_of(state);
    if mailbox.notification_active || mailbox.applied_count == 0 {
        return false;
    }
    let mut candidate = state.clone();
    let mut fits_after_drop = |drop: u32| {
        candidate.records = state.records[drop as usize..].to_vec().into();
        fits_admission_budget(&candidate)
    };
    let mut high = mailbox.applied_count;
    let mut low = 1;
    while low < high {
        let mid = low + (high - low) / 2;
        if fits_after_drop(mid) {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    if core::compact_applied_batch(mailbox, low).is_err() {
        return false;
    }
    state.records.make_mut().drain(..low as usize);
    fits_admission_budget(state)
}

fn fits_admission_budget(state: &State) -> bool {
    serialized_state_len(state).is_some_and(|n| n <= MAX_ADMISSION_STATE_BYTES)
}

fn item_content_digest(item: &InteractiveQueueItem) -> String {
    let mut hasher = Sha256::new();
    hasher.update(item.source.as_bytes());
    hasher.update(b"\0");
    hasher.update(item.prompt.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn pending_submit_item_matches(sub: &PendingPtySubmitItem, live: &InteractiveQueueItem) -> bool {
    if sub.id != live.id {
        return false;
    }
    if sub.rev > 0 && live.rev > 0 && sub.rev != live.rev {
        return false;
    }
    if !sub.prompt_digest.is_empty() && sub.prompt_digest != item_content_digest(live) {
        return false;
    }
    if !sub.created_at.is_empty() && sub.created_at != live.created_at {
        return false;
    }
    true
}

fn pending_submit_matches_claimed(
    sub: &PendingPtySubmit,
    token: u64,
    claimed_revs: &[(String, u64)],
) -> bool {
    sub.token == token
        && sub.items.len() == claimed_revs.len()
        && sub
            .items
            .iter()
            .zip(claimed_revs.iter())
            .all(|(item, (id, rev))| item.id == *id && item.rev == *rev)
}

fn retain_without_claimed_submit(s: &mut State, token: u64, claimed_revs: &[(String, u64)]) {
    s.pending_pty_submits
        .retain(|p| !pending_submit_matches_claimed(p, token, claimed_revs));
    if s.pending_pty_submit
        .as_ref()
        .is_some_and(|p| pending_submit_matches_claimed(p, token, claimed_revs))
    {
        s.pending_pty_submit = None;
    }
}

/// Returns `true` iff `item` is currently protected against keyed coalescing
/// replacement (covered by an active delivery claim of any `ClaimKind`, legacy
/// or current `PendingPtySubmit`, or in-memory uncertain/submit-uncertain set).
fn is_interactive_item_protected(
    s: &State,
    item: &InteractiveQueueItem,
    active_claim: Option<&ActiveDeliveryClaim>,
    uncertain: &HashSet<String>,
    submit_uncertain: &HashSet<String>,
) -> bool {
    if uncertain.contains(&item.id) || submit_uncertain.contains(&item.id) {
        return true;
    }
    if let Some(claim) = active_claim
        && claim
            .items
            .iter()
            .any(|(id, rev)| id == &item.id && (*rev == 0 || *rev == item.rev))
    {
        return true;
    }
    s.pending_pty_submit
        .iter()
        .chain(s.pending_pty_submits.iter())
        .flat_map(|sub| sub.items.iter())
        .any(|entry| pending_submit_item_matches(entry, item))
}

struct MergedKeyRecord {
    winner_id: String,
    winner_rev: u64,
    merged_ids: Vec<String>,
}

/// Atomically reconciles any unprotected duplicate entries sharing a non-empty
/// `coalesce_key` in `s.pending_interactive` (e.g. after claim release or
/// startup restore). Keeps the newest revision's payload, OR-merges
/// `urgent`/`interrupt`, persists `sum(counts) + (m - 1)` and increments
/// `s.coalesced_total` by `m - 1`, preserves earliest `first_pending_at`, and
/// transfers `s.starvation.oldest_item_id` atomically (`HS-RSHELL-017`).
fn reconcile_keyed_duplicates_in_state(
    s: &mut State,
    active_claim: Option<&ActiveDeliveryClaim>,
    uncertain: &HashSet<String>,
    submit_uncertain: &HashSet<String>,
    out_merged: &mut Vec<MergedKeyRecord>,
) -> bool {
    let mut unprotected_by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, item) in s.pending_interactive.iter().enumerate() {
        if item.coalesce_key.is_empty() {
            continue;
        }
        if !is_interactive_item_protected(s, item, active_claim, uncertain, submit_uncertain) {
            unprotected_by_key
                .entry(item.coalesce_key.clone())
                .or_default()
                .push(idx);
        }
    }
    let dup_keys: Vec<String> = unprotected_by_key
        .iter()
        .filter(|(_, idxs)| idxs.len() >= 2)
        .map(|(k, _)| k.clone())
        .collect();
    if dup_keys.is_empty() {
        return false;
    }
    let dup_set: HashSet<&str> = dup_keys.iter().map(String::as_str).collect();
    let old = std::mem::take(s.pending_interactive.make_mut());
    let mut grouped: HashMap<String, Vec<(usize, InteractiveQueueItem)>> = HashMap::new();
    let mut kept: Vec<(usize, InteractiveQueueItem)> = Vec::with_capacity(old.len());
    for (idx, item) in old.into_iter().enumerate() {
        if !item.coalesce_key.is_empty()
            && dup_set.contains(item.coalesce_key.as_str())
            && !is_interactive_item_protected(s, &item, active_claim, uncertain, submit_uncertain)
        {
            grouped
                .entry(item.coalesce_key.clone())
                .or_default()
                .push((idx, item));
        } else {
            kept.push((idx, item));
        }
    }
    let mut winners: Vec<(usize, InteractiveQueueItem)> = Vec::new();
    for (_key, entries) in grouped {
        let m = entries.len();
        if m < 2 {
            winners.extend(entries);
            continue;
        }
        let earliest_pos = entries.iter().map(|(pos, _)| *pos).min().unwrap_or(0);
        let winner_idx = entries
            .iter()
            .enumerate()
            .max_by_key(|(ord, (_, e))| (e.rev, *ord))
            .map(|(ord, _)| ord)
            .unwrap_or(0);
        let mut urgent = false;
        let mut interrupt = false;
        let mut sum_counts: u64 = 0;
        let mut earliest_first_at: Option<(u64, String)> = None;
        let mut merged_ids = Vec::with_capacity(m);
        for (_, e) in &entries {
            urgent |= e.urgent;
            interrupt |= e.interrupt;
            sum_counts = sum_counts.saturating_add(e.coalesced_count);
            merged_ids.push(e.id.clone());
            let ts_str = if !e.first_pending_at.is_empty() {
                &e.first_pending_at
            } else {
                &e.created_at
            };
            if let Some(ms) = util::ms_from_rfc3339(ts_str) {
                if earliest_first_at.as_ref().is_none_or(|(best, _)| ms < *best) {
                    earliest_first_at = Some((ms, ts_str.to_owned()));
                }
            } else if earliest_first_at.is_none() && !ts_str.is_empty() {
                earliest_first_at = Some((u64::MAX, ts_str.to_owned()));
            }
        }
        let mut winner = entries[winner_idx].1.clone();
        let added = u64::try_from(m - 1).unwrap_or(u64::MAX);
        winner.urgent = urgent || interrupt;
        winner.interrupt = interrupt;
        winner.coalesced_count = sum_counts.saturating_add(added);
        if let Some((_, ts)) = earliest_first_at {
            winner.first_pending_at = ts;
        }
        s.coalesced_total = s.coalesced_total.saturating_add(added);
        if let Some(finding) = s.starvation.as_mut()
            && merged_ids.iter().any(|id| id == &finding.oldest_item_id)
        {
            finding.oldest_item_id = winner.id.clone();
        }
        out_merged.push(MergedKeyRecord {
            winner_id: winner.id.clone(),
            winner_rev: winner.rev,
            merged_ids,
        });
        winners.push((earliest_pos, winner));
    }
    let mut normal: Vec<(usize, InteractiveQueueItem)> = Vec::new();
    let mut urgent_list: Vec<(usize, InteractiveQueueItem)> = Vec::new();
    for entry in kept.into_iter().chain(winners) {
        if entry.1.urgent {
            urgent_list.push(entry);
        } else {
            normal.push(entry);
        }
    }
    urgent_list.sort_by_key(|(pos, _)| *pos);
    normal.sort_by_key(|(pos, _)| *pos);
    let q = s.pending_interactive.make_mut();
    for (_, item) in urgent_list.into_iter().chain(normal) {
        q.push(item);
    }
    true
}

/// Picks the strictly older `(anchor, prior_ms)` origin using full `Duration`
/// precision without re-anchoring or truncating sub-millisecond elapsed time.
fn oldest_origin(a: (Instant, u64), b: (Instant, u64), now_mono: Instant) -> (Instant, u64) {
    let total = |(anchor, prior_ms): (Instant, u64)| {
        Duration::from_millis(prior_ms).saturating_add(now_mono.saturating_duration_since(anchor))
    };
    if total(a) >= total(b) { a } else { b }
}

fn apply_reconciled_tracking(inner: &mut Inner, merged: &[MergedKeyRecord], now_mono: Instant) {
    for rec in merged {
        let mut best_origin: Option<(Instant, u64)> = None;
        for id in &rec.merged_ids {
            if let Some(origin) = inner.first_pending_origin.remove(id) {
                best_origin = Some(match best_origin {
                    Some(prev) => oldest_origin(prev, origin, now_mono),
                    None => origin,
                });
            }
            if id != &rec.winner_id {
                inner.item_revs.remove(id);
            }
        }
        inner.item_revs.insert(rec.winner_id.clone(), rec.winner_rev);
        inner.first_pending_origin.insert(
            rec.winner_id.clone(),
            best_origin.unwrap_or((now_mono, 0)),
        );
    }
    inner.prune_tracking();
}

fn prune_stale_pending_submits(s: &mut State) {
    let markers = std::mem::take(&mut s.pending_pty_submits);
    for marker in markers.into_iter().chain(s.pending_pty_submit.take()) {
        if let Some(previous) = s.pending_pty_submits.iter_mut()
            .find(|p| p.token == marker.token && p.items == marker.items)
        {
            // An Enter may have been sent. Never downgrade this to paste-only.
            if marker.phase.is_submit_uncertain() && previous.phase.is_pasted() {
                previous.phase = marker.phase;
            }
        } else {
            s.pending_pty_submits.push(marker);
        }
    }
    let live = s.pending_interactive.as_slice();
    s.pending_pty_submits.retain(|sub| {
        sub.items
            .iter()
            .any(|item| live.iter().any(|q| pending_submit_item_matches(item, q)))
    });
}

fn starvation_key_discriminator(key: &str, episode_id: u64) -> &str {
    if episode_id != u64::MAX {
        return "";
    }
    key.rsplit(":ep")
        .next()
        .and_then(|s| s.split_once('-'))
        .map_or(key, |(_, disc)| disc)
}

fn starvation_notice_id(execution: &str, episode_id: u64, discriminator: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(execution.as_bytes());
    hasher.update(b"\0");
    hasher.update(episode_id.to_le_bytes());
    if !discriminator.is_empty() {
        hasher.update(b"\0");
        hasher.update(discriminator.as_bytes());
    }
    let digest = hasher.finalize();
    if discriminator.is_empty() {
        format!("qstarv-{}-ep{episode_id}", hex::encode(&digest[..8]))
    } else {
        format!("qstarv-{}-sat", hex::encode(&digest[..12]))
    }
}

enum HookAttemptError {
    Cancelled,
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitKind {
    Mandatory,
    Admission,
    Startup,
}

fn unknown_in_flight(s: &State) -> u32 {
    u32::try_from(
        s.records
            .iter()
            .filter(|r| r.state == WireRecordState::Unknown)
            .count(),
    )
    .unwrap_or(u32::MAX)
}

fn features(s: &State) -> sanctuary_wire::Features {
    s.features.clone().unwrap_or_default()
}

pub(crate) fn event_mask(events: &[String]) -> Result<u32, TransportError> {
    let mut mask = 0;
    for event in events {
        let parsed = WakeEvent::parse(event).ok_or_else(|| coded("invalid_wake_hook"))?;
        mask |= parsed.core_mask();
    }
    Ok(mask)
}

fn hook_state(h: &WakeHook) -> WakeHookState {
    WakeHookState {
        event_mask: event_mask(&h.events).unwrap_or(0),
        once: h.once,
        fired_count: util::clamp_u32(h.fired_count),
        last_trigger_key: (!h.last_trigger_key.is_empty())
            .then(|| util::trigger_fingerprint(&h.last_trigger_key)),
    }
}

fn event_bit(name: &str) -> u32 {
    WakeEvent::parse(name).map_or(0, WakeEvent::core_mask)
}

fn reminder_state(r: &Reminder) -> ReminderState {
    ReminderState {
        enabled: r.enabled,
        once: r.once,
        every_secs: u64::try_from(r.every_seconds).unwrap_or(0),
        after_secs: u64::try_from(r.after_seconds).unwrap_or(0),
        trigger_event_bit: if r.trigger_event.is_empty() {
            0
        } else {
            event_bit(&r.trigger_event)
        },
        next_fire_ms: util::ms_from_rfc3339(&r.next_fire_at).unwrap_or(0),
        fired_count: util::clamp_u32(r.fired_count),
    }
}

fn goal_chain(g: &GoalStatus) -> GoalChainState {
    GoalChainState {
        state: g.state.into(),
        current_index: util::clamp_u32(g.current_index),
        step_count: u32::try_from(g.steps.len()).unwrap_or(u32::MAX),
        nudges_sent: util::clamp_u32(g.nudges_sent),
        max_nudges: util::clamp_u32(g.spec.max_nudges),
        grace_ms: u64::try_from(g.spec.grace_ms).unwrap_or(0),
    }
}

fn effective_reference(n: &Notice) -> &str {
    if n.reference.is_empty() {
        &n.prompt
    } else {
        &n.reference
    }
}

fn flatten(prompt: &str) -> String {
    prompt.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Pre-encoded Tier-1 `wait`/`drain` offer whose NDJSON wire frame is already
/// verified `<= MAX_FRAME_BYTES`, bound to its unified claim owner `token`.
pub(crate) struct WaitOffer {
    pub token: DeliveryClaimToken,
    pub delivery: WaitDelivery,
    pub frame: Vec<u8>,
}

/// Outcome of a Tier-1 `wait` claim attempt respecting the shared monotonic
/// burst-coalescing window and opt-in `ExclusiveConsumer` ownership.
pub(crate) enum WaitClaim {
    Offer(WaitOffer),
    CoalescingUntil(Instant),
    Exhausted,
    Refused(&'static str),
    None,
}

/// Caller identity for exclusive `exec-loop` consumer operations (`HS-RSHELL-018`).
#[derive(Clone, Debug)]
pub(crate) struct ConsumerAuth {
    pub consumer_id: String,
    pub peer_pid: i64,
    pub expected_session_id: String,
}

/// Compact `State` envelope for pre-ACK Tier-1 `wait` offers.
///
/// The post-ACK `"acked"` response carries the full authoritative
/// `host.snapshot()`; omitting heavy slices (`pending_interactive`, `records`,
/// `program_status`, hooks, reminders, goal) on the pre-ACK offer avoids
/// triplicating `pending_interactive` on the wire.
pub(crate) fn compact_wait_offer_state(s: &State, waiters: usize, background: i64) -> State {
    State {
        version: s.version,
        notice_mode: s.notice_mode.clone(),
        execution: s.execution.clone(),
        runner_instance: s.runner_instance.clone(),
        adapter: s.adapter.clone(),
        selection: s.selection.clone(),
        epoch: s.epoch,
        sequence: s.sequence,
        fence: s.fence,
        stop_requested: s.stop_requested,
        input_state: s.input_state,
        security_stopped: s.security_stopped,
        mode: s.mode,
        access_mode: s.access_mode,
        interactive_backend: s.interactive_backend,
        interactive_delivery: s.interactive_delivery,
        frozen: s.frozen,
        background_work: background,
        wait_subscribers: i64::try_from(waiters).unwrap_or(i64::MAX),
        session_id: s.session_id.clone(),
        coalesced_total: s.coalesced_total,
        ..State::default()
    }
}

struct EncodedOffer {
    delivery: WaitDelivery,
    frame: Vec<u8>,
}

fn try_encode_wait_offer(
    state: &State,
    delivery_id: &str,
    items: &[InteractiveQueueItem],
    include_combined: bool,
) -> Option<EncodedOffer> {
    let delivery = WaitDelivery {
        delivery_id: delivery_id.to_owned(),
        combined: if include_combined {
            coalesce_items(items)
        } else {
            String::new()
        },
        items: GoSlice::from(items.to_vec()),
    };
    let resp = Response {
        code: "ok".to_owned(),
        state: state.clone(),
        wait_delivery: Some(delivery.clone()),
        ..Response::default()
    };
    let frame = ipc::encode(&resp).ok()?;
    Some(EncodedOffer {
        delivery,
        frame,
    })
}

/// Builds an `EncodedOffer` guaranteed to fit within `MAX_FRAME_BYTES` by selecting
/// the longest eligible prefix `eligible[..k]` (`k >= 1`) that encodes within
/// the frame budget.
///
/// 1. Fast path: try all `eligible` items with full `combined`.
/// 2. Multi-item batching: binary-search the longest prefix `k in 1..len` that
///    fits with both `items` and `combined` populated on the wire.
/// 3. Single-item fallback: if `k == 1` still exceeds `MAX_FRAME_BYTES`
///    because a single near-max or heavily JSON-escaped prompt is duplicated in
///    both `items[0].prompt` and `combined`, elide wire `combined` (`""`) so
///    the item still fits cleanly; `client::wait` reconstructs `combined`
///    locally via `coalesce_items`.
fn build_bounded_wait_offer(
    state: State,
    delivery_id: String,
    eligible: &[InteractiveQueueItem],
) -> Option<EncodedOffer> {
    if eligible.is_empty() {
        return None;
    }
    if let Some(offer) = try_encode_wait_offer(&state, &delivery_id, eligible, true) {
        return Some(offer);
    }
    let mut lo = 1usize;
    let mut hi = eligible.len().saturating_sub(1);
    let mut best: Option<EncodedOffer> = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if let Some(offer) = try_encode_wait_offer(&state, &delivery_id, &eligible[..mid], true) {
            best = Some(offer);
            lo = mid + 1;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    if best.is_some() {
        return best;
    }
    let first = &eligible[..1];
    if let Some(offer) = try_encode_wait_offer(&state, &delivery_id, first, false) {
        return Some(offer);
    }
    let minimal_state = State {
        execution: state.execution,
        epoch: state.epoch,
        ..State::default()
    };
    try_encode_wait_offer(&minimal_state, &delivery_id, first, false)
}

pub(crate) fn coalesce_items(items: &[InteractiveQueueItem]) -> String {
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    for item in items {
        let flat = flatten(&item.prompt);
        if !flat.is_empty() && seen.insert(flat.clone()) {
            parts.push(flat);
        }
    }
    parts.join(" | ")
}

/// Adapter input envelope (`json-fixture` / `line-fixture`).
pub(crate) fn encode_adapter(
    adapter: &str,
    notice: &Notice,
    selection: &Selection,
) -> Result<Vec<u8>, TransportError> {
    encode_adapter_inner(adapter, notice, selection, false, false)
}

/// Adapter input envelope for a full headless `Record`, projecting merged
/// `effective_urgent`/`effective_interrupt` and coalesce telemetry for keyed
/// notices while keeping unkeyed records 100% byte-identical (`HS-RSHELL-016`).
pub(crate) fn encode_adapter_record(
    adapter: &str,
    record: &Record,
    selection: &Selection,
) -> Result<Vec<u8>, TransportError> {
    if record.notice.coalesce_key.is_empty() {
        return encode_adapter(adapter, &record.notice, selection);
    }
    encode_adapter_inner(
        adapter,
        &record.notice,
        selection,
        record.effective_urgent || record.notice.urgent || record.notice.interrupt,
        record.effective_interrupt || record.notice.interrupt,
    )
}

fn encode_adapter_inner(
    adapter: &str,
    notice: &Notice,
    selection: &Selection,
    effective_urgent: bool,
    effective_interrupt: bool,
) -> Result<Vec<u8>, TransportError> {
    let reference = effective_reference(notice);
    let mut data = match adapter {
        "json-fixture" => {
            let notice_obj = if notice.coalesce_key.is_empty() {
                serde_json::json!({"id": notice.id, "reference": reference})
            } else {
                serde_json::json!({
                    "id": notice.id,
                    "reference": reference,
                    "urgent": effective_urgent,
                    "interrupt": effective_interrupt,
                    "coalesce_key": notice.coalesce_key,
                    "coalesced_count": notice.coalesced_count,
                })
            };
            serde_json::to_vec(&serde_json::json!({
                "kind": "notice",
                "notice": notice_obj,
                "selection": {
                    "vendor": selection.vendor,
                    "model": selection.model,
                    "reasoning": selection.reasoning,
                },
            }))?
        }
        "line-fixture" => {
            let fields = [
                notice.id.as_str(),
                reference,
                selection.vendor.as_str(),
                selection.model.as_str(),
                selection.reasoning.as_str(),
            ];
            if fields.iter().any(|f| f.contains(['\t', '\n', '\r'])) {
                return Err(coded("adapter_input_refused"));
            }
            fields.join("\t").into_bytes()
        }
        _ => return Err(coded("unsupported_adapter")),
    };
    data.push(b'\n');
    if data.len() > sanctuary_wire::RUNNER_MAX_WRITE {
        return Err(coded("adapter_input_refused"));
    }
    Ok(data)
}

fn applied_line_matches(adapter: &str, line: &[u8], id: &str) -> bool {
    match adapter {
        "json-fixture" => serde_json::from_slice::<serde_json::Value>(line)
            .ok()
            .is_some_and(|v| {
                v.get("kind").and_then(|k| k.as_str()) == Some("applied")
                    && v.pointer("/notice/id").and_then(|i| i.as_str()) == Some(id)
            }),
        _ => line
            .strip_prefix(b"applied\t")
            .is_some_and(|rest| rest.split(|b| *b == b'\t').next() == Some(id.as_bytes())),
    }
}

fn runner_applied_receipt(adapter: &str, line: &[u8]) -> bool {
    if adapter == "json-fixture" {
        serde_json::from_slice::<serde_json::Value>(line).is_ok_and(|value| {
            value.get("kind").and_then(|kind| kind.as_str()) == Some("applied")
        })
    } else {
        line.starts_with(b"applied\t")
    }
}

fn wake_env(event: &str, execution: &str, hook_id: &str, message: &str) -> Vec<(String, String)> {
    let mut env = Vec::new();
    for prefix in ["HALIGWARD", "ARCHON"] {
        env.push((format!("{prefix}_WAKE_EVENT"), event.to_owned()));
        env.push((format!("{prefix}_WAKE_EXECUTION"), execution.to_owned()));
        env.push((format!("{prefix}_WAKE_HOOK_ID"), hook_id.to_owned()));
        env.push((format!("{prefix}_WAKE_MESSAGE"), message.to_owned()));
    }
    env
}

fn render_hook_message(hook: &WakeHook, event: &str, execution: &str, detail: &str) -> String {
    if hook.prompt_template.is_empty() {
        let mut msg = format!("[Sanctuary WakeHook] event={event} execution={execution}");
        if !detail.is_empty() {
            msg.push_str(": ");
            msg.push_str(detail);
        }
        msg
    } else {
        hook.prompt_template
            .replace("{{event}}", event)
            .replace("{{execution}}", execution)
            .replace("{{detail}}", detail)
            .replace("{{hook_id}}", &hook.id)
    }
}

fn self_token_from_env() -> Option<Zeroizing<String>> {
    [
        "HALIGWARD_SESSION_SELF_TOKEN",
        "ARCHON_SESSION_SELF_TOKEN",
        "CURATOR_SESSION_SELF_TOKEN",
    ]
    .iter()
    .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
    .map(|v| Zeroizing::new(v.trim().to_owned()))
}

async fn run_check(cmd: &str, workdir: &std::path::Path) -> (bool, String) {
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if !workdir.as_os_str().is_empty() && workdir.is_dir() {
        command.current_dir(workdir);
    }
    match tokio::time::timeout(CHECK_TIMEOUT, command.output()).await {
        Ok(Ok(out)) if out.status.success() => (true, String::new()),
        Ok(Ok(out)) => {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let code = out.status.code().unwrap_or(-1);
            let mut reason = format!("check_cmd exit {code}");
            if !detail.is_empty() {
                reason.push_str(": ");
                reason.extend(detail.chars().take(160));
            }
            (false, reason)
        }
        Ok(Err(e)) => (false, format!("check_cmd failed: {e}")),
        Err(_) => (false, "check_cmd timeout".to_owned()),
    }
}

fn runner_req(op: &str, execution: &str, epoch: u64) -> RunnerRequest {
    RunnerRequest {
        op: op.to_owned(),
        execution: execution.to_owned(),
        epoch,
        ..RunnerRequest::default()
    }
}

impl Host {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    pub(crate) fn snapshot(&self) -> State {
        let inner = self.lock();
        let mut s = inner.state.clone();
        s.wait_subscribers = i64::try_from(inner.waiters.len()).unwrap_or(i64::MAX);
        s.background_work = inner.background;
        s.program_status = inner.program_status.clone();
        s.ingress = GoSlice::from(inner.ingress_status.clone());
        s
    }

    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    pub(crate) fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.wake.notify_one();
        let inner = self.lock();
        for n in inner.waiters.values() {
            n.notify_one();
        }
    }

    pub(crate) fn interactive(&self) -> Option<Interactive> {
        self.lock().interactive.clone()
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.lock().poisoned
    }

    pub(crate) fn compact_control_snapshot(&self) -> State {
        let inner = self.lock();
        compact_wait_offer_state(&inner.state, inner.waiters.len(), inner.background)
    }

    fn bump_native_input_epoch(&self) {
        if let Some(Interactive::Native(session)) = self.interactive() {
            session.bump_input_epoch();
        }
    }

    fn interactive_with_epoch(&self) -> Option<(Interactive, u64)> {
        let inner = self.lock();
        Some((inner.interactive.clone()?, inner.workload_epoch))
    }

    /// PID of an external headless runner child process (never the host's own
    /// PID for the in-process nop runner).
    pub(crate) fn external_runner_pid(&self) -> Option<i64> {
        if self.interactive_active() || self.cfg.plan.is_none() {
            return None;
        }
        let pid = self.lock().state.runner_pid;
        let me = i64::from(std::process::id());
        (pid > 1 && pid != me).then_some(pid)
    }

    pub(crate) fn has_queued_records(&self) -> bool {
        self.lock()
            .state
            .records
            .iter()
            .any(|r| r.state == WireRecordState::Queued)
    }

    pub(crate) fn interactive_gen(&self) -> watch::Receiver<u64> {
        self.interactive_gen_tx.subscribe()
    }

    fn bump_interactive_gen(&self) {
        self.interactive_gen_tx
            .send_modify(|g| *g = g.wrapping_add(1));
        // HS-WAKE-009: every unstuck observation, stability baseline and
        // queued unstuck paste of the previous workload is now stale.
        {
            let mut inner = self.lock();
            inner.workload_epoch = inner.workload_epoch.wrapping_add(1);
            inner.last_unstuck = None;
            inner.last_prompt = None;
            inner.revoke_pty_claim();
        }
        self.bump_native_input_epoch();
    }

    fn interactive_active(&self) -> bool {
        self.lock().interactive.is_some()
    }

    /// Applies `f` to a copy of the durable state and publishes it after the
    /// store write succeeds. An uncertain write poisons the host.
    pub(crate) fn commit<T>(
        &self,
        f: impl FnOnce(&mut Inner, &mut State) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        self.commit_transition(CommitKind::Mandatory, f, |_, _| {})
    }

    fn commit_admission<T>(
        &self,
        f: impl FnOnce(&Inner, &mut State) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        self.commit_admission_then(f, |_, _| {})
    }

    fn commit_admission_then<T>(
        &self,
        f: impl FnOnce(&Inner, &mut State) -> Result<T, TransportError>,
        publish: impl FnOnce(&mut Inner, &T),
    ) -> Result<T, TransportError> {
        self.commit_transition(CommitKind::Admission, |inner, next| f(inner, next), publish)
    }

    fn commit_transition<T>(
        &self,
        kind: CommitKind,
        f: impl FnOnce(&mut Inner, &mut State) -> Result<T, TransportError>,
        publish: impl FnOnce(&mut Inner, &T),
    ) -> Result<T, TransportError> {
        let out = {
            let mut inner = self.lock();
            if inner.poisoned {
                return Err(coded("host_storage_unavailable"));
            }
            let mut next = inner.state.clone();
            let out = f(&mut inner, &mut next)?;
            if kind == CommitKind::Startup || next != inner.state {
                next.wait_subscribers = 0;
                next.background_work = 0;
                next.program_status = None;
                let fits = compact_applied_to_fit(&mut next);
                if kind == CommitKind::Admission && !fits {
                    return Err(StoreError::StateCapacityExceeded.into());
                }
                let store = lock(&self.store);
                let Some(store) = store.as_ref() else {
                    return Err(coded("host_unavailable"));
                };
                match store.write(&next) {
                    Ok(()) => {
                        if inner.safety_poisoned
                            && next.input_state == Some(WireInputState::Busy)
                            && next.input_state != inner.state.input_state
                        {
                            inner.safety_seen_busy_since_quarantine = true;
                        }
                        let hard_was_open = !inner.state.frozen
                            && !inner.state.security_stopped
                            && !inner.state.stop_requested
                            && inner.state.fence == Some(WireFence::Open);
                        let hard_closed = next.frozen
                            || next.security_stopped
                            || next.stop_requested
                            || next.fence != Some(WireFence::Open);
                        let delivery_closed = core::admit_delivery(guard_of(&next)).is_err();
                        let delivery_newly_closed =
                            core::admit_delivery(guard_of(&inner.state)).is_ok()
                                && delivery_closed;
                        let has_pty_claim = inner
                            .active_claim
                            .as_ref()
                            .is_some_and(|c| c.kind == ClaimKind::Pty && !c.revoked);
                        if hard_closed {
                            let had_claim = inner.active_claim.is_some();
                            inner.revoke_all_claims();
                            if hard_was_open || had_claim {
                                inner.bump_native_input_epoch_locked();
                            }
                        } else if delivery_closed && (delivery_newly_closed || has_pty_claim) {
                            let has_preempt = inner
                                .active_claim
                                .as_ref()
                                .is_some_and(|c| c.kind == ClaimKind::Preempt);
                            inner.revoke_pty_claim();
                            if !has_preempt {
                                inner.bump_native_input_epoch_locked();
                            }
                        }
                        inner.state = next;
                    }
                    Err(
                        e @ (StoreError::StateWriteFailed(_)
                        | StoreError::StateSyncUnknown(_)
                        | StoreError::StateUnreadable(_)
                        | StoreError::StateUpdateUnknown),
                    ) => {
                        inner.poisoned = true;
                        return Err(e.into());
                    }
                    Err(e @ StoreError::StateCapacityExceeded)
                        if (next.stop_requested && !inner.state.stop_requested)
                            || (next.security_stopped && !inner.state.security_stopped)
                            || (next.fence == Some(WireFence::Unknown)
                                && inner.state.fence != Some(WireFence::Unknown)) =>
                    {
                        inner.poisoned = true;
                        return Err(e.into());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            publish(&mut inner, &out);
            out
        };
        Ok(out)
    }

    fn verify_self(&self, token: &str) -> bool {
        match &self.self_token {
            Some(expected) if !token.is_empty() => {
                bool::from(expected.as_bytes().ct_eq(token.trim().as_bytes()))
            }
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Startup
    // -----------------------------------------------------------------------

    pub(crate) fn new(
        cfg: HostConfig,
        store: SessionStore,
        prior: Option<State>,
    ) -> Result<Arc<Self>, TransportError> {
        let global = sanctuary_store::load_global_config(&cfg.home_dir)?;
        let notice_mode = match cfg.notice_mode.as_str() {
            "" | "synthetic" => String::new(),
            _ => return Err(coded("unsupported_notice_mode")),
        };
        if !matches!(cfg.adapter.as_str(), "json-fixture" | "line-fixture") {
            return Err(coded("unsupported_adapter"));
        }
        let mut state = match prior {
            Some(mut prior) => {
                if prior.execution != cfg.execution {
                    return Err(coded("stored_plan_conflict"));
                }
                if prior.adapter != cfg.adapter {
                    return Err(coded("stored_plan_conflict"));
                }
                if cfg.resume_stopped {
                    resume_stopped_state(&mut prior);
                }
                prior
            }
            None => {
                validate_selection(&cfg.selection).map_err(|_| coded("invalid_model_selection"))?;
                State {
                    version: 1,
                    notice_mode,
                    execution: cfg.execution.clone(),
                    adapter: cfg.adapter.clone(),
                    selection: cfg.selection.clone(),
                    fence: Some(WireFence::Open),
                    input_state: Some(WireInputState::Unknown),
                    access_mode: Some(WireAccessMode::Local),
                    ..State::default()
                }
            }
        };
        // Access mode: locked is immutable, global ceiling enforced by core.
        let g = core::set_access_mode(
            guard_of(&state),
            cfg.access_mode.into(),
            global.max_access.into(),
        )
        .map_err(core_err)?;
        apply_guard(&mut state, g);
        let mut feats = global.features.clone();
        if cfg.access_mode == WireAccessMode::Locked {
            let locked = sanctuary_store::default_features_for_access(WireAccessMode::Locked);
            feats.external_attach = locked.external_attach;
            feats.external_prompt = locked.external_prompt;
            feats.external_goals = locked.external_goals;
            feats.live_mode_switch = locked.live_mode_switch;
        }
        feats.auto_supervisor_hook = cfg.auto_supervisor_hook && feats.auto_supervisor_hook;
        state.features = Some(feats);
        state.mode = Some(cfg.mode);
        if cfg.mode == WireMode::Interactive {
            state.interactive_backend = Some(cfg.interactive_backend);
            state.interactive_scrollback_lines = cfg.scrollback_lines;
            state.interactive_scroll_mode = Some(cfg.scroll_mode);
            state.interactive_detach_key = cfg.detach_key.clone();
            state.interactive_delivery = Some(cfg.interactive_delivery);
            if cfg.interactive_backend == WireInteractiveBackend::Tmux {
                if let Some(explicit) = &cfg.tmux_session {
                    state.tmux_session = explicit.clone();
                } else if state.tmux_session.is_empty() {
                    state.tmux_session = format!("sanctuary-{}", cfg.execution);
                }
            }
        } else {
            state.interactive_backend = None;
            state.interactive_delivery = None;
            state.tmux_session = String::new();
        }
        state.epoch = state
            .epoch
            .checked_add(1)
            .ok_or_else(|| coded("sequence_exhausted"))?;
        state.wait_subscribers = 0;
        state.background_work = 0;
        state.startup_attachments = state.startup_attachments
            .take()
            .and_then(|summary| startup_attachments::checked(summary).ok());
        let (stamp, startup_summary) = if let Some(summary) = &cfg.startup_attachments {
            if !summary.seat.is_empty() && summary.seat != cfg.execution {
                return Err(coded("invalid_startup_attachments"));
            }
            let summary = startup_attachments::checked(summary.clone())
                .map_err(|_| coded("invalid_startup_attachments"))?;
            (startup_attachments::log_stamp(cfg.seat_dir()), Some(summary))
        } else {
            startup_attachments::read_log(cfg.seat_dir(), &cfg.execution, None)
                .map_or((None, None), |(stamp, summary)| (Some(stamp), summary))
        };
        let mut startup_log = StartupLog { stamp, ..StartupLog::default() };
        if let Some(summary) = startup_summary {
            let previous = state.startup_attachments.replace(summary);
            if !fits_admission_budget(&state) {
                let refused = std::mem::replace(&mut state.startup_attachments, previous);
                startup_log.stamp = None;
                if cfg.startup_attachments.is_some() && let Some(summary) = refused {
                    startup_log.pending_boot = Some((stamp, summary));
                }
            }
        }
        let resolved_unstuck =
            unstuck::resolve_for_home(cfg.unstuck_config.as_deref(), &cfg.home_dir);
        let unstuck = Engine::try_new(resolved_unstuck.as_deref())?;
        let input_guard = unstuck::InputGuardEngine::try_new(resolved_unstuck.as_deref())?;
        let (shutdown_tx, _) = watch::channel(false);
        let (interactive_gen_tx, _) = watch::channel(0u64);
        let mut init_inner = Inner {
            state,
            osc_commit_tokens: OSC_COMMIT_BURST,
            ..Inner::default()
        };
        init_inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
        Ok(Arc::new_cyclic(|self_ref| Self {
            self_ref: self_ref.clone(),
            store: Mutex::new(Some(store)),
            inner: Mutex::new(init_inner),
            runner: tokio::sync::Mutex::new(None),
            runner_server: Mutex::new(None),
            runner_exited: Mutex::new(None),
            interactive_gen_tx,
            wake: Notify::new(),
            shutdown_tx,
            unstuck: Mutex::new(unstuck),
            input_guard: Mutex::new(input_guard),
            startup_log: Mutex::new(startup_log),
            host_log: Arc::new(Mutex::new(())),
            ingress_mgr: tokio::sync::Mutex::new(None),
            quarantine_io: tokio::sync::Mutex::new(()),
            self_token: self_token_from_env(),
            tls_host_public_key: std::sync::OnceLock::new(),
            keyed_id_seq: std::sync::atomic::AtomicU64::new(0),
            cfg,
        }))
    }

    pub(crate) fn host_log_path(&self) -> PathBuf {
        if !self.cfg.state_dir.as_os_str().is_empty() {
            self.cfg.state_dir.join("host.log")
        } else {
            self.cfg.seat_dir().join("host.log")
        }
    }

    /// Appends one single-line structured RFC 3339 record to `host.log` with
    /// `0600` permissions, `O_NOFOLLOW`, and bounded 1 MiB rotation/trim.
    pub(crate) fn append_host_log(&self, line: &str) {
        let _guard = lock(&self.host_log);
        let _ = append_bounded_log(&self.host_log_path(), line, MAX_HOST_LOG_BYTES);
    }

    /// Evaluates the hot-reloadable pre-submit `input_guard` before forwarding
    /// `text` into the harness (`enqueue`/`send`, `WakeHooks`, `reminders`).
    /// `block` rules refuse cleanly with a soft actionable notice; `warn` rules
    /// log a structured warning to `host.log` and allow delivery.
    pub(crate) fn check_input_guard(
        &self,
        source: &str,
        text: &str,
    ) -> Result<Option<unstuck::InputGuardMatch>, TransportError> {
        let harness = self.harness();
        let matched = lock(&self.input_guard).evaluate(&harness, text);
        let Some(m) = matched else {
            return Ok(None);
        };
        if m.action == unstuck::INPUT_GUARD_ACTION_BLOCK {
            self.append_host_log(&format!(
                "input_guard event=blocked source={source} rule={} message={}",
                m.rule_id, m.message
            ));
            return Err(TransportError::coded(
                "input_guard_blocked",
                format!(
                    "input_guard_blocked: {} ({source}): {}",
                    m.rule_id, m.message
                ),
            ));
        }
        self.append_host_log(&format!(
            "input_guard event=warn source={source} rule={} message={}",
            m.rule_id, m.message
        ));
        Ok(Some(m))
    }

    /// Updates or inserts the live status snapshot for an `attachment-ingress/v1` slot.
    pub(crate) fn upsert_ingress_status(&self, status: IngressStatus) {
        let mut inner = self.lock();
        if let Some(existing) = inner
            .ingress_status
            .iter_mut()
            .find(|s| s.slot == status.slot)
        {
            *existing = status;
        } else {
            inner.ingress_status.push(status);
        }
    }

    pub(crate) async fn set_ingress_manager(&self, mgr: crate::ingress::IngressManager) {
        let mut guard = self.ingress_mgr.lock().await;
        if let Some(mut old) = guard.replace(mgr) {
            old.shutdown().await;
        }
    }

    /// Gracefully stops and reaps all supervised ingress bridge process groups.
    /// Idempotent so both `op_stop` and `close` can call it safely.
    pub(crate) async fn stop_ingress(&self) {
        let mgr = self.ingress_mgr.lock().await.take();
        if let Some(mut mgr) = mgr {
            mgr.shutdown().await;
        }
    }

    /// Persists resolved `startup_attachments` into `state.json` immediately on
    /// boot unless `--startup-attachments` was explicitly supplied on CLI.
    pub(crate) fn apply_resolved_startup_attachments(&self, summary: StartupAttachments) {
        if self.cfg.startup_attachments.is_some() {
            return;
        }
        let Ok(summary) = startup_attachments::checked(summary) else {
            return;
        };
        let stamp = startup_attachments::log_stamp(self.cfg.seat_dir());
        let mut log = lock(&self.startup_log);
        match self.commit_admission(|_, s| {
            s.startup_attachments = Some(summary.clone());
            Ok(())
        }) {
            Ok(()) => {
                log.stamp = stamp;
                log.pending_boot = None;
            }
            Err(_) => {
                log.pending_boot = Some((stamp, summary));
            }
        }
    }

    pub(crate) fn refresh_startup_attachments(&self) {
        if self.is_shutting_down() {
            return;
        }
        let mut log = lock(&self.startup_log);
        let previous = log.pending_boot.as_ref().map_or(log.stamp, |(stamp, _)| *stamp);
        let record = startup_attachments::read_log(self.cfg.seat_dir(), &self.cfg.execution, previous);
        let (stamp, summary) = match (record, &log.pending_boot) {
            (Some((stamp, Some(summary))), _) => (Some(stamp), Some(summary)),
            (record, Some((stamp, summary))) => {
                (record.map(|(stamp, _)| stamp).or(*stamp), Some(summary.clone()))
            }
            (Some((stamp, None)), None) => (Some(stamp), None),
            (None, None) => return,
        };
        if let Some(summary) = summary
            && self.commit_admission(|_, s| {
                s.startup_attachments = Some(summary);
                Ok(())
            }).is_err()
        {
            return;
        }
        log.stamp = stamp;
        log.pending_boot = None;
    }

    /// Records the served host key (first call wins; one listener per host).
    pub(crate) fn set_tls_host_public_key(&self, line: String) {
        let _ = self.tls_host_public_key.set(line);
    }

    /// Pinnable host key line while remote TLS is active.
    pub(crate) fn tls_host_public_key(&self) -> Option<String> {
        self.tls_host_public_key.get().cloned()
    }

    /// Starts the runner (headless) or interactive backend, claims the
    /// runner at the new epoch, reconciles input/fence and persists.
    pub(crate) async fn start(&self) -> Result<(), TransportError> {
        // Persist the incremented epoch before claiming any surviving runner
        // so a crash between claim and startup reconciliation cannot leave the
        // runner one epoch ahead of disk (Go `Open` parity).
        self.commit_transition(CommitKind::Startup, |_, _| Ok(()), |_, _| {})?;
        let mode = self.lock().state.mode.unwrap_or_default();
        let mut healthy = true;
        if mode == WireMode::Interactive {
            self.start_interactive().await?;
        } else {
            healthy = self.ensure_runner().await?;
        }
        let explicit_input = self.cfg.input_state;
        let supervisor_hook = self.supervisor_hook();
        let startup_unknown = self.commit_transition(
            CommitKind::Startup,
            |_, s| {
                let mut g = guard_of(s);
                let in_flight = unknown_in_flight(s);
                if in_flight > 0 {
                    g = core::mark_fence_unknown(g);
                } else if let Ok(next) = core::reconcile_fence(g, healthy, 0) {
                    g = next;
                }
                if let Ok(next) = core::reconcile_input_state(g, healthy, in_flight) {
                    g = next;
                }
                if let Some(target) = explicit_input {
                    if target == WireInputState::SecurityStop {
                        g = core::trigger_security_stop(g);
                    } else {
                        g = core::set_input_state(g, target.into()).map_err(core_err)?;
                    }
                }
                apply_guard(s, g);
                if let Some(hook) = supervisor_hook
                    && !s.wake_hooks.iter().any(|h| h.id == hook.id)
                {
                    s.wake_hooks.make_mut().push(hook);
                }
                let queued = s
                    .records
                    .iter()
                    .filter(|r| r.state == WireRecordState::Queued)
                    .count();
                Ok((
                    s.fence == Some(WireFence::Unknown),
                    s.epoch,
                    in_flight,
                    queued,
                ))
            },
            |_, _| {},
        )?;
        let selection = self.lock().state.selection.clone();
        let _ = sanctuary_store::write_selection_env(&self.cfg.state_dir, &selection);
        if startup_unknown.0 {
            let (_, epoch, in_flight, queued) = startup_unknown;
            self.fire_event(
                "intervention_needed",
                &format!("fence:unknown:{epoch}:startup"),
                &format!(
                    "fence is unknown on startup (in_flight_unknown={in_flight}, queued={queued}); delivery paused until reconciled"
                ),
            );
        }
        Ok(())
    }

    fn supervisor_hook(&self) -> Option<WakeHook> {
        let supervisor = self.cfg.supervisor.as_deref()?.trim();
        if supervisor.is_empty() || !self.cfg.auto_supervisor_hook {
            return None;
        }
        Some(WakeHook {
            id: format!("sup-{supervisor}-{}", self.cfg.execution),
            events: GoSlice::from(
                DEFAULT_SUPERVISOR_EVENTS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
            ),
            target_execution: supervisor.to_owned(),
            target_socket: self
                .cfg
                .supervisor_socket
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            once: false,
            ..WakeHook::default()
        })
    }

    /// Start identity token to persist with `runner_pid`: probed live process
    /// identity, or empty string if the probe fails (never fabricates wall-clock
    /// `now`, which could poison future liveness checks).
    async fn runner_started_at_for(&self, pid: i64) -> String {
        if pid <= 1 {
            return String::new();
        }
        util::process_started_at_token_async(pid)
            .await
            .unwrap_or_default()
    }

    /// Ensures a claimed runner link; returns runner health.
    async fn ensure_runner(&self) -> Result<bool, TransportError> {
        let mut link = self.runner.lock().await;
        if link.is_some() {
            return Ok(true);
        }
        let socket = self.cfg.runner_socket.clone();
        if self.cfg.spawn_runner {
            let server = RunnerServer::start(RunnerConfig {
                socket: socket.clone(),
                execution: self.cfg.execution.clone(),
                plan: self.cfg.plan.clone(),
                io_timeout: self.cfg.io_timeout,
                stop_signal: self.cfg.stop_signal.clone(),
            })
            .await?;
            *lock(&self.runner_exited) = Some(server.exited());
            *lock(&self.runner_server) = Some(server);
        }
        let mut client = RunnerClient::dial(&socket, self.cfg.io_timeout).await?;
        let epoch = self.lock().state.epoch;
        let resp = client
            .call(&runner_req("claim", &self.cfg.execution, epoch))
            .await?;
        if resp.code != "ok" {
            return Err(TransportError::coded(
                "runner_claim_refused",
                resp.code.clone(),
            ));
        }
        let instance = resp.instance.clone();
        let pid = resp.pid;
        // Never probe an already-exited runner's PID (it may already have been recycled).
        let started_at = if resp.exited {
            String::new()
        } else {
            self.runner_started_at_for(pid).await
        };
        self.commit(|_, s| {
            s.runner_instance = instance;
            s.runner_pid = pid;
            s.runner_started_at = started_at;
            Ok(())
        })?;
        *link = Some(RunnerLink {
            client,
            epoch,
            offset: resp.base_offset,
            partial: Vec::new(),
            diagnostic_block: unstuck::ExampleBlock::default(),
            truncated_line: false,
        });
        Ok(!resp.exited)
    }

    async fn start_interactive(&self) -> Result<(), TransportError> {
        let (backend, tmux_session, scrollback) = {
            let s = &self.lock().state;
            (
                s.interactive_backend.unwrap_or_default(),
                s.tmux_session.clone(),
                s.interactive_scrollback_lines,
            )
        };
        let command: Vec<String> = match self.cfg.cmd.as_deref().map(str::trim) {
            Some(cmd) if !cmd.is_empty() => {
                vec!["/bin/sh".to_owned(), "-c".to_owned(), cmd.to_owned()]
            }
            _ => Vec::new(),
        };
        let interactive = match backend {
            WireInteractiveBackend::Native => {
                if command.is_empty() {
                    return Err(coded("invalid_interactive_command"));
                }
                let mut env: Vec<(String, String)> = std::env::vars()
                    .filter(|(k, _)| {
                        !matches!(
                            k.as_str(),
                            "HALIGWARD_SANCTUARY_DETACHED"
                                | "ARCHON_SANCTUARY_DETACHED"
                                | "CURATOR_SANCTUARY_DETACHED"
                        )
                    })
                    .collect();
                for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
                    env.push((
                        format!("{prefix}_SESSION_EXECUTION"),
                        self.cfg.execution.clone(),
                    ));
                }
                env.push(("TERM".to_owned(), "xterm-256color".to_owned()));
                let log_path = self.host_log_path();
                let log_lock = self.host_log.clone();
                let execution = self.cfg.execution.clone();
                let on_stall = Arc::new(move |stalled: Duration, queued: usize| {
                    let stalled_ms = stalled.as_millis();
                    let _guard = lock(&log_lock);
                    let _ = append_bounded_log(
                        &log_path,
                        &format!(
                            "attach event=pty_write_stalled execution={execution} stalled_ms={stalled_ms} queued={queued}"
                        ),
                        MAX_HOST_LOG_BYTES,
                    );
                });
                let session = NativeSession::start_with_stall_callback(
                    &StartSpec {
                        command,
                        env,
                        workdir: self.cfg.workspace.clone(),
                        rows: 40,
                        cols: 120,
                        scrollback_lines: scrollback,
                    },
                    Some(on_stall),
                )?;
                let pid = session.pid();
                let started_at = self.runner_started_at_for(pid).await;
                self.commit(|_, s| {
                    s.runner_pid = pid;
                    s.runner_started_at = started_at;
                    s.native_session = format!("native-{pid}");
                    Ok(())
                })?;
                Interactive::Native(session)
            }
            WireInteractiveBackend::Tmux => {
                let tmux = TmuxBackend {
                    session: tmux_session,
                };
                if !tmux.is_alive().await {
                    if command.is_empty() {
                        return Err(coded("tmux_session_missing"));
                    }
                    tmux.start(&self.cfg.workspace, &command).await?;
                }
                if let Some(pid) = tmux.process_pid().await {
                    let started_at = self.runner_started_at_for(pid).await;
                    self.commit(|_, s| {
                        s.runner_pid = pid;
                        s.runner_started_at = started_at;
                        Ok(())
                    })?;
                }
                Interactive::Tmux(tmux)
            }
        };
        self.lock().interactive = Some(interactive);
        self.bump_interactive_gen();
        Ok(())
    }

    pub(crate) fn runner_exited(&self) -> Option<watch::Receiver<bool>> {
        lock(&self.runner_exited).clone()
    }

    /// Final teardown: stop workloads, release the runner, remove sockets.
    pub(crate) async fn close(&self) {
        self.stop_ingress().await;
        if let Some(Interactive::Native(session)) = self.interactive() {
            let _ = session.stop(Duration::from_secs(2)).await;
        }
        {
            let mut link = self.runner.lock().await;
            if let Some(link) = link.as_mut() {
                let req = runner_req("release", &self.cfg.execution, link.epoch);
                let _ = tokio::time::timeout(Duration::from_secs(2), link.client.call(&req)).await;
            }
            *link = None;
        }
        let server = lock(&self.runner_server).take();
        if let Some(server) = server {
            server.shutdown().await;
        }
        let _ = self.retry_quarantine().await;
        let _ = self.retry_unquarantine().await;
        // Unlink host.sock while still holding host.lock, then release the
        // lock deterministically even if tasks still hold `Arc<Host>` clones.
        let _ = std::fs::remove_file(&self.cfg.host_socket);
        drop(lock(&self.store).take());
    }

    // -----------------------------------------------------------------------
    // Headless mailbox
    // -----------------------------------------------------------------------

    fn check_external(&self, s: &State, allowed: bool) -> Result<(), TransportError> {
        if s.access_mode == Some(WireAccessMode::Locked) || !allowed {
            return Err(coded("access_locked"));
        }
        Ok(())
    }

    /// Appends or in-place replaces a headless record via verified core
    /// verdicts (`enqueue_record` / `replace_queued_record`).
    fn enqueue_record(&self, notice: Notice) -> Result<Record, TransportError> {
        validate_notice(&notice).map_err(|e| match e {
            sanctuary_wire::NoticeError::InvalidCoalesceKey => coded("invalid_coalesce_key"),
            _ => coded("invalid_notice"),
        })?;
        let adapter = self.cfg.adapter.clone();
        self.commit_admission(|_, s| {
            let g = guard_of(s);
            core::check_not_stop_requested(g).map_err(core_err)?;
            core::check_not_security_stopped(g).map_err(core_err)?;
            if !notice.coalesce_key.is_empty() {
                if let Some(idx) = s.records.iter().position(|r| {
                    r.notice.coalesce_key == notice.coalesce_key
                        && r.state == WireRecordState::Queued
                }) {
                    let candidate = sanctuary_core::CandidateState::from(s.records[idx].state);
                    let _ = core::replace_queued_record(mailbox_applied_total_of(s), candidate)
                        .map_err(core_err)?;
                    let prior = &s.records[idx];
                    let effective_interrupt =
                        prior.effective_interrupt || prior.notice.interrupt || notice.interrupt;
                    let effective_urgent = prior.effective_urgent
                        || prior.notice.urgent
                        || notice.urgent
                        || notice.interrupt
                        || effective_interrupt;
                    let mut rep_notice = notice.clone();
                    rep_notice.coalesced_count = prior.notice.coalesced_count.saturating_add(1);
                    let digest = digest_notice_mode(&s.notice_mode, &rep_notice, &s.selection);
                    let candidate_record = Record {
                        notice: rep_notice,
                        digest,
                        sequence: prior.sequence,
                        state: WireRecordState::Queued,
                        effective_urgent,
                        effective_interrupt,
                        ..Record::default()
                    };
                    encode_adapter_record(&adapter, &candidate_record, &s.selection)?;
                    s.records.make_mut()[idx] = candidate_record.clone();
                    s.coalesced_total = s.coalesced_total.saturating_add(1);
                    return Ok(candidate_record);
                }
                let effective_interrupt = notice.interrupt;
                let effective_urgent = notice.urgent || notice.interrupt;
                let digest = digest_notice_mode(&s.notice_mode, &notice, &s.selection);
                let mut candidate_record = Record {
                    notice: notice.clone(),
                    digest,
                    sequence: 0,
                    state: WireRecordState::Queued,
                    effective_urgent,
                    effective_interrupt,
                    ..Record::default()
                };
                // Preflight the full enriched keyed adapter envelope on append
                // too so near-limit keyed notices never lodge un-deliverable at
                // the head of the queue (`HS-RSHELL-016`).
                encode_adapter_record(&adapter, &candidate_record, &s.selection)?;
                let outcome = core::enqueue_record(mailbox_of(s)).map_err(core_err)?;
                let records = s.records.make_mut();
                for _ in 0..outcome.evicted_applied {
                    if records.first().map(|r| r.state) == Some(WireRecordState::Applied) {
                        records.remove(0);
                    } else {
                        return Err(coded("queue_capacity_exceeded"));
                    }
                }
                candidate_record.sequence = outcome.assigned_sequence;
                records.push(candidate_record.clone());
                s.sequence = outcome.state.sequence;
                return Ok(candidate_record);
            }
            encode_adapter(&adapter, &notice, &s.selection)?;
            let digest = digest_notice_mode(&s.notice_mode, &notice, &s.selection);
            if let Some(existing) = s.records.iter().find(|r| r.notice.id == notice.id) {
                if existing.digest != digest {
                    return Err(coded("request_conflict"));
                }
                return Ok(existing.clone());
            }
            let outcome = core::enqueue_record(mailbox_of(s)).map_err(core_err)?;
            let records = s.records.make_mut();
            for _ in 0..outcome.evicted_applied {
                if records.first().map(|r| r.state) == Some(WireRecordState::Applied) {
                    records.remove(0);
                } else {
                    return Err(coded("queue_capacity_exceeded"));
                }
            }
            let record = Record {
                notice,
                digest,
                sequence: outcome.assigned_sequence,
                state: WireRecordState::Queued,
                ..Record::default()
            };
            records.push(record.clone());
            s.sequence = outcome.state.sequence;
            Ok(record)
        })
        .inspect(|_| self.wake.notify_one())
    }

    /// One headless delivery: queued -> unknown -> runner write -> applied.
    /// Returns `Ok(true)` when a record was settled.
    pub(crate) async fn deliver_one(&self) -> Result<bool, TransportError> {
        // Fast check without spawning `ps` on idle ticks: skip immediately when
        // delivery is not admitted or there is nothing queued.
        {
            let inner = self.lock();
            let s = &inner.state;
            if core::admit_delivery(guard_of(s)).is_err()
                || unknown_in_flight(s) > 0
                || !s.records.iter().any(|r| r.state == WireRecordState::Queued)
            {
                return Ok(false);
            }
        }
        // Gate external headless runners (e.g. `run_lead.sh` invoking a long-
        // running `agy` child after echoing `applied`) while descendant work is
        // still active so the next queued notice is not piped prematurely into
        // a blocked stdin and timed out into `fence: unknown` (BUG-006).
        if let Some(runner_pid) = self.external_runner_pid()
            && !util::descendant_pids(runner_pid).await.is_empty()
        {
            return Ok(false);
        }
        let mut link_guard = self.runner.lock().await;
        let Some(link) = link_guard.as_mut() else {
            return Ok(false);
        };
        let adapter = self.cfg.adapter.clone();
        let picked = self.commit(|_, s| {
            if core::admit_delivery(guard_of(s)).is_err() || unknown_in_flight(s) > 0 {
                return Ok(None);
            }
            let Some(idx) = s
                .records
                .iter()
                .position(|r| r.state == WireRecordState::Queued)
            else {
                return Ok(None);
            };
            // Encode the final delivery projection BEFORE committing `Unknown`
            // so an encoding refusal never fences an unwritten record.
            let encoded = encode_adapter_record(&adapter, &s.records[idx], &s.selection)?;
            let records = s.records.make_mut();
            records[idx].state = WireRecordState::Unknown;
            Ok(Some((records[idx].clone(), encoded)))
        })?;
        let Some((record, encoded)) = picked else {
            return Ok(false);
        };
        let id = record.notice.id.clone();
        let seq = record.sequence;
        let result = self.drive_runner(link, &record, encoded).await;
        match result {
            Ok(()) => {
                self.commit(|_, s| {
                    let next = core::mark_applied(mailbox_applied_total_of(s)).map_err(core_err)?;
                    let records = s.records.make_mut();
                    let Some(rec) = records.iter_mut().find(|r| r.notice.id == id) else {
                        return Err(coded("state_update_unknown"));
                    };
                    if rec.state == WireRecordState::Applied {
                        return Err(coded("state_corrupt"));
                    }
                    rec.state = WireRecordState::Applied;
                    s.sequence = next.sequence;
                    let total_applied = u32::try_from(
                        s.records
                            .iter()
                            .filter(|r| r.state == WireRecordState::Applied)
                            .count(),
                    )
                    .unwrap_or(u32::MAX);
                    if total_applied != next.applied_count {
                        return Err(coded("state_corrupt"));
                    }
                    Ok(())
                })?;
                self.lock().idle_since = Some(Instant::now());
                Ok(true)
            }
            Err(e) => {
                let transitioned = self
                    .commit(|_, s| {
                        let prev = s.fence;
                        let g = core::mark_fence_unknown(guard_of(s));
                        apply_guard(s, g);
                        let queued = s
                            .records
                            .iter()
                            .filter(|r| r.state == WireRecordState::Queued)
                            .count();
                        Ok((prev != Some(WireFence::Unknown), s.epoch, queued))
                    })
                    .unwrap_or((false, 0, 0));
                drop(link_guard);
                if transitioned.0 {
                    let (_, epoch, queued) = transitioned;
                    self.fire_event(
                        "intervention_needed",
                        &format!("fence:unknown:{epoch}:seq{seq}"),
                        &format!(
                            "fence transitioned to unknown (reason={}, blocked_id={id}, seq={seq}, queued={queued}); delivery paused until reconciled",
                            e.code()
                        ),
                    );
                }
                Err(e)
            }
        }
    }

    /// Observes unread headless stdout and promotes any `Unknown` record
    /// whose delayed `applied` line has arrived. Once all such records are
    /// proven applied and the runner is
    /// healthy, reopens the fence through Lean-4-verified `core::reconcile_fence`
    /// and wakes delivery (BUG-006; parity with Go `reconcileAppliedFixtureRecords`).
    pub(crate) async fn poll_runner_output(&self, blocking_lock: bool) -> bool {
        if self.interactive_active() || self.is_shutting_down() {
            return false;
        }
        let (execution, unknown_ids) = {
            let inner = self.lock();
            let s = &inner.state;
            let reconcile = !s.frozen && !s.stop_requested && !s.security_stopped
                && s.fence == Some(WireFence::Unknown);
            let ids: Vec<String> = s
                .records
                .iter()
                .filter(|r| reconcile && r.state == WireRecordState::Unknown)
                .map(|r| r.notice.id.clone())
                .collect();
            (s.execution.clone(), ids)
        };
        let mut link_guard = if blocking_lock {
            self.runner.lock().await
        } else {
            match self.runner.try_lock() {
                Ok(g) => g,
                Err(_) => return false,
            }
        };
        let Some(link) = link_guard.as_mut() else {
            return false;
        };
        let status = runner_req("status", &execution, link.epoch);
        let Ok(mut st) = link
            .client
            .call(&status)
            .await
        else {
            return false;
        };
        if st.code != "ok" || st.overflow {
            return false;
        }
        let runner_healthy = !st.exited && !st.overflow;
        let mut matched_ids = HashSet::new();
        for _ in 0..16 {
            if link.offset >= st.offset {
                if st.output_ended && !link.partial.is_empty() {
                    let _ = self.observe_runner_output(link, &st).await;
                }
                if !blocking_lock || !st.exited || st.output_ended {
                    break;
                }
                // Reaping and stdout collection run independently. Give
                // the collector a bounded window to publish the last bytes.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let Ok(next) = link.client.call(&status).await else { break };
                if next.code != "ok" || next.overflow {
                    break;
                }
                st = next;
                continue;
            }
            let mut read = runner_req("read", &execution, link.epoch);
            read.offset = link.offset;
            let Ok(resp) = link.client.call(&read).await else {
                break;
            };
            if resp.code != "ok" {
                break;
            }
            let next_offset = resp.offset;
            for line in self.observe_runner_output(link, &resp).await {
                for id in &unknown_ids {
                    if applied_line_matches(&self.cfg.adapter, &line, id) {
                        matched_ids.insert(id.clone());
                    }
                }
            }
            if next_offset > link.offset {
                let mut consume = runner_req("consume", &execution, link.epoch);
                consume.offset = next_offset;
                if !matches!(link.client.call(&consume).await, Ok(c) if c.code == "ok") {
                    break;
                }
                link.offset = next_offset;
            }
            if (resp.at_tail || resp.data.is_empty())
                && (!blocking_lock || !st.exited || st.output_ended)
            {
                break;
            }
        }
        drop(link_guard);
        if matched_ids.is_empty() {
            return false;
        }
        let reopened = self
            .commit(|_, s| apply_reconciled_records(s, &matched_ids, runner_healthy))
            .unwrap_or(false);
        if reopened {
            self.lock().idle_since = Some(Instant::now());
            self.notify_waiters();
            self.wake.notify_one();
        }
        reopened
    }

    async fn runner_is_healthy(&self) -> bool {
        if let Some(interactive) = self.interactive() {
            return match interactive {
                Interactive::Native(s) => s.is_alive(),
                Interactive::Tmux(t) => t.is_alive().await,
            };
        }
        let execution = self.lock().state.execution.clone();
        let mut link_guard = self.runner.lock().await;
        let Some(link) = link_guard.as_mut() else {
            return false;
        };
        matches!(
            link.client
                .call(&runner_req("status", &execution, link.epoch))
                .await,
            Ok(st) if st.code == "ok" && !st.exited && !st.overflow
        )
    }

    async fn drive_runner(
        &self,
        link: &mut RunnerLink,
        record: &Record,
        data: Vec<u8>,
    ) -> Result<(), TransportError> {
        let mut req = runner_req("write", &self.cfg.execution, link.epoch);
        req.sequence = record.sequence;
        req.digest = hex::encode(Sha256::digest(&data));
        req.data = GoBytes::from(data);
        let resp = link.client.call(&req).await?;
        if resp.code != "written" {
            return Err(TransportError::coded("runner_write_failed", resp.code));
        }
        {
            let mut inner = self.lock();
            inner.runner_writes = inner.runner_writes.max(resp.writes);
        }
        let wait = if self.cfg.io_timeout.is_zero() {
            Duration::from_secs(5)
        } else {
            self.cfg.io_timeout
        };
        let deadline = Instant::now() + wait * 3;
        loop {
            let mut read = runner_req("read", &self.cfg.execution, link.epoch);
            read.offset = link.offset;
            let resp = link.client.call(&read).await?;
            match resp.code.as_str() {
                "ok" => {}
                "read_timeout" if Instant::now() < deadline => continue,
                other => return Err(TransportError::coded("runner_read_failed", other)),
            }
            let next_offset = resp.offset;
            let lines = self.observe_runner_output(link, &resp).await;
            let found = lines.iter().any(|line| applied_line_matches(&self.cfg.adapter, line, &record.notice.id));
            let mut consume = runner_req("consume", &self.cfg.execution, link.epoch);
            consume.offset = next_offset;
            let c = link.client.call(&consume).await?;
            if c.code != "ok" {
                return Err(TransportError::coded("runner_consume_failed", c.code));
            }
            link.offset = next_offset;
            if found {
                return Ok(());
            }
            if resp.exited || resp.output_ended {
                if resp.at_tail {
                    return Err(coded("runner_exited"));
                }
            } else if Instant::now() >= deadline {
                return Err(coded("delivery_timeout"));
            }
        }
    }

    async fn observe_runner_output(&self, link: &mut RunnerLink, response: &RunnerResponse) -> Vec<Vec<u8>> {
        self.append_output(link.offset, &response.data);
        link.partial.extend_from_slice(&response.data);
        let mut lines = Vec::new();
        if let Some(last_newline) = link.partial.iter().rposition(|&byte| byte == b'\n') {
            let complete: Vec<_> = link.partial.drain(..=last_newline).collect();
            lines.extend(complete[..last_newline].split(|&byte| byte == b'\n').map(|line| {
                line.strip_suffix(b"\r").unwrap_or(line).to_vec()
            }));
        }
        for line in &lines {
            if std::mem::take(&mut link.truncated_line) {
                continue;
            }
            let text = String::from_utf8_lossy(line);
            if text.trim_start().starts_with('{') || runner_applied_receipt(&self.cfg.adapter, line) {
                link.diagnostic_block.reset();
            }
            if link.diagnostic_block.outside(&text) && !self.lock().safety_poisoned
                && !runner_applied_receipt(&self.cfg.adapter, line)
            {
                self.observe_headless_safety(&text).await;
            }
        }
        // Plain runner diagnostics may be flushed without a newline. Wait
        // for complete protocol frames so echoed input cannot poison a seat.
        let partial = link.partial.trim_ascii_start();
        let finished = response.output_ended && response.at_tail;
        let diagnostic = if finished {
            !runner_applied_receipt(&self.cfg.adapter, partial)
        } else {
            !partial.starts_with(b"{") && !partial.starts_with(b"applied\t")
        };
        if diagnostic && !link.truncated_line && !partial.is_empty() {
            let text = String::from_utf8_lossy(partial);
            // A partial line may be sampled more than once before its newline.
            let mut block = link.diagnostic_block.clone();
            if block.outside(&text) {
                self.observe_headless_safety(&text).await;
            }
        }
        if finished || link.partial.len() > RUNNER_PARTIAL_CAP {
            link.truncated_line = !finished;
            link.partial.clear();
        }
        lines
    }

    async fn observe_headless_safety(&self, text: &str) {
        // A structured runner error supplies its own error prefix. Only the
        // diagnostic field is eligible, never arbitrary JSON or echoed input.
        let diagnostic;
        let text = if text.trim_start().starts_with('{') {
            let Ok(frame) = serde_json::from_str::<serde_json::Value>(text) else { return };
            if frame.get("kind").is_some_and(|kind| kind != "error") {
                return;
            }
            let Some(message) = frame.get("error").and_then(|value| value.as_str()) else { return };
            diagnostic = format!("Error: {}", message.lines().next().unwrap_or_default());
            &diagnostic
        } else {
            text
        };
        let (found, retry_only) = {
            let mut inner = self.lock();
            if text.is_empty() {
                return;
            }
            let mut engine = lock(&self.unstuck);
            let harness = self.harness();
            if !engine.safety_visible(&harness, text) {
                return;
            }
            if inner.safety_poisoned {
                inner.quarantine_pending = true;
                (None, true)
            } else {
                let scan = unstuck::Scan {
                    window: text,
                    safety_window: text,
                    trust_screen: None,
                    only_modal: false,
                    allow_inject: false,
                };
                let found = engine.evaluate_screen(&harness, scan, true, Instant::now())
                    .filter(|m| m.rule_id == unstuck::CONTENT_SAFETY_RULE_ID);
                inner.safety_poisoned = true;
                inner.unquarantine_pending = false;
                inner.quarantine_pending = true;
                let retry_only = found.is_none();
                (found, retry_only)
            }
        };
        if let Some(matched) = found {
            let error = self.retry_quarantine().await.err();
            self.report_unstuck(matched, error.as_deref());
        } else if retry_only {
            let _ = self.retry_quarantine().await;
        }
    }

    fn append_output(&self, offset: i64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut inner = self.lock();
        if inner.output_log.is_empty() {
            inner.output_base = offset;
        }
        inner.output_log.extend_from_slice(data);
        let overflow = inner.output_log.len().saturating_sub(OUTPUT_LOG_CAP);
        if overflow > 0 {
            inner.output_log.drain(..overflow);
            inner.output_base += i64::try_from(overflow).unwrap_or(0);
        }
    }

    // -----------------------------------------------------------------------
    // Tier-1 / Tier-2 interactive queue
    // -----------------------------------------------------------------------

    pub(crate) fn has_waiters(&self) -> bool {
        !self.lock().waiters.is_empty()
    }

    /// Routes a host-originated prompt: interactive/wait queue when active,
    /// headless record otherwise.
    fn route(&self, source: &str, notice: Notice, urgent: bool) -> Result<(), TransportError> {
        if self.interactive_active() || self.has_waiters() {
            let prompt = if notice.prompt.is_empty() {
                notice.reference.clone()
            } else {
                notice.prompt.clone()
            };
            self.enqueue_interactive(source, &prompt, urgent)
        } else {
            self.enqueue_record(notice).map(|_| ())
        }
    }

    pub(crate) fn enqueue_interactive(
        &self,
        source: &str,
        prompt: &str,
        urgent: bool,
    ) -> Result<(), TransportError> {
        let _ = self.enqueue_interactive_full(None, source, prompt, urgent, false, false)?;
        Ok(())
    }

    /// Admits an interactive queue item. When `reserve_preempt` and `interrupt`
    /// are both `true`, atomically reserves a `ClaimKind::Preempt` claim under
    /// the admission lock (excluding Tier-2 delivery until `<Esc>` completes or
    /// cancels) and defers `wake.notify_one()` until the caller releases that
    /// preemption claim.
    pub(crate) fn enqueue_interactive_full(
        &self,
        explicit_id: Option<&str>,
        source: &str,
        prompt: &str,
        urgent: bool,
        interrupt: bool,
        reserve_preempt: bool,
    ) -> Result<Option<(DeliveryClaimToken, Interactive, Option<u64>)>, TransportError> {
        self.enqueue_interactive_ex(
            explicit_id,
            source,
            prompt,
            urgent,
            interrupt,
            reserve_preempt,
            "",
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enqueue_interactive_ex(
        &self,
        explicit_id: Option<&str>,
        source: &str,
        prompt: &str,
        urgent: bool,
        interrupt: bool,
        reserve_preempt: bool,
        coalesce_key: &str,
        preserve_prompt: bool,
    ) -> Result<Option<(DeliveryClaimToken, Interactive, Option<u64>)>, TransportError> {
        let prompt = if preserve_prompt || !coalesce_key.is_empty() {
            if prompt.trim().is_empty() {
                return Err(coded("empty_prompt"));
            }
            prompt
        } else {
            let trimmed = prompt.trim();
            if trimmed.is_empty() {
                return Err(coded("empty_prompt"));
            }
            trimmed
        };
        if !coalesce_key.is_empty() {
            sanctuary_wire::CoalesceKey::parse(coalesce_key).map_err(coded)?;
        }
        let now_rfc3339 = util::now_rfc3339();
        let now_mono = Instant::now();
        let id = explicit_id
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("iq-{}", util::now_nanos()), str::to_owned);
        let item = InteractiveQueueItem {
            id,
            source: source.to_owned(),
            prompt: prompt.to_owned(),
            created_at: now_rfc3339.clone(),
            urgent: urgent || interrupt,
            interrupt,
            first_pending_at: now_rfc3339,
            rev: 0,
            coalesce_key: coalesce_key.to_owned(),
            coalesced_count: 0,
        };
        let mut revoked_claim = false;
        let mut preempt_reservation: Option<(DeliveryClaimToken, Interactive, Option<u64>)> = None;
        self.commit_admission_then(
            |inner, s| {
                let mut item = item.clone();
                if coalesce_key.is_empty() {
                    if s.pending_interactive
                        .iter()
                        .any(|e| e.id == item.id && !e.coalesce_key.is_empty())
                    {
                        return Err(coded("request_conflict"));
                    }
                    let is_reminder = source.starts_with("reminder:");
                    let is_ingress = source.starts_with("ingress:");
                    let existing = s.pending_interactive.iter().position(|e| {
                        e.coalesce_key.is_empty()
                            && (e.id == item.id
                                || (is_reminder && e.source == source)
                                || (e.prompt == prompt && (!is_ingress || e.source == source)))
                    });
                    let mut normal_index = s.pending_interactive.len();
                    let mut prior_ids: Vec<String> = Vec::new();
                    let mut prior_rev: u64 = 0;
                    let mut deduped_same_item = false;
                    let mut exact_noop = false;
                    if let Some(idx) = existing {
                        let prior = s.pending_interactive.make_mut().remove(idx);
                        normal_index = idx;
                        prior_ids.push(prior.id.clone());
                        prior_rev = prior.rev;
                        let preserved_first = if !prior.first_pending_at.is_empty() {
                            prior.first_pending_at.clone()
                        } else if !prior.created_at.is_empty() {
                            prior.created_at.clone()
                        } else {
                            item.first_pending_at.clone()
                        };
                        let prior_urgent = prior.urgent;
                        let prior_interrupt = prior.interrupt;
                        item.urgent |= prior.urgent;
                        item.interrupt |= prior.interrupt;
                        item.first_pending_at = preserved_first.clone();
                        if !is_reminder || prior.source != source {
                            deduped_same_item = true;
                            exact_noop = prior.prompt == item.prompt
                                && prior_urgent == item.urgent
                                && prior_interrupt == item.interrupt;
                            item = InteractiveQueueItem {
                                urgent: item.urgent,
                                interrupt: item.interrupt,
                                first_pending_at: preserved_first,
                                ..prior
                            };
                        }
                    }
                    let final_rev = if exact_noop && item.rev > 0 {
                        item.rev
                    } else {
                        let next = Inner::checked_next_item_rev(s.item_rev_seq, inner.item_rev_next)?;
                        s.item_rev_seq = next;
                        item.rev = next;
                        next
                    };
                    let final_id = item.id.clone();
                    if let Some(finding) = s.starvation.as_mut()
                        && prior_ids.iter().any(|pid| pid == &finding.oldest_item_id)
                    {
                        finding.oldest_item_id = final_id.clone();
                    }
                    let q = s.pending_interactive.make_mut();
                    let index = if item.urgent {
                        q.iter().take_while(|e| e.urgent).count()
                    } else {
                        normal_index
                    };
                    q.insert(index, item);
                    let bytes: usize = q.iter().map(|e| e.prompt.len() + e.source.len()).sum();
                    if q.len() > MAX_PENDING_ITEMS || bytes > MAX_PENDING_BYTES {
                        return Err(coded("queue_capacity_exceeded"));
                    }
                    if deduped_same_item && !exact_noop && prior_rev != final_rev {
                        let carry = |sub: &mut PendingPtySubmit| {
                            for entry in &mut sub.items {
                                if entry.id == final_id && (entry.rev == prior_rev || entry.rev == 0) {
                                    entry.rev = final_rev;
                                }
                            }
                        };
                        if let Some(legacy) = s.pending_pty_submit.as_mut() {
                            carry(legacy);
                        }
                        for sub in &mut s.pending_pty_submits {
                            carry(sub);
                        }
                    }
                    prune_stale_pending_submits(s);
                    return Ok((prior_ids, final_id, final_rev, deduped_same_item, exact_noop));
                }

                // Keyed interactive coalesce-to-latest (`HS-RSHELL-017`).
                // Guarantee fresh unique ID globally across pending_interactive.
                while s.pending_interactive.iter().any(|e| e.id == item.id) {
                    let seq = self
                        .keyed_id_seq
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        .wrapping_add(1);
                    item.id = format!("ck-{}-{seq}", util::now_nanos());
                }
                let replaceable_indices: Vec<usize> = s
                    .pending_interactive
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        e.coalesce_key == coalesce_key
                            && !is_interactive_item_protected(
                                s,
                                e,
                                inner.active_claim.as_ref(),
                                &inner.uncertain_items,
                                &inner.submit_uncertain_items,
                            )
                    })
                    .map(|(idx, _)| idx)
                    .collect();
                let mut normal_index = s.pending_interactive.len();
                let mut prior_ids: Vec<String> = Vec::with_capacity(replaceable_indices.len());
                if !replaceable_indices.is_empty() {
                    normal_index = replaceable_indices[0];
                    let q = s.pending_interactive.make_mut();
                    let mut merged_urgent = item.urgent;
                    let mut merged_interrupt = item.interrupt;
                    let mut sum_prior_counts: u64 = 0;
                    let mut earliest_first: Option<(u64, String)> = None;
                    for &idx in replaceable_indices.iter().rev() {
                        let prior = q.remove(idx);
                        merged_urgent |= prior.urgent;
                        merged_interrupt |= prior.interrupt;
                        sum_prior_counts = sum_prior_counts.saturating_add(prior.coalesced_count);
                        prior_ids.push(prior.id.clone());
                        let ts_str = if !prior.first_pending_at.is_empty() {
                            prior.first_pending_at
                        } else {
                            prior.created_at
                        };
                        if let Some(ms) = util::ms_from_rfc3339(&ts_str) {
                            if earliest_first.as_ref().is_none_or(|(best, _)| ms < *best) {
                                earliest_first = Some((ms, ts_str));
                            }
                        } else if earliest_first.is_none() && !ts_str.is_empty() {
                            earliest_first = Some((u64::MAX, ts_str));
                        }
                    }
                    let replaced_count = u64::try_from(replaceable_indices.len()).unwrap_or(u64::MAX);
                    item.urgent = merged_urgent || merged_interrupt;
                    item.interrupt = merged_interrupt;
                    item.coalesced_count = sum_prior_counts.saturating_add(replaced_count);
                    if let Some((_, ts)) = earliest_first {
                        item.first_pending_at = ts;
                    }
                    s.coalesced_total = s.coalesced_total.saturating_add(replaced_count);
                }
                let final_rev = Inner::checked_next_item_rev(s.item_rev_seq, inner.item_rev_next)?;
                s.item_rev_seq = final_rev;
                item.rev = final_rev;
                let final_id = item.id.clone();
                if let Some(finding) = s.starvation.as_mut()
                    && prior_ids.iter().any(|pid| pid == &finding.oldest_item_id)
                {
                    finding.oldest_item_id = final_id.clone();
                }
                let q = s.pending_interactive.make_mut();
                let index = if item.urgent {
                    q.iter().take_while(|e| e.urgent).count()
                } else {
                    normal_index.min(q.len())
                };
                q.insert(index, item);
                let bytes: usize = q.iter().map(|e| e.prompt.len() + e.source.len()).sum();
                if q.len() > MAX_PENDING_ITEMS || bytes > MAX_PENDING_BYTES {
                    return Err(coded("queue_capacity_exceeded"));
                }
                prune_stale_pending_submits(s);
                Ok((prior_ids, final_id, final_rev, false, false))
            },
            |inner, (prior_ids, final_id, final_rev, deduped_same_item, exact_noop)| {
                let final_rev = *final_rev;
                inner.item_rev_next = inner.item_rev_next.max(final_rev);
                if !*exact_noop || !inner.item_revs.contains_key(final_id) {
                    inner.item_revs.insert(final_id.clone(), final_rev);
                    if let Some(claim) = inner.active_claim.as_ref()
                        && matches!(claim.kind, ClaimKind::Pty | ClaimKind::Preempt)
                        && claim.items.iter().any(|(id, _)| {
                            id == final_id || prior_ids.iter().any(|pid| pid == id)
                        })
                    {
                        inner.revoke_all_claims();
                        revoked_claim = true;
                    }
                }
                let mut best_origin: Option<(Instant, u64)> = None;
                for pid in prior_ids {
                    if let Some(origin) = inner.first_pending_origin.remove(pid) {
                        best_origin = Some(match best_origin {
                            Some(prev) => oldest_origin(prev, origin, now_mono),
                            None => origin,
                        });
                    }
                    if pid != final_id {
                        inner.item_revs.remove(pid);
                    }
                }
                let preserved_origin = match best_origin {
                    Some(origin) => origin,
                    None => inner
                        .first_pending_origin
                        .get(final_id)
                        .copied()
                        .unwrap_or((now_mono, 0)),
                };
                inner
                    .first_pending_origin
                    .insert(final_id.clone(), preserved_origin);
                if !deduped_same_item {
                    for pid in prior_ids {
                        inner.uncertain_items.remove(pid);
                        inner.submit_uncertain_items.remove(pid);
                    }
                }
                if inner.burst_first_at.is_none() {
                    inner.burst_first_at = Some(now_mono);
                }
                inner.burst_last_at = Some(now_mono);
                inner.prune_tracking();
                if reserve_preempt
                    && interrupt
                    && let Some(interactive @ Interactive::Native(_)) = inner.interactive.clone()
                    && Self::wait_delivery_admitted(&inner.state)
                    && inner.waiters.is_empty()
                    && inner.active_claim.is_none()
                    && self.pty_delivery_allowed(inner, now_mono)
                    && let Some(token) = inner.next_claim_token()
                {
                    let expected_epoch = match &interactive {
                        Interactive::Native(s) => Some(s.current_input_epoch()),
                        Interactive::Tmux(_) => None,
                    };
                    inner.active_claim = Some(ActiveDeliveryClaim {
                        token: token.0,
                        kind: ClaimKind::Preempt,
                        items: vec![(final_id.clone(), final_rev)],
                        consumer_id: None,
                        delivery_id: None,
                        workload_epoch: inner.workload_epoch,
                        attach_input_seq: inner.attach_input_seq,
                        program_status_seq: inner.program_status_seq,
                        revoked: false,
                    });
                    preempt_reservation = Some((token, interactive, expected_epoch));
                }
            },
        )?;
        if revoked_claim {
            self.bump_native_input_epoch();
        }
        if preempt_reservation.is_none() {
            self.notify_waiters();
            self.wake.notify_one();
        }
        Ok(preempt_reservation)
    }

    /// Queues an unstuck text/continue `payload` for rule `rule_id`, bound to
    /// the observation `counters` (`HS-WAKE-009`). Refused unless
    /// [`Inner::unstuck_admitted`] still holds under the host lock. A queued
    /// copy from an older observation of the same rule is replaced; a prompt
    /// already queued by another source is kept (dedupe).
    fn enqueue_unstuck_interactive(
        &self,
        rule_id: &str,
        payload: &str,
        counters: UnstuckCounters,
    ) -> Result<(), TransportError> {
        let prompt = payload.trim();
        if prompt.is_empty() {
            return Err(coded("empty_prompt"));
        }
        let source = format!("{UNSTUCK_SOURCE_PREFIX}{rule_id}");
        let now_rfc3339 = util::now_rfc3339();
        let now_mono = Instant::now();
        let item = InteractiveQueueItem {
            id: format!("iq-{}", util::now_nanos()),
            source: source.clone(),
            prompt: prompt.to_owned(),
            created_at: now_rfc3339.clone(),
            urgent: false,
            interrupt: false,
            first_pending_at: now_rfc3339,
            rev: 0,
            ..InteractiveQueueItem::default()
        };
        self.commit_admission_then(
            |inner, s| {
                if !inner.unstuck_injection_admitted(counters) {
                    return Err(coded("unstuck_observation_stale"));
                }
                let q = s.pending_interactive.make_mut();
                q.retain(|e| e.source != source);
                let binding = if !q.iter().any(|e| e.prompt == item.prompt) {
                    let rev = Inner::checked_next_item_rev(s.item_rev_seq, inner.item_rev_next)?;
                    s.item_rev_seq = rev;
                    let mut item = item.clone();
                    item.rev = rev;
                    q.push(item.clone());
                    let bytes: usize = q.iter().map(|e| e.prompt.len() + e.source.len()).sum();
                    if q.len() > MAX_PENDING_ITEMS || bytes > MAX_PENDING_BYTES {
                        return Err(coded("queue_capacity_exceeded"));
                    }
                    Some((
                        item.id.clone(),
                        rev,
                        UnstuckBinding {
                            rule_id: rule_id.to_owned(),
                            workload_epoch: counters.workload_epoch,
                            attach_input_seq: counters.attach_input_seq,
                        },
                    ))
                } else {
                    None
                };
                prune_stale_pending_submits(s);
                Ok(binding)
            },
            |inner, binding| {
                if let Some((id, rev, binding)) = binding {
                    inner.item_rev_next = inner.item_rev_next.max(*rev);
                    inner.item_revs.insert(id.clone(), *rev);
                    inner.first_pending_origin.insert(id.clone(), (now_mono, 0));
                    inner.unstuck_bindings.insert(id.clone(), binding.clone());
                    if inner.burst_first_at.is_none() {
                        inner.burst_first_at = Some(now_mono);
                    }
                    inner.burst_last_at = Some(now_mono);
                }
                inner.prune_tracking();
            },
        )?;
        self.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    /// `HS-WAKE-009`: removes every queued `unstuck:*` item that no longer
    /// describes `screen` and returns the remaining `items`. An item is stale
    /// when its observation binding is missing or its workload epoch or
    /// attach-input sequence moved, when the capture is not an empty ready
    /// prompt (`ready == false`, including a blank capture), when a
    /// notify-only workspace-trust prompt is visible, or when its rule no
    /// longer matches the prompt's status window. A stale unstuck paste is
    /// discarded, never typed into a different prompt.
    fn drop_stale_unstuck_items(
        &self,
        items: Vec<InteractiveQueueItem>,
        screen: &str,
        ready: bool,
    ) -> Vec<InteractiveQueueItem> {
        if !items.iter().any(|i| i.source.starts_with(UNSTUCK_SOURCE_PREFIX)) {
            return items;
        }
        let harness = self.harness();
        let window = unstuck::active_status_window(screen);
        let stale: HashSet<String> = {
            let inner = self.lock();
            let engine = lock(&self.unstuck);
            let notify_only = engine.safety_visible(&harness, &window)
                || engine.trust_visible(&harness, screen);
            items
                .iter()
                .filter(|i| i.source.starts_with(UNSTUCK_SOURCE_PREFIX))
                .filter(|i| {
                    !ready
                        || notify_only
                        || !inner
                            .unstuck_binding_current(&i.id)
                            .is_some_and(|rule| engine.rule_matches(&harness, rule, &window, false))
                })
                .map(|i| i.id.clone())
                .collect()
        };
        if stale.is_empty() {
            return items;
        }
        let _ = self.commit_transition(
            CommitKind::Mandatory,
            |_, s| {
                s.pending_interactive
                    .make_mut()
                    .retain(|i| !stale.contains(&i.id));
                Ok(())
            },
            |inner, _| {
                inner.unstuck_bindings.retain(|id, _| !stale.contains(id));
            },
        );
        items.into_iter().filter(|i| !stale.contains(&i.id)).collect()
    }

    pub(crate) fn notify_waiters(&self) {
        let inner = self.lock();
        for n in inner.waiters.values() {
            n.notify_one();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn register_waiter(&self) -> Result<(u64, Arc<Notify>), TransportError> {
        self.register_waiter_ex(0, None)
    }

    pub(crate) fn register_waiter_ex(
        &self,
        expected_epoch: u64,
        consumer: Option<&ConsumerAuth>,
    ) -> Result<(u64, Arc<Notify>), TransportError> {
        let out = {
            let mut inner = self.lock();
            if self.is_shutting_down() || inner.poisoned {
                return Err(coded("host_unavailable"));
            }
            if expected_epoch != 0 && expected_epoch != inner.state.epoch {
                return Err(coded("stale_session"));
            }
            Self::check_consumer_wait_access(&inner.state, consumer).map_err(coded)?;
            if inner.waiters.len() >= sanctuary_wire::MAX_WAIT_SUBSCRIBERS {
                return Err(coded("wait_capacity_exceeded"));
            }
            inner.wait_next += 1;
            let id = inner.wait_next;
            let notify = Arc::new(Notify::new());
            inner.waiters.insert(id, notify.clone());
            // A waiter registering mid-paste revokes any pending Tier-2 Enter so
            // the waiter never races a PTY submission.
            inner.revoke_pty_claim();
            (id, notify)
        };
        self.bump_native_input_epoch();
        Ok(out)
    }

    pub(crate) fn unregister_waiter(&self, id: u64) {
        self.lock().waiters.remove(&id);
        self.wake.notify_one();
    }

    /// Core safety gate for Tier-1 delivery: never while frozen, security-
    /// stopped, stop-requested, or with a fence that is not `Open` (`Held`
    /// or `Unknown`). Input state is not consulted: the waiter itself is the
    /// agent asking for its next prompt.
    fn check_wait_delivery_admitted(s: &State) -> Result<(), TransportError> {
        let g = guard_of(s);
        core::check_not_security_stopped(g).map_err(core_err)?;
        core::check_not_stop_requested(g).map_err(core_err)?;
        core::check_not_frozen(g).map_err(core_err)?;
        core::check_fence_open(g.fence).map_err(core_err)?;
        Ok(())
    }

    pub(crate) fn wait_delivery_admitted(s: &State) -> bool {
        Self::check_wait_delivery_admitted(s).is_ok()
    }

    /// Shared monotonic burst-coalescing deadline:
    /// `min(last_arrival + idle, first_arrival + max)`. Bypassed immediately
    /// when any queued item carries `interrupt == true` or coalescing is disabled.
    fn burst_deadline(&self, inner: &Inner, now: Instant) -> Option<Instant> {
        if inner.state.pending_interactive.is_empty() || self.cfg.burst_coalesce_idle.is_zero() {
            return None;
        }
        if inner.state.pending_interactive.iter().any(|i| i.interrupt) {
            return None;
        }
        let first = inner.burst_first_at?;
        let last = inner.burst_last_at.unwrap_or(first);
        let max_cap = self
            .cfg
            .burst_coalesce_max
            .max(self.cfg.burst_coalesce_idle);
        let idle_dl = last.checked_add(self.cfg.burst_coalesce_idle);
        let max_dl = first.checked_add(max_cap);
        let deadline = match (idle_dl, max_dl) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return None,
        };
        (now < deadline).then_some(deadline)
    }

    /// Remaining duration until the active burst-coalescing window closes so
    /// the dispatcher wakes automatically at deadline even with no new arrival.
    pub(crate) fn next_burst_wait(&self) -> Option<Duration> {
        let now = Instant::now();
        let inner = self.lock();
        self.burst_deadline(&inner, now)
            .map(|d| d.saturating_duration_since(now))
    }

    fn check_consumer_wait_access(
        s: &State,
        consumer: Option<&ConsumerAuth>,
    ) -> Result<(), &'static str> {
        match (s.exclusive_consumer.as_ref(), consumer) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err("claim_not_owned"),
            (Some(_), None) => Err("exclusive_consumer_active"),
            (Some(cur), Some(auth)) => {
                if !auth.expected_session_id.is_empty() && s.session_id != auth.expected_session_id
                {
                    return Err("exec_loop_session_mismatch");
                }
                if cur.consumer_id != auth.consumer_id {
                    return Err("exclusive_consumer_active");
                }
                if cur.pid != auth.peer_pid {
                    return Err("exec_loop_already_active");
                }
                if cur.active_turn_rev != 0 {
                    return Err("consumer_turn_in_progress");
                }
                if !Self::is_exec_loop_session(s) {
                    return Err("invalid_exec_loop_session");
                }
                Ok(())
            }
        }
    }

    fn is_exec_loop_session(s: &State) -> bool {
        s.mode == Some(WireMode::Interactive)
            && s.interactive_backend == Some(WireInteractiveBackend::Native)
            && s.interactive_delivery == Some(WireInteractiveDelivery::WaitOnly)
    }

    fn claim_for_wait_ex(
        &self,
        kind: ClaimKind,
        bypass_burst: bool,
        max_items: Option<u32>,
        expected_epoch: u64,
        consumer: Option<&ConsumerAuth>,
    ) -> WaitClaim {
        if max_items == Some(0) {
            return WaitClaim::Refused("invalid_request");
        }
        if consumer.is_some() && max_items != Some(1) {
            return WaitClaim::Refused("invalid_request");
        }
        let now = Instant::now();
        let mut inner = self.lock();
        if self.is_shutting_down() {
            return if kind == ClaimKind::Wait {
                WaitClaim::None
            } else {
                WaitClaim::Refused("host_unavailable")
            };
        }
        if inner.poisoned {
            return WaitClaim::Refused("host_unavailable");
        }
        if expected_epoch != 0 && expected_epoch != inner.state.epoch {
            return WaitClaim::Refused("stale_session");
        }
        if let Err(code) = Self::check_consumer_wait_access(&inner.state, consumer) {
            return WaitClaim::Refused(code);
        }
        if !Self::wait_delivery_admitted(&inner.state)
            || inner.state.pending_interactive.is_empty()
            || inner.active_claim.is_some()
        {
            return WaitClaim::None;
        }
        let mut items: Vec<_> = inner
            .state
            .pending_interactive
            .iter()
            .filter(|item| {
                !inner.submit_uncertain_items.contains(&item.id)
                    && (!inner.safety_poisoned || !item.source.starts_with(UNSTUCK_SOURCE_PREFIX))
            })
            .cloned()
            .collect();
        if items.is_empty() {
            return WaitClaim::None;
        }
        if !bypass_burst
            && let Some(deadline) = self.burst_deadline(&inner, now)
        {
            return WaitClaim::CoalescingUntil(deadline);
        }
        if let Some(limit) = max_items {
            items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        if items.iter().any(|i| i.rev == 0) {
            return WaitClaim::Refused("state_corrupt");
        }
        let next_seq = inner.wait_seq + 1;
        let delivery_id = format!("wd-{}-{}", util::now_nanos(), next_seq);
        let offer_state =
            compact_wait_offer_state(&inner.state, inner.waiters.len(), inner.background);
        let Some(offer) = build_bounded_wait_offer(offer_state, delivery_id.clone(), &items) else {
            return WaitClaim::None;
        };
        if consumer.is_some() && offer.delivery.items.len() != 1 {
            return WaitClaim::Refused("host_unsupported_single_item_offer");
        }
        let Some(token) = inner.next_claim_token() else {
            return WaitClaim::Exhausted;
        };
        let claimed_revs: Vec<(String, u64)> = offer
            .delivery
            .items
            .iter()
            .map(|i| (i.id.clone(), i.rev))
            .collect();
        inner.active_claim = Some(ActiveDeliveryClaim {
            token: token.0,
            kind,
            items: claimed_revs,
            consumer_id: consumer.map(|c| c.consumer_id.clone()),
            delivery_id: Some(delivery_id),
            workload_epoch: inner.workload_epoch,
            attach_input_seq: inner.attach_input_seq,
            program_status_seq: inner.program_status_seq,
            revoked: false,
        });
        inner.wait_seq = next_seq;
        WaitClaim::Offer(WaitOffer {
            token,
            delivery: offer.delivery,
            frame: offer.frame,
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn claim_for_wait_with_burst(&self, bypass_burst: bool) -> WaitClaim {
        self.claim_for_wait_ex(ClaimKind::Wait, bypass_burst, None, 0, None)
    }

    pub(crate) fn claim_for_wait_with_options(
        &self,
        bypass_burst: bool,
        max_items: Option<u32>,
        expected_epoch: u64,
        consumer: Option<&ConsumerAuth>,
    ) -> WaitClaim {
        self.claim_for_wait_ex(ClaimKind::Wait, bypass_burst, max_items, expected_epoch, consumer)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn claim_for_drain(&self) -> Result<Option<WaitOffer>, &'static str> {
        self.claim_for_drain_with_options(None, 0, None)
    }

    pub(crate) fn claim_for_drain_with_options(
        &self,
        max_items: Option<u32>,
        expected_epoch: u64,
        consumer: Option<&ConsumerAuth>,
    ) -> Result<Option<WaitOffer>, &'static str> {
        match self.claim_for_wait_ex(ClaimKind::Drain, true, max_items, expected_epoch, consumer) {
            WaitClaim::Offer(offer) => Ok(Some(offer)),
            WaitClaim::Exhausted => Err("sequence_exhausted"),
            WaitClaim::Refused(code) => Err(code),
            WaitClaim::CoalescingUntil(_) | WaitClaim::None => Ok(None),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn claim_for_wait(&self) -> Option<WaitOffer> {
        match self.claim_for_wait_ex(ClaimKind::Wait, true, None, 0, None) {
            WaitClaim::Offer(offer) => Some(offer),
            WaitClaim::CoalescingUntil(_)
            | WaitClaim::Exhausted
            | WaitClaim::Refused(_)
            | WaitClaim::None => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn ack_wait(
        &self,
        token: DeliveryClaimToken,
        items: &[InteractiveQueueItem],
    ) -> Result<(), TransportError> {
        self.ack_wait_ex(token, "", items, 0, None, None)
    }

    pub(crate) fn ack_wait_ex(
        &self,
        DeliveryClaimToken(token): DeliveryClaimToken,
        delivery_id: &str,
        items: &[InteractiveQueueItem],
        expected_epoch: u64,
        ack_item: Option<(&str, u64)>,
        consumer: Option<&ConsumerAuth>,
    ) -> Result<(), TransportError> {
        let result = self.commit_transition(
            CommitKind::Mandatory,
            |inner, s| {
                if expected_epoch != 0 && expected_epoch != s.epoch {
                    return Err(coded("stale_session"));
                }
                Self::check_consumer_wait_access(s, consumer).map_err(coded)?;
                if consumer.is_some() {
                    Self::check_wait_delivery_admitted(s)?;
                }
                let claimed_pairs: Vec<(String, u64)> = match inner.active_claim.as_ref() {
                    Some(claim)
                        if claim.token == token
                            && !claim.revoked
                            && claim.consumer_id.as_deref()
                                == consumer.map(|c| c.consumer_id.as_str())
                            && (delivery_id.is_empty()
                                || claim.delivery_id.as_deref() == Some(delivery_id))
                            && claim.items.len() == items.len()
                            && claim
                                .items
                                .iter()
                                .zip(items.iter())
                                .all(|((cid, crev), it)| cid == &it.id && *crev == it.rev) =>
                    {
                        claim.items.clone()
                    }
                    _ => return Err(coded("claim_not_owned")),
                };
                if let Some((ack_id, ack_rev)) = ack_item {
                    if claimed_pairs.len() != 1
                        || claimed_pairs[0].0 != ack_id
                        || claimed_pairs[0].1 != ack_rev
                    {
                        return Err(coded("claim_not_owned"));
                    }
                } else if consumer.is_some() {
                    return Err(coded("claim_not_owned"));
                }
                // For exact revision-bound / exclusive ACKs, require every claimed
                // `(id, rev)` to still exist live in `pending_interactive` so a
                // superseded revision (e.g. urgency upgrade `r1 -> r2`) can NEVER
                // commit an ACK receipt or active turn without dequeueing it!
                if consumer.is_some() || ack_item.is_some() {
                    let all_live = claimed_pairs.iter().all(|(cid, crev)| {
                        s.pending_interactive
                            .iter()
                            .any(|live| live.id == *cid && live.rev == *crev)
                    });
                    if !all_live {
                        return Err(coded("claim_not_owned"));
                    }
                }
                // Settle exact persisted `(id, rev)` pairs (never by ID alone!).
                let settled: HashSet<(&str, u64)> = claimed_pairs
                    .iter()
                    .map(|(id, rev)| (id.as_str(), *rev))
                    .collect();
                s.pending_interactive
                    .make_mut()
                    .retain(|i| !settled.contains(&(i.id.as_str(), i.rev)));
                if let Some(auth) = consumer
                    && let Some(cur) = s.exclusive_consumer.as_mut()
                    && cur.consumer_id == auth.consumer_id
                    && claimed_pairs.len() == 1
                {
                    cur.last_acked_delivery_id = delivery_id.to_owned();
                    cur.last_acked_item_id = claimed_pairs[0].0.clone();
                    cur.last_acked_item_rev = claimed_pairs[0].1;
                    cur.active_turn_id = claimed_pairs[0].0.clone();
                    cur.active_turn_rev = claimed_pairs[0].1;
                }
                prune_stale_pending_submits(s);
                if s.pending_interactive.is_empty() {
                    s.starvation = None;
                }
                Ok(())
            },
            |inner, ()| {
                if inner
                    .active_claim
                    .as_ref()
                    .is_some_and(|claim| claim.token == token)
                {
                    inner.active_claim = None;
                }
                inner.prune_tracking();
            },
        );
        if result.is_err() {
            self.release_claim(DeliveryClaimToken(token));
        } else {
            self.notify_waiters();
            self.wake.notify_one();
        }
        result
    }

    pub(crate) fn release_claim(&self, DeliveryClaimToken(token): DeliveryClaimToken) {
        let now_mono = Instant::now();
        // Merge unprotected keyed successors AND publish `active_claim = None`
        // inside ONE locked `commit_transition` so no concurrent waiter can
        // observe the released claim before duplicate reconciliation persists.
        // If persistence fails (e.g. `InvalidStateLock`), poison storage fail-
        // closed and release the dead claim token so it can neither strand the
        // queue nor expose unmerged duplicates before restart recovery!
        if self
            .commit_transition(
                CommitKind::Mandatory,
                |inner, s| {
                    let owns = inner
                        .active_claim
                        .as_ref()
                        .is_some_and(|claim| claim.token == token);
                    if !owns {
                        return Ok((false, Vec::new()));
                    }
                    let mut merged = Vec::new();
                    reconcile_keyed_duplicates_in_state(
                        s,
                        None,
                        &inner.uncertain_items,
                        &inner.submit_uncertain_items,
                        &mut merged,
                    );
                    Ok((true, merged))
                },
                |inner, (owns, merged)| {
                    if *owns {
                        inner.active_claim = None;
                        if !merged.is_empty() {
                            apply_reconciled_tracking(inner, merged, now_mono);
                        }
                    }
                },
            )
            .is_err()
        {
            let mut inner = self.lock();
            if inner
                .active_claim
                .as_ref()
                .is_some_and(|claim| claim.token == token)
            {
                inner.active_claim = None;
            }
            inner.poisoned = true;
        }
        self.notify_waiters();
        self.wake.notify_one();
    }

    fn effective_interactive_delivery(&self, state: &State) -> WireInteractiveDelivery {
        state
            .interactive_delivery
            .unwrap_or(self.cfg.interactive_delivery)
    }

    fn pty_delivery_allowed(&self, inner: &Inner, now: Instant) -> bool {
        self.effective_interactive_delivery(&inner.state) != WireInteractiveDelivery::WaitOnly
            && !attach_input_cooling_down(
                inner.last_attach_input_at,
                self.cfg.attach_input_cooldown,
                now,
            )
    }

    /// Drops `unstuck:*` items whose observation binding is already stale
    /// (e.g. invalidated by attach input or a workload switch) without reading
    /// or writing the PTY. Non-unstuck queued notices are never touched.
    fn drop_unbound_stale_unstuck_items(&self, items: &[InteractiveQueueItem]) {
        if !items.iter().any(|i| i.source.starts_with(UNSTUCK_SOURCE_PREFIX)) {
            return;
        }
        let stale: HashSet<String> = {
            let inner = self.lock();
            items
                .iter()
                .filter(|i| i.source.starts_with(UNSTUCK_SOURCE_PREFIX))
                .filter(|i| inner.unstuck_binding_current(&i.id).is_none())
                .map(|i| i.id.clone())
                .collect()
        };
        if stale.is_empty() {
            return;
        }
        let _ = self.commit_transition(
            CommitKind::Mandatory,
            |_, s| {
                s.pending_interactive
                    .make_mut()
                    .retain(|i| !stale.contains(&i.id));
                Ok(())
            },
            |inner, _| {
                inner.unstuck_bindings.retain(|id, _| !stale.contains(id));
            },
        );
    }

    fn build_interactive_probe(
        &self,
        inner: &Inner,
        now: Instant,
        counters: UnstuckCounters,
        ready: bool,
        screen_stable: bool,
        eligible_batch_due: bool,
    ) -> InteractiveProbe {
        let prompt = if inner.unstuck_counters() != counters {
            PromptEvidence::Unavailable
        } else if !ready {
            PromptEvidence::Ineligible
        } else if screen_stable {
            PromptEvidence::StableReady
        } else {
            PromptEvidence::CurrentReady
        };
        InteractiveProbe {
            guard: guard_of(&inner.state),
            oldest_pending_age_ms: inner.oldest_pending_age_ms(now),
            wait_subscribers: util::clamp_u32(
                i64::try_from(inner.waiters.len()).unwrap_or(i64::MAX),
            ),
            delivery_policy: if self.effective_interactive_delivery(&inner.state)
                == WireInteractiveDelivery::Auto
            {
                DeliveryPolicy::Auto
            } else {
                DeliveryPolicy::WaitOnly
            },
            attach_input_cooling_down: attach_input_cooling_down(
                inner.last_attach_input_at,
                self.cfg.attach_input_cooldown,
                now,
            ),
            host_available: !self.is_shutting_down() && !inner.poisoned,
            claim_available: inner.active_claim.is_none(),
            eligible_batch_due,
            child_authority: inner.child_authority(now),
            prompt,
        }
    }

    /// Tier-2: paste the coalesced queue when `core::decide_interactive` admits
    /// `DeliverNow` or `SelfHealIdleAndDeliver`, using a unified revocable
    /// owner-token claim and two-phase paste-before-Enter revalidation.
    pub(crate) async fn flush_interactive(&self) -> Result<bool, TransportError> {
        if self.has_waiters() {
            self.notify_waiters();
            return Ok(false);
        }
        let Some((interactive, sampled_epoch)) = self.interactive_with_epoch() else {
            return Ok(false);
        };
        let (items, cooling_down, counters) = {
            let inner = self.lock();
            if inner.workload_epoch != sampled_epoch {
                return Ok(false);
            }
            if self.effective_interactive_delivery(&inner.state)
                == WireInteractiveDelivery::WaitOnly
            {
                return Ok(false);
            }
            if inner.state.pending_interactive.is_empty() || inner.active_claim.is_some() {
                return Ok(false);
            }
            // Fast skip only when a hard guard that cannot self-heal is closed.
            let g = guard_of(&inner.state);
            if core::check_not_security_stopped(g).is_err()
                || core::check_not_stop_requested(g).is_err()
                || core::check_not_frozen(g).is_err()
                || core::check_fence_open(g.fence).is_err()
            {
                return Ok(false);
            }
            let cooling = attach_input_cooling_down(
                inner.last_attach_input_at,
                self.cfg.attach_input_cooldown,
                Instant::now(),
            );
            (
                inner.state.pending_interactive.as_slice().to_vec(),
                cooling,
                inner.unstuck_counters(),
            )
        };
        if cooling_down {
            self.drop_unbound_stale_unstuck_items(&items);
            return Ok(false);
        }
        // Tmux cannot mediate direct local `tmux attach` edits and `send-keys`
        // submission under one revocable owner token, nor can `capture-pane`
        // prove zero intervening output between snapshots. Hold automatic
        // Tier-2 PTY submission fail-closed on tmux (Tier-1 `wait`/`drain`
        // remains fully available; native PTY retains full automatic Tier-2).
        let Interactive::Native(session) = &interactive else {
            return Ok(false);
        };
        let (screen, seq) = session.capture_screen_with_seq();
        let output_seq = Some(seq);
        let (ready, reason) = unstuck::is_input_ready(&screen);
        let screen_stable = self.note_unstuck_screen(&screen, output_seq, None, counters);
        {
            let mut inner = self.lock();
            if inner.unstuck_counters() == counters {
                inner.last_prompt = Some(PromptObservation {
                    ready,
                    reason: reason.to_owned(),
                });
            }
        }
        let items = self.drop_stale_unstuck_items(items, &screen, ready);
        if items.is_empty() {
            return Ok(false);
        }

        // First core decision under host lock: may propose Hold, DeliverNow,
        // or SelfHealIdleAndDeliver.
        let initial_action = {
            let inner = self.lock();
            let screen_unchanged = match (&interactive, output_seq) {
                (Interactive::Native(s), Some(seq)) => s.current_screen_seq() == seq,
                _ => true,
            };
            if inner.workload_epoch != sampled_epoch || !screen_unchanged {
                PtyAction::Hold
            } else {
                let now = Instant::now();
                let burst_due = self.burst_deadline(&inner, now).is_none();
                let has_eligible = items.iter().any(|i| {
                    !inner.uncertain_items.contains(&i.id)
                        && (!i.source.starts_with(UNSTUCK_SOURCE_PREFIX)
                            || inner.unstuck_binding_current(&i.id).is_some())
                });
                let probe = self.build_interactive_probe(
                    &inner,
                    now,
                    counters,
                    ready,
                    screen_stable,
                    burst_due && has_eligible,
                );
                core::decide_interactive(probe).action
            }
        };

        if initial_action == PtyAction::Hold {
            return Ok(false);
        }

        if initial_action == PtyAction::SelfHealIdleAndDeliver {
            let healed_ok = self.commit(|inner, s| {
                let screen_unchanged = match (&interactive, output_seq) {
                    (Interactive::Native(sess), Some(seq)) => sess.current_screen_seq() == seq,
                    _ => true,
                };
                if inner.workload_epoch != sampled_epoch || !screen_unchanged {
                    return Ok(false);
                }
                let now = Instant::now();
                let burst_due = self.burst_deadline(inner, now).is_none();
                let has_eligible = s.pending_interactive.iter().any(|i| {
                    !inner.uncertain_items.contains(&i.id)
                        && (!i.source.starts_with(UNSTUCK_SOURCE_PREFIX)
                            || inner.unstuck_binding_current(&i.id).is_some())
                });
                let reprobe = self.build_interactive_probe(
                    inner,
                    now,
                    counters,
                    ready,
                    screen_stable,
                    burst_due && has_eligible,
                );
                if core::decide_interactive(reprobe).action != PtyAction::SelfHealIdleAndDeliver {
                    return Ok(false);
                }
                let healed = core::heal_busy_to_idle(guard_of(s)).map_err(core_err)?;
                apply_guard(s, healed);
                Ok(true)
            })?;
            if !healed_ok {
                return Ok(false);
            }
            self.append_host_log("tier2 event=self_heal_busy_to_idle");
        }

        // Atomically sanitize per item, persist a fixed-width `"pasted"` marker
        // reserving durable `state.json` capacity BEFORE writing any bytes to
        // the PTY, and install the unified revocable owner-token claim under
        // the host lock. Control-only items that sanitize to empty are excluded
        // from the batch (NEVER joined with `" | "` or settled) and preserved
        // verbatim in the queue for explicit Tier-1 delivery.
        struct Phase1Claimed {
            token: DeliveryClaimToken,
            claimed_items: Vec<InteractiveQueueItem>,
            claimed_revs: Vec<(String, u64)>,
            combined: String,
            empty_sanitized_ids: Vec<String>,
            workload_epoch: u64,
            attach_input_seq: u64,
            program_status_seq: u64,
            paste_epoch: Option<u64>,
        }
        enum Phase1Outcome {
            None,
            AllEmpty(Vec<String>),
            Claimed(Box<Phase1Claimed>),
        }

        let phase1_res = self.commit_transition(
            CommitKind::Mandatory,
            |inner, s| {
                let screen_unchanged = match (&interactive, output_seq) {
                    (Interactive::Native(sess), Some(seq)) => sess.current_screen_seq() == seq,
                    _ => true,
                };
                let now = Instant::now();
                let burst_due = self.burst_deadline(inner, now).is_none();
                let eligible_items: Vec<InteractiveQueueItem> = s
                    .pending_interactive
                    .iter()
                    .filter(|i| {
                        !inner.uncertain_items.contains(&i.id)
                            && (!i.source.starts_with(UNSTUCK_SOURCE_PREFIX)
                                || inner.unstuck_binding_current(&i.id).is_some())
                    })
                    .cloned()
                    .collect();
                let probe = self.build_interactive_probe(
                    inner,
                    now,
                    counters,
                    ready,
                    screen_stable,
                    burst_due && !eligible_items.is_empty(),
                );
                if inner.workload_epoch != sampled_epoch
                    || !screen_unchanged
                    || core::decide_interactive(probe).action != PtyAction::DeliverNow
                {
                    return Ok(Phase1Outcome::None);
                }
                let mut deliverable_items = Vec::new();
                let mut empty_sanitized_ids = Vec::new();
                let mut seen_parts = HashSet::new();
                let mut sanitized_parts = Vec::new();
                for item in eligible_items {
                    let clean = flatten(&crate::pty::sanitize_pty_paste_text(&item.prompt));
                    if clean.is_empty() {
                        empty_sanitized_ids.push(item.id);
                    } else {
                        if seen_parts.insert(clean.clone()) {
                            sanitized_parts.push(clean);
                        }
                        deliverable_items.push(item);
                    }
                }
                if deliverable_items.is_empty() {
                    return Ok(Phase1Outcome::AllEmpty(empty_sanitized_ids));
                }
                let token = inner.claim_token_next.checked_add(1)
                    .ok_or_else(|| coded("sequence_exhausted"))?;
                let claimed_revs: Vec<(String, u64)> = deliverable_items
                    .iter()
                    .map(|i| {
                        let rev = inner.item_revs.get(&i.id).copied().unwrap_or(i.rev);
                        (i.id.clone(), rev)
                    })
                    .collect();
                let pending_submit = PendingPtySubmit {
                    token,
                    items: deliverable_items
                        .iter()
                        .map(|i| PendingPtySubmitItem {
                            id: i.id.clone(),
                            rev: inner.item_revs.get(&i.id).copied().unwrap_or(i.rev),
                            created_at: i.created_at.clone(),
                            prompt_digest: item_content_digest(i),
                        })
                        .collect(),
                    created_at: util::now_rfc3339(),
                    phase: PendingSubmitPhase::Pasted,
                };
                prune_stale_pending_submits(s);
                s.pending_pty_submits.push(pending_submit);
                let workload_epoch = inner.workload_epoch;
                let attach_input_seq = inner.attach_input_seq;
                let program_status_seq = inner.program_status_seq;
                let paste_epoch = Some(session.current_input_epoch());
                Ok(Phase1Outcome::Claimed(Box::new(Phase1Claimed {
                    token: DeliveryClaimToken(token),
                    claimed_items: deliverable_items,
                    claimed_revs,
                    combined: sanitized_parts.join(" | "),
                    empty_sanitized_ids,
                    workload_epoch,
                    attach_input_seq,
                    program_status_seq,
                    paste_epoch,
                })))
            },
            |inner, outcome| match outcome {
                Phase1Outcome::None => {}
                Phase1Outcome::AllEmpty(ids) => {
                    for id in ids {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some("empty_sanitized_payload".to_owned());
                }
                Phase1Outcome::Claimed(c) => {
                    inner.claim_token_next = inner.claim_token_next.max(c.token.0);
                    for id in &c.empty_sanitized_ids {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.active_claim = Some(ActiveDeliveryClaim {
                        token: c.token.0,
                        kind: ClaimKind::Pty,
                        items: c.claimed_revs.clone(),
                        consumer_id: None,
                        delivery_id: None,
                        workload_epoch: c.workload_epoch,
                        attach_input_seq: c.attach_input_seq,
                        program_status_seq: c.program_status_seq,
                        revoked: false,
                    });
                }
            },
        );

        let claimed = match phase1_res {
            Ok(Phase1Outcome::None) => return Ok(false),
            Ok(Phase1Outcome::AllEmpty(ids)) => {
                self.append_host_log(&format!(
                    "tier2 event=empty_sanitized_payload_preserved count={}",
                    ids.len()
                ));
                return Ok(false);
            }
            Ok(Phase1Outcome::Claimed(c)) => {
                if !c.empty_sanitized_ids.is_empty() {
                    self.append_host_log(&format!(
                        "tier2 event=empty_sanitized_payload_preserved count={}",
                        c.empty_sanitized_ids.len()
                    ));
                }
                *c
            }
            Err(err) if err.code() == "state_capacity_exceeded" => {
                self.lock().last_delivery_error = Some(err.code().to_owned());
                return Ok(false);
            }
            Err(err) => {
                self.lock().last_delivery_error = Some(err.code().to_owned());
                return Err(err);
            }
        };

        let Phase1Claimed {
            token: owner,
            claimed_items,
            claimed_revs,
            combined,
            empty_sanitized_ids: _,
            workload_epoch,
            attach_input_seq,
            program_status_seq,
            paste_epoch,
        } = claimed;
        let token = owner.0;
        let mut claim_guard = LocalClaimGuard::new(self, owner);

        let write_timeout = if self.cfg.io_timeout.is_zero() {
            Duration::from_secs(5)
        } else {
            self.cfg.io_timeout
        };

        // Phase 1: bracketed paste text (epoch-serialized + writer-completion confirmed).
        let paste_res = session
            .paste_text(&combined, paste_epoch, write_timeout)
            .await;
        let settle = match paste_res {
            Ok(PasteOutcome::Pasted { settle }) => settle,
            Ok(PasteOutcome::EmptySanitizedPayload) => {
                // Defensive guard: 0 bytes written; remove reserved `"pasted"`
                // marker and preserve verbatim notices for Tier-1 delivery.
                let _ = self.commit(|inner, s| {
                    retain_without_claimed_submit(s, token, &claimed_revs);
                    for (id, _) in &claimed_revs {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some("empty_sanitized_payload".to_owned());
                    Ok(())
                });
                self.append_host_log(&format!(
                    "tier2 event=empty_sanitized_payload_preserved count={}",
                    claimed_revs.len()
                ));
                return Ok(false);
            }
            Err(err)
                if matches!(
                    err.code(),
                    "pty_write_cancelled" | "pty_write_stalled" | "native_session_closed"
                ) =>
            {
                // Writer confirmed 0 bytes reached the PTY: release ONLY this
                // submission's `"pasted"` reservation marker.
                let cancelled = err.code() == "pty_write_cancelled";
                let _ = self.commit(|inner, s| {
                    retain_without_claimed_submit(s, token, &claimed_revs);
                    if !cancelled {
                        inner.last_delivery_error = Some(err.code().to_owned());
                    }
                    Ok(())
                });
                if cancelled {
                    self.append_host_log(&format!(
                        "tier2 event=paste_cancelled_before_write count={}",
                        claimed_revs.len()
                    ));
                    return Ok(false);
                }
                return Err(err);
            }
            Err(err) => {
                // Partial paste may have reached the PTY: keep the `"pasted"`
                // marker on disk so blind Tier-2 re-paste stays suppressed
                // across restart while explicit Tier-1 recovery stays open.
                {
                    let mut inner = self.lock();
                    for (id, _) in &claimed_revs {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some(err.code().to_owned());
                }
                return Err(err);
            }
        };

        if !settle.is_zero() {
            let mut shutdown = self.shutdown_rx();
            tokio::select! {
                () = tokio::time::sleep(settle) => {}
                () = util::until_true(&mut shutdown) => {}
            }
        }

        // Phase 2 gate: revalidate claim, guards, waiters, attach input,
        // child authority, item revisions, and workload epoch right before
        // submitting Enter, and flip the pre-reserved `"pasted"` marker in-place
        // to `"submit"` (identical 6-byte wire width, zero state growth) BEFORE
        // sending Enter so a crash before Phase 3 cannot blindly replay.
        let commit_res = self.commit(|inner, s| {
            let now = Instant::now();
            let ok = !self.is_shutting_down()
                && !inner.poisoned
                && inner.active_claim.as_ref().is_some_and(|c| {
                    c.token == token
                        && !c.revoked
                        && c.workload_epoch == workload_epoch
                        && c.attach_input_seq == attach_input_seq
                        && c.program_status_seq == program_status_seq
                })
                && inner.workload_epoch == workload_epoch
                && inner.attach_input_seq == attach_input_seq
                && inner.program_status_seq == program_status_seq
                && inner.osc_input_dirty != Some(InputState::Busy)
                && inner.child_authority(now) != ChildAuthority::InhibitsInput
                && inner.waiters.is_empty()
                && self.pty_delivery_allowed(inner, now)
                && core::admit_delivery(guard_of(s)).is_ok()
                && claimed_revs
                    .iter()
                    .all(|(id, rev)| inner.item_revs.get(id).copied() == Some(*rev))
                && claimed_items.iter().all(|i| {
                    !i.source.starts_with(UNSTUCK_SOURCE_PREFIX)
                        || inner.unstuck_binding_current(&i.id).is_some()
                });
            if !ok {
                for (id, _) in &claimed_revs {
                    inner.uncertain_items.insert(id.clone());
                }
                inner.last_delivery_error = Some("submit_aborted_before_enter".to_owned());
                return Ok(None);
            }
            let Some(marker) = s
                .pending_pty_submits
                .iter_mut()
                .find(|p| pending_submit_matches_claimed(p, token, &claimed_revs))
            else {
                for (id, _) in &claimed_revs {
                    inner.uncertain_items.insert(id.clone());
                }
                inner.last_delivery_error = Some("submit_aborted_before_enter".to_owned());
                return Ok(None);
            };
            marker.phase = PendingSubmitPhase::Submit;
            Ok(Some(Some(session.current_input_epoch())))
        });
        let enter_epoch = match commit_res {
            Ok(Some(epoch)) => epoch,
            Ok(None) => {
                self.append_host_log(&format!(
                    "tier2 event=submit_aborted_before_enter count={} uncertain=true",
                    claimed_revs.len()
                ));
                return Ok(false);
            }
            Err(err) => {
                // Phase 1 text was already pasted into the PTY while Enter was
                // definitely NOT sent; the `"pasted"` marker remains on disk.
                {
                    let mut inner = self.lock();
                    for (id, _) in &claimed_revs {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some(err.code().to_owned());
                }
                self.append_host_log(&format!(
                    "tier2 event=submit_marker_commit_failed err={} count={}",
                    err.code(),
                    claimed_revs.len()
                ));
                return Err(err);
            }
        };

        // Phase 2: submit Enter (write_gate epoch-serialized + writer-completion confirmed).
        let enter_res = session.submit_enter(enter_epoch, write_timeout).await;
        if let Err(err) = enter_res {
            let definitely_unsent = matches!(
                err.code(),
                "pty_write_cancelled" | "pty_write_stalled" | "native_session_closed" | "tmux_pane_unavailable"
            );
            let cancelled = err.code() == "pty_write_cancelled";
            if definitely_unsent {
                // Enter never reached the PTY, while Phase 1 text did: flip
                // ONLY this submission's marker back from `"submit"` to
                // `"pasted"` (exact 6-byte swap) so Tier-1 `wait`/`drain` can
                // cleanly recover across restarts while blind Tier-2 re-paste
                // remains suppressed and earlier unresolved markers stay intact.
                let downgraded = self.commit(|inner, s| {
                    for sub in &mut s.pending_pty_submits {
                        if pending_submit_matches_claimed(sub, token, &claimed_revs) {
                            sub.phase = PendingSubmitPhase::Pasted;
                        }
                    }
                    if let Some(legacy) = s.pending_pty_submit.as_mut()
                        && pending_submit_matches_claimed(legacy, token, &claimed_revs)
                    {
                        legacy.phase = PendingSubmitPhase::Pasted;
                    }
                    for (id, _) in &claimed_revs {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some(err.code().to_owned());
                    Ok(())
                });
                if downgraded.is_err() {
                    let mut inner = self.lock();
                    for (id, _) in &claimed_revs {
                        inner.uncertain_items.insert(id.clone());
                    }
                    inner.last_delivery_error = Some(err.code().to_owned());
                }
            } else {
                let mut inner = self.lock();
                for (id, _) in &claimed_revs {
                    inner.uncertain_items.insert(id.clone());
                    inner.submit_uncertain_items.insert(id.clone());
                }
                inner.last_delivery_error = Some(err.code().to_owned());
            }
            self.append_host_log(&format!(
                "tier2 event={} err={} count={}",
                if cancelled {
                    "submit_enter_cancelled"
                } else if definitely_unsent {
                    "submit_enter_unsent"
                } else {
                    "submit_enter_uncertain"
                },
                err.code(),
                claimed_revs.len()
            ));
            if cancelled {
                return Ok(false);
            }
            return Err(err);
        }

        // Phase 3: settle ONLY this submission's claimed `(id, rev)` entries
        // and remove ONLY its matching `(token, claimed_revs)` marker so any
        // earlier unresolved ambiguous submission remains durably protected.
        let claimed_map: HashMap<&str, u64> = claimed_revs
            .iter()
            .map(|(id, rev)| (id.as_str(), *rev))
            .collect();
        self.commit_transition(
            CommitKind::Mandatory,
            |inner, s| {
                s.pending_interactive.make_mut().retain(|i| {
                    let cur_rev = inner.item_revs.get(&i.id).copied().unwrap_or(i.rev);
                    claimed_map.get(i.id.as_str()).copied() != Some(cur_rev)
                });
                retain_without_claimed_submit(s, token, &claimed_revs);
                prune_stale_pending_submits(s);
                if s.pending_interactive.is_empty() {
                    s.starvation = None;
                }
                let g = core::set_input_state(guard_of(s), InputState::Busy).map_err(core_err)?;
                apply_guard(s, g);
                // Host-submitted prompt supersedes any stale child idle/done/error
                // authority so a subsequent tick cannot revert Busy back to Idle.
                if inner.program_status.as_ref().is_some_and(|p| {
                    matches!(
                        p.state,
                        sanctuary_wire::Osc7501State::Idle
                            | sanctuary_wire::Osc7501State::Done
                            | sanctuary_wire::Osc7501State::Error
                    )
                }) {
                    inner.program_status_from_child = false;
                    inner.program_status_at = None;
                    inner.osc_input_dirty = None;
                    inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
                }
                Ok(())
            },
            |inner, ()| {
                if inner
                    .active_claim
                    .as_ref()
                    .is_some_and(|claim| claim.token == token)
                {
                    inner.active_claim = None;
                }
                inner.last_delivery_error = None;
                inner.prune_tracking();
            },
        )?;
        claim_guard.disarm();
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Control operations
    // -----------------------------------------------------------------------

    pub(crate) async fn op_enqueue(&self, req: &Request) -> Result<Vec<i64>, TransportError> {
        self.op_enqueue_with_source(req, "enqueue").await
    }

    async fn op_enqueue_with_source(
        &self,
        req: &Request,
        interactive_source: &str,
    ) -> Result<Vec<i64>, TransportError> {
        let mut notice = req.notice.clone();
        if notice.coalesced_count != 0 {
            return Err(coded("invalid_notice"));
        }
        let keyed = !notice.coalesce_key.is_empty();
        if keyed {
            sanctuary_wire::CoalesceKey::parse(&notice.coalesce_key).map_err(coded)?;
            if !notice.id.is_empty() {
                return Err(coded("conflicting_id_and_coalesce_key"));
            }
            if !notice.prompt.is_empty() && !notice.reference.is_empty() {
                return Err(coded("conflicting_prompt_input"));
            }
            let seq = self
                .keyed_id_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(1);
            notice.id = format!("ck-{}-{seq}", util::now_nanos());
        } else if notice.interrupt {
            notice.urgent = true;
        }
        let state = self.snapshot();
        self.check_external(&state, features(&state).external_prompt)?;
        validate_notice(&notice).map_err(|e| match e {
            sanctuary_wire::NoticeError::InvalidCoalesceKey => coded("invalid_coalesce_key"),
            _ => coded("invalid_notice"),
        })?;
        let waiters = self.has_waiters();
        let interactive_route = self.interactive_active() || waiters;
        if interactive_route {
            let prompt = if notice.prompt.is_empty() {
                notice.reference.clone()
            } else {
                notice.prompt.clone()
            };
            self.check_input_guard(interactive_source, &prompt)?;
            if !notice.prompt.is_empty() && !notice.reference.is_empty() {
                self.check_input_guard(interactive_source, &notice.reference)?;
            }
            // Admit the notice BEFORE attempting any PTY preemption, atomically
            // reserving a `ClaimKind::Preempt` claim under the admission lock
            // so Tier-2 delivery cannot start before `<Esc>` completes or cancels.
            let preempt = self.enqueue_interactive_ex(
                Some(&notice.id),
                interactive_source,
                &prompt,
                notice.urgent,
                notice.interrupt,
                notice.interrupt,
                &notice.coalesce_key,
                notice.preserve_prompt,
            )?;
            if let Some((token, interactive, expected)) = preempt {
                let _preempt_guard = LocalClaimGuard::new(self, token);
                let write_timeout = if self.cfg.io_timeout.is_zero() {
                    Duration::from_secs(5)
                } else {
                    self.cfg.io_timeout
                };
                match &interactive {
                    Interactive::Native(s) => {
                        if let Some(exp) = expected {
                            // Hold `ClaimKind::Preempt` until the PTY writer
                            // thread confirms `<Esc>` was written or cancelled.
                            if let Err(err) =
                                s.send_keys_confirmed("<Esc>", exp, write_timeout).await
                            {
                                self.append_host_log(&format!(
                                    "interrupt event=preempt_esc_failed err={}",
                                    err.code()
                                ));
                            }
                        }
                    }
                    Interactive::Tmux(_) => {
                        self.append_host_log("interrupt event=tmux_preempt_held_unmediated");
                    }
                }
                drop(_preempt_guard);
            } else if notice.interrupt
                && matches!(self.lock().interactive, Some(Interactive::Tmux(_)))
            {
                self.append_host_log("interrupt event=tmux_preempt_held_unmediated");
            }
            return Ok(Vec::new());
        }
        let routed_ref = effective_reference(&notice);
        self.check_input_guard(interactive_source, routed_ref)?;
        if !notice.prompt.is_empty() && !notice.reference.is_empty() {
            self.check_input_guard(interactive_source, &notice.prompt)?;
        }
        let rec = self.enqueue_record(notice)?;
        let interrupt = rec.effective_interrupt || rec.notice.interrupt;
        let mut interrupted = Vec::new();
        let me = i64::from(std::process::id());
        let (allow_sigint, runner_pid) = {
            let inner = self.lock();
            (
                interrupt && Self::wait_delivery_admitted(&inner.state),
                inner.state.runner_pid,
            )
        };
        // Never signal descendants of the host's own PID (in-process nop runner).
        if allow_sigint && runner_pid > 1 && runner_pid != me {
            let descendants = util::descendant_pids(runner_pid).await;
            let still_allowed = {
                let inner = self.lock();
                !self.is_shutting_down()
                    && !inner.poisoned
                    && Self::wait_delivery_admitted(&inner.state)
                    && inner.state.runner_pid == runner_pid
            };
            if still_allowed {
                for pid in descendants {
                    if pid > 1
                        && pid != me
                        && pid != runner_pid
                        && let Ok(raw) = i32::try_from(pid)
                        && nix::sys::signal::kill(
                            nix::unistd::Pid::from_raw(raw),
                            nix::sys::signal::Signal::SIGINT,
                        )
                        .is_ok()
                    {
                        interrupted.push(pid);
                    }
                }
            }
        }
        Ok(interrupted)
    }

    /// Routes one validated `attachment-ingress/v1` event through the exact
    /// same `op_enqueue` path used by UDS `enqueue` RPCs, stamping the
    /// authoritative host-bound stream identity (`ingress:<slot>:<provider>`)
    /// onto `source` and `reference` and scoping idempotency and `Notice.id`
    /// per `(slot, provider, event.id)` (`DIR-086`).
    pub(crate) async fn enqueue_ingress_event(
        &self,
        slot: &str,
        provider: &str,
        event: IngressEvent,
    ) -> Result<(), TransportError> {
        const MAX_INGRESS_SEEN_IDS: usize = 512;
        let stream_id = ingress_stream_id(slot, provider);
        let seen_key = ingress_seen_key(slot, provider, &event.id);
        let digest = {
            let mut hasher = Sha256::new();
            hasher.update(event.prompt.as_bytes());
            hasher.update([0u8]);
            hasher.update(event.reference.as_bytes());
            hasher.update([0u8, u8::from(event.urgent)]);
            hex::encode(hasher.finalize())
        };
        {
            let inner = self.lock();
            if let Some(prev) = inner.ingress_seen_digests.get(&seen_key) {
                return if *prev == digest {
                    Ok(())
                } else {
                    Err(coded("request_conflict"))
                };
            }
        }
        let notice_id = ingress_notice_id(slot, provider, &event.id);
        let reference = ingress_reference(slot, provider, &event.reference);
        let state = self.snapshot();
        let req = Request {
            op: "enqueue".to_owned(),
            execution: state.execution,
            epoch: state.epoch,
            notice: Notice {
                id: notice_id,
                reference,
                prompt: event.prompt,
                urgent: event.urgent,
                interrupt: false,
                ..Notice::default()
            },
            ..Request::default()
        };
        self.op_enqueue_with_source(&req, &stream_id).await?;
        let mut inner = self.lock();
        if inner
            .ingress_seen_digests
            .insert(seen_key.clone(), digest)
            .is_none()
        {
            inner.ingress_seen_order.push_back(seen_key);
            while inner.ingress_seen_order.len() > MAX_INGRESS_SEEN_IDS {
                if let Some(old) = inner.ingress_seen_order.pop_front() {
                    inner.ingress_seen_digests.remove(&old);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn op_fence(&self, release: bool) -> Result<(), TransportError> {
        if release && self.lock().state.fence == Some(WireFence::Unknown) {
            if self.poll_runner_output(true).await {
                return Ok(());
            }
            // If zero unknown records remain in flight, allow verified
            // reconciliation of a healthy runner via `core::reconcile_fence`.
            if unknown_in_flight(&self.snapshot()) == 0 && self.runner_is_healthy().await {
                let reconciled = self.commit(|_, s| {
                    if s.fence != Some(WireFence::Unknown) || unknown_in_flight(s) != 0 {
                        return Ok(false);
                    }
                    let g = core::reconcile_fence(guard_of(s), true, 0).map_err(core_err)?;
                    apply_guard(s, g);
                    Ok(g.fence == Fence::Open)
                })?;
                if reconciled {
                    self.notify_waiters();
                    self.wake.notify_one();
                    return Ok(());
                }
            }
        }
        let held_notice = self.commit(|_, s| {
            let prev = s.fence;
            let g = guard_of(s);
            let next = if release {
                core::release_fence(g)
            } else {
                core::hold_fence(g)
            }
            .map_err(core_err)?;
            apply_guard(s, next);
            let queued = s
                .records
                .iter()
                .filter(|r| r.state == WireRecordState::Queued)
                .count();
            Ok((
                !release && prev != Some(WireFence::Held),
                s.epoch,
                s.sequence,
                queued,
            ))
        })?;
        if held_notice.0 {
            let (_, epoch, seq, queued) = held_notice;
            self.fire_event(
                "intervention_needed",
                &format!("fence:held:{epoch}:seq{seq}"),
                &format!(
                    "fence transitioned to held (queued={queued}); queue dispatch paused until release"
                ),
            );
        }
        if release {
            // A released fence may unblock a parked Tier-1 waiter or headless queue.
            self.notify_waiters();
            self.wake.notify_one();
        }
        Ok(())
    }

    pub(crate) fn op_observe(&self, offset: i64) -> (RunnerResponse, bool, i64) {
        let (base, end, start, data_headless, native, instance, epoch, pid, writes) = {
            let inner = self.lock();
            let base = inner.output_base;
            let end = base + i64::try_from(inner.output_log.len()).unwrap_or(0);
            let start = offset.clamp(base, end);
            let from = usize::try_from(start - base).unwrap_or(0);
            let native = match inner.interactive.as_ref() {
                Some(Interactive::Native(session)) => Some(session.clone()),
                _ => None,
            };
            let data_headless = if native.is_none() {
                inner.output_log[from..].to_vec()
            } else {
                Vec::new()
            };
            (
                base,
                end,
                start,
                data_headless,
                native,
                inner.state.runner_instance.clone(),
                inner.state.epoch,
                inner.state.runner_pid,
                inner.runner_writes,
            )
        };
        let (data, is_native) = match native {
            Some(session) => (session.replay(), true),
            None => (data_headless, false),
        };
        (
            RunnerResponse {
                protocol_version: sanctuary_wire::RUNNER_PROTOCOL_VERSION,
                write_receipt_version: sanctuary_wire::RUNNER_WRITE_RECEIPT_VERSION,
                code: "ok".to_owned(),
                instance,
                epoch,
                pid,
                data: GoBytes::from(data),
                offset: end,
                base_offset: base,
                at_tail: true,
                writes,
                ..RunnerResponse::default()
            },
            is_native,
            start,
        )
    }

    /// `stop`: core `request_stop`, stop runner (term -> SIGTERM -> SIGKILL)
    /// and any native PTY child, then exit the host loop.
    pub(crate) async fn op_stop(&self) -> Result<RunnerResponse, TransportError> {
        self.commit(|_, s| {
            apply_guard(s, core::request_stop(guard_of(s)));
            Ok(())
        })?;
        let mut result = RunnerResponse {
            code: "stopped".to_owned(),
            ..RunnerResponse::default()
        };
        {
            let mut link = self.runner.lock().await;
            if let Some(link) = link.as_mut() {
                let req = runner_req("stop", &self.cfg.execution, link.epoch);
                result = link.client.call(&req).await?;
            }
        }
        let _ = self.poll_runner_output(true).await;
        if let Some(Interactive::Native(session)) = self.interactive() {
            session.stop(Duration::from_secs(3)).await?;
        }
        if let Some(Interactive::Tmux(tmux)) = self.interactive()
            && self.cfg.cmd.is_some() {
                let _ = tmux.stop().await;
            }
        self.stop_ingress().await;
        self.trigger_shutdown();
        Ok(result)
    }

    fn goal_auth(&self, token: &str) -> Result<GoalAuthority, TransportError> {
        let is_self = self.verify_self(token);
        let s = self.snapshot();
        let f = features(&s);
        if is_self && f.agent_self_goals {
            return Ok(GoalAuthority::SelfToken);
        }
        self.check_external(&s, f.external_goals)?;
        Ok(GoalAuthority::External)
    }

    pub(crate) fn op_goal_set(&self, req: &Request) -> Result<(), TransportError> {
        let authority = self.goal_auth(&req.self_token)?;
        let Some(goal) = req.goal.as_ref() else {
            return Err(coded("invalid_goal_objective"));
        };
        if !features(&self.snapshot()).goal_chain {
            return Err(coded("goal_chain_disabled"));
        }
        let status = build_goal(goal, authority)?;
        self.commit_admission_then(
            |_, s| {
                s.goal = Some(status);
                Ok(())
            },
            |inner, ()| {
                inner.check_result = None;
                inner.last_nudge = None;
            },
        )?;
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) fn op_goal_clear(&self, req: &Request) -> Result<(), TransportError> {
        self.goal_auth(&req.self_token)?;
        self.commit(|inner, s| {
            inner.check_result = None;
            s.goal = None;
            Ok(())
        })
    }

    pub(crate) async fn op_goal_advance(&self, req: &Request) -> Result<(), TransportError> {
        self.goal_auth(&req.self_token)?;
        let (check, tag) = {
            let s = &self.lock().state;
            let goal = s.goal.as_ref().ok_or_else(|| coded("goal_not_active"))?;
            core::check_goal_active(goal.state.into()).map_err(core_err)?;
            let idx = usize::try_from(goal.current_index).unwrap_or(usize::MAX);
            let step = goal.steps.get(idx).ok_or_else(|| coded("goal_not_active"))?;
            (step.check_cmd.clone(), GoalTag::of(goal))
        };
        let (ok, reason) = if check.trim().is_empty() {
            (true, String::new())
        } else {
            run_check(&check, &self.cfg.workspace).await
        };
        self.advance_goal(&tag, ok, &reason)
    }

    /// Applies the core `goal_advance` verdict and its follow-up effects,
    /// only to the exact goal step `tag` was evaluated for (a goal replaced
    /// or advanced meanwhile refuses with `goal_not_active`).
    fn advance_goal(&self, tag: &GoalTag, ok: bool, reason: &str) -> Result<(), TransportError> {
        let outcome = self.commit(|_, s| {
            let Some(goal) = s.goal.as_mut() else {
                return Err(coded("goal_not_active"));
            };
            if !tag.matches(goal) {
                return Err(coded("goal_not_active"));
            }
            let out = match core::goal_advance(goal_chain(goal), ok) {
                Ok(out) => out,
                Err(core::CoreError::GoalPredicateUnmet) => {
                    goal.predicate_satisfied = false;
                    goal.last_reason = reason.to_owned();
                    return Ok(Err(TransportError::coded(
                        "goal_predicate_unmet",
                        format!("goal_predicate_unmet:{reason}"),
                    )));
                }
                Err(e) => return Err(core_err(e)),
            };
            apply_chain(goal, out.state);
            goal.predicate_satisfied = true;
            goal.last_reason = String::new();
            Ok(Ok((out.action, goal.clone())))
        })?;
        let (action, goal) = outcome?;
        self.lock().check_result = None;
        let total = goal.steps.len();
        match action {
            GoalAction::AdvanceStep => {
                self.route("goal", internal_notice("goal", &step_prompt(&goal)), false)?;
                let key = format!("goal_step:{}:{}", goal.spec.id, goal.current_index);
                let detail = format!("advanced to step {}/{total}", goal.current_index + 1);
                self.fire_event("goal_step", &key, &detail);
            }
            GoalAction::CompleteGoal => {
                let key = format!("goal_completed:{}", goal.spec.id);
                self.fire_event("goal_completed", &key, "goal chain completed");
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) async fn op_switch_mode(&self, req: &Request) -> Result<(), TransportError> {
        let mode = req.parsed_mode().ok_or_else(|| coded("invalid_mode"))?;
        let backend = if req.interactive_backend.is_empty() {
            WireInteractiveBackend::Native
        } else {
            req.parsed_interactive_backend()
                .ok_or_else(|| coded("invalid_interactive_backend"))?
        };
        let s = self.snapshot();
        self.check_external(&s, features(&s).live_mode_switch)?;
        let current = s.mode.unwrap_or_default();
        if current == mode
            && (mode == WireMode::Headless || s.interactive_backend == Some(backend))
        {
            return Ok(());
        }
        // Preflight the newly selected target before stopping the running
        // workload or committing mode/epoch changes so invalid endpoints fail
        // closed with the original workload intact.
        if mode == WireMode::Headless {
            sanctuary_store::SocketPath::parse(&self.cfg.runner_socket)?;
        }
        // Tear down the old workload.
        if let Some(Interactive::Native(session)) = self.interactive() {
            session.stop(Duration::from_secs(2)).await?;
        }
        self.lock().interactive = None;
        self.bump_interactive_gen();
        {
            let mut inner = self.lock();
            inner.program_status = None;
            inner.program_status_from_child = false;
            inner.program_status_at = None;
            inner.osc_input_dirty = None;
            inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
        }
        let execution = self.cfg.execution.clone();
        let new_epoch = self.commit(|_, s| {
            s.epoch = s.epoch.checked_add(1).ok_or_else(|| coded("sequence_exhausted"))?;
            s.mode = Some(mode);
            if mode == WireMode::Interactive {
                s.interactive_backend = Some(backend);
                s.interactive_delivery = Some(self.cfg.interactive_delivery);
                if backend == WireInteractiveBackend::Tmux && s.tmux_session.is_empty() {
                    s.tmux_session = format!("sanctuary-{execution}");
                }
            } else {
                s.interactive_backend = None;
                s.interactive_delivery = None;
            }
            Ok(s.epoch)
        })?;
        {
            let mut link = self.runner.lock().await;
            if let Some(l) = link.as_mut() {
                let _ = l
                    .client
                    .call(&runner_req("release", &execution, l.epoch))
                    .await;
                let resp = l
                    .client
                    .call(&runner_req("claim", &execution, new_epoch))
                    .await?;
                if resp.code != "ok" {
                    *link = None;
                } else {
                    l.epoch = new_epoch;
                }
            }
        }
        if mode == WireMode::Interactive {
            self.start_interactive().await?;
        } else {
            self.ensure_runner().await?;
        }
        self.wake.notify_one();
        Ok(())
    }

    /// External hook/reminder mutation is refused in `locked` access
    /// (`SPEC-003`); the in-process supervisor hook never takes this path.
    fn check_external_mutation(&self) -> Result<(), TransportError> {
        let s = self.snapshot();
        self.check_external(&s, true)
    }

    pub(crate) fn op_hook_add(&self, req: &Request) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        let mut hook = req.hook.clone().ok_or_else(|| coded("invalid_wake_hook"))?;
        hook.id = hook.id.trim().to_owned();
        if hook.id.is_empty() {
            hook.id = format!("hook-{}", util::random_hex(6));
        }
        if !sanctuary_wire::is_scalar(&hook.id) || hook.events.is_empty() {
            return Err(coded("invalid_wake_hook"));
        }
        let mask = event_mask(&hook.events)?;
        if mask == 0 {
            return Err(coded("invalid_wake_hook"));
        }
        if hook.target_execution.is_empty()
            && hook.target_socket.is_empty()
            && hook.tmux_session.is_empty()
            && hook.command.is_empty()
        {
            return Err(coded("invalid_wake_hook"));
        }
        if !hook.target_execution.is_empty() {
            sanctuary_wire::ExecutionId::parse(&hook.target_execution)
                .map_err(|_| coded("invalid_wake_hook"))?;
        }
        if !hook.target_socket.is_empty() {
            sanctuary_store::SocketPath::parse(std::path::Path::new(&hook.target_socket))
                .map_err(|_| coded("invalid_wake_hook"))?;
        }
        hook.fired_count = 0;
        hook.last_fired_at = String::new();
        hook.last_trigger_key = String::new();
        hook.last_delivery_error = String::new();
        let id = hook.id.clone();
        self.commit_admission_then(
            |_, s| {
                let hooks = s.wake_hooks.make_mut();
                hooks.retain(|h| h.id != hook.id);
                if hooks.len() >= MAX_HOOKS {
                    return Err(coded("queue_capacity_exceeded"));
                }
                hooks.push(hook);
                Ok(())
            },
            |inner, ()| {
                inner.hook_gen_next = inner.hook_gen_next.saturating_add(1);
                inner.hook_gen.insert(id, inner.hook_gen_next);
            },
        )
    }

    pub(crate) fn op_hook_remove(&self, id: &str) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        self.commit(|inner, s| {
            let hooks = s.wake_hooks.make_mut();
            let before = hooks.len();
            hooks.retain(|h| h.id != id);
            if hooks.len() == before {
                return Err(coded("wake_hook_not_found"));
            }
            inner.hook_gen.remove(id);
            Ok(())
        })
    }

    pub(crate) fn op_hook_clear(&self) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        self.commit(|inner, s| {
            s.wake_hooks = GoSlice::default();
            inner.hook_gen.clear();
            Ok(())
        })
    }

    pub(crate) fn op_reminder_add(&self, req: &Request) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        let mut r = req.reminder.clone().ok_or_else(|| coded("invalid_reminder"))?;
        r.id = r.id.trim().to_owned();
        if r.id.is_empty() {
            r.id = format!("rem{}", util::random_hex(4));
        }
        r.prompt = r.prompt.trim().to_owned();
        if !sanctuary_wire::is_scalar(&r.id)
            || r.prompt.is_empty()
            || r.every_seconds < 0
            || r.after_seconds < 0
        {
            return Err(coded("invalid_reminder"));
        }
        if !r.trigger_event.is_empty() {
            let ev = WakeEvent::parse(&r.trigger_event).ok_or_else(|| coded("invalid_reminder"))?;
            if ev == WakeEvent::Wildcard {
                return Err(coded("invalid_reminder"));
            }
            r.trigger_event = ev.as_str().to_owned();
        }
        if r.after_seconds > 0 && r.every_seconds == 0 {
            r.once = true;
        }
        r.enabled = true;
        r.fired_count = 0;
        r.last_fired_at = String::new();
        r.next_fire_at = String::new();
        let rs = reminder_state(&r);
        core::validate_reminder_schedule(rs).map_err(|_| coded("invalid_reminder"))?;
        if core::is_timed_reminder(rs) {
            let armed = core::arm_reminder(rs, util::now_ms()).map_err(core_err)?;
            r.next_fire_at = util::rfc3339_from_ms(armed.next_fire_ms);
        }
        self.commit_admission(|_, s| {
            let list = s.reminders.make_mut();
            list.retain(|x| x.id != r.id);
            if list.len() >= MAX_REMINDERS {
                return Err(coded("queue_capacity_exceeded"));
            }
            list.push(r);
            Ok(())
        })
    }

    pub(crate) fn op_reminder_remove(&self, id: &str) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        self.commit(|_, s| {
            let list = s.reminders.make_mut();
            let before = list.len();
            list.retain(|r| r.id != id);
            if list.len() == before {
                return Err(coded("reminder_not_found"));
            }
            Ok(())
        })
    }

    pub(crate) fn op_reminder_clear(&self) -> Result<(), TransportError> {
        self.check_external_mutation()?;
        self.commit(|_, s| {
            s.reminders = GoSlice::default();
            Ok(())
        })
    }

    pub(crate) fn op_model_set(&self, ctrl: Option<&ModelSwitchControl>) -> Result<(), TransportError> {
        let ctrl = ctrl.ok_or_else(|| coded("invalid_model_selection"))?;
        if !features(&self.snapshot()).model_switch {
            return Err(coded("model_switch_disabled"));
        }
        let selection = Selection {
            vendor: ctrl.vendor.trim().to_owned(),
            model: ctrl.model.trim().to_owned(),
            reasoning: ctrl.reasoning.trim().to_owned(),
        };
        validate_selection(&selection).map_err(|_| coded("invalid_model_selection"))?;
        let revert = ctrl.revert_on_event.trim().to_owned();
        if !matches!(revert.as_str(), "" | "goal_step" | "quiescent") {
            return Err(coded("invalid_model_selection"));
        }
        let adapter = self.cfg.adapter.clone();
        self.commit(|_, s| {
            if !revert.is_empty() {
                if s.saved_selection.is_none() {
                    s.saved_selection = Some(s.selection.clone());
                }
            } else {
                s.saved_selection = None;
            }
            s.revert_on_event = revert;
            set_selection(&adapter, s, selection.clone())?;
            Ok(())
        })?;
        let _ = sanctuary_store::write_selection_env(&self.cfg.state_dir, &selection);
        Ok(())
    }

    pub(crate) fn op_model_revert(&self) -> Result<(), TransportError> {
        let adapter = self.cfg.adapter.clone();
        let selection = self.commit(|_, s| {
            let saved = s.saved_selection.take().ok_or_else(|| coded("no_saved_selection"))?;
            s.revert_on_event = String::new();
            set_selection(&adapter, s, saved.clone())?;
            Ok(saved)
        })?;
        let _ = sanctuary_store::write_selection_env(&self.cfg.state_dir, &selection);
        Ok(())
    }

    /// Opt-in same-UID exclusive consumer lease acquisition (`HS-RSHELL-018`).
    /// Generates durable `State.session_id` strictly on first opt-in (leaving
    /// legacy sessions untouched with 0 added bytes), serializes against active
    /// claims and armed waiters, and verifies live peer PID liveness.
    pub(crate) async fn op_consumer_acquire(
        &self,
        req: &Request,
        peer_pid: i64,
    ) -> Result<(), TransportError> {
        if !sanctuary_wire::is_scalar(&req.consumer_id) {
            return Err(coded("invalid_request"));
        }
        let caller_started_at = match util::probe_process_started_at_async(peer_pid).await {
            util::StartedAtProbe::Alive(token) => token,
            util::StartedAtProbe::Dead | util::StartedAtProbe::Unavailable => String::new(),
        };
        let candidate_session_id = format!("sid-{}", util::random_hex(16));
        // Snapshot the current holder under lock, probe outside the lock (failing
        // closed on `Unavailable` probes!), then revalidate the exact holder tuple
        // inside `commit_transition` so concurrent acquisitions can NEVER both win.
        for _ in 0..4 {
            let prev_holder = {
                let inner = self.lock();
                if inner.poisoned {
                    return Err(coded("host_storage_unavailable"));
                }
                inner
                    .state
                    .exclusive_consumer
                    .as_ref()
                    .map(|c| (c.consumer_id.clone(), c.pid, c.started_at.clone()))
            };
            let prev_alive = match &prev_holder {
                Some((_, prev_pid, prev_started)) if *prev_pid > 1 && *prev_pid != peer_pid => {
                    match util::probe_process_started_at_async(*prev_pid).await {
                        util::StartedAtProbe::Dead => false,
                        util::StartedAtProbe::Unavailable => true,
                        util::StartedAtProbe::Alive(cur_started) => {
                            prev_started.is_empty() || cur_started == *prev_started
                        }
                    }
                }
                _ => false,
            };
            let committed = self.commit_transition(
                CommitKind::Mandatory,
                |inner, s| {
                    if !req.execution.is_empty() && req.execution != s.execution {
                        return Err(coded("stale_session"));
                    }
                    if req.epoch != 0 && req.epoch != s.epoch {
                        return Err(coded("stale_session"));
                    }
                    if !Self::is_exec_loop_session(s) {
                        return Err(coded("invalid_exec_loop_session"));
                    }
                    // Bind returning acquisitions to expected lineage BEFORE any
                    // lease or `session_id` mutation so `--fresh` mismatches fail
                    // closed without installing a lease!
                    if !req.expected_session_id.is_empty()
                        && s.session_id != req.expected_session_id
                    {
                        return Err(coded("exec_loop_session_mismatch"));
                    }
                    let current_holder = s
                        .exclusive_consumer
                        .as_ref()
                        .map(|c| (c.consumer_id.clone(), c.pid, c.started_at.clone()));
                    if current_holder != prev_holder {
                        return Ok(false);
                    }
                    // Serialize acquisition against any outstanding delivery claim
                    // or armed streaming waiter so legacy handlers cannot race the
                    // exclusive consumer lease.
                    if inner.active_claim.is_some() || !inner.waiters.is_empty() {
                        return Err(coded("exclusive_consumer_conflict"));
                    }
                    if s.session_id.is_empty() {
                        s.session_id = candidate_session_id.clone();
                    }
                    match s.exclusive_consumer.as_mut() {
                        None => {
                            s.exclusive_consumer = Some(sanctuary_wire::ExclusiveConsumer {
                                consumer_id: req.consumer_id.clone(),
                                pid: peer_pid,
                                started_at: caller_started_at.clone(),
                                ..Default::default()
                            });
                            Ok(true)
                        }
                        Some(cur) if cur.consumer_id == req.consumer_id => {
                            if cur.pid != peer_pid && prev_alive {
                                return Err(coded("exec_loop_already_active"));
                            }
                            cur.pid = peer_pid;
                            cur.started_at = caller_started_at.clone();
                            Ok(true)
                        }
                        Some(cur) => {
                            if cur.active_turn_rev != 0 {
                                return Err(coded("consumer_conflict"));
                            }
                            // Never allow a distinct `consumer_id` to displace
                            // a live lease holder — even when sharing the same PID!
                            if cur.pid == peer_pid || prev_alive {
                                return Err(coded("exec_loop_already_active"));
                            }
                            s.exclusive_consumer = Some(sanctuary_wire::ExclusiveConsumer {
                                consumer_id: req.consumer_id.clone(),
                                pid: peer_pid,
                                started_at: caller_started_at.clone(),
                                ..Default::default()
                            });
                            Ok(true)
                        }
                    }
                },
                |_, _| {},
            )?;
            if committed {
                return Ok(());
            }
        }
        Err(coded("exclusive_consumer_conflict"))
    }

    /// Atomically invalidates any outstanding unacked offer for `consumer_id`
    /// under the host lock (failing closed under poisoned storage!) and returns
    /// definitive `Ok(true)` (`"acked"`) iff `(delivery_id, item_id, item_rev)`
    /// committed, or `Ok(false)` (`"unacked"`) proving any delayed `WaitAck`
    /// from the closed offer can never commit.
    pub(crate) fn op_consumer_reconcile(
        &self,
        req: &Request,
        peer_pid: i64,
    ) -> Result<bool, TransportError> {
        if !sanctuary_wire::is_scalar(&req.consumer_id)
            || req.delivery_id.is_empty()
            || req.item_id.is_empty()
            || req.item_rev == 0
        {
            return Err(coded("invalid_request"));
        }
        let now_mono = Instant::now();
        let (acked, revoked_offer, _) = self.commit_transition(
            CommitKind::Mandatory,
            |inner, s| {
                if !req.execution.is_empty() && req.execution != s.execution {
                    return Err(coded("stale_session"));
                }
                if req.epoch != 0 && req.epoch != s.epoch {
                    return Err(coded("stale_session"));
                }
                if !req.expected_session_id.is_empty() && s.session_id != req.expected_session_id {
                    return Err(coded("exec_loop_session_mismatch"));
                }
                let matched = {
                    let Some(cur) = s.exclusive_consumer.as_ref() else {
                        return Err(coded("claim_not_owned"));
                    };
                    if cur.consumer_id != req.consumer_id {
                        return Err(coded("exclusive_consumer_active"));
                    }
                    if cur.pid != peer_pid {
                        return Err(coded("exec_loop_already_active"));
                    }
                    cur.last_acked_delivery_id == req.delivery_id
                        && cur.last_acked_item_id == req.item_id
                        && cur.last_acked_item_rev == req.item_rev
                };
                let owns_claim = inner.active_claim.as_ref().is_some_and(|claim| {
                    claim.consumer_id.as_deref() == Some(req.consumer_id.as_str())
                });
                let mut merged = Vec::new();
                if owns_claim {
                    reconcile_keyed_duplicates_in_state(
                        s,
                        None,
                        &inner.uncertain_items,
                        &inner.submit_uncertain_items,
                        &mut merged,
                    );
                }
                Ok((matched, owns_claim, merged))
            },
            |inner, (_, owns_claim, merged)| {
                if *owns_claim {
                    inner.active_claim = None;
                    if !merged.is_empty() {
                        apply_reconciled_tracking(inner, merged, now_mono);
                    }
                }
            },
        )?;
        if revoked_offer {
            self.notify_waiters();
            self.wake.notify_one();
        }
        Ok(acked)
    }

    /// Idempotently clears the exclusive consumer's `active_turn_*` marker once
    /// the turn has reached terminal settlement (`HS-RSHELL-018`).
    pub(crate) fn op_consumer_complete(
        &self,
        req: &Request,
        peer_pid: i64,
    ) -> Result<(), TransportError> {
        if !sanctuary_wire::is_scalar(&req.consumer_id)
            || req.delivery_id.is_empty()
            || req.item_id.is_empty()
            || req.item_rev == 0
        {
            return Err(coded("invalid_request"));
        }
        self.commit_transition(
            CommitKind::Mandatory,
            |_, s| {
                if !req.execution.is_empty() && req.execution != s.execution {
                    return Err(coded("stale_session"));
                }
                if req.epoch != 0 && req.epoch != s.epoch {
                    return Err(coded("stale_session"));
                }
                if !req.expected_session_id.is_empty() && s.session_id != req.expected_session_id {
                    return Err(coded("exec_loop_session_mismatch"));
                }
                let Some(cur) = s.exclusive_consumer.as_mut() else {
                    return Err(coded("claim_not_owned"));
                };
                if cur.consumer_id != req.consumer_id {
                    return Err(coded("exclusive_consumer_active"));
                }
                if cur.pid != peer_pid {
                    return Err(coded("exec_loop_already_active"));
                }
                if cur.active_turn_rev == 0 {
                    return Ok(());
                }
                if cur.last_acked_delivery_id == req.delivery_id
                    && cur.active_turn_id == req.item_id
                    && cur.active_turn_rev == req.item_rev
                {
                    cur.active_turn_id.clear();
                    cur.active_turn_rev = 0;
                    Ok(())
                } else {
                    Err(coded("claim_not_owned"))
                }
            },
            |_, ()| {},
        )?;
        self.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    /// Releases the exclusive consumer lease on clean idle exit (`active_turn_rev == 0`)
    /// while atomically reconciling any keyed duplicates protected by this consumer's claim.
    pub(crate) fn op_consumer_release(
        &self,
        req: &Request,
        peer_pid: i64,
    ) -> Result<(), TransportError> {
        if !sanctuary_wire::is_scalar(&req.consumer_id) {
            return Err(coded("invalid_request"));
        }
        let now_mono = Instant::now();
        self.commit_transition(
            CommitKind::Mandatory,
            |inner, s| {
                if !req.execution.is_empty() && req.execution != s.execution {
                    return Err(coded("stale_session"));
                }
                if req.epoch != 0 && req.epoch != s.epoch {
                    return Err(coded("stale_session"));
                }
                if !req.expected_session_id.is_empty() && s.session_id != req.expected_session_id {
                    return Err(coded("exec_loop_session_mismatch"));
                }
                let Some(cur) = s.exclusive_consumer.as_ref() else {
                    return Ok((false, Vec::new()));
                };
                if cur.consumer_id != req.consumer_id {
                    return Err(coded("exclusive_consumer_active"));
                }
                if cur.pid != peer_pid {
                    return Err(coded("exec_loop_already_active"));
                }
                if cur.active_turn_rev != 0 {
                    return Err(coded("consumer_turn_in_progress"));
                }
                let owns_claim = inner.active_claim.as_ref().is_some_and(|claim| {
                    claim.consumer_id.as_deref() == Some(req.consumer_id.as_str())
                });
                let mut merged = Vec::new();
                if owns_claim {
                    reconcile_keyed_duplicates_in_state(
                        s,
                        None,
                        &inner.uncertain_items,
                        &inner.submit_uncertain_items,
                        &mut merged,
                    );
                }
                s.exclusive_consumer = None;
                Ok((owns_claim, merged))
            },
            |inner, (owns_claim, merged)| {
                if *owns_claim {
                    inner.active_claim = None;
                    if !merged.is_empty() {
                        apply_reconciled_tracking(inner, merged, now_mono);
                    }
                }
            },
        )?;
        self.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    fn workload_pid(&self) -> i64 {
        self.lock().state.runner_pid
    }

    /// `freeze`: core `freeze_session` (records `pre_freeze_fence`), then
    /// SIGSTOP the workload and its descendants.
    pub(crate) async fn op_freeze(&self, reason: &str) -> Result<(), TransportError> {
        core::freeze_session(guard_of(&self.snapshot())).map_err(core_err)?;
        // Revoke any in-flight Tier-2 paste before awaiting process discovery
        // so Enter cannot fire while freeze is committing.
        self.lock().revoke_pty_claim();
        self.bump_native_input_epoch();
        let root = self.workload_pid();
        let me = i64::from(std::process::id());
        let mut pids = Vec::new();
        if root > 1 && root != me {
            pids.push(root);
            pids.extend(util::descendant_pids(root).await);
        }
        pids.retain(|p| *p > 1 && *p != me);
        pids.sort_unstable();
        pids.dedup();
        let reason = reason.trim().to_owned();
        let stored = pids.clone();
        self.commit(|_, s| {
            let g = core::freeze_session(guard_of(s)).map_err(core_err)?;
            apply_guard(s, g);
            s.frozen_at = util::now_rfc3339();
            s.freeze_reason = reason;
            s.frozen_pids = GoSlice::from(stored);
            Ok(())
        })?;
        for pid in pids {
            signal(pid, nix::sys::signal::Signal::SIGSTOP);
        }
        Ok(())
    }

    pub(crate) async fn op_unfreeze(&self) -> Result<(), TransportError> {
        let pids = self.commit(|_, s| {
            let g = core::unfreeze_session(guard_of(s)).map_err(core_err)?;
            apply_guard(s, g);
            let pids = s.frozen_pids.as_slice().to_vec();
            s.frozen_at = String::new();
            s.freeze_reason = String::new();
            s.frozen_pids = GoSlice::default();
            Ok(pids)
        })?;
        for pid in pids {
            if util::pid_alive(pid) {
                signal(pid, nix::sys::signal::Signal::SIGCONT);
            }
        }
        self.lock().idle_since = None;
        self.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Events: WakeHooks + event reminders
    // -----------------------------------------------------------------------

    /// Fires `event` for every hook whose core verdict is `Fire`; delivery
    /// runs in bounded per-hook tasks so callers never block on retries.
    pub(crate) fn fire_event(&self, event: &str, trigger_key: &str, detail: &str) {
        let arc = self.self_ref.upgrade();
        let _ = self.fire_event_on(arc.as_ref(), event, trigger_key, detail);
    }

    fn fire_event_on(
        &self,
        arc: Option<&Arc<Host>>,
        event: &str,
        key: &str,
        detail: &str,
    ) -> usize {
        let bit = event_bit(event);
        if bit == 0 {
            return 0;
        }
        let fp = util::trigger_fingerprint(key);
        let (hooks, reminders, frozen, feats) = {
            let inner = self.lock();
            (
                inner
                    .state
                    .wake_hooks
                    .iter()
                    .map(|h| (h.clone(), inner.hook_gen.get(&h.id).copied().unwrap_or(0)))
                    .collect::<Vec<_>>(),
                inner.state.reminders.as_slice().to_vec(),
                inner.state.frozen,
                features(&inner.state),
            )
        };
        let mut spawned = 0usize;
        if let Some(arc) = arc {
            for (hook, generation) in hooks {
                if core::evaluate_wake_hook(hook_state(&hook), bit, fp, frozen, feats.wake_hooks)
                    != WakeDecision::Fire
                {
                    continue;
                }
                if !self.lock().hooks_inflight.insert(hook.id.clone()) {
                    continue;
                }
                spawned += 1;
                let host = arc.clone();
                let (event, key, detail) = (event.to_owned(), key.to_owned(), detail.to_owned());
                tokio::spawn(async move {
                    host.deliver_hook(hook, generation, &event, &key, &detail).await;
                });
            }
        }
        for r in reminders {
            if core::evaluate_reminder_event(reminder_state(&r), bit, frozen, feats.reminders)
                == ReminderDecision::Fire
            {
                self.fire_reminder(&r);
            }
        }
        if self.lock().state.revert_on_event == event {
            let _ = self.op_model_revert();
        }
        spawned
    }

    fn starvation_episode_active(&self, key: &str) -> bool {
        let inner = self.lock();
        inner
            .state
            .starvation
            .as_ref()
            .is_some_and(|st| st.escalation_key == key)
    }

    async fn deliver_hook(
        self: Arc<Self>,
        hook: WakeHook,
        generation: u64,
        event: &str,
        key: &str,
        detail: &str,
    ) {
        let execution = self.cfg.execution.clone();
        let is_starvation = key.starts_with("queue_starvation:");
        let mut persist_err: Option<String> = None;
        let (message, starvation_notice_id) = if is_starvation {
            // Persist the final rendered starvation outbound message per hook
            // destination and capture the canonical episode notice ID BEFORE
            // the first delivery attempt, reusing BOTH verbatim across every
            // retry so retries never synthesize a mismatched ID or trigger
            // `request_conflict`. If the starvation finding was already cleared
            // or superseded before this task started, cancel delivery cleanly.
            let fallback = render_hook_message(&hook, event, &execution, detail);
            match self.commit(|_, s| {
                let Some(st) = s.starvation.as_mut().filter(|st| st.escalation_key == key) else {
                    return Ok(None);
                };
                if st.escalation_notice_id.is_empty() {
                    let disc = starvation_key_discriminator(key, st.episode_id);
                    st.escalation_notice_id =
                        starvation_notice_id(&execution, st.episode_id, disc);
                }
                let notice_id = st.escalation_notice_id.clone();
                if let Some(existing) = st.escalation_rendered.get(&hook.id)
                    && !existing.is_empty()
                {
                    return Ok(Some((existing.clone(), notice_id)));
                }
                st.escalation_rendered
                    .insert(hook.id.clone(), fallback.clone());
                Ok(Some((fallback.clone(), notice_id)))
            }) {
                Ok(Some((msg, nid))) => (msg, Some(nid)),
                Ok(None) => {
                    let mut inner = self.lock();
                    inner.hooks_inflight.remove(&hook.id);
                    if inner.starvation_escalation_inflight.as_deref() == Some(key) {
                        inner.starvation_escalation_inflight = None;
                    }
                    return;
                }
                Err(err) => {
                    persist_err = Some(err.code().to_owned());
                    (fallback, None)
                }
            }
        } else {
            (render_hook_message(&hook, event, &execution, detail), None)
        };
        let mut attempts = 0usize;
        let mut last_error = String::new();
        let mut shutdown = self.shutdown_rx();
        let mut delivered = false;
        let mut cancelled = false;
        if let Some(err) = persist_err {
            last_error = err;
        } else if let Err(err) = self.check_input_guard(&format!("wake_hook:{}", hook.id), &message) {
            last_error = err.to_string();
        } else {
            for delay in std::iter::once(0).chain(HOOK_BACKOFF_MS) {
                if delay > 0 {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(delay)) => {}
                        () = util::until_true(&mut shutdown) => break,
                    }
                }
                if is_starvation && !self.starvation_episode_active(key) {
                    cancelled = true;
                    break;
                }
                if self.lock().state.frozen {
                    last_error = "session_frozen".to_owned();
                    break;
                }
                attempts += 1;
                match self
                    .try_deliver_hook(&hook, event, key, starvation_notice_id.as_deref(), &message)
                    .await
                {
                    Ok(()) => {
                        delivered = true;
                        break;
                    }
                    Err(HookAttemptError::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(HookAttemptError::Failed(code)) => {
                        if is_starvation && !self.starvation_episode_active(key) {
                            cancelled = true;
                            break;
                        }
                        let transient = HOOK_TRANSIENT.iter().any(|t| code.starts_with(t))
                            || code.contains("EOF");
                        last_error = code;
                        if !transient {
                            break;
                        }
                    }
                }
            }
        }
        if cancelled {
            let mut inner = self.lock();
            inner.hooks_inflight.remove(&hook.id);
            if inner.starvation_escalation_inflight.as_deref() == Some(key) {
                inner.starvation_escalation_inflight = None;
            }
            return;
        }
        let outcome = if delivered {
            DeliveryOutcome::Delivered
        } else {
            DeliveryOutcome::Failed
        };
        let fp = util::trigger_fingerprint(key);
        let _ = self.commit(|inner, s| {
            inner.hooks_inflight.remove(&hook.id);
            // Settle only the hook generation this delivery was fired for.
            if inner.hook_gen.get(&hook.id).copied().unwrap_or(0) != generation {
                return Ok(());
            }
            let hooks = s.wake_hooks.make_mut();
            let Some(idx) = hooks.iter().position(|h| h.id == hook.id) else {
                return Ok(());
            };
            let settled = core::settle_wake_hook(hook_state(&hooks[idx]), fp, outcome);
            if settled.remove {
                hooks.remove(idx);
            } else {
                let h = &mut hooks[idx];
                if delivered {
                    h.fired_count = i64::from(settled.state.fired_count);
                    h.last_fired_at = util::now_rfc3339();
                    h.last_trigger_key = key.to_owned();
                    h.last_delivery_error = String::new();
                } else {
                    h.last_delivery_error = format!("{last_error} after {attempts} attempts");
                }
            }
            // Commit starvation delivery receipt atomically in the exact same
            // transaction as one-shot hook removal or steady-state hook update.
            if is_starvation
                && let Some(st) = s.starvation.as_mut()
                && st.escalation_key == key
            {
                if delivered {
                    st.escalated = true;
                    st.escalation_status = "delivered".to_owned();
                    st.last_escalation_error = String::new();
                } else if !st.escalated {
                    st.escalation_status = "failed".to_owned();
                    st.last_escalation_error = format!("{last_error} after {attempts} attempts");
                }
                if inner.starvation_escalation_inflight.as_deref() == Some(key) {
                    inner.starvation_escalation_inflight = None;
                }
            }
            Ok(())
        });
        {
            let mut inner = self.lock();
            inner.hooks_inflight.remove(&hook.id);
            if is_starvation && inner.starvation_escalation_inflight.as_deref() == Some(key) {
                inner.starvation_escalation_inflight = None;
            }
        }
    }

    async fn try_deliver_hook(
        &self,
        hook: &WakeHook,
        event: &str,
        key: &str,
        starvation_notice_id: Option<&str>,
        message: &str,
    ) -> Result<(), HookAttemptError> {
        let is_starvation = key.starts_with("queue_starvation:");
        if !hook.target_execution.is_empty() || !hook.target_socket.is_empty() {
            let socket = if hook.target_socket.is_empty() {
                sanctuary_store::resolve_existing_host_socket(
                    Some(&self.cfg.home_dir),
                    &hook.target_execution,
                )
                .map_err(|e| HookAttemptError::Failed(e.as_code().to_owned()))?
            } else {
                PathBuf::from(&hook.target_socket)
            };
            let client = ControlClient::unix(socket, Duration::from_secs(3));
            let status_res = client
                .request(&Request {
                    op: "status".to_owned(),
                    ..Request::default()
                })
                .await;
            // Revalidate matching starvation episode immediately after awaiting
            // `status`, before handling either success or failure, so a cleared
            // episode never records a stale `last_delivery_error` or sends an
            // obsolete enqueue.
            if is_starvation && !self.starvation_episode_active(key) {
                return Err(HookAttemptError::Cancelled);
            }
            let status = status_res.map_err(|e| HookAttemptError::Failed(io_code(&e)))?;
            if status.code != "ok" {
                return Err(HookAttemptError::Failed(status.code));
            }
            let id = if is_starvation {
                starvation_notice_id
                    .filter(|s| !s.is_empty())
                    .ok_or(HookAttemptError::Cancelled)?
                    .to_owned()
            } else {
                format!(
                    "wake-{}-{}-{}",
                    self.cfg.execution,
                    hook.id,
                    util::now_nanos()
                )
            };
            let req = Request {
                op: "enqueue".to_owned(),
                execution: status.state.execution.clone(),
                epoch: status.state.epoch,
                notice: Notice {
                    id: id.clone(),
                    reference: id,
                    prompt: message.to_owned(),
                    ..Notice::default()
                },
                ..Request::default()
            };
            let resp = client
                .request(&req)
                .await
                .map_err(|e| HookAttemptError::Failed(io_code(&e)))?;
            return if resp.code == "ok" {
                Ok(())
            } else {
                Err(HookAttemptError::Failed(resp.code))
            };
        }
        if is_starvation && !self.starvation_episode_active(key) {
            return Err(HookAttemptError::Cancelled);
        }
        if !hook.command.is_empty() {
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .arg("-c")
                .arg(&hook.command)
                .envs(wake_env(event, &self.cfg.execution, &hook.id, message))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            return match tokio::time::timeout(Duration::from_secs(5), command.status()).await {
                Ok(Ok(st)) if st.success() => Ok(()),
                Ok(Ok(st)) => Err(HookAttemptError::Failed(format!(
                    "command_failed:{}",
                    st.code().unwrap_or(-1)
                ))),
                Ok(Err(e)) => Err(HookAttemptError::Failed(format!("command_failed:{e}"))),
                Err(_) => Err(HookAttemptError::Failed("command_timeout".to_owned())),
            };
        }
        if !hook.tmux_session.is_empty() {
            let tmux = TmuxBackend {
                session: hook.tmux_session.clone(),
            };
            let buf_id = format!(
                "{}:{}:{}:{}",
                self.cfg.execution,
                hook.id,
                key,
                util::now_nanos()
            );
            return tmux
                .paste(&buf_id, message)
                .await
                .map_err(|e| HookAttemptError::Failed(e.code().to_owned()));
        }
        Err(HookAttemptError::Failed("invalid_wake_hook".to_owned()))
    }

    fn fire_reminder(&self, r: &Reminder) {
        if !self.lock().reminders_inflight.insert(r.id.clone()) {
            return;
        }
        let now = util::now_ms();
        let routed = if let Err(err) =
            self.check_input_guard(&format!("reminder:{}", r.id), &r.prompt)
        {
            Err(err)
        } else if self.interactive_active() || self.has_waiters() {
            self.enqueue_interactive(&format!("reminder:{}", r.id), &r.prompt, false)
        } else {
            self.enqueue_reminder_record(r, now)
        };
        let outcome = if routed.is_ok() {
            DeliveryOutcome::Delivered
        } else {
            DeliveryOutcome::Failed
        };
        let id = r.id.clone();
        let _ = self.commit(|_, s| {
            let list = s.reminders.make_mut();
            let Some(idx) = list.iter().position(|x| x.id == id) else {
                return Ok(());
            };
            let settled =
                core::settle_reminder(reminder_state(&list[idx]), now, outcome).map_err(core_err)?;
            if settled.remove {
                list.remove(idx);
                return Ok(());
            }
            let x = &mut list[idx];
            if outcome == DeliveryOutcome::Delivered {
                x.fired_count = i64::from(settled.state.fired_count);
                x.last_fired_at = util::rfc3339_from_ms(now);
            }
            if core::is_timed_reminder(settled.state) {
                x.next_fire_at = util::rfc3339_from_ms(settled.state.next_fire_ms);
            }
            Ok(())
        });
        self.lock().reminders_inflight.remove(&r.id);
    }

    /// Headless latest-wins coalescing: a still-queued `rem-<id>-<count>-<time>` record is
    /// replaced in place (keeping its sequence); otherwise a new record.
    fn enqueue_reminder_record(&self, r: &Reminder, now: u64) -> Result<(), TransportError> {
        let id = format!(
            "rem-{}-{}-{}",
            r.id,
            r.fired_count,
            u128::from(now) * 1_000_000
        );
        let notice = Notice {
            id: id.clone(),
            reference: id,
            prompt: r.prompt.clone(),
            ..Notice::default()
        };
        validate_notice(&notice).map_err(|_| coded("invalid_notice"))?;
        let prefix = format!("rem-{}-", r.id);
        let adapter = self.cfg.adapter.clone();
        let replaced = self.commit_admission(|_, s| {
            let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            let Some(index) = s.records.iter().position(|record| {
                record.state == WireRecordState::Queued
                    && record
                        .notice
                        .id
                        .strip_prefix(&prefix)
                        .and_then(|suffix| suffix.split_once('-'))
                        .is_some_and(|(count, timestamp)| digits(count) && digits(timestamp))
            }) else {
                return Ok(false);
            };
            let guard = guard_of(s);
            core::check_not_stop_requested(guard).map_err(core_err)?;
            core::check_not_security_stopped(guard).map_err(core_err)?;
            let candidate = sanctuary_core::CandidateState::from(s.records[index].state);
            core::replace_queued_record(mailbox_applied_total_of(s), candidate).map_err(core_err)?;
            encode_adapter(&adapter, &notice, &s.selection)?;
            let digest = digest_notice_mode(&s.notice_mode, &notice, &s.selection);
            let record = &mut s.records[index];
            record.notice = notice.clone();
            record.digest = digest;
            Ok(true)
        })?;
        if replaced {
            self.wake.notify_one();
            return Ok(());
        }
        self.enqueue_record(notice).map(|_| ())
    }

    /// Atomically applies a drained batch of inbound `OSC 7501` status reports
    /// emitted by a native PTY child (`HS-OSC7501-008`):
    /// - Rejects reports from obsolete interactive generations or after shutdown.
    /// - Supports subtree clearing (`clear:id=team` clears `team/task`).
    /// - Commits `program_status` and core `input_state` (using
    ///   `reconcile_input_state` for `Unknown -> Idle`, never overriding
    ///   `SecurityStop`) under ONE atomic `commit()` with token-bucket fsync
    ///   throttling on rapid oscillation.
    /// - Fires `intervention_needed` WakeHooks strictly on non-`Blocked` ->
    ///   `Blocked` transitions, with monotonic episode keys (so a second
    ///   `blocked -> working -> blocked` episode fires cleanly), minimum 5s
    ///   interval flood protection, `security_stopped` gating, and quoted
    ///   untrusted child text.
    pub(crate) fn apply_osc7501_batch(
        &self,
        reports: Vec<sanctuary_wire::ProgramStatus>,
        alive: bool,
        expected_gen: u64,
    ) {
        use sanctuary_wire::{Osc7501State, osc7501};
        if reports.is_empty() {
            return;
        }
        let now = Instant::now();
        let now_rfc3339 = util::now_rfc3339();
        let outcome = self.commit(|inner, s| {
            if self.is_shutting_down() || *self.interactive_gen_tx.borrow() != expected_gen {
                return Ok((false, false, None));
            }
            let mut was_blocked = inner
                .program_status
                .as_ref()
                .is_some_and(|p| p.state == Osc7501State::Blocked);
            let mut blocked_edge: Option<(u64, sanctuary_wire::ProgramStatus)> = None;
            let mut target_input: Option<InputState> = None;
            let mut wake_needed = false;
            let mut inhibit = false;

            for mut report in reports {
                report.updated_at = now_rfc3339.clone();
                match report.state {
                    Osc7501State::Clear => {
                        let matches_id = inner
                            .program_status
                            .as_ref()
                            .is_some_and(|cur| osc7501::id_matches_clear(&cur.id, &report.id));
                        if matches_id {
                            inner.program_status = None;
                            inner.program_status_from_child = false;
                            inner.program_status_at = None;
                            inner.osc_input_dirty = None;
                            inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
                            was_blocked = false;
                            target_input = None;
                        }
                    }
                    Osc7501State::Working => {
                        if inner.safety_poisoned {
                            inner.safety_seen_busy_since_quarantine = true;
                        }
                        inner.program_status = Some(report);
                        inner.program_status_from_child = true;
                        inner.program_status_at = Some(now);
                        inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
                        inner.revoke_pty_claim();
                        inhibit = true;
                        target_input = Some(InputState::Busy);
                        was_blocked = false;
                    }
                    Osc7501State::Idle | Osc7501State::Done | Osc7501State::Error => {
                        inner.program_status = Some(report);
                        inner.program_status_from_child = true;
                        inner.program_status_at = Some(now);
                        inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
                        target_input = Some(InputState::Idle);
                        wake_needed = true;
                        was_blocked = false;
                    }
                    Osc7501State::Blocked => {
                        if !was_blocked {
                            inner.osc_blocked_episode = inner.osc_blocked_episode.wrapping_add(1);
                            blocked_edge = Some((inner.osc_blocked_episode, report.clone()));
                        }
                        inner.program_status = Some(report);
                        inner.program_status_from_child = true;
                        inner.program_status_at = Some(now);
                        inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
                        inner.revoke_pty_claim();
                        inhibit = true;
                        target_input = Some(InputState::Busy);
                        was_blocked = true;
                    }
                }
            }

            if let Some(target) = target_input {
                let g = guard_of(s);
                if g.input_state != InputState::SecurityStop {
                    let next_guard = if g.input_state == InputState::Unknown
                        && target == InputState::Idle
                    {
                        core::reconcile_input_state(g, alive, 0)
                    } else {
                        core::set_input_state(g, target)
                    };
                    if let Ok(next_guard) = next_guard {
                        if next_guard.input_state != g.input_state {
                            // Refill token bucket (burst 4, 1 per 250ms).
                            if let Some(last) = inner.osc_commit_refill {
                                let gained = u8::try_from(
                                    now.saturating_duration_since(last).as_millis()
                                        / OSC_COMMIT_REFILL_MS,
                                )
                                .unwrap_or(OSC_COMMIT_BURST);
                                if gained > 0 {
                                    inner.osc_commit_tokens = inner
                                        .osc_commit_tokens
                                        .saturating_add(gained)
                                        .min(OSC_COMMIT_BURST);
                                    inner.osc_commit_refill = Some(now);
                                }
                            } else {
                                inner.osc_commit_refill = Some(now);
                            }
                            if inner.osc_commit_tokens > 0 {
                                inner.osc_commit_tokens -= 1;
                                inner.osc_input_dirty = None;
                                apply_guard(s, next_guard);
                            } else {
                                inner.osc_input_dirty = Some(target);
                                wake_needed = false;
                            }
                        } else {
                            inner.osc_input_dirty = None;
                        }
                    }
                }
            }

            let hook_fire = if let Some((episode, report)) = blocked_edge
                && !s.security_stopped
                && !s.frozen
                && inner
                    .osc_last_hook_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= OSC_HOOK_MIN_INTERVAL)
            {
                inner.osc_last_hook_at = Some(now);
                let kind_str = report.kind.map_or("question", |k| k.as_str());
                let key = format!(
                    "osc7501:blocked:ep{episode}:{kind_str}:{}:{}",
                    report.app, report.id
                );
                let mut detail = format!("osc7501 blocked (kind={kind_str}");
                if !report.app.is_empty() {
                    detail.push_str(&format!(", app={}", report.app));
                }
                detail.push(')');
                let summary = if !report.msg.is_empty() {
                    &report.msg
                } else {
                    &report.title
                };
                if !summary.is_empty() {
                    let clipped: String = summary.chars().take(200).collect();
                    detail.push_str(&format!(" untrusted_child_text={clipped:?}"));
                }
                Some((key, detail))
            } else {
                None
            };

            let inhibit = inhibit || matches!(target_input, Some(InputState::Busy));
            Ok((wake_needed, inhibit, hook_fire))
        });

        if let Ok((wake_needed, inhibit, hook_fire)) = outcome {
            if inhibit {
                self.bump_native_input_epoch();
            }
            if wake_needed {
                self.wake.notify_one();
            }
            if let Some((key, detail)) = hook_fire {
                self.fire_event("intervention_needed", &key, &detail);
            }
        }
    }

    /// Clears transient `working`/`blocked` program status on child exit while
    /// preserving terminal `done`/`error`/`idle` states (`HS-OSC7501-008`).
    pub(crate) fn clear_transient_program_status(&self) {
        let mut inner = self.lock();
        if inner
            .program_status
            .as_ref()
            .is_some_and(|p| p.state.is_transient())
        {
            inner.program_status = None;
            inner.program_status_from_child = false;
            inner.program_status_at = None;
            inner.osc_input_dirty = None;
            inner.program_status_seq = inner.program_status_seq.wrapping_add(1);
        }
    }

    /// Clears synthetic unstuck-originated blocked status once the user sends
    /// interactive input.
    /// Also advances the `HS-WAKE-009` attach-input sequence: a screen the
    /// user is interacting with must settle again before any unstuck
    /// injection, and in-flight observations and queued unstuck pastes taken
    /// before this input are stale.
    pub(crate) fn on_attach_input(&self) {
        {
            let mut inner = self.lock();
            inner.attach_input_seq = inner.attach_input_seq.wrapping_add(1);
            inner.last_attach_input_at = Some(Instant::now());
            inner.last_unstuck = None;
            inner.last_prompt = None;
            inner.revoke_pty_claim();
            if !inner.program_status_from_child
                && inner
                    .program_status
                    .as_ref()
                    .is_some_and(|p| p.state == sanctuary_wire::Osc7501State::Blocked)
            {
                inner.program_status = None;
            }
        }
        self.bump_native_input_epoch();
    }

    fn diagnose_blocking_reason(&self, inner: &Inner, now: Instant) -> String {
        let g = guard_of(&inner.state);
        if core::check_not_security_stopped(g).is_err() {
            return "security_stopped".to_owned();
        }
        if core::check_not_stop_requested(g).is_err() {
            return "stop_requested".to_owned();
        }
        if core::check_not_frozen(g).is_err() {
            return "session_frozen".to_owned();
        }
        if let Err(err) = core::check_fence_open(g.fence) {
            return sanctuary_wire::RefusalCode::from(err).as_code().to_owned();
        }
        if !inner.waiters.is_empty() {
            return format!("wait_subscribers_idle({})", inner.waiters.len());
        }
        if self.effective_interactive_delivery(&inner.state) == WireInteractiveDelivery::WaitOnly {
            return "wait_only_no_waiters".to_owned();
        }
        if matches!(inner.interactive, Some(Interactive::Tmux(_))) {
            return "tmux_unmediated_ownership".to_owned();
        }
        if attach_input_cooling_down(
            inner.last_attach_input_at,
            self.cfg.attach_input_cooldown,
            now,
        ) {
            return "attach_input_cooldown".to_owned();
        }
        if !inner.uncertain_items.is_empty()
            && inner
                .state
                .pending_interactive
                .iter()
                .all(|i| inner.uncertain_items.contains(&i.id))
        {
            return "submission_uncertain".to_owned();
        }
        if inner.active_claim.is_some() {
            return "delivery_claim_in_flight".to_owned();
        }
        match inner.child_authority(now) {
            ChildAuthority::InhibitsInput => {
                let state = inner
                    .program_status
                    .as_ref()
                    .map_or("inhibits", |p| p.state.as_str());
                return format!("osc_child_{state}");
            }
            ChildAuthority::AbsentOrExpired | ChildAuthority::AllowsIdle => {}
        }
        if let Some(obs) = &inner.last_prompt
            && !obs.ready
        {
            return format!("prompt:{}", obs.reason);
        }
        if let Some(err) = &inner.last_delivery_error {
            return format!("delivery_failed:{err}");
        }
        if let Some(state) = inner.state.input_state
            && state != WireInputState::Idle
        {
            return format!("input_state:{}", state.as_str());
        }
        "delivery_stalled".to_owned()
    }

    /// Evaluates true oldest pending age via `core::classify_queue_health` and
    /// `core::step_starvation_episode` inside a single commit transaction so an
    /// intervening ACK can never publish a stale finding on an empty queue.
    /// Persists pending escalation status BEFORE firing the hook and marks
    /// `escalated = true` only after hook delivery actually succeeds.
    pub(crate) async fn evaluate_queue_starvation(&self) {
        let now = Instant::now();
        let now_rfc3339 = util::now_rfc3339();
        let fire_payload = self.commit(|inner, s| {
            let oldest = inner.oldest_pending_with_id(now);
            let oldest_age_ms = oldest.as_ref().map(|(_, age)| *age);
            let oldest_item_id = oldest.map_or_else(String::new, |(id, _)| id);
            let health = core::classify_queue_health(oldest_age_ms);
            let feats = features(s);
            let has_hook = feats.wake_hooks
                && s.wake_hooks.iter().any(|h| {
                    h.events.iter().any(|e| {
                        e == "*" || e == "intervention_needed" || e == "supervisor_required"
                    })
                });
            let effectively_delivered = s.starvation.as_ref().is_some_and(|f| {
                if !f.escalation_status.is_empty() {
                    f.escalation_status == "delivered"
                        || (f.escalation_status == "no_destination" && !has_hook)
                } else {
                    // Legacy finding without `escalation_status`: treat as
                    // delivered only if `escalated == true` AND it did not
                    // record missing hook or frozen suppression.
                    f.escalated
                        && f.last_escalation_error != "no_escalation_hook_configured"
                        && f.last_escalation_error != "session_frozen"
                }
            });
            let cur_escalated = effectively_delivered
                || s.starvation.as_ref().is_some_and(|f| {
                    inner.starvation_escalation_inflight.as_deref()
                        == Some(f.escalation_key.as_str())
                });
            let ep_state = match s.starvation.as_ref() {
                None => StarvationEpisode::Inactive {
                    last_episode_id: s.starvation_episode_seq,
                },
                Some(f) if cur_escalated => StarvationEpisode::ActiveEscalated {
                    episode_id: f.episode_id,
                },
                Some(f) => StarvationEpisode::ActiveUnescalated {
                    episode_id: f.episode_id,
                },
            };
            let outcome = core::step_starvation_episode(ep_state, health);
            let next_episode_id = match outcome.state {
                StarvationEpisode::Inactive { last_episode_id } => last_episode_id,
                StarvationEpisode::ActiveUnescalated { episode_id }
                | StarvationEpisode::ActiveEscalated { episode_id } => episode_id,
            };
            match outcome.action {
                StarvationStepAction::None => Ok(None),
                StarvationStepAction::ClearFinding => {
                    s.starvation_episode_seq = s.starvation_episode_seq.max(next_episode_id);
                    s.starvation = None;
                    inner.last_starvation_persist = None;
                    inner.starvation_escalation_inflight = None;
                    Ok(None)
                }
                StarvationStepAction::PersistFinding => {
                    let reason = self.diagnose_blocking_reason(inner, now);
                    let should_refresh = match &s.starvation {
                        Some(cur) => {
                            cur.blocking_reason != reason
                                || cur.oldest_item_id != oldest_item_id
                                || inner.last_starvation_persist.is_none_or(|t| {
                                    now.saturating_duration_since(t) >= STARVATION_REFRESH_INTERVAL
                                })
                        }
                        None => true,
                    };
                    if !should_refresh {
                        return Ok(None);
                    }
                    s.starvation_episode_seq = s.starvation_episode_seq.max(next_episode_id);
                    if let Some(cur) = s.starvation.as_mut() {
                        cur.oldest_age_ms = oldest_age_ms.unwrap_or(0);
                        cur.oldest_item_id = oldest_item_id;
                        cur.blocking_reason = reason;
                        cur.updated_at = now_rfc3339.clone();
                    }
                    inner.last_starvation_persist = Some(now);
                    Ok(None)
                }
                StarvationStepAction::PersistAndEscalate => {
                    let age = oldest_age_ms.unwrap_or(0);
                    let reason = self.diagnose_blocking_reason(inner, now);
                    let same_ep = s
                        .starvation
                        .as_ref()
                        .filter(|cur| cur.episode_id == next_episode_id);
                    // Preserve exact episode identity across retries. When the
                    // numeric counter saturates at `u64::MAX`, allocate a fresh
                    // per-episode discriminator so distinct recovered episodes
                    // never collide on WakeHook deduplication or notice IDs.
                    let (key, notice_id) = if let Some(cur) =
                        same_ep.filter(|c| !c.escalation_key.is_empty())
                    {
                        let nid = if !cur.escalation_notice_id.is_empty() {
                            cur.escalation_notice_id.clone()
                        } else {
                            let disc =
                                starvation_key_discriminator(&cur.escalation_key, next_episode_id);
                            starvation_notice_id(&self.cfg.execution, next_episode_id, disc)
                        };
                        (cur.escalation_key.clone(), nid)
                    } else if next_episode_id == u64::MAX {
                        inner.starvation_sat_nonce = inner.starvation_sat_nonce.wrapping_add(1);
                        let disc = format!(
                            "s{}-{}",
                            util::now_nanos(),
                            inner.starvation_sat_nonce
                        );
                        let key = format!(
                            "queue_starvation:{}:ep{next_episode_id}-{disc}",
                            self.cfg.execution
                        );
                        let nid = starvation_notice_id(&self.cfg.execution, next_episode_id, &disc);
                        (key, nid)
                    } else {
                        let key = format!(
                            "queue_starvation:{}:ep{next_episode_id}",
                            self.cfg.execution
                        );
                        let nid = starvation_notice_id(&self.cfg.execution, next_episode_id, "");
                        (key, nid)
                    };
                    // Persist exact outbound payload on first escalation attempt
                    // and reuse it verbatim on retry so an accepted-but-lost-reply
                    // supervisor never rejects the retry with `request_conflict`.
                    let outbound_payload = same_ep
                        .filter(|cur| !cur.escalation_payload.is_empty())
                        .map_or_else(
                            || {
                                format!(
                                    "QUEUE_STARVATION episode={next_episode_id} oldest_age_ms={age} reason={reason}"
                                )
                            },
                            |cur| cur.escalation_payload.clone(),
                        );
                    let (should_dispatch, status_str, escalation_note) = if s.frozen {
                        (false, "pending".to_owned(), "session_frozen".to_owned())
                    } else if has_hook {
                        (true, "pending".to_owned(), String::new())
                    } else {
                        (
                            false,
                            "no_destination".to_owned(),
                            "no_escalation_hook_configured".to_owned(),
                        )
                    };
                    let first_seen = same_ep
                        .map_or_else(|| now_rfc3339.clone(), |cur| cur.first_seen_at.clone());
                    let finding = QueueStarvationFinding {
                        episode_id: next_episode_id,
                        oldest_age_ms: age,
                        oldest_item_id,
                        blocking_reason: reason.clone(),
                        first_seen_at: first_seen,
                        updated_at: now_rfc3339.clone(),
                        // Never mark `escalated = true` before an acknowledging
                        // hook delivery actually succeeds.
                        escalated: false,
                        escalation_status: status_str,
                        escalation_key: key.clone(),
                        escalation_notice_id: notice_id,
                        escalation_payload: outbound_payload.clone(),
                        escalation_rendered: same_ep
                            .map_or_else(BTreeMap::new, |cur| cur.escalation_rendered.clone()),
                        last_escalation_error: escalation_note,
                    };
                    s.starvation_episode_seq = s.starvation_episode_seq.max(next_episode_id);
                    s.starvation = Some(finding);
                    inner.last_starvation_persist = Some(now);
                    if should_dispatch {
                        inner.starvation_escalation_inflight = Some(key.clone());
                        Ok(Some((next_episode_id, age, reason, key, outbound_payload)))
                    } else {
                        Ok(None)
                    }
                }
            }
        });
        if let Ok(Some((episode_id, age, reason, key, detail))) = fire_payload {
            self.append_host_log(&format!(
                "queue_starvation episode={episode_id} age_ms={age} reason={reason}"
            ));
            let arc = self.self_ref.upgrade();
            let spawned = self.fire_event_on(arc.as_ref(), "intervention_needed", &key, &detail);
            if spawned == 0 {
                // Every matching hook was already in-flight (or unavailable):
                // release inflight guard so the next tick retries cleanly.
                let mut inner = self.lock();
                if inner.starvation_escalation_inflight.as_deref() == Some(key.as_str()) {
                    inner.starvation_escalation_inflight = None;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Supervision ticker
    // -----------------------------------------------------------------------

    pub(crate) async fn tick(self: &Arc<Self>) {
        self.refresh_startup_attachments();
        let _ = self.retry_quarantine().await;
        let _ = self.retry_unquarantine().await;
        if self.is_shutting_down() {
            return;
        }
        if self.lock().state.frozen {
            self.evaluate_queue_starvation().await;
            return;
        }
        if !self.interactive_active() {
            let _ = self.poll_runner_output(false).await;
        }
        // Interactive input classification drives the core input state. When
        // the child reported a fresh authoritative OSC 7501 status (within
        // `OSC_AUTHORITY_TTL`), do NOT let screen-scraping heuristics clobber
        // `input_state` (`HS-OSC7501-008`). Revalidate `program_status_seq`
        // under lock so an in-flight report is never overwritten by a stale
        // screen capture.
        if let Some(interactive) = self.interactive() {
            let alive = match &interactive {
                Interactive::Native(s) => s.is_alive(),
                Interactive::Tmux(_) => true,
            };
            let (seq_before, authority_active, dirty_input, osc_state, counters) = {
                let mut inner = self.lock();
                let fresh = inner.program_status_from_child
                    && inner
                        .program_status_at
                        .is_some_and(|t| t.elapsed() < OSC_AUTHORITY_TTL);
                if inner.program_status_from_child && !fresh {
                    inner.program_status_from_child = false;
                    inner.program_status_at = None;
                    inner.osc_input_dirty = None;
                }
                let osc_state = inner.program_status.as_ref().map(|p| p.state);
                let counters = inner.unstuck_counters();
                (inner.program_status_seq, fresh, inner.osc_input_dirty, osc_state, counters)
            };
            if authority_active {
                // Only flush a deferred rate-limited OSC input transition;
                // never re-assert stale state or fsync on steady ticks.
                if let Some(target) = dirty_input {
                    let _ = self.commit(|inner, s| {
                        if inner.program_status_seq != seq_before
                            || !inner.program_status_from_child
                        {
                            return Ok(());
                        }
                        inner.osc_input_dirty = None;
                        let g = guard_of(s);
                        if g.input_state == InputState::SecurityStop {
                            return Ok(());
                        }
                        let next = if g.input_state == InputState::Unknown
                            && target == InputState::Idle
                        {
                            core::reconcile_input_state(g, alive, 0)
                        } else {
                            core::set_input_state(g, target)
                        };
                        if let Ok(next) = next {
                            apply_guard(s, next);
                        }
                        Ok(())
                    });
                }
                if features(&self.snapshot()).auto_unstuck || self.lock().safety_poisoned {
                    self.osc_gated_unstuck(&interactive, osc_state, counters).await;
                }
            } else {
                let (screen, output_seq, pane_id) = match &interactive {
                    Interactive::Native(session) => {
                        let (s, seq) = session.capture_screen_with_seq();
                        (s, Some(seq), None)
                    }
                    Interactive::Tmux(tmux) => match tmux.active_pane_id().await {
                        Ok(pane) => {
                            let s = tmux.capture_pane(&pane).await.unwrap_or_default();
                            (s, None, Some(pane))
                        }
                        Err(_) => (String::new(), None, None),
                    },
                };
                let (ready, reason) = unstuck::is_input_ready(&screen);
                let screen_stable =
                    self.note_unstuck_screen(&screen, output_seq, pane_id.as_deref(), counters);
                {
                    let mut inner = self.lock();
                    if inner.unstuck_counters() == counters {
                        inner.last_prompt = Some(PromptObservation {
                            ready,
                            reason: reason.to_owned(),
                        });
                    }
                }
                // A notify-only prompt still on screen keeps Sanctuary's
                // `blocked` status even when the pane otherwise looks ready.
                let notify_visible = ready && self.notify_rule_visible(&screen, reason);
                let (run_heuristics, wake_pending) = self
                    .commit(|inner, s| {
                        // A newer child OSC 7501 report, attach edit, or
                        // workload switch arrived while we were capturing the
                        // screen — do not clobber it!
                        if inner.program_status_seq != seq_before
                            || inner.program_status_from_child
                            || inner.unstuck_counters() != counters
                        {
                            return Ok((false, false));
                        }
                        // While a Tier-2 bracketed paste is settling on an
                        // echoing TUI, its own pasted draft looks like
                        // `user_typing`. Never let the ticker self-abort the
                        // active claim (human attach input & OSC vetoes still
                        // revoke immediately).
                        if !ready
                            && matches!(reason, "user_typing" | "user_typing_multiline")
                            && inner
                                .active_claim
                                .as_ref()
                                .is_some_and(|c| c.kind == ClaimKind::Pty && !c.revoked)
                        {
                            return Ok((false, false));
                        }
                        let g = guard_of(s);
                        let target = if ready { InputState::Idle } else { InputState::Busy };
                        let next = if g.input_state == InputState::Unknown && ready {
                            core::reconcile_input_state(g, alive, 0)
                        } else if g.input_state == InputState::Busy && ready {
                            // Route heuristic Busy -> Idle through the verified
                            // `heal_busy_to_idle` transition requiring BOTH a
                            // monotonic output sequence (proving zero intervening
                            // output, unavailable on tmux) AND a stable non-notify
                            // screen with open delivery guards.
                            if output_seq.is_some() && screen_stable && !notify_visible {
                                core::heal_busy_to_idle(g)
                            } else {
                                Ok(g)
                            }
                        } else if matches!(g.input_state, InputState::Draft | InputState::Approval) {
                            // Preserve Draft and Approval across heuristic
                            // screen-scraping ticks; only an authoritative
                            // transition may clear them.
                            Ok(g)
                        } else {
                            core::set_input_state(g, target)
                        };
                        let mut woke = false;
                        if let Ok(next) = next {
                            woke = ready
                                && next.input_state == InputState::Idle
                                && !s.pending_interactive.is_empty();
                            apply_guard(s, next);
                        }
                        // Clear synthetic unstuck blocked status once the
                        // screen recovers to ready and no notify-only prompt
                        // is visible any more.
                        if ready
                            && !notify_visible
                            && !inner.program_status_from_child
                            && inner
                                .program_status
                                .as_ref()
                                .is_some_and(|p| p.state == sanctuary_wire::Osc7501State::Blocked)
                        {
                            inner.program_status = None;
                        }
                        Ok((true, woke))
                    })
                    .unwrap_or((false, false));
                if wake_pending {
                    self.wake.notify_one();
                }
                if run_heuristics && (features(&self.snapshot()).auto_unstuck || self.lock().safety_poisoned) {
                    // HS-WAKE-009: inject only into a modal or an empty prompt
                    // that is unchanged since the previous tick; raw text with
                    // no prompt marker (`no_prompt_found`) is notify-only.
                    let allow_inject = match reason {
                        "modal_menu" | "input_empty" => screen_stable,
                        _ => false,
                    };
                    self.run_unstuck_pane(
                        &interactive,
                        pane_id.as_deref(),
                        &screen,
                        reason,
                        allow_inject,
                        screen_stable,
                        counters,
                    )
                    .await;
                }
            }
        }
        // Background descendant work (HS-SUP-001). Never inspect descendants of
        // the host's own PID (in-process nop runner sets runner_pid == self).
        // Decoupled from the 50ms ticker: poll at >=1000ms active, >=2000ms idle.
        let runner_pid = self.workload_pid();
        let me = i64::from(std::process::id());
        let background = if runner_pid > 1 && runner_pid != me {
            let now = Instant::now();
            let (should_poll, cached) = {
                let inner = self.lock();
                let s = &inner.state;
                let active = inner.background > 0
                    || s.input_state != Some(WireInputState::Idle)
                    || !s.pending_interactive.is_empty()
                    || s.records.iter().any(|r| r.state != WireRecordState::Applied);
                (
                    should_poll_descendants(
                        inner.last_descendant_poll,
                        inner.last_descendant_pid,
                        runner_pid,
                        active,
                        now,
                    ),
                    inner.background,
                )
            };
            if should_poll {
                let count = i64::try_from(util::descendant_pids(runner_pid).await.len()).unwrap_or(0);
                let mut inner = self.lock();
                inner.last_descendant_poll = Some(Instant::now());
                inner.last_descendant_pid = runner_pid;
                inner.background = count;
                count
            } else {
                cached
            }
        } else {
            let mut inner = self.lock();
            inner.last_descendant_poll = None;
            inner.last_descendant_pid = 0;
            0
        };
        if background == 0 && !self.interactive_active() {
            let wake_queued = {
                let inner = self.lock();
                let s = &inner.state;
                s.fence == Some(WireFence::Open)
                    && !s.frozen
                    && !s.stop_requested
                    && !s.security_stopped
                    && s.records.iter().any(|r| r.state == WireRecordState::Queued)
            };
            if wake_queued {
                self.wake.notify_one();
            }
        }
        // Timed reminders.
        let now = util::now_ms();
        let (reminders, frozen, feats) = {
            let inner = self.lock();
            (
                inner.state.reminders.as_slice().to_vec(),
                inner.state.frozen,
                features(&inner.state),
            )
        };
        for r in &reminders {
            if core::evaluate_reminder_time(reminder_state(r), now, frozen, feats.reminders)
                == ReminderDecision::Fire
            {
                self.fire_reminder(r);
            }
        }
        // Quiescence + goal supervision.
        let (quiet, idle_ms, goal, epoch, sequence) = {
            let mut inner = self.lock();
            inner.background = background;
            let s = &inner.state;
            let busy = s.input_state != Some(WireInputState::Idle)
                || !s.pending_interactive.is_empty()
                || s.records.iter().any(|r| r.state != WireRecordState::Applied);
            if busy || background > 0 {
                inner.idle_since = None;
            } else if inner.idle_since.is_none() {
                inner.idle_since = Some(Instant::now());
            }
            let idle_ms = inner
                .idle_since
                .map_or(0, |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX));
            let probe = QuiescenceProbe {
                input_state: inner.state.input_state.unwrap_or_default().into(),
                background_work: util::clamp_u32(background),
                frozen: inner.state.frozen,
                elapsed_idle_ms: idle_ms,
            };
            let grace = inner
                .state
                .goal
                .as_ref()
                .map_or(core::DEFAULT_GRACE_MS, |g| {
                    u64::try_from(g.spec.grace_ms).unwrap_or(core::DEFAULT_GRACE_MS)
                });
            (
                core::is_truly_quiescent(probe, grace),
                idle_ms,
                inner.state.goal.clone(),
                inner.state.epoch,
                inner.state.sequence,
            )
        };
        if quiet {
            let key = format!("quiescent:{epoch}:{sequence}");
            self.fire_event("quiescent", &key, "session is quiescent");
        }
        if let Some(goal) = goal.filter(|g| g.state == WireGoalState::Active) {
            self.supervise_goal(goal, quiet, idle_ms, background).await;
        }
        self.evaluate_queue_starvation().await;
    }

    async fn supervise_goal(self: &Arc<Self>, goal: GoalStatus, quiet: bool, idle_ms: u64, bg: i64) {
        let idx = usize::try_from(goal.current_index).unwrap_or(usize::MAX);
        let Some(step) = goal.steps.get(idx) else {
            return;
        };
        if !quiet {
            return;
        }
        if !step.check_cmd.trim().is_empty() {
            // Async CheckCmd: never on the RPC path (HS-RSHELL-007.2).
            let cached = self.lock().check_result.clone();
            match cached {
                Some((tag, ok, reason)) if tag.matches(&goal) => {
                    if ok {
                        let _ = self.advance_goal(&tag, true, "");
                    } else {
                        self.lock().check_result = None;
                        let _ = self.commit(|_, s| {
                            if let Some(g) = s.goal.as_mut().filter(|g| tag.matches(g)) {
                                g.predicate_satisfied = false;
                                g.last_reason = reason;
                            }
                            Ok(())
                        });
                        self.nudge(&goal, idle_ms, bg);
                    }
                }
                _ => {
                    let mut inner = self.lock();
                    if inner.check_running {
                        return;
                    }
                    inner.check_running = true;
                    drop(inner);
                    let host = self.clone();
                    let cmd = step.check_cmd.clone();
                    let tag = GoalTag::of(&goal);
                    tokio::spawn(async move {
                        let (ok, reason) = run_check(&cmd, &host.cfg.workspace).await;
                        let mut inner = host.lock();
                        inner.check_running = false;
                        // Discard a result for a goal that was replaced,
                        // cleared or advanced while the check ran.
                        let current = inner.state.goal.as_ref().is_some_and(|g| tag.matches(g));
                        inner.check_result = current.then_some((tag, ok, reason));
                    });
                }
            }
            return;
        }
        self.nudge(&goal, idle_ms, bg);
    }

    fn nudge(&self, goal: &GoalStatus, idle_ms: u64, bg: i64) {
        if self
            .lock()
            .last_nudge
            .is_some_and(|t| t.elapsed() < NUDGE_MIN_INTERVAL)
        {
            return;
        }
        let probe = QuiescenceProbe {
            input_state: InputState::Idle,
            background_work: util::clamp_u32(bg),
            frozen: false,
            elapsed_idle_ms: idle_ms,
        };
        let Ok(out) = core::goal_nudge(goal_chain(goal), probe) else {
            return;
        };
        let updated = self.commit(|_, s| {
            let Some(g) = s.goal.as_mut() else {
                return Ok(None);
            };
            apply_chain(g, out.state);
            g.last_nudge_at = util::now_rfc3339();
            Ok(Some(g.clone()))
        });
        let Ok(Some(g)) = updated else {
            return;
        };
        self.lock().last_nudge = Some(Instant::now());
        match out.action {
            GoalAction::SendNudge => {
                let prompt = format!(
                    "[Goal Continuation {}/{}] Objective: {}",
                    g.nudges_sent, g.spec.max_nudges, g.active_objective()
                );
                let _ = self.route("goal", internal_notice("nudge", &prompt), false);
            }
            GoalAction::EmitStalled => {
                let key = format!("goal_stalled:{}", g.spec.id);
                self.fire_event("goal_stalled", &key, "goal chain stalled");
            }
            _ => {}
        }
    }

    /// Side-effect free: whether a notify-only rule still matches the window
    /// `run_unstuck` scans for this screen, or a notify-only workspace-trust
    /// rule matches anywhere on the full screen (`HS-WAKE-007`); cooldown and
    /// retry budget are ignored.
    fn notify_rule_visible(&self, screen: &str, reason: &str) -> bool {
        let harness = self.harness();
        let engine = lock(&self.unstuck);
        unstuck_window(screen, reason).is_some_and(|(text, only_modal)| {
            engine.safety_visible(&harness, &text)
                || engine.has_matching_notify_rule(&harness, &text, only_modal)
                || engine.trust_visible(&harness, screen)
        })
    }

    /// Records `screen` as the latest supervision capture and reports whether
    /// it is quiescent (`HS-WAKE-009`): identical to the previous capture for
    /// at least [`UNSTUCK_QUIET_MIN`], with no PTY output in between
    /// (`output_seq`, native PTY only; tmux falls back to screen equality)
    /// and no observation counter moved. When
    /// a counter moved since `counters` were sampled (a newer OSC 7501
    /// report, attach input or a workload switch arrived during the capture)
    /// the stale baseline is discarded and the capture is not stable.
    fn note_unstuck_screen(
        &self,
        screen: &str,
        output_seq: Option<u64>,
        pane_id: Option<&str>,
        counters: UnstuckCounters,
    ) -> bool {
        self.note_unstuck_screen_pane_at(screen, output_seq, pane_id, counters, Instant::now())
    }

    #[cfg(test)]
    fn note_unstuck_screen_at(
        &self,
        screen: &str,
        output_seq: Option<u64>,
        counters: UnstuckCounters,
        now: Instant,
    ) -> bool {
        self.note_unstuck_screen_pane_at(screen, output_seq, None, counters, now)
    }

    /// [`Host::note_unstuck_screen`] at `now`: the observation is quiescent
    /// once it has stayed identical for at least [`UNSTUCK_QUIET_MIN`],
    /// matching both `output_seq` (native) and `pane_id` (tmux).
    fn note_unstuck_screen_pane_at(
        &self,
        screen: &str,
        output_seq: Option<u64>,
        pane_id: Option<&str>,
        counters: UnstuckCounters,
        now: Instant,
    ) -> bool {
        let mut inner = self.lock();
        if inner.unstuck_counters() != counters {
            inner.last_unstuck = None;
            return false;
        }
        let same = inner.last_unstuck.as_ref().filter(|b| {
            b.screen == screen
                && b.output_seq == output_seq
                && b.pane_id.as_deref() == pane_id
                && b.counters == counters
        });
        match same {
            Some(b) => now.saturating_duration_since(b.since) >= UNSTUCK_QUIET_MIN,
            None => {
                inner.last_unstuck = Some(UnstuckBaseline {
                    screen: screen.to_owned(),
                    output_seq,
                    pane_id: pane_id.map(str::to_owned),
                    counters,
                    since: now,
                });
                false
            }
        }
    }

    /// `HS-WAKE-009` unstuck gating while the child's OSC 7501 status is
    /// authoritative. The capture is always classified, so the classifier's
    /// input vetoes hold under every OSC state:
    /// - `blocked`: a `modal_menu` capture may inject without waiting for
    ///   quiescence; an `input_empty` capture only once quiescent;
    ///   `no_prompt_found` is notify-only; `user_typing*`,
    ///   `agent_generating` and `empty_pane` are never scanned;
    /// - `idle`: injects only into a quiescent `input_empty` prompt;
    ///   `modal_menu` and `no_prompt_found` are notify-only, so a trust
    ///   prompt still escalates;
    /// - `done`/`error`: notify-only;
    /// - `working`: never scans, so streamed output cannot inject.
    async fn osc_gated_unstuck(
        &self,
        interactive: &Interactive,
        osc_state: Option<sanctuary_wire::Osc7501State>,
        counters: UnstuckCounters,
    ) {
        use sanctuary_wire::Osc7501State;
        let Some(state @ (Osc7501State::Blocked | Osc7501State::Idle | Osc7501State::Done | Osc7501State::Error)) =
            osc_state
        else {
            self.lock().last_unstuck = None;
            return;
        };
        let (screen, output_seq, pane_id) = match interactive {
            Interactive::Native(session) => {
                let (screen, seq) = session.capture_screen_with_seq();
                (screen, Some(seq), None)
            }
            Interactive::Tmux(tmux) => match tmux.active_pane_id().await {
                Ok(pane) => match tmux.capture_pane(&pane).await {
                    Ok(screen) => (screen, None, Some(pane)),
                    Err(_) => return,
                },
                Err(_) => return,
            },
        };
        let stable = self.note_unstuck_screen(&screen, output_seq, pane_id.as_deref(), counters);
        let (ready, reason) = unstuck::is_input_ready(&screen);
        {
            let mut inner = self.lock();
            if inner.unstuck_counters() == counters {
                inner.last_prompt = Some(PromptObservation {
                    ready,
                    reason: reason.to_owned(),
                });
            }
        }
        let allow_inject = osc_allow_inject(state, reason, stable);
        self.run_unstuck_pane(
            interactive,
            pane_id.as_deref(),
            &screen,
            reason,
            allow_inject,
            stable,
            counters,
        )
        .await;
    }

    fn revoke_if_healthy(
        &self,
        harness: &str,
        window: &str,
        reason: &str,
        screen_stable: bool,
        counters: UnstuckCounters,
    ) -> bool {
        let mut inner = self.lock();
        if !inner.safety_poisoned
            || !inner.safety_seen_busy_since_quarantine
            || !screen_stable
            || reason != "input_empty"
            || !inner.unstuck_admitted(counters)
        {
            return false;
        }
        let completed = if inner.program_status_from_child {
            inner.program_status.as_ref().is_some_and(|p| matches!(
                p.state, sanctuary_wire::Osc7501State::Idle | sanctuary_wire::Osc7501State::Done
            ))
        } else {
            inner.state.input_state == Some(WireInputState::Idle)
        };
        if !completed {
            return false;
        }
        let mut engine = lock(&self.unstuck);
        if engine.safety_visible(harness, window) {
            inner.safety_seen_busy_since_quarantine = false;
            return false;
        }
        inner.safety_poisoned = false;
        inner.safety_seen_busy_since_quarantine = false;
        inner.quarantine_pending = false;
        inner.unquarantine_pending = true;
        engine.reset_safety_retries();
        true
    }

    /// Evaluates the unstuck rules for `screen` classified as `reason`.
    /// `allow_inject == false` (`HS-WAKE-009`) skips every keys/text/continue
    /// rule in the engine and, as defense in depth, never writes to the PTY
    /// or the interactive queue; notify-only rules still escalate. Nothing is
    /// evaluated (no attempt charged) unless [`Inner::unstuck_admitted`] holds
    /// for `counters` under the host lock, and the same guard is rechecked
    /// right before any keystroke or queued paste.
    #[cfg(test)]
    async fn run_unstuck(
        &self,
        interactive: &Interactive,
        screen: &str,
        reason: &str,
        allow_inject: bool,
        screen_stable: bool,
        counters: UnstuckCounters,
    ) {
        self.run_unstuck_pane(
            interactive,
            None,
            screen,
            reason,
            allow_inject,
            screen_stable,
            counters,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_unstuck_pane(
        &self,
        interactive: &Interactive,
        pane_id: Option<&str>,
        screen: &str,
        reason: &str,
        allow_inject: bool,
        screen_stable: bool,
        counters: UnstuckCounters,
    ) {
        let window = unstuck_window(screen, reason);
        let (text, only_modal) = window.as_ref().map_or(("", true), |(text, modal)| (text.as_str(), *modal));
        let harness = self.harness();
        let modal_error;
        let safety_window = if reason == "input_empty" {
            text
        } else {
            modal_error = unstuck::modal_error_window(screen);
            &modal_error
        };
        if self.revoke_if_healthy(&harness, safety_window, reason, screen_stable, counters) {
            let _ = self.retry_unquarantine().await;
        }
        if window.is_none() {
            return;
        }
        let (found, notify_visible, effective_allow_inject) = {
            // Lock order: host state, then engine (as in `flush_interactive`).
            let mut inner = self.lock();
            if !inner.unstuck_admitted(counters) || !features(&inner.state).auto_unstuck {
                return;
            }
            let mut engine = lock(&self.unstuck);
            let safety_visible = engine.safety_visible(&harness, safety_window);
            let done = inner.program_status.as_ref()
                .is_some_and(|p| p.state == sanctuary_wire::Osc7501State::Done);
            let effective_allow_inject = allow_inject && !safety_visible
                && self.pty_delivery_allowed(&inner, Instant::now());
            let scan = unstuck::Scan {
                window: text,
                safety_window: if screen_stable && !done { safety_window } else { "" },
                trust_screen: Some(screen),
                only_modal,
                allow_inject: effective_allow_inject && !inner.safety_poisoned,
            };
            let found = engine.evaluate_screen(&harness, scan, true, Instant::now());
            let visible = found.is_none()
                && (safety_visible || engine.has_matching_notify_rule(&harness, text, only_modal)
                    || engine.trust_visible(&harness, screen));
            if safety_visible && inner.safety_poisoned {
                inner.safety_seen_busy_since_quarantine = false;
            }
            if found.as_ref().is_some_and(|m| m.rule_id == unstuck::CONTENT_SAFETY_RULE_ID) {
                inner.safety_poisoned = true;
                inner.safety_seen_busy_since_quarantine = false;
                inner.unquarantine_pending = false;
                inner.quarantine_pending = true;
            }
            (found, visible, effective_allow_inject)
        };
        let Some(m) = found else {
            // A notify-only prompt that is merely rate-limited (cooldown) or
            // exhausted is still blocking the agent: keep `blocked` until the
            // prompt leaves the screen.
            if notify_visible {
                return;
            }
            let mut inner = self.lock();
            if !inner.program_status_from_child
                && inner
                    .program_status
                    .as_ref()
                    .is_some_and(|p| p.state == sanctuary_wire::Osc7501State::Blocked)
            {
                inner.program_status = None;
            }
            return;
        };
        if effective_allow_inject && !m.exhausted && unstuck::is_input_injecting(&m.action) {
            let dispatched = match m.action.as_str() {
                unstuck::ACTION_KEYS => match interactive {
                    Interactive::Native(s) => {
                        // Recheck and write under the host lock: the write
                        // only queues bytes for the PTY writer thread, guarded
                        // by `input_epoch` and excluded while a Tier-2 claim owns
                        // the prompt.
                        let inner = self.lock();
                        let admitted = inner.active_claim.is_none()
                            && inner.unstuck_injection_admitted(counters)
                            && self.pty_delivery_allowed(&inner, Instant::now());
                        if admitted {
                            let _ = s.send_keys_guarded(&m.payload, s.current_input_epoch());
                        }
                        admitted
                    }
                    Interactive::Tmux(t) => {
                        let Some(pane) = pane_id else {
                            return;
                        };
                        if t.has_attached_client().await.unwrap_or(true)
                            || t.active_pane_id().await.ok().as_deref() != Some(pane)
                        {
                            return;
                        }
                        let admitted = {
                            let inner = self.lock();
                            inner.active_claim.is_none()
                                && inner.unstuck_injection_admitted(counters)
                                && self.pty_delivery_allowed(&inner, Instant::now())
                        };
                        if admitted {
                            let _ = t.send_keys(pane, &m.payload).await;
                        }
                        admitted
                    }
                },
                _ => {
                    let payload = if m.payload.trim().is_empty() {
                        "continue".to_owned()
                    } else {
                        m.payload.trim_end_matches('\n').to_owned()
                    };
                    self.enqueue_unstuck_interactive(&m.rule_id, &payload, counters).is_ok()
                }
            };
            if !dispatched {
                // The observation went stale (or a guard closed) between the
                // charge and the dispatch: nothing was typed, so record no
                // injecting event.
                return;
            }
        }
        let error = if m.rule_id == unstuck::CONTENT_SAFETY_RULE_ID {
            self.retry_quarantine().await.err()
        } else {
            None
        };
        self.report_unstuck(m, error.as_deref());
    }

    async fn retry_quarantine(&self) -> Result<(), String> {
        if !self.lock().quarantine_pending {
            return Ok(());
        }
        let _io = self.quarantine_io.lock().await;
        if !self.lock().quarantine_pending {
            return Ok(());
        }
        let seat_dir = self.cfg.seat_dir().to_path_buf();
        let execution = self.cfg.execution.clone();
        tokio::task::spawn_blocking(move || quarantine_runtime(&seat_dir, &execution))
            .await
            .map_err(|error| error.to_string())??;
        self.lock().quarantine_pending = false;
        Ok(())
    }

    async fn retry_unquarantine(&self) -> Result<(), String> {
        if !self.lock().unquarantine_pending {
            return Ok(());
        }
        let _io = self.quarantine_io.lock().await;
        if !self.lock().unquarantine_pending {
            return Ok(());
        }
        let seat_dir = self.cfg.seat_dir().to_path_buf();
        let execution = self.cfg.execution.clone();
        tokio::task::spawn_blocking(move || unquarantine_runtime(&seat_dir, &execution))
            .await
            .map_err(|error| error.to_string())??;
        self.lock().unquarantine_pending = false;
        self.append_host_log(&format!("unstuck event=safety_quarantine_revoked execution={}", self.cfg.execution));
        Ok(())
    }

    fn report_unstuck(&self, m: unstuck::EngineMatch, quarantine_error: Option<&str>) {
        let event = UnstuckEvent {
            rule_id: m.rule_id.clone(),
            action: m.action.clone(),
            payload: m.payload.clone(),
            attempt: m.attempt,
            timestamp: util::now_rfc3339(),
        };
        let _ = self.commit(|_, s| {
            let list = s.unstuck_events.make_mut();
            list.push(event);
            let excess = list.len().saturating_sub(MAX_UNSTUCK_EVENTS);
            list.drain(..excess);
            Ok(())
        });
        let key = format!("unstuck:{}:{}", m.rule_id, m.attempt);
        let matched: String = m.matched_text.chars().take(160).collect();
        self.fire_event("unstuck", &key, &format!("rule {} matched: {matched}", m.rule_id));
        if m.exhausted || m.notify_supervisor || m.action == unstuck::ACTION_NOTIFY {
            let key = format!("intervention:{}:{}", m.rule_id, m.attempt);
            let detail = if let Some(why) = quarantine_error {
                format!("runtime.json quarantine failed: {why}; run haligward up {} --fresh --attach", self.cfg.execution)
            } else {
                let mut detail = format!("rule {} needs intervention", m.rule_id);
                if !m.suggested_action.is_empty() {
                    let suggested = if m.rule_id == unstuck::CONTENT_SAFETY_RULE_ID {
                        m.suggested_action.replace("<seat>", &self.cfg.execution)
                    } else {
                        m.suggested_action
                    };
                    detail.push_str(&format!(" (suggested: {suggested})"));
                }
                detail
            };
            {
                let mut inner = self.lock();
                if !inner.program_status_from_child {
                    inner.program_status = Some(sanctuary_wire::ProgramStatus {
                        state: sanctuary_wire::Osc7501State::Blocked,
                        kind: Some(sanctuary_wire::Osc7501Kind::Question),
                        app: "sanctuary".to_owned(),
                        msg: sanctuary_wire::osc7501::sanitize_text(
                            &detail,
                            sanctuary_wire::osc7501::MAX_MSG_BYTES,
                        ),
                        updated_at: util::now_rfc3339(),
                        ..sanctuary_wire::ProgramStatus::default()
                    });
                }
            }
            self.fire_event("intervention_needed", &key, &detail);
        }
    }

    fn harness(&self) -> String {
        command_harness(self.cfg.cmd.as_deref().unwrap_or_default())
    }
}

fn command_harness(cmd: &str) -> String {
    let mut args = shlex::Shlex::new(cmd).peekable();
    let Some(binary) = args.next() else { return String::new() };
    let basename = std::path::Path::new(&binary).file_name()
        .and_then(|name| name.to_str()).unwrap_or_default();
    if matches!(basename, "haligward" | "archon" | "curator") {
        while let Some(arg) = args.next() {
            if arg == "run" {
                if let Some(name) = args.find(|arg| !arg.is_empty() && !arg.starts_with('-')) {
                    return name;
                }
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            let switch = matches!(arg.as_str(), "--verbose" | "-v" | "--quiet" | "-q" | "--debug");
            if arg == "--home" || (!switch && !arg.contains('=')
                && args.peek().is_some_and(|next| next != "run" && !next.starts_with('-')))
            {
                args.next();
            }
        }
    }
    basename.to_owned()
}

const RUNNER_PARTIAL_CAP: usize = 64 * 1024;

/// The text window and modal-only flag the unstuck engine scans for a screen
/// classified as `reason`; `None` when that classification is never scanned
/// (`agent_generating`, `user_typing*`, `empty_pane`) or the window is blank.
fn unstuck_window(screen: &str, reason: &str) -> Option<(String, bool)> {
    let (text, only_modal) = match reason {
        "input_empty" => (unstuck::active_status_window(screen), false),
        "modal_menu" | "no_prompt_found" => (unstuck::modal_tail_window(screen), true),
        _ => return None,
    };
    (!text.trim().is_empty()).then_some((text, only_modal))
}

/// `HS-WAKE-009` injection permission under an authoritative child OSC 7501
/// `state` for a capture classified as `reason`. Only `blocked` waives the
/// cross-tick quiescence wait, and only for a `modal_menu` capture; every
/// other classification keeps its screen-scraping verdict or is notify-only.
fn osc_allow_inject(state: sanctuary_wire::Osc7501State, reason: &str, stable: bool) -> bool {
    use sanctuary_wire::Osc7501State;
    match (state, reason) {
        (Osc7501State::Blocked, "modal_menu") => true,
        (Osc7501State::Blocked | Osc7501State::Idle, "input_empty") => stable,
        _ => false,
    }
}


fn io_code(e: &TransportError) -> String {
    match e {
        TransportError::Io(io) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => "ECONNREFUSED".to_owned(),
            std::io::ErrorKind::NotFound => "ENOENT".to_owned(),
            std::io::ErrorKind::UnexpectedEof => "EOF".to_owned(),
            _ => "host_unavailable".to_owned(),
        },
        other => other.code().to_owned(),
    }
}

fn signal(pid: i64, sig: nix::sys::signal::Signal) {
    if pid <= 1 {
        return;
    }
    if let Ok(raw) = i32::try_from(pid) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), sig);
    }
}

fn set_selection(adapter: &str, s: &mut State, selection: Selection) -> Result<(), TransportError> {
    for rec in s.records.iter() {
        if rec.state == WireRecordState::Queued {
            encode_adapter_record(adapter, rec, &selection)?;
        }
    }
    s.selection = selection;
    let (mode, sel) = (s.notice_mode.clone(), s.selection.clone());
    for rec in s.records.make_mut() {
        rec.digest = digest_notice_mode(&mode, &rec.notice, &sel);
    }
    if !fits_admission_budget(s) {
        return Err(coded("state_capacity_exceeded"));
    }
    Ok(())
}

fn internal_notice(kind: &str, prompt: &str) -> Notice {
    let id = format!("{kind}-{}", util::now_nanos());
    Notice {
        id: id.clone(),
        reference: id,
        prompt: prompt.to_owned(),
        ..Notice::default()
    }
}

fn apply_chain(goal: &mut GoalStatus, chain: GoalChainState) {
    goal.state = chain.state.into();
    goal.current_index = i64::from(chain.current_index);
    goal.nudges_sent = i64::from(chain.nudges_sent);
    goal.completed = matches!(chain.state, GoalState::Completed | GoalState::Satisfied);
    let current = usize::try_from(chain.current_index).unwrap_or(usize::MAX);
    for (i, step) in goal.steps.make_mut().iter_mut().enumerate() {
        step.state = Some(if i < current || goal.completed {
            WireGoalStepState::Satisfied
        } else if i == current {
            WireGoalStepState::Active
        } else {
            WireGoalStepState::Pending
        });
    }
}

fn build_goal(ctrl: &GoalControl, authority: GoalAuthority) -> Result<GoalStatus, TransportError> {
    let objective = if ctrl.objective.trim().is_empty() {
        ctrl.reference.trim().to_owned()
    } else {
        ctrl.objective.trim().to_owned()
    };
    let mut steps: Vec<GoalStep> = ctrl.steps.as_slice().to_vec();
    if steps.is_empty() {
        steps.push(GoalStep {
            id: "step-1".to_owned(),
            objective: objective.clone(),
            check_cmd: ctrl.check_cmd.clone(),
            axiloom_story: ctrl.axiloom_story.clone(),
            state: None,
        });
    }
    for (i, step) in steps.iter_mut().enumerate() {
        step.objective = step.objective.trim().to_owned();
        if step.objective.is_empty() {
            return Err(coded("invalid_goal_objective"));
        }
        if step.id.is_empty() {
            step.id = format!("step-{}", i + 1);
        }
    }
    let objective = if objective.is_empty() {
        steps.first().map(|s| s.objective.clone()).unwrap_or_default()
    } else {
        objective
    };
    let max_nudges = if ctrl.max_nudges <= 0 {
        core::DEFAULT_MAX_NUDGES
    } else {
        util::clamp_u32(ctrl.max_nudges)
    };
    let grace = if ctrl.grace_ms <= 0 {
        core::DEFAULT_GRACE_MS
    } else {
        u64::try_from(ctrl.grace_ms).unwrap_or(core::DEFAULT_GRACE_MS)
    };
    let chain = core::goal_set(
        u32::try_from(steps.len()).unwrap_or(u32::MAX),
        max_nudges,
        grace,
    )
    .map_err(core_err)?;
    let mut status = GoalStatus {
        spec: GoalSpec {
            id: format!("goal-{}", util::random_hex(6)),
            objective,
            check_cmd: ctrl.check_cmd.clone(),
            axiloom_story: ctrl.axiloom_story.clone(),
            steps: GoSlice::default(),
            grace_ms: i64::try_from(grace).unwrap_or(i64::MAX),
            max_nudges: i64::from(max_nudges),
            self_goal: matches!(authority, GoalAuthority::SelfToken) || ctrl.self_goal,
        },
        steps: GoSlice::from(steps),
        idle_since: GO_ZERO_TIME.to_owned(),
        last_nudge_at: GO_ZERO_TIME.to_owned(),
        ..GoalStatus::default()
    };
    apply_chain(&mut status, chain);
    Ok(status)
}

fn step_prompt(goal: &GoalStatus) -> String {
    let idx = usize::try_from(goal.current_index).unwrap_or(0);
    let total = goal.steps.len();
    let objective = goal
        .steps
        .get(idx)
        .map_or(goal.spec.objective.as_str(), |s| s.objective.as_str());
    format!("[Goal Chain Step {}/{total}] Objective: {objective}", idx + 1)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_log_admission_refusal_retries_the_same_record() -> TestResult {
        let home = tempfile::tempdir()?;
        for phase in ["boot", "refresh", "explicit"] {
            let mut cfg = HostConfig::for_session(home.path(), phase)?;
            cfg.seat_dir.clear();
            std::fs::create_dir_all(cfg.state_dir.parent().ok_or("missing sessions directory")?)?;
            let store = SessionStore::open(&cfg.state_dir)?;
            let log = cfg.state_dir.join("startup.log");
            let diagnostic = sanctuary_wire::AttachmentDiagnostic {
                message: "x".repeat(256),
                ..Default::default()
            };
            let report = StartupAttachments {
                overall_status: "degraded".into(),
                attachments: vec![sanctuary_wire::StartupAttachmentResult {
                    slot: "metrics".into(),
                    status: "degraded".into(),
                    warnings: vec![diagnostic; 8].into(),
                    ..Default::default()
                }].into(),
                ..Default::default()
            };
            let mut prior = State {
                execution: cfg.execution.clone(),
                adapter: cfg.adapter.clone(),
                selection: cfg.selection.clone(),
                version: 1,
                fence: Some(WireFence::Open),
                goal: Some(GoalStatus::default()),
                ..State::default()
            };
            let filler = MAX_ADMISSION_STATE_BYTES - 1024 - serialized_state_len(&prior).ok_or("missing state size")?;
            prior.goal.as_mut().ok_or("missing goal")?.spec.objective = "x".repeat(filler);
            if phase != "refresh" {
                std::fs::write(&log, if phase == "explicit" {
                    r#"{"overall_status":"ok"}"#.to_owned()
                } else {
                    serde_json::to_string(&report)?
                })?;
            }
            if phase == "explicit" {
                cfg.startup_attachments = Some(report.clone());
            }
            let host = Host::new(cfg, store, Some(prior))?;
            if phase == "refresh" {
                std::fs::write(&log, serde_json::to_vec(&report)?)?;
            }
            let stamp = startup_attachments::log_stamp(host.cfg.seat_dir()).ok_or("missing log stamp")?;
            host.refresh_startup_attachments();
            assert!(host.snapshot().startup_attachments.is_none(), "{phase}");
            assert!(lock(&host.startup_log).stamp.is_none(), "{phase}");
            set_state(&host, |state| state.goal = None)?;
            host.refresh_startup_attachments();
            assert_eq!(host.snapshot().startup_attachments, Some(report), "{phase}");
            assert_eq!(lock(&host.startup_log).stamp, Some(stamp), "{phase}");
            assert_eq!(startup_attachments::log_stamp(host.cfg.seat_dir()), Some(stamp), "{phase}");
            let committed = lock(&host.store).as_ref().ok_or("missing store")?.read()?.ok_or("missing state")?;
            assert_eq!(committed.startup_attachments, host.snapshot().startup_attachments);
        }
        Ok(())
    }

    #[tokio::test]
    async fn admission_headroom_allows_delivery_status_and_unchanged_restarts() -> TestResult {
        use crate::{ipc, server};
        use sanctuary_wire::{Osc7501State, ProgramStatus, Response};
        use std::os::unix::fs::DirBuilderExt;
        use tokio::{io::BufReader, sync::Semaphore};

        let home = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(home.path(), "headroom")?;
        cfg.input_state = Some(WireInputState::Idle);
        cfg.spawn_runner = false;
        for dir in [&cfg.state_dir, &cfg.runner_socket]
            .into_iter()
            .filter_map(|p| p.parent())
        {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let runner = RunnerServer::start(RunnerConfig {
            socket: cfg.runner_socket.clone(),
            execution: cfg.execution.clone(),
            plan: None,
            io_timeout: cfg.io_timeout,
            stop_signal: cfg.stop_signal.clone(),
        })
        .await?;
        let store = SessionStore::open(&cfg.state_dir)?;
        let host = Host::new(cfg.clone(), store, None)?;
        host.start().await?;
        host.op_fence(false).await?;
        for (id, n) in [("first", 1), ("second", 29_000)] {
            host.enqueue_record(Notice {
                id: id.into(),
                prompt: "x".repeat(n),
                ..Notice::default()
            })?;
        }
        let mut candidate = host.snapshot();
        let mut last = Record {
            notice: Notice {
                id: "third".into(),
                prompt: "x".into(),
                ..Notice::default()
            },
            sequence: 3,
            state: WireRecordState::Queued,
            ..Record::default()
        };
        last.digest =
            digest_notice_mode(&candidate.notice_mode, &last.notice, &candidate.selection);
        candidate.sequence = 3;
        candidate.records.make_mut().push(last.clone());
        let size = serialized_state_len(&candidate).ok_or("state could not be serialized")?;
        last.notice.prompt = "x".repeat(1 + MAX_ADMISSION_STATE_BYTES - size);
        host.enqueue_record(last.notice)?;
        let path = cfg.state_dir.join("state.json");
        assert_eq!(
            std::fs::metadata(&path)?.len(),
            MAX_ADMISSION_STATE_BYTES as u64
        );
        assert!(
            host.snapshot()
                .records
                .iter()
                .all(|r| r.state == WireRecordState::Queued)
        );
        let err = host
            .enqueue_record(Notice {
                id: "excess".into(),
                prompt: "x".into(),
                ..Notice::default()
            })
            .err()
            .ok_or("admission above the byte limit succeeded")?;
        assert_eq!(err.code(), "state_capacity_exceeded");

        let msg = "x".repeat(sanctuary_wire::osc7501::MAX_MSG_BYTES);
        host.lock().program_status = Some(ProgramStatus {
            state: Osc7501State::Working,
            msg: msg.clone(),
            ..ProgramStatus::default()
        });
        let status = async || -> Result<Response, Box<dyn std::error::Error>> {
            let (client, peer) = tokio::net::UnixStream::pair()?;
            let permit = Arc::new(Semaphore::new(1)).acquire_owned().await?;
            let task = tokio::spawn(server::handle(
                host.clone(),
                ipc::peer_allowed(peer, ipc::ListenAcl::Private)?,
                permit,
                Arc::new(server::StreamTracker::default()),
            ));
            let mut wire = BufReader::new(client);
            ipc::write_frame(
                wire.get_mut(),
                &Request {
                    op: "status".into(),
                    ..Request::default()
                },
            )
            .await?;
            let frame = ipc::read_frame(&mut wire)
                .await?
                .ok_or("missing status frame")?;
            task.await?;
            Ok(ipc::decode(&frame)?)
        };
        let held = status().await?;
        assert_eq!(held.code, "ok");
        assert_eq!(
            held.state
                .program_status
                .ok_or("missing program status")?
                .msg,
            msg
        );

        host.op_fence(true).await?;
        assert_eq!(host.snapshot().fence, Some(WireFence::Open));
        assert!(host.deliver_one().await?);
        assert!(host.deliver_one().await?);
        let delivered = status().await?;
        assert_eq!(delivered.code, "ok");
        assert_eq!(
            delivered
                .state
                .program_status
                .ok_or("missing program status")?
                .msg,
            msg
        );
        assert!(
            delivered
                .state
                .records
                .iter()
                .any(|r| r.notice.id == "second" && r.state == WireRecordState::Applied)
        );
        host.close().await;

        for epoch in delivered.state.epoch..delivered.state.epoch + 2 {
            let store = SessionStore::open(&cfg.state_dir)?;
            let prior = store.read()?.ok_or("missing prior state")?;
            assert_eq!(prior.epoch, epoch);
            assert!(prior.program_status.is_none());
            let host = Host::new(cfg.clone(), store, Some(prior.clone()))?;
            host.start().await?;
            host.close().await;
            let persisted = SessionStore::open(&cfg.state_dir)?.read()?;
            assert_eq!(
                persisted,
                Some(State {
                    epoch: epoch + 1,
                    ..prior
                })
            );
        }
        runner.shutdown().await;
        Ok(())
    }

    // Claim (HS-WAKE-009): only the classifier's own verdicts are scanned:
    // `modal_menu` / `no_prompt_found` as the modal tail in modal-only mode
    // and `input_empty` as the status window; generation, typing and blank
    // classifications (and any reason the classifier never returns, such as
    // the retired synthetic `osc_blocked`) are never scanned at all.
    #[test]
    fn unstuck_window_scans_only_classifier_verdicts() {
        let screen = "Update available\n1. Update now\n2. Skip\nEnter to confirm\n";
        for reason in ["modal_menu", "no_prompt_found"] {
            assert_eq!(unstuck_window(screen, reason), Some((unstuck::modal_tail_window(screen), true)));
            assert_eq!(unstuck_window(" \n \n", reason), None, "{reason}");
        }
        let ready = "stream disconnected before completion\n\u{276f} \n";
        assert_eq!(unstuck_window(ready, "input_empty"), Some((unstuck::active_status_window(ready), false)));
        for reason in ["agent_generating", "user_typing", "user_typing_multiline", "empty_pane", "osc_blocked"] {
            assert_eq!(unstuck_window(screen, reason), None, "{reason}");
        }
    }

    const ALL_REASONS: [&str; 7] = [
        "input_empty",
        "modal_menu",
        "no_prompt_found",
        "user_typing",
        "user_typing_multiline",
        "agent_generating",
        "empty_pane",
    ];

    // Claim (HS-WAKE-009, findings on OSC authority): under an authoritative
    // child OSC 7501 status the capture's classification still decides.
    // `blocked` waives quiescence only for `modal_menu`; `blocked`/`idle` on
    // an empty prompt inject only once quiescent; `no_prompt_found`, typing,
    // generation and blank captures never inject under `blocked`; `idle`
    // never injects into a modal; `done`/`error`/`working`/`clear` never
    // inject. The table covers every classifier verdict in both stability
    // states, so an "always allow" or "always refuse" gate fails it.
    #[test]
    fn unstuck_osc_allow_inject_truth_table() {
        use sanctuary_wire::Osc7501State as S;
        for stable in [false, true] {
            for reason in ALL_REASONS {
                let want = |state: S| match (state, reason) {
                    (S::Blocked, "modal_menu") => true,
                    (S::Blocked | S::Idle, "input_empty") => stable,
                    _ => false,
                };
                for state in [S::Blocked, S::Idle, S::Done, S::Error, S::Working, S::Clear] {
                    assert_eq!(osc_allow_inject(state, reason, stable), want(state), "{state:?} {reason} stable={stable}");
                }
            }
            assert!(osc_allow_inject(S::Blocked, "modal_menu", stable), "blocked modal waives quiescence");
        }
        for reason in ["user_typing", "user_typing_multiline", "agent_generating", "empty_pane", "no_prompt_found"] {
            assert!(!osc_allow_inject(S::Blocked, reason, true), "blocked must keep the {reason} veto");
        }
        for reason in ["modal_menu", "no_prompt_found"] {
            assert!(!osc_allow_inject(S::Idle, reason, true), "idle {reason} must be notify-only");
        }
    }

    // Claim (negative, security, HS-WAKE-009): the unstuck guard admits an
    // open, running session whose counters did not move (positive control)
    // and refuses each unsafe guard on its own (held/unknown/missing fence,
    // frozen, stop requested, security stopped, poisoned store) and each
    // single counter move (workload epoch, attach input, OSC report).
    #[test]
    fn unstuck_guard_refuses_every_unsafe_state_and_counter_move() {
        let open = || Inner { state: open_state(), ..Inner::default() };
        let counters = open().unstuck_counters();
        assert!(open().unstuck_admitted(counters));
        type Edit = fn(&mut Inner);
        let cases: [(&str, Edit); 10] = [
            ("held", |i| i.state.fence = Some(WireFence::Held)),
            ("unknown", |i| i.state.fence = Some(WireFence::Unknown)),
            ("missing", |i| i.state.fence = None),
            ("frozen", |i| i.state.frozen = true),
            ("stop", |i| i.state.stop_requested = true),
            ("security", |i| i.state.security_stopped = true),
            ("poisoned", |i| i.poisoned = true),
            ("workload", |i| i.workload_epoch += 1),
            ("attach", |i| i.attach_input_seq += 1),
            ("osc", |i| i.program_status_seq += 1),
        ];
        for (name, edit) in cases {
            let mut inner = open();
            edit(&mut inner);
            assert!(!inner.unstuck_admitted(counters), "{name} must block unstuck evaluation and dispatch");
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A host whose harness is `codex` (from `cmd`) with an absent, explicit
    /// unstuck config, plus a native PTY child that switches to raw/no-echo,
    /// draws `screen` and records its stdin in the returned log path.
    async fn host_with_child(
        dir: &std::path::Path,
        screen: &str,
    ) -> Result<(Arc<Host>, Arc<NativeSession>, PathBuf), Box<dyn std::error::Error>> {
        let mut cfg = HostConfig::for_session(dir, "wake-009")?;
        cfg.cmd = Some("/opt/bin/codex --flag".to_owned());
        cfg.unstuck_config = Some(dir.join("unstuck.json"));
        cfg.burst_coalesce_idle = Duration::ZERO;
        if let Some(parent) = cfg.state_dir.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        }
        let store = SessionStore::open(&cfg.state_dir)?;
        let host = Host::new(cfg, store, None)?;
        let session = start_recording_child(dir, "a", screen).await?;
        host.lock().interactive = Some(Interactive::Native(session.clone()));
        let log = dir.join("a.log");
        Ok((host, session, log))
    }

    async fn start_recording_child(
        dir: &std::path::Path,
        name: &str,
        screen: &str,
    ) -> Result<Arc<NativeSession>, Box<dyn std::error::Error>> {
        let screen_file = dir.join(format!("{name}.screen"));
        let log = dir.join(format!("{name}.log"));
        std::fs::write(&screen_file, screen)?;
        std::fs::write(&log, b"")?;
        let script = format!(
            "/bin/stty raw -echo; /bin/cat '{}'; exec /bin/cat > '{}'",
            screen_file.display(),
            log.display()
        );
        let session = NativeSession::start(&StartSpec {
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
            env: Vec::new(),
            workdir: dir.to_owned(),
            rows: 40,
            cols: 120,
            scrollback_lines: 1000,
        })?;
        let marker = screen.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().to_owned();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !session.capture_screen().contains(&marker) {
            if Instant::now() > deadline {
                return Err(format!("child never drew {marker:?}").into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Let the raw-mode switch and the draw settle before observing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(session)
    }

    /// Bytes the child recorded after a short settle window.
    async fn typed(log: &std::path::Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        tokio::time::sleep(Duration::from_millis(250)).await;
        Ok(std::fs::read(log)?)
    }

    fn set_state(host: &Host, edit: impl FnOnce(&mut State)) -> TestResult {
        host.commit(|_, s| {
            edit(s);
            Ok(())
        })?;
        Ok(())
    }

    const UPDATE_MODAL: &str = "Update available\r\n\r\n1. Update now\r\n2. Skip\r\n\r\nEnter to confirm\r\n";

    #[test]
    fn command_harness_uses_the_launcher_subcommand() {
        for (cmd, harness) in [
            ("haligward run antigravity", "antigravity"),
            (r#""/path with spaces/archon" --home="a b" run 'claude'"#, "claude"),
            ("curator --home run --verbose run codex", "codex"),
            ("haligward --home 'a b' status run codex", "haligward"),
            ("haligward run", "haligward"),
            ("haligward --verbose status run codex", "haligward"),
            ("'/path with spaces/direct' run codex", "direct"),
        ] {
            assert_eq!(command_harness(cmd), harness, "{cmd}");
        }
    }

    #[tokio::test]
    async fn safety_latch_disables_injecting_rules_after_the_cue_disappears() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n❯ ").await?;
        let interactive = Interactive::Native(session);
        let counters = host.lock().unstuck_counters();
        let delayed = "stream disconnected; Error ID: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n❯ ";
        for (id, action) in [("late-keys", "keys"), ("late-text", "text")] {
            unstuck::add_rule(host.cfg.unstuck_config.as_deref(), crate::UnstuckRule {
                id: id.into(),
                harness: "*".into(),
                match_regex: id.into(),
                action: action.into(),
                payload: "test-input\n".into(),
                ..Default::default()
            })?;
        }
        host.enqueue_unstuck_interactive("previous", "queued", counters)?;
        let error = "Error: Safety policy violation\n❯ ";
        host.run_unstuck(&interactive, error, "input_empty", true, false, counters).await;
        assert!(!host.lock().safety_poisoned);
        host.run_unstuck(&interactive, error, "input_empty", true, true, counters).await;
        assert!(host.lock().safety_poisoned);
        assert!(host.claim_for_wait().is_none());
        assert!(!host.flush_interactive().await?);
        for screen in ["late-keys\n❯ ", "late-text\n❯ ", delayed] {
            host.run_unstuck(&interactive, screen, "input_empty", true, true, counters).await;
        }
        assert_eq!(host.snapshot().unstuck_events.len(), 1);
        assert!(typed(&log).await?.is_empty());
        let mut engine = Engine::new(host.cfg.unstuck_config.as_deref());
        for (text, action) in [("late-keys", "keys"), ("late-text", "text"), (delayed, "continue")] {
            let hit = engine.evaluate("codex", text, false, true, Instant::now()).ok_or("missing positive control")?;
            assert_eq!(hit.action, action);
        }
        // Failed retry turn (Busy -> Idle ending with safety error still visible)
        // must stay poisoned AND clear seen_busy so scrolling the error off screen
        // cannot falsely revoke quarantine.
        set_state(&host, |s| s.input_state = Some(WireInputState::Busy))?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        host.run_unstuck(&interactive, error, "input_empty", true, true, counters).await;
        assert!(host.lock().safety_poisoned, "error still visible");
        host.run_unstuck(&interactive, "Completed\n❯ ", "input_empty", true, true, counters).await;
        assert!(host.lock().safety_poisoned, "no new turn ran after failed retry");
        // Unstable or non-empty-prompt captures (draft/empty_pane) must never revoke.
        set_state(&host, |s| s.input_state = Some(WireInputState::Busy))?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        host.run_unstuck(&interactive, "Completed\n❯ ", "user_typing_multiline", true, true, counters).await;
        assert!(host.lock().safety_poisoned, "user_typing must not revoke");
        host.run_unstuck(&interactive, "Completed\n❯ ", "empty_pane", true, true, counters).await;
        assert!(host.lock().safety_poisoned, "empty_pane must not revoke");
        host.run_unstuck(&interactive, "Completed\n❯ ", "input_empty", true, false, counters).await;
        assert!(host.lock().safety_poisoned, "unstable screen must not revoke");
        // Clean stable empty-prompt completion after a real Busy -> Idle turn revokes quarantine.
        host.run_unstuck(&interactive, "Completed\n❯ ", "input_empty", true, true, counters).await;
        assert!(!host.lock().safety_poisoned, "clean turn completed");
        host.close().await;
        Ok(())
    }

    // Claim (negative, security, HS-WAKE-009): an unstuck observation whose
    // counters moved after they were sampled (attach input, a newer OSC 7501
    // report, a workload switch) and an observation made while the session
    // is security-stopped, frozen, stop-requested or fenced is neither
    // charged nor dispatched: zero bytes reach the PTY and no unstuck event
    // is recorded, even for a modal match with injection allowed. Positive
    // control: the same call with fresh counters and open guards types `2\r`
    // at attempt 1 (no retry was consumed by the refused calls).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_unstuck_refuses_stale_or_stopped_observations() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), UPDATE_MODAL).await?;
        let interactive = Interactive::Native(session.clone());
        let screen = session.capture_screen();
        assert_eq!(unstuck::is_input_ready(&screen), (false, "modal_menu"));
        let counters = || host.lock().unstuck_counters();

        type Move = fn(&Host);
        let moves: [(&str, Move); 3] = [
            ("attach input", |h| h.on_attach_input()),
            ("osc report", |h| {
                let session_gen = *h.interactive_gen().borrow();
                h.apply_osc7501_batch(
                    vec![sanctuary_wire::ProgramStatus {
                        state: sanctuary_wire::Osc7501State::Working,
                        app: "codex".to_owned(),
                        ..sanctuary_wire::ProgramStatus::default()
                    }],
                    true,
                    session_gen,
                );
            }),
            ("workload switch", |h| h.bump_interactive_gen()),
        ];
        for (name, mv) in moves {
            let sampled = counters();
            mv(&host);
            host.run_unstuck(&interactive, &screen, "modal_menu", true, true, sampled).await;
            assert!(typed(&log).await?.is_empty(), "{name}: stale observation typed");
            assert!(host.snapshot().unstuck_events.is_empty(), "{name}: stale observation charged");
        }
        type Guard = fn(&mut State, bool);
        let guards: [(&str, Guard); 4] = [
            ("security_stopped", |s, on| s.security_stopped = on),
            ("frozen", |s, on| s.frozen = on),
            ("stop_requested", |s, on| s.stop_requested = on),
            ("fence held", |s, on| s.fence = Some(if on { WireFence::Held } else { WireFence::Open })),
        ];
        for (name, guard) in guards {
            set_state(&host, |s| guard(s, true))?;
            host.run_unstuck(&interactive, &screen, "modal_menu", true, true, counters()).await;
            assert!(typed(&log).await?.is_empty(), "{name}: typed while guarded");
            assert!(host.snapshot().unstuck_events.is_empty(), "{name}: charged while guarded");
            set_state(&host, |s| guard(s, false))?;
        }
        // Positive control (simulate attach-input cooldown elapsed after the
        // earlier `on_attach_input` staleness check).
        host.lock().last_attach_input_at = None;
        host.run_unstuck(&interactive, &screen, "modal_menu", true, true, counters()).await;
        assert_eq!(typed(&log).await?, b"2\r", "positive control");
        let events = host.snapshot().unstuck_events;
        let e = events.first().ok_or("no positive-control event")?;
        assert_eq!((e.rule_id.as_str(), e.action.as_str(), e.attempt), ("codex-update-skip", "keys", 1));
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (HS-WAKE-009): the quiescence baseline is stable only for an
    // identical screen with an unchanged PTY output sequence and unchanged
    // counters held for at least `UNSTUCK_QUIET_MIN`; new output restarts the
    // quiet window, a moved counter discards the baseline (the next capture
    // must settle again from scratch), and a different output sequence or
    // screen is never stable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unstuck_baseline_requires_identical_screen_output_and_counters() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), UPDATE_MODAL).await?;
        let c0 = host.lock().unstuck_counters();
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let note = |screen: &str, seq: Option<u64>, c: UnstuckCounters, ms: u64| {
            host.note_unstuck_screen_at(screen, seq, c, at(ms))
        };
        assert!(!note("A", Some(1), c0, 0), "first capture");
        assert!(!note("A", Some(1), c0, 100), "identical but not yet quiet long enough");
        assert!(note("A", Some(1), c0, 760), "identical for the quiet window");
        assert!(!note("A", Some(2), c0, 800), "output advanced");
        assert!(!note("A", Some(2), c0, 1500), "quiet window restarts at the new output");
        assert!(note("A", Some(2), c0, 1560));
        assert!(!note("B", Some(2), c0, 1600), "screen changed");
        assert!(!note("B", None, c0, 1700), "tmux baseline");
        assert!(note("B", None, c0, 2500), "tmux falls back to screen equality");
        host.on_attach_input();
        assert!(!note("B", None, c0, 2600), "attach input during capture");
        assert!(host.lock().last_unstuck.is_none(), "stale baseline discarded");
        let c1 = host.lock().unstuck_counters();
        assert!(!note("B", None, c1, 2700), "baseline restarts");
        assert!(note("B", None, c1, 3500));
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    const STREAM_DROP: &str = "stream disconnected before completion\r\n\r\n\u{276f} \r\n";

    // Claim (negative, security, HS-WAKE-009): at flush time every queued
    // `unstuck:*` paste is revalidated and a stale one is discarded instead
    // of typed: attach input or a workload switch after it was queued, a
    // binding to a rule that no longer matches the prompt's status window,
    // a missing binding (an item queued without one, as after a restart),
    // and a blank capture all drop it with zero bytes typed; a queued item
    // from another source survives a blank capture. A stale observation is
    // refused at enqueue time. Positive control: a fresh binding on the same
    // ready screen is pasted (`continue` + Enter) and leaves the queue.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_discards_stale_unstuck_pastes() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), STREAM_DROP).await?;
        assert_eq!(unstuck::is_input_ready(&session.capture_screen()), (true, "input_empty"));
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        let rule = "transient-stream-drop-retry";
        let counters = || host.lock().unstuck_counters();
        let pending = || host.snapshot().pending_interactive.len();

        type Move = fn(&Host);
        let moves: [(&str, Move); 2] = [
            ("attach input", |h| h.on_attach_input()),
            ("workload switch", |h| h.bump_interactive_gen()),
        ];
        for (name, mv) in moves {
            host.enqueue_unstuck_interactive(rule, "continue", counters())?;
            assert_eq!(pending(), 1, "{name}");
            mv(&host);
            assert!(!host.flush_interactive().await?, "{name}: stale paste flushed");
            assert_eq!(pending(), 0, "{name}: stale paste kept");
            assert!(host.lock().unstuck_bindings.is_empty(), "{name}: binding leaked");
        }
        // Clear attach-input cooldown so the subsequent screen-mismatch,
        // unbound, and blank-capture checks exercise screen capture.
        host.lock().last_attach_input_at = None;
        host.enqueue_unstuck_interactive("security-review-refusal-reframe", "reframe", counters())?;
        assert!(!host.flush_interactive().await?, "unmatched rule flushed");
        assert_eq!(pending(), 0, "unmatched rule kept");
        host.enqueue_interactive("unstuck:transient-stream-drop-retry", "continue", false)?;
        assert!(!host.flush_interactive().await?, "unbound unstuck item flushed");
        assert_eq!(pending(), 0, "unbound unstuck item kept");
        let stale = counters();
        host.on_attach_input();
        assert!(host.enqueue_unstuck_interactive(rule, "continue", stale).is_err());
        assert_eq!(pending(), 0, "stale observation queued");
        assert!(typed(&log).await?.is_empty(), "a stale unstuck paste was typed");

        // Blank capture: a fresh binding is still discarded, another source's
        // item survives.
        host.lock().last_attach_input_at = None;
        let blank = start_recording_child(dir.path(), "blank", "").await?;
        host.lock().interactive = Some(Interactive::Native(blank.clone()));
        assert_eq!(unstuck::is_input_ready(&blank.capture_screen()), (false, "empty_pane"));
        host.enqueue_interactive("goal", "keep me", false)?;
        host.enqueue_unstuck_interactive(rule, "continue", counters())?;
        assert!(!host.flush_interactive().await?, "blank capture flushed");
        let left = host.snapshot().pending_interactive;
        assert_eq!(left.iter().map(|i| i.source.as_str()).collect::<Vec<_>>(), ["goal"]);
        assert!(typed(&dir.path().join("blank.log")).await?.is_empty(), "typed into a blank capture");
        blank.stop(Duration::from_secs(2)).await?;
        set_state(&host, |s| s.pending_interactive = Default::default())?;

        // Positive control (simulate attach-input cooldown elapsed after the
        // earlier `on_attach_input` staleness check).
        host.lock().last_attach_input_at = None;
        host.lock().interactive = Some(Interactive::Native(session.clone()));
        host.enqueue_unstuck_interactive(rule, "continue", counters())?;
        assert!(host.flush_interactive().await?, "fresh paste not flushed");
        assert_eq!(pending(), 0);
        let bytes = typed(&log).await?;
        assert!(bytes.starts_with(b"\x1b[200~continue\x1b[201~"), "{bytes:?}");
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    fn open_state() -> State {
        State {
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Busy),
            access_mode: Some(WireAccessMode::Local),
            ..State::default()
        }
    }

    // Claim: the Tier-1 gate admits an open, running session even while the
    // input is busy (positive control) and refuses each unsafe guard on its
    // own: Held fence, Unknown/missing fence, frozen, stop requested and
    // security stopped.
    #[test]
    fn wait_gate_refuses_every_unsafe_guard() {
        assert!(Host::wait_delivery_admitted(&open_state()));
        type Edit = fn(&mut State);
        let cases: [(&str, Edit); 6] = [
            ("held", |s| s.fence = Some(WireFence::Held)),
            ("unknown", |s| s.fence = Some(WireFence::Unknown)),
            ("missing", |s| s.fence = None),
            ("frozen", |s| s.frozen = true),
            ("stop", |s| s.stop_requested = true),
            ("security", |s| s.security_stopped = true),
        ];
        for (name, edit) in cases {
            let mut s = open_state();
            edit(&mut s);
            assert!(!Host::wait_delivery_admitted(&s), "{name} must block wait delivery");
        }
    }

    // Claim: a goal tag matches only the same goal id at the same step
    // index; a replaced goal (new id, same index) or an advanced goal
    // (same id, next index) is not matched.
    #[test]
    fn goal_tag_matches_exact_step_only() {
        let goal = GoalStatus {
            spec: GoalSpec {
                id: "goal-a".to_owned(),
                ..GoalSpec::default()
            },
            current_index: 0,
            ..GoalStatus::default()
        };
        let tag = GoalTag::of(&goal);
        assert!(tag.matches(&goal));
        let mut replaced = goal.clone();
        replaced.spec.id = "goal-b".to_owned();
        assert!(!tag.matches(&replaced));
        let mut advanced = goal.clone();
        advanced.current_index = 1;
        assert!(!tag.matches(&advanced));
    }

    // Claim: `apply_osc7501_batch` reconciles `Unknown -> Idle`, supports
    // subtree `clear:id=team` on `team/task`, rejects obsolete session
    // generations, never writes `program_status` to `state.json`, respects
    // `SecurityStop`, rate-limits A/B blocked floods, and increments
    // `osc_blocked_episode` on a second `blocked -> working -> blocked` cycle.
    #[test]
    fn osc7501_batch_invariants_reconcile_subtree_security_and_episodes()
    -> Result<(), Box<dyn std::error::Error>> {
        use sanctuary_wire::{Osc7501Kind, Osc7501State, ProgramStatus};

        let dir = tempfile::tempdir()?;
        let cfg = HostConfig::for_session(dir.path(), "osc-unit")?;
        let state_dir = cfg.state_dir.clone();
        if let Some(parent) = state_dir.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        let store = SessionStore::open(&state_dir)?;
        let host = Host::new(cfg, store, None)?;
        let session_gen = *host.interactive_gen().borrow();

        // 1. Reconciles `Unknown -> Idle` when child reports `idle` directly.
        assert_eq!(host.snapshot().input_state, Some(WireInputState::Unknown));
        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Idle,
                app: "claude".to_owned(),
                id: "team/task".to_owned(),
                ..ProgramStatus::default()
            }],
            true,
            session_gen,
        );
        let snap = host.snapshot();
        assert_eq!(snap.input_state, Some(WireInputState::Idle));
        assert_eq!(
            snap.program_status.as_ref().map(|p| p.id.as_str()),
            Some("team/task")
        );
        let disk_json = std::fs::read_to_string(state_dir.join("state.json"))?;
        assert!(
            !disk_json.contains("program_status"),
            "state.json must never persist runtime program_status: {disk_json}"
        );

        // 2. Obsolete generation report is ignored.
        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Error,
                app: "stale".to_owned(),
                ..ProgramStatus::default()
            }],
            true,
            session_gen.wrapping_add(1),
        );
        assert_eq!(
            host.snapshot().program_status.as_ref().map(|p| p.state),
            Some(Osc7501State::Idle)
        );

        // 3. Subtree clear: non-matching id keeps status; parent prefix clears it.
        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Clear,
                id: "other".to_owned(),
                ..ProgramStatus::default()
            }],
            true,
            session_gen,
        );
        assert!(host.snapshot().program_status.is_some());
        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Clear,
                id: "team".to_owned(),
                ..ProgramStatus::default()
            }],
            true,
            session_gen,
        );
        assert!(host.snapshot().program_status.is_none());

        // 4. Blocked episode tracking: repeated blocked stays ep1;
        //    working -> blocked advances to ep2.
        host.apply_osc7501_batch(
            vec![
                ProgramStatus {
                    state: Osc7501State::Blocked,
                    kind: Some(Osc7501Kind::Permission),
                    msg: "A".to_owned(),
                    ..ProgramStatus::default()
                },
                ProgramStatus {
                    state: Osc7501State::Blocked,
                    kind: Some(Osc7501Kind::Permission),
                    msg: "B".to_owned(),
                    ..ProgramStatus::default()
                },
            ],
            true,
            session_gen,
        );
        assert_eq!(host.lock().osc_blocked_episode, 1);
        assert!(host.lock().osc_last_hook_at.is_some());

        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Working,
                ..ProgramStatus::default()
            }],
            true,
            session_gen,
        );
        // Simulate cooldown elapsed before second blocked episode.
        host.lock().osc_last_hook_at = Instant::now().checked_sub(Duration::from_secs(10));
        host.apply_osc7501_batch(
            vec![ProgramStatus {
                state: Osc7501State::Blocked,
                kind: Some(Osc7501Kind::Permission),
                msg: "A".to_owned(),
                ..ProgramStatus::default()
            }],
            true,
            session_gen,
        );
        assert_eq!(host.lock().osc_blocked_episode, 2);

        // 5. SecurityStop latch is never overridden by child OSC 7501.
        host.commit(|_, s| {
            let g = core::trigger_security_stop(guard_of(s));
            apply_guard(s, g);
            Ok(())
        })?;
        host.lock().osc_last_hook_at = None;
        host.apply_osc7501_batch(
            vec![
                ProgramStatus {
                    state: Osc7501State::Idle,
                    ..ProgramStatus::default()
                },
                ProgramStatus {
                    state: Osc7501State::Blocked,
                    kind: Some(Osc7501Kind::Auth),
                    ..ProgramStatus::default()
                },
            ],
            true,
            session_gen,
        );
        assert_eq!(
            host.snapshot().input_state,
            Some(WireInputState::SecurityStop)
        );
        assert!(
            host.lock().osc_last_hook_at.is_none(),
            "security_stopped must suppress OSC 7501 intervention hooks"
        );
        Ok(())
    }

    // Claim (`--resume-stopped`): an ordinary stop latch on an open or held
    // fence is cleared, the fence reopened and the fixture input reset to
    // idle while goals/hooks/records/sequence stay untouched (positive
    // control); a frozen seat keeps its freeze and only its saved fence
    // reopens. A security stop (either field), an unknown fence, an unknown
    // pre-freeze fence and a state without a stop latch are never changed.
    #[test]
    fn resume_stopped_state_clears_only_ordinary_stop() {
        let stopped = |fence: WireFence| State {
            fence: Some(fence),
            input_state: Some(WireInputState::Busy),
            stop_requested: true,
            sequence: 7,
            wake_hooks: GoSlice::from(vec![WakeHook { id: "keep".into(), ..WakeHook::default() }]),
            ..open_state()
        };
        for fence in [WireFence::Open, WireFence::Held] {
            let mut s = stopped(fence);
            assert!(resume_stopped_state(&mut s), "{fence:?}");
            assert!(!s.stop_requested);
            assert_eq!((s.fence, s.input_state), (Some(WireFence::Open), Some(WireInputState::Idle)));
            assert_eq!((s.sequence, s.wake_hooks.len()), (7, 1));
        }
        let mut frozen = State { frozen: true, pre_freeze_fence: Some(WireFence::Held), ..stopped(WireFence::Held) };
        assert!(resume_stopped_state(&mut frozen));
        assert!(frozen.frozen && !frozen.stop_requested);
        assert_eq!((frozen.fence, frozen.pre_freeze_fence), (Some(WireFence::Held), Some(WireFence::Open)));

        type Edit = fn(&mut State);
        let refused: [(&str, Edit); 6] = [
            ("security_stopped", |s| s.security_stopped = true),
            ("security_input", |s| s.input_state = Some(WireInputState::SecurityStop)),
            ("unknown", |s| s.fence = Some(WireFence::Unknown)),
            ("missing", |s| s.fence = None),
            ("frozen_unknown", |s| {
                s.frozen = true;
                s.pre_freeze_fence = Some(WireFence::Unknown);
            }),
            ("not_stopped", |s| s.stop_requested = false),
        ];
        for (name, edit) in refused {
            let mut s = stopped(WireFence::Held);
            edit(&mut s);
            let before = s.clone();
            assert!(!resume_stopped_state(&mut s), "{name}");
            assert_eq!(s, before, "{name} must leave the state untouched");
        }
    }

    #[test]
    fn descendant_poll_throttle_respects_active_and_idle_intervals() {
        let t0 = Instant::now();
        assert!(!should_poll_descendants(None, 0, 1, true, t0));
        assert!(should_poll_descendants(None, 0, 42, false, t0));
        // PID change forces immediate refresh.
        assert!(should_poll_descendants(Some(t0), 42, 43, false, t0));
        // Active interval >= 1000ms.
        assert!(!should_poll_descendants(
            Some(t0),
            42,
            42,
            true,
            t0 + Duration::from_millis(999)
        ));
        assert!(should_poll_descendants(
            Some(t0),
            42,
            42,
            true,
            t0 + Duration::from_millis(1000)
        ));
        // Idle interval >= 2000ms.
        assert!(!should_poll_descendants(
            Some(t0),
            42,
            42,
            false,
            t0 + Duration::from_millis(1999)
        ));
        assert!(should_poll_descendants(
            Some(t0),
            42,
            42,
            false,
            t0 + Duration::from_millis(2000)
        ));
    }

    #[test]
    fn append_bounded_log_enforces_0600_and_caps_size() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("host.log");
        for i in 0..40 {
            append_bounded_log(&path, &format!("attach event=test idx={i}\ninjected"), 512)?;
        }
        let meta = std::fs::metadata(&path)?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(meta.len() <= 512, "log exceeded cap: {}", meta.len());
        let text = std::fs::read_to_string(&path)?;
        assert!(text.contains("idx=39 injected"));
        assert!(!text.contains("\ninjected"));
        Ok(())
    }

    #[test]
    fn attach_input_cooldown_enforces_exact_15s_default_window() {
        assert_eq!(DEFAULT_ATTACH_INPUT_COOLDOWN, Duration::from_secs(15));
        let t0 = Instant::now();
        assert!(!attach_input_cooling_down(None, DEFAULT_ATTACH_INPUT_COOLDOWN, t0));
        assert!(attach_input_cooling_down(Some(t0), DEFAULT_ATTACH_INPUT_COOLDOWN, t0));
        assert!(attach_input_cooling_down(
            Some(t0),
            DEFAULT_ATTACH_INPUT_COOLDOWN,
            t0 + Duration::from_millis(14_999)
        ));
        assert!(!attach_input_cooling_down(
            Some(t0),
            DEFAULT_ATTACH_INPUT_COOLDOWN,
            t0 + Duration::from_secs(15)
        ));
        assert!(!attach_input_cooling_down(Some(t0), Duration::ZERO, t0));
    }

    #[test]
    fn ingress_stream_identity_namespaces_references_and_isolates_ids() {
        // 1. Canonical stream id and reference normalization.
        assert_eq!(ingress_stream_id("comms", "mock-bus"), "ingress:comms:mock-bus");
        assert_eq!(
            ingress_reference("comms", "mock-bus", ""),
            "ingress:comms:mock-bus"
        );
        assert_eq!(
            ingress_reference("comms", "mock-bus", "comms:mock-bus"),
            "ingress:comms:mock-bus"
        );
        assert_eq!(
            ingress_reference("comms", "mock-bus", "comms:mock-bus:room-1"),
            "ingress:comms:mock-bus/room-1"
        );
        assert_eq!(
            ingress_reference("comms", "mock-bus", "comms:mock-bus/room-1"),
            "ingress:comms:mock-bus/room-1"
        );
        assert_eq!(
            ingress_reference("comms", "mock-bus", "ingress:comms:mock-bus/room-1"),
            "ingress:comms:mock-bus/room-1"
        );

        // 2. Anti-spoofing: child on `alerts:mock` cannot forge `comms:other-bus`
        //    or strip a partial prefix like `alerts:mock2/...`.
        assert_eq!(
            ingress_reference("alerts", "mock", "comms:other-bus"),
            "ingress:alerts:mock/comms:other-bus"
        );
        assert_eq!(
            ingress_reference("alerts", "mock", "alerts:mock2/room"),
            "ingress:alerts:mock/alerts:mock2/room"
        );

        // 3. UTF-8 safe truncation strictly <= 128 B preserving authoritative prefix.
        let long_utf8 = "🦀".repeat(40);
        let capped = ingress_reference("comms", "mock-bus", &long_utf8);
        assert!(capped.starts_with("ingress:comms:mock-bus/"), "{capped}");
        assert!(capped.len() <= sanctuary_wire::MAX_INGRESS_REFERENCE_BYTES);

        // 4. Per-stream id and seen-key isolation across streams with identical event.id.
        let k1 = ingress_seen_key("comms", "mock-a", "evt-1");
        let k2 = ingress_seen_key("board", "mock-b", "evt-1");
        assert_ne!(k1, k2);
        let id1 = ingress_notice_id("comms", "mock-a", "evt-1");
        let id2 = ingress_notice_id("board", "mock-b", "evt-1");
        assert_ne!(id1, id2);
        assert!(is_scalar(&id1) && is_scalar(&id2));

        // Non-scalar event ids and space-containing providers remain valid scalars and isolated.
        let ns1 = ingress_notice_id("comms", "mock-a", "$evt!1");
        let ns2 = ingress_notice_id("board", "mock-b", "$evt!1");
        assert_ne!(ns1, ns2);
        assert!(is_scalar(&ns1) && is_scalar(&ns2));
        let sp1 = ingress_notice_id("comms", "provider with space", "evt-1");
        let sp2 = ingress_notice_id("board", "provider with space", "evt-1");
        assert_ne!(sp1, sp2);
        assert!(is_scalar(&sp1) && is_scalar(&sp2));
    }

    #[test]
    fn recovery_keeps_strongest_phase_and_never_reuses_exhausted_token() -> TestResult {
        let submit = PendingPtySubmit {
            token: u64::MAX,
            items: vec![PendingPtySubmitItem { id: "a".into(), ..Default::default() }],
            phase: PendingSubmitPhase::Submit,
            ..Default::default()
        };
        let pasted = PendingPtySubmit { phase: PendingSubmitPhase::Pasted, ..submit.clone() };
        for (legacy, other) in [(&submit, &pasted), (&pasted, &submit)] {
            let mut inner = Inner::default();
            inner.state.pending_interactive = vec![InteractiveQueueItem {
                id: "a".into(), ..Default::default()
            }].into();
            inner.state.pending_pty_submit = Some(legacy.clone());
            inner.state.pending_pty_submits = vec![pasted.clone(), other.clone()];
            prune_stale_pending_submits(&mut inner.state);
            assert_eq!(
                inner.state.pending_pty_submits.as_slice(),
                std::slice::from_ref(&submit)
            );
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(inner.submit_uncertain_items.contains("a"));
            assert!(inner.next_claim_token().is_none());
            assert_eq!(inner.claim_token_next, u64::MAX);
        }
        Ok(())
    }

    #[test]
    fn bounded_wait_offer_batches_large_queue_and_compacts_state() -> TestResult {
        let mut state = State {
            version: 1,
            execution: "cto".into(),
            epoch: 7,
            fence: Some(WireFence::Open),
            mode: Some(WireMode::Interactive),
            interactive_delivery: Some(WireInteractiveDelivery::WaitOnly),
            ..State::default()
        };
        // Populate 11 realistic notices (~32 KiB raw, ~41 KiB JSON-escaped so
        // `items + combined` alone is ~80 KiB > MAX_FRAME_BYTES) plus heavy
        // records and transient program_status to simulate the live CTO queue.
        let mut eligible = Vec::new();
        for i in 0..11usize {
            let prompt = format!(
                "[msg-{i:02}] {}{}",
                "<\"&>\n".repeat(40),
                "a".repeat(2700)
            );
            eligible.push(InteractiveQueueItem {
                id: format!("msg-{i:02}"),
                source: "notice".into(),
                prompt,
                created_at: "2026-12-08T00:00:00Z".into(),
                urgent: i == 0,
                ..InteractiveQueueItem::default()
            });
        }
        state.pending_interactive = GoSlice::from(eligible.clone());
        state.records = GoSlice::from(vec![Record {
            notice: Notice {
                id: "rec-1".into(),
                reference: "rec-1".into(),
                prompt: "r".repeat(4096),
                ..Notice::default()
            },
            digest: "sha256:test".into(),
            sequence: 1,
            state: WireRecordState::Applied,
            ..Record::default()
        }]);
        state.program_status = Some(sanctuary_wire::ProgramStatus {
            state: sanctuary_wire::Osc7501State::Working,
            msg: "p".repeat(1024),
            updated_at: "2026-12-08T00:00:00Z".into(),
            ..Default::default()
        });

        let compact = compact_wait_offer_state(&state, 1, 0);
        assert!(compact.pending_interactive.is_empty());
        assert!(compact.records.is_empty());
        assert!(compact.program_status.is_none());
        assert_eq!(compact.execution, "cto");
        assert_eq!(compact.epoch, 7);

        let mut remaining = eligible.as_slice();
        let mut delivered_ids = Vec::new();
        let mut batches = 0usize;
        while !remaining.is_empty() {
            let offer = build_bounded_wait_offer(
                compact.clone(),
                format!("wd-test-{batches}"),
                remaining,
            )
            .ok_or("expected bounded wait offer")?;
            assert!(
                offer.frame.len() <= MAX_FRAME_BYTES,
                "batch {batches} exceeded MAX_FRAME_BYTES: {}",
                offer.frame.len()
            );
            assert!(offer.frame.ends_with(b"\n"));
            let decoded: Response = serde_json::from_slice(&offer.frame)?;
            assert_eq!(decoded.code, "ok");
            assert!(decoded.state.pending_interactive.is_empty());
            assert!(decoded.state.records.is_empty());
            let wd = decoded.wait_delivery.ok_or("missing wait_delivery")?;
            assert!(!wd.items.is_empty());
            assert!(!wd.combined.is_empty());
            for item in wd.items.iter() {
                delivered_ids.push(item.id.clone());
            }
            remaining = &remaining[wd.items.len()..];
            batches += 1;
        }
        assert!(batches >= 2, "expected >=2 bounded batches, got {batches}");
        let expected_ids: Vec<String> = eligible.iter().map(|i| i.id.clone()).collect();
        assert_eq!(delivered_ids, expected_ids);
        Ok(())
    }

    #[test]
    fn bounded_wait_offer_handles_single_near_max_and_escaped_items() -> TestResult {
        let compact = compact_wait_offer_state(
            &State {
                version: 1,
                execution: "near-max".into(),
                epoch: 2,
                ..State::default()
            },
            1,
            0,
        );
        // Negative control: empty eligible queue produces None.
        assert!(build_bounded_wait_offer(compact.clone(), "wd-empty".into(), &[]).is_none());

        // Single 32,700-byte ASCII item: items + combined would exceed 65,536, so wire
        // combined is elided while preserving the full item within MAX_FRAME_BYTES.
        let big_ascii = InteractiveQueueItem {
            id: "big-ascii".into(),
            source: "notice".into(),
            prompt: "a".repeat(32_700),
            created_at: "2026-12-08T00:00:00Z".into(),
            urgent: false,
            ..InteractiveQueueItem::default()
        };
        let offer = build_bounded_wait_offer(
            compact.clone(),
            "wd-ascii".into(),
            std::slice::from_ref(&big_ascii),
        )
        .ok_or("expected bounded offer for near-max ASCII item")?;
        assert!(offer.frame.len() <= MAX_FRAME_BYTES);
        assert_eq!(offer.delivery.items.len(), 1);
        assert_eq!(offer.delivery.items[0].prompt, big_ascii.prompt);
        assert!(
            offer.delivery.combined.is_empty(),
            "expected wire combined elision when single item + combined exceeds frame cap"
        );

        // Single heavily JSON-escaped item (`<` -> `\u003c`, 6x expansion: 9,800 -> 58,800 B).
        let big_escaped = InteractiveQueueItem {
            id: "big-escaped".into(),
            source: "notice".into(),
            prompt: "<".repeat(9_800),
            created_at: "2026-12-08T00:00:00Z".into(),
            urgent: false,
            ..InteractiveQueueItem::default()
        };
        let offer = build_bounded_wait_offer(
            compact,
            "wd-escaped".into(),
            std::slice::from_ref(&big_escaped),
        )
        .ok_or("expected bounded offer for heavily escaped item")?;
        assert!(offer.frame.len() <= MAX_FRAME_BYTES);
        assert_eq!(offer.delivery.items.len(), 1);
        assert_eq!(offer.delivery.items[0].prompt, big_escaped.prompt);
        assert!(offer.delivery.combined.is_empty());
        Ok(())
    }

    // Claim (Astra P0 #1): an attached user keystroke or freeze arriving during
    // the 150-450ms paste->Enter settle window revokes the Tier-2 claim,
    // aborts Enter (zero `\r` sent), marks the item uncertain to suppress
    // blind automatic Tier-2 replay, and releases the claim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tier2_paste_aborts_before_enter_on_attach_input_and_freeze() -> TestResult {
        for mode in ["attach_input", "freeze"] {
            let dir = tempfile::tempdir()?;
            let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
            set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
            let payload = format!("hello world payload {}", "x".repeat(8_000));
            host.enqueue_interactive("enqueue", &payload, false)?;

            let h_bg = host.clone();
            let flush = tokio::spawn(async move { h_bg.flush_interactive().await });

            // Poll log directly (without `typed()`'s 250ms sleep) so we catch
            // the paste right after `\x1b[201~` lands inside the ~350ms settle window.
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let raw = std::fs::read(&log)?;
                if raw.ends_with(b"\x1b[201~") {
                    break;
                }
                if Instant::now() > deadline {
                    return Err(format!("{mode}: paste text never hit PTY (len={})", raw.len()).into());
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            if mode == "attach_input" {
                host.on_attach_input();
            } else {
                host.op_freeze("operator freeze").await?;
            }
            let flushed = flush.await??;
            assert!(!flushed, "{mode}: flush should abort before Enter");
            tokio::time::sleep(Duration::from_millis(80)).await;
            let bytes = typed(&log).await?;
            assert!(
                !bytes.contains(&b'\r'),
                "{mode}: Enter was submitted after guard revocation: {bytes:?}"
            );
            assert_eq!(host.snapshot().pending_interactive.len(), 1);
            assert!(
                host.lock().active_claim.is_none(),
                "{mode}: claim leaked after abort"
            );
            assert!(
                !host.lock().uncertain_items.is_empty(),
                "{mode}: uncertain outcome not recorded"
            );
            // Even after clearing cooldown / unfreezing, blind Tier-2 replay is suppressed.
            if mode == "attach_input" {
                host.lock().last_attach_input_at = None;
            } else {
                host.op_unfreeze().await?;
            }
            assert!(
                !host.flush_interactive().await?,
                "{mode}: uncertain item blindly re-pasted"
            );
            session.stop(Duration::from_secs(2)).await?;
        }
        Ok(())
    }

    // Claim (Astra P1 #2): a waiter arriving while Tier-2 holds the unified
    // claim during paste cannot double-claim the same item, revokes Enter, and
    // drains the item cleanly once Tier-2 releases its claim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tier1_waiter_cannot_double_claim_during_tier2_paste() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        let payload = format!("single owner payload {}", "y".repeat(8_000));
        host.enqueue_interactive("enqueue", &payload, false)?;

        let h_bg = host.clone();
        let flush = tokio::spawn(async move { h_bg.flush_interactive().await });

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let raw = std::fs::read(&log)?;
            if raw.ends_with(b"\x1b[201~") {
                break;
            }
            if Instant::now() > deadline {
                return Err(format!("paste text never hit PTY (len={})", raw.len()).into());
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let (wid, _notify) = host.register_waiter()?;
        // Unified claim prevents Tier-1 from claiming while Tier-2 owns it.
        assert!(
            host.claim_for_wait().is_none(),
            "waiter double-claimed item while Tier-2 claim active"
        );
        let flushed = flush.await??;
        assert!(!flushed, "Tier-2 should abort Enter when waiter registered");
        assert!(!typed(&log).await?.contains(&b'\r'));

        // After Tier-2 releases its claim, the waiter drains the item once.
        let offer = host
            .claim_for_wait()
            .ok_or("waiter should claim after Tier-2 release")?;
        assert_eq!(offer.delivery.items.len(), 1);
        host.ack_wait(offer.token, &offer.delivery.items)?;
        assert!(host.snapshot().pending_interactive.is_empty());
        host.unregister_waiter(wid);
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra P0 #4): `--interrupt` persists `interrupt: true`, admits
    // BEFORE attempting preemption, and enforces live open-fence, not-frozen,
    // not-security-stopped, and claim-ownership checks on `<Esc>` itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupt_admits_before_esc_and_enforces_hard_guards() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;

        let make_req = |id: &str, prompt: &str| Request {
            op: "enqueue".into(),
            notice: Notice {
                id: id.into(),
                reference: id.into(),
                prompt: prompt.into(),
                urgent: false,
                interrupt: true,
                ..Notice::default()
            },
            ..Request::default()
        };

        // 1. Held fence: notice admitted with interrupt=true, ZERO <Esc> sent.
        set_state(&host, |s| s.fence = Some(WireFence::Held))?;
        host.op_enqueue(&make_req("i-held", "held interrupt")).await?;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(typed(&log).await?.is_empty(), "<Esc> sent under held fence");
        let q = host.snapshot().pending_interactive;
        assert_eq!(q.len(), 1);
        assert!(q[0].interrupt && q[0].urgent);

        // 2. Security stopped: ZERO <Esc> sent.
        set_state(&host, |s| {
            s.fence = Some(WireFence::Open);
            s.security_stopped = true;
        })?;
        host.op_enqueue(&make_req("i-sec", "sec interrupt")).await?;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(typed(&log).await?.is_empty(), "<Esc> sent under security_stopped");

        // 3. Full queue refuses BEFORE sending <Esc>.
        set_state(&host, |s| {
            s.security_stopped = false;
            s.pending_interactive = Default::default();
        })?;
        for idx in 0..MAX_PENDING_ITEMS {
            host.enqueue_interactive("enqueue", &format!("filler-{idx}"), false)?;
        }
        let err = host
            .op_enqueue(&make_req("i-full", "overflow interrupt"))
            .await
            .err()
            .ok_or("expected queue_capacity_exceeded")?;
        assert_eq!(err.code(), "queue_capacity_exceeded");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(typed(&log).await?.is_empty(), "<Esc> sent on failed admission");

        // 4. Positive control: open fence + room -> admits and sends <Esc> (0x1b).
        set_state(&host, |s| s.pending_interactive = Default::default())?;
        host.op_enqueue(&make_req("i-ok", "live interrupt")).await?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !typed(&log).await?.contains(&0x1b) {
            if Instant::now() > deadline {
                return Err("expected <Esc> on open-fence interrupt".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(host.snapshot().pending_interactive[0].interrupt);
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra P0 #3): fresh child OSC Working blocks self-heal even when
    // starved; once child authority expires and the prompt is StableReady with
    // InputState::Busy, `flush_interactive` self-heals `Busy -> Idle` via
    // `core::decide_interactive` + `core::heal_busy_to_idle` and delivers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_heal_busy_to_idle_requires_stable_ready_and_expired_authority() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Busy))?;
        host.enqueue_interactive("enqueue", "self heal me", false)?;

        // Seed stable baseline (aged past UNSTUCK_QUIET_MIN).
        let (screen, seq) = session.capture_screen_with_seq();
        let counters = host.lock().unstuck_counters();
        let past = Instant::now() - Duration::from_secs(2);
        assert!(!host.note_unstuck_screen_at(&screen, Some(seq), counters, past));

        // Fresh child Working authority MUST block self-heal even at >180s age.
        {
            let mut inner = host.lock();
            inner.program_status_from_child = true;
            inner.program_status_at = Some(Instant::now());
            inner.program_status = Some(sanctuary_wire::ProgramStatus {
                state: sanctuary_wire::Osc7501State::Working,
                ..Default::default()
            });
            for origin in inner.first_pending_origin.values_mut() {
                origin.1 = core::STARVATION_CRITICAL_MS + 5_000;
            }
        }
        assert!(
            !host.flush_interactive().await?,
            "self-healed under fresh child Working authority"
        );
        assert!(typed(&log).await?.is_empty());

        // Expire child authority: now Busy + StableReady + AbsentOrExpired -> self-heal & deliver!
        {
            let mut inner = host.lock();
            inner.program_status_from_child = false;
            inner.program_status_at = None;
            inner.program_status = None;
        }
        assert!(
            host.flush_interactive().await?,
            "expected SelfHealIdleAndDeliver after child authority expired"
        );
        assert!(host.snapshot().pending_interactive.is_empty());
        let bytes = typed(&log).await?;
        assert!(bytes.starts_with(b"\x1b[200~self heal me\x1b[201~"));
        assert!(bytes.ends_with(b"\r"));
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra P1 #6): `QUEUE_STARVATION` measures true oldest age across
    // reminder replacements, urgent reorderings, freeze, and restart; deduplicates
    // episodes across ticks/restarts; surfaces in `doctor`; clears on recovery;
    // and allocates a fresh episode ID on a subsequent independent episode.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn queue_starvation_persists_dedups_and_surfaces_in_doctor() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Working...").await?;
        host.enqueue_interactive("reminder:r1", "check status v1", false)?;
        // Backdate oldest arrival past 180s AND replace the reminder: age MUST survive!
        let old_rfc3339 = util::rfc3339_from_ms(util::now_ms().saturating_sub(240_000));
        set_state(&host, |s| {
            s.pending_interactive.make_mut()[0].first_pending_at = old_rfc3339.clone();
        })?;
        {
            let mut inner = host.lock();
            for origin in inner.first_pending_origin.values_mut() {
                origin.1 = 240_000;
            }
        }
        // Reminder replacement + urgent item inserted ahead of it must not reset oldest age.
        host.enqueue_interactive("reminder:r1", "check status v2", false)?;
        host.enqueue_interactive("enqueue", "newer urgent item", true)?;
        assert_eq!(
            host.snapshot().pending_interactive[1].first_pending_at,
            old_rfc3339
        );

        // Freeze the host: `tick()` MUST still persist the finding, deferring
        // escalation until unfrozen so `escalated` is never prematurely true.
        host.op_freeze("maintenance").await?;
        host.tick().await;
        let st1 = host
            .snapshot()
            .starvation
            .ok_or("expected durable QUEUE_STARVATION finding while frozen")?;
        assert_eq!(st1.episode_id, 1);
        assert!(st1.oldest_age_ms >= core::STARVATION_CRITICAL_MS);
        assert_eq!(st1.blocking_reason, "session_frozen");
        assert!(!st1.escalated);
        assert_eq!(st1.last_escalation_error, "session_frozen");

        // `doctor` surfaces `QUEUE_STARVATION` from persisted `state.json`.
        let report = crate::ops::run_doctor(crate::DoctorOptions {
            home_dir: dir.path().to_path_buf(),
            execution: Some("wake-009".into()),
            active_only: false,
            check_clis: false,
            timeout: Duration::from_secs(2),
            runtime_provider: None,
        })
        .await?;
        let finding = report
            .findings
            .iter()
            .find(|f| f.code == "QUEUE_STARVATION")
            .ok_or("doctor did not report QUEUE_STARVATION")?;
        assert_eq!(finding.severity, "error");
        assert!(finding.detail.contains("episode=1"));
        assert!(finding.detail.contains("session_frozen"));

        // Unfreezing transitions from frozen `pending` to explicit
        // `no_destination` (since no supervisor hook is registered on this
        // host) while preserving `episode_id=1` and binding `oldest_item_id`
        // strictly to the actual oldest obligation (index 1, NOT the newer
        // urgent item at index 0!).
        let oldest_id = host.snapshot().pending_interactive[1].id.clone();
        let urgent_id = host.snapshot().pending_interactive[0].id.clone();
        host.op_unfreeze().await?;
        host.tick().await;
        let st2 = host.snapshot().starvation.ok_or("missing starvation")?;
        assert_eq!(st2.episode_id, 1);
        assert!(!st2.escalated);
        assert_eq!(st2.escalation_status, "no_destination");
        assert_eq!(st2.oldest_item_id, oldest_id);
        host.tick().await;
        let st2b = host.snapshot().starvation.ok_or("missing starvation")?;
        assert_eq!(st2b.episode_id, 1);
        assert_eq!(st2b.escalation_status, "no_destination");

        // Simulated restart with clock rollback (`now_wall_ms = 0`): persisted
        // `state.json` preserves episode 1 and `seed_pending_tracking` applies
        // the elapsed-age floor ONLY to `oldest_item_id` (NEVER to `urgent_id`).
        let raw_state = std::fs::read(dir.path().join("sessions/wake-009/state.json"))?;
        let persisted: State = serde_json::from_slice(&raw_state)?;
        let restarted_st = persisted
            .starvation
            .as_ref()
            .ok_or("persisted state.json lost starvation finding")?;
        assert_eq!(restarted_st.episode_id, 1);
        assert_eq!(restarted_st.oldest_item_id, oldest_id);
        {
            let mut inner = host.lock();
            inner.first_pending_origin.clear();
            inner.seed_pending_tracking(Instant::now(), 0)?;
            assert!(
                inner.first_pending_origin.get(&oldest_id).map_or(0, |v| v.1)
                    >= core::STARVATION_CRITICAL_MS,
                "restart clock rollback erased floor on supporting obligation"
            );
            assert_eq!(
                inner.first_pending_origin.get(&urgent_id).map_or(u64::MAX, |v| v.1),
                0,
                "restart floor leaked onto unrelated newer urgent item"
            );
        }
        host.tick().await;
        let st_post_restart = host
            .snapshot()
            .starvation
            .ok_or("finding vanished after simulated restart")?;
        assert_eq!(st_post_restart.episode_id, 1);

        // Recovery clears the finding while keeping `starvation_episode_seq == 1`.
        set_state(&host, |s| s.pending_interactive = Default::default())?;
        host.lock().prune_tracking();
        host.tick().await;
        assert!(host.snapshot().starvation.is_none());
        assert_eq!(host.snapshot().starvation_episode_seq, 1);

        // Independent later episode allocates episode_id=2.
        host.enqueue_interactive("enqueue", "second stall", false)?;
        {
            let mut inner = host.lock();
            for origin in inner.first_pending_origin.values_mut() {
                origin.1 = core::STARVATION_CRITICAL_MS;
            }
        }
        host.tick().await;
        let st3 = host.snapshot().starvation.ok_or("missing second episode")?;
        assert_eq!(st3.episode_id, 2);

        // Scheduled observation + explicit `arrival + 180000 + Δ + W` durable
        // visibility check: drive the real production `server::ticker` loop
        // (NO manual `host.tick()` call!) on a fresh host whose pending item
        // crosses 180s in real time and read persisted `state.json` from disk.
        let sched_dir = tempfile::tempdir()?;
        let mut sched_cfg = HostConfig::for_session(sched_dir.path(), "sched-starv")?;
        sched_cfg.mode = WireMode::Interactive;
        sched_cfg.interactive_delivery = WireInteractiveDelivery::WaitOnly;
        sched_cfg.poll_interval = Duration::from_millis(50);
        sched_cfg.auto_supervisor_hook = false;
        sched_cfg.unstuck_config = Some(sched_dir.path().join("unstuck.json"));
        if let Some(parent) = sched_cfg.state_dir.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        let sched_store = SessionStore::open(&sched_cfg.state_dir)?;
        let sched_host = Host::new(sched_cfg.clone(), sched_store, None)?;
        let sched_session = start_recording_child(sched_dir.path(), "sched", "Working...").await?;
        sched_host.lock().interactive = Some(Interactive::Native(sched_session.clone()));
        let tick_loop = tokio::spawn(crate::server::ticker(Arc::clone(&sched_host)));
        sched_host.enqueue_interactive("enqueue", "scheduled deadline check", false)?;
        let now_ms = util::now_ms();
        let lead_ms = 200u64;
        let arrival_ms = now_ms.saturating_sub(core::STARVATION_CRITICAL_MS - lead_ms);
        let arrival_rfc = util::rfc3339_from_ms(arrival_ms);
        set_state(&sched_host, |s| {
            s.pending_interactive.make_mut()[0].first_pending_at = arrival_rfc.clone();
        })?;
        {
            let mut inner = sched_host.lock();
            for origin in inner.first_pending_origin.values_mut() {
                origin.0 = Instant::now();
                origin.1 = core::STARVATION_CRITICAL_MS - lead_ms;
            }
        }
        let delta_ms = 500u64;
        let w_ms = 1500u64;
        let deadline_ms = arrival_ms + core::STARVATION_CRITICAL_MS + delta_ms + w_ms;
        let state_path = sched_cfg.state_dir.join("state.json");
        let commit_ms = loop {
            if let Ok(raw) = std::fs::read(&state_path)
                && let Ok(disk) = serde_json::from_slice::<State>(&raw)
                && let Some(finding) = disk.starvation
            {
                assert_eq!(finding.episode_id, 1);
                assert!(finding.oldest_age_ms >= core::STARVATION_CRITICAL_MS);
                break util::now_ms();
            }
            if util::now_ms() > deadline_ms {
                sched_host.trigger_shutdown();
                let _ = tick_loop.await;
                let _ = sched_session.stop(Duration::from_secs(2)).await;
                return Err(format!(
                    "durable QUEUE_STARVATION finding missed deadline arrival+180000+Δ+W ({deadline_ms})"
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(
            commit_ms >= arrival_ms + core::STARVATION_CRITICAL_MS,
            "starvation persisted early: commit={commit_ms} < threshold={}",
            arrival_ms + core::STARVATION_CRITICAL_MS
        );
        assert!(
            commit_ms <= deadline_ms,
            "starvation persisted past deadline: commit={commit_ms} > deadline={deadline_ms}"
        );
        sched_host.trigger_shutdown();
        let _ = tick_loop.await;
        sched_session.stop(Duration::from_secs(2)).await?;

        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Post-Review P1 #1): concurrent `op_observe` and interactive
    // delivery/epoch probes never AB-BA deadlock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn observe_and_delivery_never_deadlock() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        let h1 = host.clone();
        let h2 = host.clone();
        let t1 = tokio::spawn(async move {
            for _ in 0..200 {
                let (resp, is_native, _) = h1.op_observe(0);
                assert_eq!(resp.code, "ok");
                assert!(is_native);
                tokio::task::yield_now().await;
            }
        });
        let t2 = tokio::spawn(async move {
            for _ in 0..200 {
                let _ = h2.interactive_with_epoch();
                h2.bump_interactive_gen();
                tokio::task::yield_now().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            t1.await?;
            t2.await?;
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await??;
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Post-Review P1 #8): heuristic screen ticks MUST preserve
    // `Draft` and `Approval` input states (never erase them to `Idle`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn heuristic_tick_preserves_draft_and_approval() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        for state in [WireInputState::Draft, WireInputState::Approval] {
            set_state(&host, |s| s.input_state = Some(state))?;
            host.tick().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            host.tick().await;
            assert_eq!(
                host.snapshot().input_state,
                Some(state),
                "heuristic tick erased hard input guard {state:?}"
            );
        }
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Post-Review P1 #6 + Recheck P1 #8): Tier-2 PTY paste strips
    // raw ESC, bracketed-paste end delimiters (`\x1b[201~`), OSC, and C0/C1
    // controls while NEVER panicking on multibyte UTF-8 immediately after ESC,
    // and Tier-1 structured `wait` preserves the original notice verbatim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_paste_sanitizes_terminal_controls_while_tier1_preserves_verbatim() -> TestResult {
        let payload = "safe \x1b[201~injected\x1b]7501;s=idle\x07\x03\x04tail";
        let sanitized = crate::pty::sanitize_pty_paste_text(payload);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x03'));
        assert!(!sanitized.contains('\x04'));
        assert!(!sanitized.contains('\x07'));
        assert_eq!(sanitized, "safe injectedtail");

        // Valid multibyte UTF-8 right after ESC (Cyrillic, emoji, CJK, EOF ESC)
        // MUST never panic or corrupt UTF-8 boundaries.
        assert_eq!(crate::pty::sanitize_pty_paste_text("\x1bПривет"), "Привет");
        assert_eq!(crate::pty::sanitize_pty_paste_text("\x1b🚀тест"), "🚀тест");
        assert_eq!(
            crate::pty::sanitize_pty_paste_text("\x1b[31mПривет\x1b[0m \x1b]0;Заголовок\x07Мир\x1b"),
            "Привет Мир"
        );
        assert_eq!(crate::pty::sanitize_pty_paste_text("\x1b\u{0085}ok"), "ok");

        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        host.enqueue_interactive("enqueue", payload, false)?;
        let offer = host
            .claim_for_wait()
            .ok_or("Tier-1 should claim verbatim notice")?;
        assert_eq!(offer.delivery.items[0].prompt, payload);
        host.ack_wait(offer.token, &offer.delivery.items)?;
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Recheck P1 #9): a control-only notice whose sanitized payload
    // is empty MUST NOT send a bare Enter or delete the item; it preserves the
    // verbatim notice for Tier-1 delivery.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_sanitized_payload_skips_enter_and_preserves_for_tier1() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        let control_only = "\x1b[201~\x03\x07";
        host.enqueue_interactive("enqueue", control_only, false)?;
        // Bypass burst window so Tier-2 attempts immediately.
        {
            let mut inner = host.lock();
            inner.burst_first_at = Some(Instant::now() - Duration::from_secs(2));
            inner.burst_last_at = Some(Instant::now() - Duration::from_secs(2));
        }
        let delivered = host.flush_interactive().await?;
        assert!(!delivered, "control-only notice must not be marked delivered");
        assert!(
            typed(&log).await?.is_empty(),
            "control-only notice must write ZERO bytes (no bare Enter) to PTY"
        );
        assert_eq!(
            host.snapshot().pending_interactive.len(),
            1,
            "control-only notice must be preserved for Tier-1"
        );
        assert_eq!(
            host.lock().last_delivery_error.as_deref(),
            Some("empty_sanitized_payload")
        );
        // Tier-1 must still deliver the original verbatim notice cleanly.
        let offer = host
            .claim_for_wait()
            .ok_or("Tier-1 should recover control-only notice verbatim")?;
        assert_eq!(offer.delivery.items[0].prompt, control_only);
        host.ack_wait(offer.token, &offer.delivery.items)?;
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Recheck P1 #1 + #2 + #11 + #12 + P2 #16):
    // (a) Independent `pending_pty_submits` keep earlier ambiguous item A durably
    //     protected when item B submits & settles, and recovery checks restart-
    //     stable identity (`rev` + `prompt_digest`) rather than bare ID;
    // (b) Committed `Idle -> Busy` revokes active `ClaimKind::Pty` + bumps epoch;
    // (c) Starvation notice IDs stay `<= 128B` for long execution names, exact
    //     outbound payload is persisted for retries, legacy findings with
    //     `no_escalation_hook_configured` reconcile cleanly, and legacy floors
    //     without `oldest_item_id` never transfer to a younger survivor;
    // (d) Tmux buffer IDs are unique per paste and non-`%` targets fail closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persisted_pending_pty_submit_blocks_replay_across_restart() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        host.enqueue_interactive("enqueue", "ambiguous prompt A", false)?;
        host.enqueue_interactive("enqueue", "later prompt B", false)?;
        let snap = host.snapshot();
        let item_a = snap.pending_interactive[0].clone();
        let item_b = snap.pending_interactive[1].clone();

        // Persist ambiguous submission for A AND a second submission for B.
        set_state(&host, |s| {
            s.pending_pty_submits = vec![
                PendingPtySubmit {
                    token: 101,
                    items: vec![PendingPtySubmitItem {
                        id: item_a.id.clone(),
                        rev: item_a.rev,
                        created_at: item_a.created_at.clone(),
                        prompt_digest: item_content_digest(&item_a),
                    }],
                    created_at: util::now_rfc3339(),
                    phase: PendingSubmitPhase::Submit,
                },
                PendingPtySubmit {
                    token: 102,
                    items: vec![PendingPtySubmitItem {
                        id: item_b.id.clone(),
                        rev: item_b.rev,
                        created_at: item_b.created_at.clone(),
                        prompt_digest: item_content_digest(&item_b),
                    }],
                    created_at: util::now_rfc3339(),
                    phase: PendingSubmitPhase::Submit,
                },
            ];
        })?;
        // Settling B (token 102) MUST leave A's durable submission (token 101) intact.
        set_state(&host, |s| {
            s.pending_interactive.make_mut().retain(|i| i.id != item_b.id);
            s.pending_pty_submits.retain(|p| p.token != 102);
        })?;
        assert_eq!(host.snapshot().pending_pty_submits.len(), 1);
        assert_eq!(host.snapshot().pending_pty_submits[0].token, 101);

        // Simulate restart: A matches `(id, rev, prompt_digest)` and stays blocked
        // on BOTH Tier-1 and Tier-2.
        {
            let mut inner = host.lock();
            inner.uncertain_items.clear();
            inner.submit_uncertain_items.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(inner.uncertain_items.contains(&item_a.id));
            assert!(inner.submit_uncertain_items.contains(&item_a.id));
        }
        assert!(
            host.claim_for_wait().is_none(),
            "Tier-1 replayed unresolved pending_pty_submits item A after restart"
        );
        assert!(
            !host.flush_interactive().await?,
            "Tier-2 replayed unresolved pending_pty_submits item A after restart"
        );

        // Mismatched revision on same ID MUST NOT falsely poison a replaced item.
        set_state(&host, |s| {
            s.pending_interactive.make_mut()[0].rev = item_a.rev + 99;
        })?;
        {
            let mut inner = host.lock();
            inner.uncertain_items.clear();
            inner.submit_uncertain_items.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(
                !inner.submit_uncertain_items.contains(&item_a.id),
                "stale revision falsely poisoned newer revision of same ID"
            );
        }

        // Committed `Idle -> Busy` MUST revoke active ClaimKind::Pty + bump epoch.
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        let epoch_before = session.current_input_epoch();
        {
            let mut inner = host.lock();
            inner.active_claim = Some(ActiveDeliveryClaim {
                token: 777,
                kind: ClaimKind::Pty,
                items: vec![(item_a.id.clone(), item_a.rev)],
                consumer_id: None,
                delivery_id: None,
                workload_epoch: inner.workload_epoch,
                attach_input_seq: inner.attach_input_seq,
                program_status_seq: inner.program_status_seq,
                revoked: false,
            });
        }
        set_state(&host, |s| s.input_state = Some(WireInputState::Busy))?;
        assert!(
            host.lock()
                .active_claim
                .as_ref()
                .is_some_and(|c| c.revoked),
            "committed Idle -> Busy did not revoke active PTY claim"
        );
        assert!(
            session.current_input_epoch() > epoch_before,
            "committed Idle -> Busy did not bump native writer epoch"
        );
        host.lock().active_claim = None;

        // Legacy starvation floor without `oldest_item_id` MUST NOT transfer to
        // a single surviving fresh item across restart.
        set_state(&host, |s| {
            s.starvation = Some(QueueStarvationFinding {
                episode_id: 4,
                oldest_age_ms: 250_000,
                oldest_item_id: String::new(),
                blocking_reason: "legacy".to_owned(),
                escalated: true,
                escalation_status: String::new(),
                last_escalation_error: "no_escalation_hook_configured".to_owned(),
                ..QueueStarvationFinding::default()
            });
            s.pending_interactive.make_mut()[0].first_pending_at = util::now_rfc3339();
        })?;
        {
            let mut inner = host.lock();
            inner.first_pending_origin.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            let seeded_ms = inner
                .first_pending_origin
                .get(&item_a.id)
                .map_or(u64::MAX, |v| v.1);
            assert!(
                seeded_ms < 5_000,
                "legacy floor without oldest_item_id leaked {seeded_ms}ms onto fresh survivor"
            );
        }

        // Bounded `<= 128B` episode notice ID for a 200-char execution name,
        // unique tmux buffer names, and fail-closed non-`%` tmux pane target.
        let long_exec = "x".repeat(200);
        let nid = starvation_notice_id(&long_exec, 42, "");
        assert!(nid.len() <= 128, "starvation notice ID exceeded 128B: {nid}");
        let sat_nid = starvation_notice_id(&long_exec, u64::MAX, "s12345-1");
        assert!(sat_nid.len() <= 128, "saturated starvation notice ID exceeded 128B: {sat_nid}");
        let b1 = crate::tmux::sanitize_buffer_id("same-hook");
        let b2 = crate::tmux::sanitize_buffer_id("same-hook");
        assert_ne!(b1, b2, "tmux buffer IDs collided for identical hook IDs");
        let tmux = TmuxBackend {
            session: "fake-sess".to_owned(),
        };
        let err = tmux
            .send_keys("fake-sess", "<Esc>")
            .await
            .err()
            .ok_or("send_keys must reject non-% session name target")?;
        assert_eq!(err.code(), "tmux_pane_unavailable");

        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (Astra Recheck P1 #11 + #12):
    // (a) One-shot starvation WakeHook removal and `escalated=true` /
    //     `escalation_status="delivered"` commit atomically so the next tick
    //     never overwrites the receipt with `no_destination`;
    // (b) A legacy finding with `escalated=true`, empty `escalation_status`,
    //     and `no_escalation_hook_configured` reconciles and delivers once a
    //     hook is configured;
    // (c) Retrying a failed escalation preserves BOTH `escalation_notice_id`
    //     and `escalation_payload` verbatim even as `oldest_age_ms` grows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn starvation_atomic_oneshot_receipt_legacy_reconcile_and_verbatim_retry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Working...").await?;
        host.enqueue_interactive("enqueue", "starved item", false)?;
        {
            let mut inner = host.lock();
            for origin in inner.first_pending_origin.values_mut() {
                origin.1 = core::STARVATION_CRITICAL_MS + 10_000;
            }
        }
        // 1. Legacy finding with `escalated=true` + `no_escalation_hook_configured`
        //    must NOT suppress escalation once a hook is installed.
        set_state(&host, |s| {
            s.starvation_episode_seq = 1;
            s.starvation = Some(QueueStarvationFinding {
                episode_id: 1,
                oldest_age_ms: core::STARVATION_CRITICAL_MS + 5_000,
                oldest_item_id: s.pending_interactive[0].id.clone(),
                blocking_reason: "legacy".to_owned(),
                escalated: true,
                escalation_status: String::new(),
                escalation_key: "queue_starvation:wake-009:ep1".to_owned(),
                last_escalation_error: "no_escalation_hook_configured".to_owned(),
                ..QueueStarvationFinding::default()
            });
            // Install a one-shot hook that succeeds immediately.
            s.wake_hooks.make_mut().push(WakeHook {
                id: "oneshot-starv".to_owned(),
                events: vec!["intervention_needed".to_owned()].into(),
                command: "/usr/bin/true".to_owned(),
                once: true,
                ..WakeHook::default()
            });
        })?;
        host.evaluate_queue_starvation().await;
        // Wait for async one-shot hook delivery + atomic settlement.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snap = host.snapshot();
            if snap.wake_hooks.is_empty()
                && snap
                    .starvation
                    .as_ref()
                    .is_some_and(|st| st.escalated && st.escalation_status == "delivered")
            {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "one-shot starvation receipt did not commit atomically: hooks={:?} starv={:?}",
                    snap.wake_hooks, snap.starvation
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Subsequent tick MUST keep `escalated=true, escalation_status="delivered"`
        // even though the one-shot hook has been removed!
        host.evaluate_queue_starvation().await;
        let after = host.snapshot().starvation.ok_or("missing starvation after tick")?;
        assert!(after.escalated);
        assert_eq!(after.escalation_status, "delivered");

        // 2. Verbatim retry payload + bounded notice ID: start episode 2 with a
        //    failing hook, advance age by +60s, retry, and verify BOTH
        //    `escalation_notice_id` and `escalation_payload` remain identical.
        set_state(&host, |s| {
            s.starvation = None;
            s.wake_hooks.make_mut().push(WakeHook {
                id: "fail-starv".to_owned(),
                events: vec!["intervention_needed".to_owned()].into(),
                command: "/usr/bin/false".to_owned(),
                once: false,
                ..WakeHook::default()
            });
        })?;
        host.evaluate_queue_starvation().await;
        let first = host.snapshot().starvation.ok_or("missing ep2 finding")?;
        assert_eq!(first.episode_id, 2);
        assert!(first.escalation_notice_id.len() <= 128);
        assert!(!first.escalation_payload.is_empty());
        // Wait for failure settlement or clear inflight and advance age +60s.
        {
            let mut inner = host.lock();
            inner.starvation_escalation_inflight = None;
            for origin in inner.first_pending_origin.values_mut() {
                origin.1 += 60_000;
            }
        }
        set_state(&host, |s| {
            if let Some(st) = s.starvation.as_mut() {
                st.escalated = false;
                st.escalation_status = "failed".to_owned();
            }
        })?;
        host.evaluate_queue_starvation().await;
        let retry = host.snapshot().starvation.ok_or("missing ep2 retry finding")?;
        assert_eq!(retry.episode_id, 2);
        assert_eq!(retry.escalation_notice_id, first.escalation_notice_id);
        assert_eq!(retry.escalation_payload, first.escalation_payload);
        assert!(retry.oldest_age_ms > first.oldest_age_ms);

        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (DIR-112 Final Polish #1 + #2):
    // (a) Restart seeds `claim_token_next` strictly above recovered markers so a
    //     fresh delivery after restart never collides with token 1, and marker
    //     removal requires matching BOTH `token` and `(id, rev)` identities;
    // (b) Priority-only re-enqueue (`urgent=true`, same ID/prompt) carries an
    //     unresolved `pending_pty_submits` marker forward to the new revision so
    //     replay protection survives both `prune_stale_pending_submits` and restart.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restart_token_collision_and_urgent_reenqueue_preserve_pending_submit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        host.enqueue_interactive("enqueue", "ambiguous prompt A", false)?;
        host.enqueue_interactive("enqueue", "deliverable prompt B", false)?;
        let snap = host.snapshot();
        let item_a = snap.pending_interactive[0].clone();
        let item_b = snap.pending_interactive[1].clone();

        // Persist ambiguous submission for A at token=1, then simulate cold
        // restart where in-memory `claim_token_next` starts at 0.
        set_state(&host, |s| {
            s.pending_pty_submits = vec![PendingPtySubmit {
                token: 1,
                items: vec![PendingPtySubmitItem {
                    id: item_a.id.clone(),
                    rev: item_a.rev,
                    created_at: item_a.created_at.clone(),
                    prompt_digest: item_content_digest(&item_a),
                }],
                created_at: util::now_rfc3339(),
                phase: PendingSubmitPhase::Submit,
            }];
        })?;
        {
            let mut inner = host.lock();
            inner.claim_token_next = 0;
            inner.uncertain_items.clear();
            inner.submit_uncertain_items.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(
                inner.claim_token_next >= 1,
                "seed_pending_tracking must advance claim_token_next past persisted token 1"
            );
            inner.burst_first_at = Some(Instant::now() - Duration::from_secs(2));
            inner.burst_last_at = Some(Instant::now() - Duration::from_secs(2));
        }

        // Negative control: same token=1 with different `(id, rev)` MUST NOT
        // remove A's marker.
        {
            let mut s = host.snapshot();
            retain_without_claimed_submit(&mut s, 1, &[(item_b.id.clone(), item_b.rev)]);
            assert_eq!(
                s.pending_pty_submits.len(),
                1,
                "retain_without_claimed_submit removed marker on mismatched (id, rev)"
            );
        }

        // Live Tier-2 flush delivers & settles B with token > 1 while keeping
        // A and its token=1 marker intact.
        assert!(
            host.flush_interactive().await?,
            "item B should deliver cleanly after restart"
        );
        let after_b = host.snapshot();
        assert_eq!(after_b.pending_interactive.len(), 1);
        assert_eq!(after_b.pending_interactive[0].id, item_a.id);
        assert_eq!(after_b.pending_pty_submits.len(), 1);
        assert_eq!(after_b.pending_pty_submits[0].token, 1);

        // Priority-only urgent re-enqueue of A (same prompt, escalated urgent)
        // bumps A.rev and MUST carry the unresolved marker forward to new rev.
        let old_rev = after_b.pending_interactive[0].rev;
        host.enqueue_interactive("enqueue", "ambiguous prompt A", true)?;
        let after_urgent = host.snapshot();
        assert_eq!(after_urgent.pending_interactive.len(), 1);
        let new_rev = after_urgent.pending_interactive[0].rev;
        assert!(new_rev > old_rev, "urgent escalation should bump item rev");
        assert!(after_urgent.pending_interactive[0].urgent);
        assert_eq!(
            after_urgent.pending_pty_submits.len(),
            1,
            "priority-only urgent re-enqueue pruned unresolved pending_pty_submits marker"
        );
        assert_eq!(
            after_urgent.pending_pty_submits[0].items[0].rev, new_rev,
            "marker rev was not carried forward to escalated revision"
        );

        // Simulate another restart: A MUST remain blocked on both Tier-1 and Tier-2.
        {
            let mut inner = host.lock();
            inner.uncertain_items.clear();
            inner.submit_uncertain_items.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(inner.uncertain_items.contains(&item_a.id));
            assert!(inner.submit_uncertain_items.contains(&item_a.id));
        }
        assert!(host.claim_for_wait().is_none());
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (DIR-112 Final Polish #3 + #7):
    // (a) Two control-only notices never synthesize a printable `" | "` batch;
    //     0 bytes are written and both remain verbatim for Tier-1;
    // (b) A mixed batch pastes & settles ONLY non-empty notices, preserving
    //     control-only notices verbatim in the queue for Tier-1;
    // (c) A persisted `phase == "pasted"` reservation blocks blind Tier-2
    //     re-paste across restart while keeping explicit Tier-1 recovery open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_sanitization_per_item_and_pasted_phase_restart_recovery() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, log) = host_with_child(dir.path(), "Ready\r\n\u{276f} ").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;

        // (a) Two distinct control-only notices -> 0 bytes written, both preserved.
        let ctrl1 = "\x1b[31m";
        let ctrl2 = "\x1b[0m";
        host.enqueue_interactive("enqueue", ctrl1, false)?;
        host.enqueue_interactive("enqueue", ctrl2, false)?;
        {
            let mut inner = host.lock();
            inner.burst_first_at = Some(Instant::now() - Duration::from_secs(2));
            inner.burst_last_at = Some(Instant::now() - Duration::from_secs(2));
        }
        assert!(!host.flush_interactive().await?);
        assert!(
            typed(&log).await?.is_empty(),
            "two control-only notices must not turn separator into printable PTY bytes"
        );
        assert_eq!(host.snapshot().pending_interactive.len(), 2);
        assert_eq!(
            host.lock().last_delivery_error.as_deref(),
            Some("empty_sanitized_payload")
        );
        let offer = host.claim_for_wait().ok_or("Tier-1 should recover both control notices")?;
        assert_eq!(offer.delivery.items.len(), 2);
        assert_eq!(offer.delivery.items[0].prompt, ctrl1);
        assert_eq!(offer.delivery.items[1].prompt, ctrl2);
        host.ack_wait(offer.token, &offer.delivery.items)?;

        // (b) Mixed batch: normal item + control-only item -> only normal item
        //     is pasted & settled; control-only stays untouched for Tier-1.
        let ctrl_mix = "\x1b[201~\x07";
        host.enqueue_interactive("enqueue", "normal-mix-payload", false)?;
        host.enqueue_interactive("enqueue", ctrl_mix, false)?;
        {
            let mut inner = host.lock();
            inner.burst_first_at = Some(Instant::now() - Duration::from_secs(2));
            inner.burst_last_at = Some(Instant::now() - Duration::from_secs(2));
        }
        assert!(host.flush_interactive().await?);
        let written = String::from_utf8_lossy(&typed(&log).await?).into_owned();
        assert!(written.contains("normal-mix-payload"));
        assert!(
            !written.contains(" | "),
            "mixed batch leaked separator from stripped control-only item: {written:?}"
        );
        let rem = host.snapshot().pending_interactive;
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].prompt, ctrl_mix);
        let offer_mix = host
            .claim_for_wait()
            .ok_or("Tier-1 should recover stripped control item from mixed batch")?;
        assert_eq!(offer_mix.delivery.items.len(), 1);
        assert_eq!(offer_mix.delivery.items[0].prompt, ctrl_mix);
        host.ack_wait(offer_mix.token, &offer_mix.delivery.items)?;

        // (c) `phase == "pasted"` reservation survives restart as Tier-2-only
        //     suppression while Tier-1 cleanly recovers and prunes the marker.
        set_state(&host, |s| s.input_state = Some(WireInputState::Idle))?;
        host.enqueue_interactive("enqueue", "pasted-before-crash", false)?;
        let item_c = host.snapshot().pending_interactive[0].clone();
        set_state(&host, |s| {
            s.pending_pty_submits = vec![PendingPtySubmit {
                token: 500,
                items: vec![PendingPtySubmitItem {
                    id: item_c.id.clone(),
                    rev: item_c.rev,
                    created_at: item_c.created_at.clone(),
                    prompt_digest: item_content_digest(&item_c),
                }],
                created_at: util::now_rfc3339(),
                phase: PendingSubmitPhase::Pasted,
            }];
        })?;
        {
            let mut inner = host.lock();
            inner.uncertain_items.clear();
            inner.submit_uncertain_items.clear();
            inner.seed_pending_tracking(Instant::now(), util::now_ms())?;
            assert!(inner.uncertain_items.contains(&item_c.id));
            assert!(
                !inner.submit_uncertain_items.contains(&item_c.id),
                "phase=pasted must keep Tier-1 recovery open"
            );
            inner.burst_first_at = Some(Instant::now() - Duration::from_secs(2));
            inner.burst_last_at = Some(Instant::now() - Duration::from_secs(2));
        }
        assert!(
            !host.flush_interactive().await?,
            "phase=pasted must block blind Tier-2 re-paste across restart"
        );
        let offer_c = host
            .claim_for_wait()
            .ok_or("phase=pasted must allow explicit Tier-1 recovery across restart")?;
        assert_eq!(offer_c.delivery.items[0].id, item_c.id);
        host.ack_wait(offer_c.token, &offer_c.delivery.items)?;
        assert!(
            host.snapshot().pending_pty_submits.is_empty(),
            "Tier-1 ack_wait should prune resolved phase=pasted marker"
        );

        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Claim (DIR-112 Final Polish #4 + #5):
    // (a) An unrelated `Busy -> Busy` enqueue does NOT bump the native input
    //     epoch or cancel an active `ClaimKind::Preempt` `<Esc>`, whereas a
    //     hard safety closure (`frozen = true`) revokes it and bumps the epoch;
    // (b) Tmux `paste` fails closed with `empty_sanitized_payload` on control-
    //     only text, retaining one-shot hooks and never marking starvation
    //     delivered; tmux `--interrupt` holds preemption fail-closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_enqueue_preserves_preempt_epoch_and_tmux_fails_closed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Working...").await?;
        set_state(&host, |s| s.input_state = Some(WireInputState::Busy))?;

        // Install an active Preempt claim while Busy and commit an unrelated enqueue.
        let epoch_before = session.current_input_epoch();
        {
            let mut inner = host.lock();
            inner.active_claim = Some(ActiveDeliveryClaim {
                token: 888,
                kind: ClaimKind::Preempt,
                items: vec![("interrupt-item".to_owned(), 1)],
                consumer_id: None,
                delivery_id: None,
                workload_epoch: inner.workload_epoch,
                attach_input_seq: inner.attach_input_seq,
                program_status_seq: inner.program_status_seq,
                revoked: false,
            });
        }
        host.enqueue_interactive("enqueue", "unrelated notice while busy", false)?;
        assert_eq!(
            session.current_input_epoch(),
            epoch_before,
            "unrelated Busy -> Busy enqueue must not bump native input epoch"
        );
        assert!(
            host.lock()
                .active_claim
                .as_ref()
                .is_some_and(|c| c.token == 888 && !c.revoked),
            "unrelated Busy -> Busy enqueue must not revoke active Preempt claim"
        );

        // Hard closure (`frozen = true`) MUST revoke Preempt AND bump epoch.
        set_state(&host, |s| s.frozen = true)?;
        assert!(
            host.lock()
                .active_claim
                .as_ref()
                .is_some_and(|c| c.token == 888 && c.revoked),
            "hard closure must revoke active Preempt claim"
        );
        assert!(
            session.current_input_epoch() > epoch_before,
            "hard closure must bump native input epoch"
        );
        set_state(&host, |s| s.frozen = false)?;
        host.lock().active_claim = None;

        // Tmux empty sanitized payload MUST return Err(empty_sanitized_payload)
        // and retain one-shot hooks cleanly without marking starvation delivered.
        let tmux = TmuxBackend {
            session: "nonexistent-tmux-session".to_owned(),
        };
        let err = tmux
            .paste("buf-1", "\x1b[31m\x07")
            .await
            .err()
            .ok_or("tmux paste on control-only text must fail closed")?;
        assert_eq!(err.code(), "empty_sanitized_payload");

        let hook = WakeHook {
            id: "oneshot-tmux-empty".to_owned(),
            events: vec!["intervention_needed".to_owned()].into(),
            tmux_session: "nonexistent-tmux-session".to_owned(),
            prompt_template: "\x1b[31m\x07".to_owned(),
            once: true,
            ..WakeHook::default()
        };
        set_state(&host, |s| {
            s.wake_hooks.make_mut().push(hook.clone());
            s.starvation = Some(QueueStarvationFinding {
                episode_id: 7,
                oldest_age_ms: 200_000,
                oldest_item_id: "x".to_owned(),
                blocking_reason: "test".to_owned(),
                escalation_key: "queue_starvation:wake-009:ep7".to_owned(),
                escalation_status: "pending".to_owned(),
                ..QueueStarvationFinding::default()
            });
        })?;
        let gen_id = {
            let mut inner = host.lock();
            let g = inner.hook_gen.entry(hook.id.clone()).or_insert(0);
            *g += 1;
            *g
        };
        host.clone()
            .deliver_hook(
                hook.clone(),
                gen_id,
                "intervention_needed",
                "queue_starvation:wake-009:ep7",
                "detail",
            )
            .await;
        let snap = host.snapshot();
        assert_eq!(
            snap.wake_hooks.len(),
            1,
            "one-shot tmux hook must not be removed after empty_sanitized_payload"
        );
        assert!(
            snap.wake_hooks[0]
                .last_delivery_error
                .contains("empty_sanitized_payload"),
            "unexpected hook error: {:?}",
            snap.wake_hooks[0].last_delivery_error
        );
        let st = snap.starvation.ok_or("missing starvation after empty tmux hook")?;
        assert!(!st.escalated);
        assert_eq!(st.escalation_status, "failed");

        // Tmux `--interrupt` holds preemption fail-closed without reserving Preempt.
        session.stop(Duration::from_secs(2)).await?;
        host.lock().interactive = Some(Interactive::Tmux(tmux));
        let notice = Notice {
            id: "tmux-int-1".to_owned(),
            reference: "tmux-int-1".to_owned(),
            prompt: "interrupt on tmux".to_owned(),
            urgent: true,
            interrupt: true,
            ..Notice::default()
        };
        let snap_pre_int = host.snapshot();
        let req = Request {
            op: "enqueue".to_owned(),
            execution: snap_pre_int.execution,
            epoch: snap_pre_int.epoch,
            notice,
            ..Request::default()
        };
        host.op_enqueue_with_source(&req, "enqueue").await?;
        let host_log = std::fs::read_to_string(host.host_log_path()).unwrap_or_default();
        assert!(
            host_log.contains("tmux_preempt_held_unmediated"),
            "expected tmux_preempt_held_unmediated log entry, got: {host_log}"
        );
        Ok(())
    }

    // Claim (DIR-112 Final Polish #6): starvation `deliver_hook` persists the
    // final rendered outbound message per destination BEFORE the first attempt
    // and reuses it verbatim on retry even if `hook.prompt_template` changes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn starvation_escalation_reuses_persisted_rendered_prompt_across_template_edit()
    -> TestResult {
        let dir = tempfile::tempdir()?;
        let (host, session, _) = host_with_child(dir.path(), "Working...").await?;
        let out_file = dir.path().join("captured-wake-message.txt");
        let ep_key = "queue_starvation:wake-009:ep9";
        let hook_v1 = WakeHook {
            id: "sup-hook".to_owned(),
            events: vec!["intervention_needed".to_owned()].into(),
            command: "/usr/bin/false".to_owned(),
            prompt_template: "V1_RENDER [{{execution}}] {{detail}}".to_owned(),
            once: false,
            ..WakeHook::default()
        };
        set_state(&host, |s| {
            s.wake_hooks.make_mut().push(hook_v1.clone());
            s.starvation = Some(QueueStarvationFinding {
                episode_id: 9,
                oldest_age_ms: 210_000,
                oldest_item_id: "item-1".to_owned(),
                blocking_reason: "busy".to_owned(),
                escalation_key: ep_key.to_owned(),
                escalation_status: "pending".to_owned(),
                escalation_payload: "QUEUE_STARVATION episode=9 oldest_age_ms=210000 reason=busy"
                    .to_owned(),
                ..QueueStarvationFinding::default()
            });
        })?;
        let gen_id = {
            let mut inner = host.lock();
            let g = inner.hook_gen.entry(hook_v1.id.clone()).or_insert(0);
            *g += 1;
            *g
        };
        // First attempt fails, but MUST already have persisted the V1 rendered prompt.
        host.clone()
            .deliver_hook(
                hook_v1.clone(),
                gen_id,
                "intervention_needed",
                ep_key,
                "QUEUE_STARVATION episode=9 oldest_age_ms=210000 reason=busy",
            )
            .await;
        let persisted = host
            .snapshot()
            .starvation
            .and_then(|st| st.escalation_rendered.get("sup-hook").cloned())
            .ok_or("expected persisted escalation_rendered for sup-hook")?;
        assert!(
            persisted.starts_with("V1_RENDER ["),
            "unexpected persisted rendered prompt: {persisted}"
        );

        // Mutate the hook's `prompt_template` AND detail on retry; the delivered
        // message MUST match the persisted V1 string verbatim.
        let hook_v2 = WakeHook {
            command: format!(
                "printf '%s' \"$HALIGWARD_WAKE_MESSAGE\" > '{}'",
                out_file.display()
            ),
            prompt_template: "V2_MUTATED_TEMPLATE {{detail}}".to_owned(),
            ..hook_v1
        };
        set_state(&host, |s| {
            s.wake_hooks.make_mut()[0] = hook_v2.clone();
        })?;
        host.clone()
            .deliver_hook(
                hook_v2,
                gen_id,
                "intervention_needed",
                ep_key,
                "QUEUE_STARVATION episode=9 oldest_age_ms=999999 reason=changed",
            )
            .await;
        let delivered_msg = std::fs::read_to_string(&out_file)?;
        assert_eq!(
            delivered_msg, persisted,
            "retry did not reuse persisted rendered prompt verbatim"
        );
        let final_st = host
            .snapshot()
            .starvation
            .ok_or("missing starvation after retry")?;
        assert!(final_st.escalated);
        assert_eq!(final_st.escalation_status, "delivered");

        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    #[test]
    fn mailbox_applied_total_commutes_with_out_of_order_reconciliation() -> TestResult {
        use sanctuary_wire::{ProtocolState, WireAction};

        let mut s = State {
            sequence: 2,
            fence: Some(WireFence::Unknown),
            input_state: Some(WireInputState::Idle),
            records: vec![
                Record {
                    sequence: 1,
                    state: WireRecordState::Unknown,
                    notice: Notice {
                        id: "r1".into(),
                        prompt: "first".into(),
                        ..Notice::default()
                    },
                    ..Record::default()
                },
                Record {
                    sequence: 2,
                    state: WireRecordState::Applied,
                    notice: Notice {
                        id: "r2".into(),
                        prompt: "second".into(),
                        ..Notice::default()
                    },
                    ..Record::default()
                },
            ]
            .into(),
            protocol: Some(ProtocolState {
                wire_sequence: 1,
                pending: vec![WireAction {
                    sequence: 1,
                    key: "k1".into(),
                    input_id: "r1".into(),
                    ..WireAction::default()
                }]
                .into(),
                ..ProtocolState::default()
            }),
            ..State::default()
        };
        // Evictable prefix is 0 (index 0 is Unknown AND pinned), while total
        // applied count is 1 (index 1 is Applied).
        assert_eq!(mailbox_of(&s).applied_count, 0);
        assert_eq!(mailbox_applied_total_of(&s).applied_count, 1);

        // Exercise the real production reconciliation mutation on `[Unknown, Applied]`
        // with `protocol.pending` pinning `r1`: total applied advances 1 -> 2,
        // fence reopens to `Open`, and `mailbox_of` remains 0 until unpinned.
        let matched = HashSet::from(["r1".to_owned()]);
        let reopened = apply_reconciled_records(&mut s, &matched, true)?;
        assert!(reopened, "fence must reopen once all Unknown records reconcile");
        assert_eq!(s.fence, Some(WireFence::Open));
        assert_eq!(s.records[0].state, WireRecordState::Applied);
        assert_eq!(s.sequence, 2);
        assert_eq!(mailbox_applied_total_of(&s).applied_count, 2);
        assert_eq!(mailbox_of(&s).applied_count, 0);
        s.protocol.as_mut().ok_or("protocol")?.pending.make_mut().clear();
        assert_eq!(mailbox_of(&s).applied_count, 2);
        Ok(())
    }

    fn open_host_with_cfg(cfg: HostConfig) -> Result<Arc<Host>, TransportError> {
        if let Some(parent) = cfg.state_dir.parent() {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent);
        }
        let store = SessionStore::open(&cfg.state_dir)?;
        let prior = store.read()?;
        Host::new(cfg, store, prior)
    }

    #[tokio::test]
    async fn switch_mode_to_headless_preflights_runner_socket_before_teardown() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(dir.path(), "switch-preflight")?;
        cfg.mode = WireMode::Interactive;
        cfg.interactive_backend = WireInteractiveBackend::Native;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        cfg.runner_socket = dir.path().join("r".repeat(120)).join("runner.sock");
        let host = open_host_with_cfg(cfg)?;
        let session = NativeSession::start(&StartSpec {
            command: vec!["/bin/sh".into(), "-c".into(), "exec /bin/cat".into()],
            env: Vec::new(),
            workdir: dir.path().to_path_buf(),
            rows: 24,
            cols: 80,
            scrollback_lines: 200,
        })?;
        host.lock().interactive = Some(Interactive::Native(session.clone()));
        let epoch_before = host.snapshot().epoch;

        let req = Request {
            op: "switch_mode".into(),
            mode: "headless".into(),
            ..Request::default()
        };
        let err1 = host
            .op_switch_mode(&req)
            .await
            .err()
            .ok_or("expected overlength runner socket preflight refusal")?;
        assert_eq!(err1.code(), "invalid_socket_path");
        assert_eq!(host.snapshot().mode, Some(WireMode::Interactive));
        assert_eq!(host.snapshot().epoch, epoch_before);
        assert!(session.is_alive(), "native workload must remain alive on preflight failure");
        assert!(host.interactive().is_some(), "interactive handle must remain attached");

        // Repeating the same switch request must fail identically (no same-mode shortcut).
        let err2 = host
            .op_switch_mode(&req)
            .await
            .err()
            .ok_or("repeated switch_mode must still refuse")?;
        assert_eq!(err2.code(), "invalid_socket_path");
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn starvation_hook_cancels_cleanly_when_ack_clears_finding() -> TestResult {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("stale-hook-ran.txt");
        let mut cfg = HostConfig::for_session(dir.path(), "starv-cancel")?;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let host = open_host_with_cfg(cfg)?;
        let ep_key = "queue_starvation:starv-cancel:ep3";
        let hook = WakeHook {
            id: "sup-cancel".into(),
            events: vec!["intervention_needed".into()].into(),
            command: format!("printf ran > '{}'", marker.display()),
            ..WakeHook::default()
        };
        set_state(&host, |s| {
            s.wake_hooks = vec![hook.clone()].into();
            s.starvation = None; // Cleared by drain ACK before async hook started.
        })?;
        let gen_id = {
            let mut inner = host.lock();
            inner.hooks_inflight.insert(hook.id.clone());
            inner.starvation_escalation_inflight = Some(ep_key.to_owned());
            let g = inner.hook_gen.entry(hook.id.clone()).or_insert(0);
            *g += 1;
            *g
        };
        host.clone()
            .deliver_hook(
                hook,
                gen_id,
                "intervention_needed",
                ep_key,
                "QUEUE_STARVATION episode=3 oldest_age_ms=200000 reason=busy",
            )
            .await;
        assert!(
            !marker.exists(),
            "starvation hook delivered after finding was cleared"
        );
        let inner = host.lock();
        assert!(inner.hooks_inflight.is_empty());
        assert!(inner.starvation_escalation_inflight.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn starvation_watchdog_persists_within_bound_despite_slow_ticker() -> TestResult {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::BufReader;
        use tokio::net::UnixListener;

        let dir = tempfile::Builder::new()
            .prefix("hs-wd-")
            .tempdir_in("/tmp")?;
        let mut cfg = HostConfig::for_session(dir.path(), "watchdog-indep")?;
        cfg.mode = WireMode::Headless;
        cfg.poll_interval = Duration::from_millis(50);
        cfg.io_timeout = Duration::from_secs(4);
        cfg.runner_socket = dir.path().join("runner.sock");
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let listener = UnixListener::bind(&cfg.runner_socket)?;
        let ticker_blocked = Arc::new(Notify::new());
        let backend_replied = Arc::new(AtomicBool::new(false));
        let entered_clone = Arc::clone(&ticker_blocked);
        let replied_clone = Arc::clone(&backend_replied);
        let mock_runner = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            if let Ok(Some(_frame)) = ipc::read_frame(&mut reader).await {
                entered_clone.notify_one();
                // Stall the backend status response for 2.5s so production
                // `ticker -> host.tick() -> poll_runner_output` is genuinely
                // blocked inside the runner RPC.
                tokio::time::sleep(Duration::from_millis(2500)).await;
                let _ = ipc::write_frame(
                    &mut w,
                    &RunnerResponse {
                        code: "ok".into(),
                        ..RunnerResponse::default()
                    },
                )
                .await;
                replied_clone.store(true, Ordering::Release);
            }
        });

        let host = open_host_with_cfg(cfg.clone())?;
        let client = RunnerClient::dial(&cfg.runner_socket, Duration::from_secs(4)).await?;
        *host.runner.lock().await = Some(RunnerLink {
            client,
            epoch: 1,
            offset: 0,
            partial: Vec::new(),
            diagnostic_block: unstuck::ExampleBlock::default(),
            truncated_line: false,
        });

        // Spawn BOTH production supervision tasks (`ticker` and `starvation_watchdog`).
        let ticker_task = tokio::spawn(crate::server::ticker(host.clone()));
        let watchdog_task = tokio::spawn(crate::server::starvation_watchdog(host.clone()));

        // Wait until production `ticker` has actually entered and blocked on
        // the 2.5s slow backend `status` query.
        tokio::time::timeout(Duration::from_secs(2), ticker_blocked.notified())
            .await
            .map_err(|_| "ticker did not enter backend status query")?;

        let item = InteractiveQueueItem {
            id: "iq-slow".into(),
            source: "peer".into(),
            prompt: "stuck".into(),
            created_at: util::now_rfc3339(),
            first_pending_at: util::now_rfc3339(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        set_state(&host, |s| {
            s.pending_interactive = vec![item.clone()].into();
        })?;
        {
            let mut inner = host.lock();
            inner
                .first_pending_origin
                .insert(item.id.clone(), (Instant::now(), core::STARVATION_CRITICAL_MS + 500));
        }

        let started = Instant::now();
        let state_file = cfg.state_dir.join("state.json");
        let mut persisted_at = None;
        for _ in 0..40 {
            if let Ok(bytes) = std::fs::read(&state_file)
                && let Ok(disk) = serde_json::from_slice::<State>(&bytes)
                && disk.starvation.is_some()
            {
                persisted_at = Some(started.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let still_blocked = !backend_replied.load(Ordering::Acquire);
        host.trigger_shutdown();
        let _ = watchdog_task.await;
        ticker_task.abort();
        mock_runner.abort();

        let elapsed = persisted_at.ok_or("watchdog failed to persist QUEUE_STARVATION to disk")?;
        assert!(
            still_blocked,
            "backend replied before watchdog persisted finding; slow-ticker contention not exercised"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "watchdog took {elapsed:?}, exceeding 500ms scheduling + persistence bound"
        );
        Ok(())
    }

    #[tokio::test]
    async fn starvation_retry_cancels_when_cleared_and_preserves_saturated_notice_id() -> TestResult {
        use std::sync::Mutex as StdMutex;
        use tokio::io::BufReader;
        use tokio::net::UnixListener;

        let dir = tempfile::Builder::new()
            .prefix("hs-sr-")
            .tempdir_in("/tmp")?;
        let target_sock = dir.path().join("target.sock");
        let listener = UnixListener::bind(&target_sock)?;
        let seen_enqueues: Arc<StdMutex<Vec<(String, String)>>> = Arc::new(StdMutex::new(Vec::new()));
        let first_attempt_done = Arc::new(Notify::new());
        let drop_first_reply = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let notify_on_drop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let clear_on_status = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let status_gate = Arc::new(Notify::new());
        let status_release = Arc::new(Notify::new());

        let seen_c = Arc::clone(&seen_enqueues);
        let first_done_c = Arc::clone(&first_attempt_done);
        let drop_first_c = Arc::clone(&drop_first_reply);
        let notify_drop_c = Arc::clone(&notify_on_drop);
        let clear_status_c = Arc::clone(&clear_on_status);
        let gate_c = Arc::clone(&status_gate);
        let release_c = Arc::clone(&status_release);
        let mock_target = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = tokio::io::split(stream);
                let mut reader = BufReader::new(r);
                let Ok(Some(frame)) = ipc::read_frame(&mut reader).await else {
                    continue;
                };
                let Ok(req) = ipc::decode_request(&frame) else {
                    continue;
                };
                if req.op == "status" {
                    if clear_status_c.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        gate_c.notify_one();
                        release_c.notified().await;
                    }
                    let resp = Response {
                        code: "ok".into(),
                        state: State {
                            execution: "sup".into(),
                            epoch: 1,
                            ..State::default()
                        },
                        ..Response::default()
                    };
                    let _ = ipc::write_frame(&mut w, &resp).await;
                } else if req.op == "enqueue" {
                    if let Ok(mut guard) = seen_c.lock() {
                        guard.push((req.notice.id.clone(), req.notice.prompt.clone()));
                    }
                    if drop_first_c.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        if notify_drop_c.swap(false, std::sync::atomic::Ordering::AcqRel) {
                            first_done_c.notify_one();
                        }
                        // Close connection with 0 bytes to simulate a lost reply
                        // after target accepted the enqueue (`EOF` transient retry).
                        drop(w);
                    } else {
                        let resp = Response {
                            code: "ok".into(),
                            ..Response::default()
                        };
                        let _ = ipc::write_frame(&mut w, &resp).await;
                    }
                }
            }
        });

        let mut cfg = HostConfig::for_session(dir.path(), "sat-retry")?;
        cfg.mode = WireMode::Interactive;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let host = open_host_with_cfg(cfg)?;
        let hook = WakeHook {
            id: "sup-sat".into(),
            events: vec!["intervention_needed".into()].into(),
            target_socket: target_sock.to_string_lossy().into_owned(),
            ..WakeHook::default()
        };

        // Case 1: Saturated `u64::MAX` episode loses reply on attempt 1, then
        // retries cleanly -> BOTH attempts must send the EXACT SAME notice ID
        // (matching `escalation_notice_id` and `starvation_key_discriminator`).
        let disc = "s123456-1";
        let ep_key = format!("queue_starvation:sat-retry:ep{}-{disc}", u64::MAX);
        let expected_nid = starvation_notice_id("sat-retry", u64::MAX, disc);
        assert_eq!(
            starvation_key_discriminator(&ep_key, u64::MAX),
            disc,
            "discriminator extractor must match initial saturated allocation"
        );
        set_state(&host, |s| {
            s.wake_hooks = vec![hook.clone()].into();
            s.starvation = Some(sanctuary_wire::QueueStarvationFinding {
                episode_id: u64::MAX,
                escalation_key: ep_key.clone(),
                escalation_notice_id: expected_nid.clone(),
                escalation_payload: "QUEUE_STARVATION sat".into(),
                ..Default::default()
            });
        })?;
        let gen1 = {
            let mut inner = host.lock();
            inner.hooks_inflight.insert(hook.id.clone());
            inner.starvation_escalation_inflight = Some(ep_key.clone());
            inner.hook_gen.insert(hook.id.clone(), 1);
            1
        };
        host.clone()
            .deliver_hook(hook.clone(), gen1, "intervention_needed", &ep_key, "QUEUE_STARVATION sat")
            .await;
        {
            let guard = seen_enqueues.lock().map_err(|_| "poisoned")?;
            assert_eq!(guard.len(), 2, "expected initial attempt + 1 retry");
            assert_eq!(guard[0].0, expected_nid);
            assert_eq!(guard[1].0, expected_nid, "retry must preserve exact saturated notice ID");
            assert_eq!(guard[0].1, guard[1].1);
        }

        // Case 2: Attempt 1 loses reply, drain ACK clears `s.starvation` during
        // backoff -> retry MUST cancel with zero second enqueue!
        seen_enqueues.lock().map_err(|_| "poisoned")?.clear();
        drop_first_reply.store(true, std::sync::atomic::Ordering::Release);
        notify_on_drop.store(true, std::sync::atomic::Ordering::Release);
        let ep_key2 = format!("queue_starvation:sat-retry:ep{}-s999-2", u64::MAX);
        let nid2 = starvation_notice_id("sat-retry", u64::MAX, "s999-2");
        set_state(&host, |s| {
            s.starvation = Some(sanctuary_wire::QueueStarvationFinding {
                episode_id: u64::MAX,
                escalation_key: ep_key2.clone(),
                escalation_notice_id: nid2.clone(),
                escalation_payload: "QUEUE_STARVATION sat2".into(),
                ..Default::default()
            });
        })?;
        let gen2 = {
            let mut inner = host.lock();
            inner.hooks_inflight.insert(hook.id.clone());
            inner.starvation_escalation_inflight = Some(ep_key2.clone());
            inner.hook_gen.insert(hook.id.clone(), 2);
            2
        };
        let host_c = host.clone();
        let hook_c = hook.clone();
        let key_c = ep_key2.clone();
        let task = tokio::spawn(async move {
            host_c
                .deliver_hook(hook_c, gen2, "intervention_needed", &key_c, "QUEUE_STARVATION sat2")
                .await;
        });
        tokio::time::timeout(Duration::from_secs(2), first_attempt_done.notified())
            .await
            .map_err(|_| "first attempt did not run")?;
        // Drain ACK clears finding during the 250ms backoff window.
        set_state(&host, |s| s.starvation = None)?;
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .map_err(|_| "retry did not cancel promptly")??;
        {
            let guard = seen_enqueues.lock().map_err(|_| "poisoned")?;
            assert_eq!(guard.len(), 1, "cleared episode must NOT issue a retry enqueue");
            assert_eq!(guard[0].0, nid2);
        }
        assert!(host.lock().starvation_escalation_inflight.is_none());

        // Case 3: Episode cleared WHILE async `status` lookup is in flight ->
        // MUST cancel before sending `enqueue` at all (0 enqueues)!
        seen_enqueues.lock().map_err(|_| "poisoned")?.clear();
        clear_on_status.store(true, std::sync::atomic::Ordering::Release);
        let ep_key3 = format!("queue_starvation:sat-retry:ep{}-s999-3", u64::MAX);
        let nid3 = starvation_notice_id("sat-retry", u64::MAX, "s999-3");
        set_state(&host, |s| {
            s.starvation = Some(sanctuary_wire::QueueStarvationFinding {
                episode_id: u64::MAX,
                escalation_key: ep_key3.clone(),
                escalation_notice_id: nid3,
                escalation_payload: "QUEUE_STARVATION sat3".into(),
                ..Default::default()
            });
        })?;
        let gen3 = {
            let mut inner = host.lock();
            inner.hooks_inflight.insert(hook.id.clone());
            inner.starvation_escalation_inflight = Some(ep_key3.clone());
            inner.hook_gen.insert(hook.id.clone(), 3);
            3
        };
        let host_c3 = host.clone();
        let hook_c3 = hook.clone();
        let key_c3 = ep_key3.clone();
        let task3 = tokio::spawn(async move {
            host_c3
                .deliver_hook(hook_c3, gen3, "intervention_needed", &key_c3, "QUEUE_STARVATION sat3")
                .await;
        });
        tokio::time::timeout(Duration::from_secs(2), status_gate.notified())
            .await
            .map_err(|_| "status RPC did not start")?;
        set_state(&host, |s| s.starvation = None)?;
        status_release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), task3)
            .await
            .map_err(|_| "in-flight status delivery did not cancel")??;
        assert!(
            seen_enqueues.lock().map_err(|_| "poisoned")?.is_empty(),
            "episode cleared during async status lookup must send ZERO enqueues"
        );
        assert!(host.lock().starvation_escalation_inflight.is_none());

        mock_target.abort();
        Ok(())
    }

    #[test]
    fn host_new_rejects_oversized_or_corrupt_explicit_unstuck_config() -> TestResult {
        let dir = tempfile::tempdir()?;
        let oversized = dir.path().join("oversized.toml");
        std::fs::write(&oversized, "a".repeat(300 * 1024))?;
        let mut cfg = HostConfig::for_session(dir.path(), "bad-unstuck-size")?;
        cfg.unstuck_config = Some(oversized);
        let err = open_host_with_cfg(cfg)
            .err()
            .ok_or("Host::new must fail closed on oversized unstuck config")?;
        assert_eq!(err.code(), "invalid_unstuck_config");

        let corrupt = dir.path().join("corrupt.toml");
        std::fs::write(&corrupt, "[[rules]\nbroken = [")?;
        let mut cfg2 = HostConfig::for_session(dir.path(), "bad-unstuck-toml")?;
        cfg2.unstuck_config = Some(corrupt);
        let err2 = open_host_with_cfg(cfg2)
            .err()
            .ok_or("Host::new must fail closed on corrupt unstuck config")?;
        assert_eq!(err2.code(), "invalid_unstuck_config");
        Ok(())
    }

    #[test]
    fn claim_token_and_item_rev_exhaustion_fail_closed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(dir.path(), "exhaust-test")?;
        cfg.mode = WireMode::Interactive;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let host = open_host_with_cfg(cfg)?;
        let item = InteractiveQueueItem {
            id: "iq-1".into(),
            source: "peer".into(),
            prompt: "hello".into(),
            created_at: util::now_rfc3339(),
            first_pending_at: util::now_rfc3339(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        set_state(&host, |s| {
            s.pending_interactive = vec![item.clone()].into();
            s.item_rev_seq = u64::MAX;
        })?;
        {
            let mut inner = host.lock();
            inner.claim_token_next = u64::MAX;
            inner.item_rev_next = u64::MAX;
            inner.item_revs.insert(item.id.clone(), 1);
        }
        assert_eq!(host.claim_for_drain().err(), Some("sequence_exhausted"));
        assert!(matches!(
            host.claim_for_wait_with_burst(true),
            WaitClaim::Exhausted
        ));
        let err = host
            .enqueue_interactive("peer", "new", false)
            .err()
            .ok_or("expected item_rev exhaustion refusal")?;
        assert_eq!(err.code(), "sequence_exhausted");
        assert_eq!(host.snapshot().pending_interactive.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn starvation_saturated_episodes_allocate_distinct_delivery_identities() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(dir.path(), "sat-starv")?;
        cfg.mode = WireMode::Interactive;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let host = open_host_with_cfg(cfg)?;
        let item = InteractiveQueueItem {
            id: "iq-sat".into(),
            source: "peer".into(),
            prompt: "held".into(),
            created_at: util::now_rfc3339(),
            first_pending_at: util::now_rfc3339(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        set_state(&host, |s| {
            s.starvation_episode_seq = u64::MAX;
            s.pending_interactive = vec![item.clone()].into();
        })?;
        {
            let mut inner = host.lock();
            inner
                .first_pending_origin
                .insert(item.id.clone(), (Instant::now(), core::STARVATION_CRITICAL_MS + 1000));
        }
        host.evaluate_queue_starvation().await;
        let first = host
            .snapshot()
            .starvation
            .ok_or("missing first saturated finding")?;
        assert_eq!(first.episode_id, u64::MAX);
        assert!(first.escalation_notice_id.len() <= 128);
        // Retry before recovery reuses the exact same key and notice ID.
        host.evaluate_queue_starvation().await;
        let retry = host
            .snapshot()
            .starvation
            .ok_or("missing retried saturated finding")?;
        assert_eq!(retry.escalation_key, first.escalation_key);
        assert_eq!(retry.escalation_notice_id, first.escalation_notice_id);

        // Recover then re-starve -> MUST allocate a fresh key and notice ID.
        set_state(&host, |s| s.pending_interactive = Default::default())?;
        host.lock().prune_tracking();
        host.evaluate_queue_starvation().await;
        assert!(host.snapshot().starvation.is_none());

        set_state(&host, |s| s.pending_interactive = vec![item.clone()].into())?;
        {
            let mut inner = host.lock();
            inner
                .first_pending_origin
                .insert(item.id.clone(), (Instant::now(), core::STARVATION_CRITICAL_MS + 2000));
        }
        host.evaluate_queue_starvation().await;
        let second = host
            .snapshot()
            .starvation
            .ok_or("missing second saturated finding")?;
        assert_eq!(second.episode_id, u64::MAX);
        assert_ne!(second.escalation_key, first.escalation_key);
        assert_ne!(second.escalation_notice_id, first.escalation_notice_id);
        assert!(second.escalation_notice_id.len() <= 128);
        Ok(())
    }

    #[test]
    fn host_new_preserves_legacy_tmux_session_name_on_restore() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(dir.path(), "tmux-legacy")?;
        cfg.mode = WireMode::Interactive;
        cfg.interactive_backend = WireInteractiveBackend::Tmux;
        cfg.tmux_session = None;
        cfg.unstuck_config = Some(dir.path().join("absent-unstuck.toml"));
        let host1 = open_host_with_cfg(cfg.clone())?;
        assert_eq!(host1.snapshot().tmux_session, "sanctuary-tmux-legacy");
        set_state(&host1, |s| {
            s.tmux_session = "curator-tmux-legacy".into();
        })?;
        drop(host1);

        let host2 = open_host_with_cfg(cfg.clone())?;
        assert_eq!(
            host2.snapshot().tmux_session,
            "curator-tmux-legacy",
            "restoration must preserve non-empty recorded legacy tmux session name"
        );
        drop(host2);

        cfg.tmux_session = Some("explicit-tmux-override".into());
        let host3 = open_host_with_cfg(cfg)?;
        assert_eq!(host3.snapshot().tmux_session, "explicit-tmux-override");
        Ok(())
    }

    #[test]
    fn legacy_permissive_runtime_file_reports_chmod_0600_migration_and_recovers() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let rt = dir.path().join("runtime.json");
        std::fs::write(
            &rt,
            r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c1"}"#,
        )?;
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o644))?;
        let err = crate::seat_files::load_runtime(dir.path(), "s")
            .err()
            .ok_or("0644 runtime.json must fail closed")?;
        assert!(
            err.contains("0644") && err.contains("chmod 0600"),
            "diagnostic should explain chmod 0600 migration, got: {err}"
        );
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o600))?;
        let loaded = crate::seat_files::load_runtime(dir.path(), "s")?
            .ok_or("0600 runtime.json should load cleanly")?;
        assert_eq!(loaded.last_conversation_id, "c1");
        Ok(())
    }

    #[tokio::test]
    async fn gate2_poisoned_reconcile_conflicting_legacy_markers_and_origin_precision() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let mut cfg = HostConfig::for_session(tmp.path(), "gate2-unit")?;
        cfg.mode = WireMode::Interactive;
        cfg.interactive_backend = WireInteractiveBackend::Native;
        cfg.interactive_delivery = WireInteractiveDelivery::WaitOnly;
        let host = open_host_with_cfg(cfg.clone())?;

        // 1. Conflicting legacy rev-0 markers (`Pasted[A:r7, B:r9]` + `Submit[A:r8]`):
        // strongest protection (`Submit:r8`) MUST win for A, while unrelated item B in
        // the mixed `Pasted` marker MUST stay `Pasted` (eligible for Tier-1 recovery)!
        let item_a = InteractiveQueueItem {
            id: "legacy-a".into(),
            source: "external".into(),
            prompt: "important-a".into(),
            created_at: "2026-12-16T00:00:00Z".into(),
            rev: 0,
            ..Default::default()
        };
        let item_b = InteractiveQueueItem {
            id: "legacy-b".into(),
            source: "external".into(),
            prompt: "important-b".into(),
            created_at: "2026-12-16T00:00:00Z".into(),
            rev: 9,
            ..Default::default()
        };
        let digest_a = item_content_digest(&item_a);
        let digest_b = item_content_digest(&item_b);
        set_state(&host, |s| {
            s.pending_interactive = vec![item_a.clone(), item_b.clone()].into();
            s.pending_pty_submit = Some(PendingPtySubmit {
                token: 1,
                created_at: item_a.created_at.clone(),
                phase: sanctuary_wire::PendingSubmitPhase::Pasted,
                items: vec![
                    sanctuary_wire::PendingPtySubmitItem {
                        id: "legacy-a".into(),
                        rev: 7,
                        created_at: item_a.created_at.clone(),
                        prompt_digest: digest_a.clone(),
                    },
                    sanctuary_wire::PendingPtySubmitItem {
                        id: "legacy-b".into(),
                        rev: 9,
                        created_at: item_b.created_at.clone(),
                        prompt_digest: digest_b.clone(),
                    },
                ],
            });
            s.pending_pty_submits = vec![PendingPtySubmit {
                token: 2,
                created_at: item_a.created_at.clone(),
                phase: sanctuary_wire::PendingSubmitPhase::Submit,
                items: vec![sanctuary_wire::PendingPtySubmitItem {
                    id: "legacy-a".into(),
                    rev: 8,
                    created_at: item_a.created_at.clone(),
                    prompt_digest: digest_a.clone(),
                }],
            }];
        })?;
        drop(host);
        let reopened = open_host_with_cfg(cfg.clone())?;
        {
            let inner = reopened.lock();
            assert_eq!(
                inner.state.pending_interactive[0].rev, 8,
                "stronger Submit:r8 must win over Pasted:r7 for item A"
            );
            assert!(
                inner.submit_uncertain_items.contains("legacy-a"),
                "conflicting legacy markers must preserve submit uncertainty for A"
            );
            assert!(
                inner.uncertain_items.contains("legacy-a"),
                "conflicting legacy markers must preserve replay uncertainty for A"
            );
            assert!(
                inner.uncertain_items.contains("legacy-b")
                    && !inner.submit_uncertain_items.contains("legacy-b"),
                "unrelated item B in mixed Pasted marker must remain eligible for Tier-1 recovery"
            );
        }

        // 1b. Stale `Submit[C:r8, wrong_digest]` MUST NOT suppress promotion of
        // conflicting `Pasted[C:r7]` + `Pasted[C:r8]` across a second restart!
        let item_c = InteractiveQueueItem {
            id: "legacy-c".into(),
            source: "external".into(),
            prompt: "actual-c".into(),
            created_at: "2026-12-16T00:00:00Z".into(),
            rev: 0,
            ..Default::default()
        };
        let digest_c = item_content_digest(&item_c);
        set_state(&reopened, |s| {
            s.pending_interactive = vec![item_c.clone()].into();
            s.pending_pty_submit = Some(PendingPtySubmit {
                token: 10,
                created_at: item_c.created_at.clone(),
                phase: sanctuary_wire::PendingSubmitPhase::Pasted,
                items: vec![sanctuary_wire::PendingPtySubmitItem {
                    id: "legacy-c".into(),
                    rev: 7,
                    created_at: item_c.created_at.clone(),
                    prompt_digest: digest_c.clone(),
                }],
            });
            s.pending_pty_submits = vec![
                PendingPtySubmit {
                    token: 11,
                    created_at: item_c.created_at.clone(),
                    phase: sanctuary_wire::PendingSubmitPhase::Pasted,
                    items: vec![sanctuary_wire::PendingPtySubmitItem {
                        id: "legacy-c".into(),
                        rev: 8,
                        created_at: item_c.created_at.clone(),
                        prompt_digest: digest_c.clone(),
                    }],
                },
                PendingPtySubmit {
                    token: 12,
                    created_at: item_c.created_at.clone(),
                    phase: sanctuary_wire::PendingSubmitPhase::Submit,
                    items: vec![sanctuary_wire::PendingPtySubmitItem {
                        id: "legacy-c".into(),
                        rev: 8,
                        created_at: item_c.created_at.clone(),
                        prompt_digest: "deadbeef000000000000000000000000".into(),
                    }],
                },
            ];
        })?;
        drop(reopened);
        let reopened_c1 = open_host_with_cfg(cfg.clone())?;
        assert!(reopened_c1.lock().submit_uncertain_items.contains("legacy-c"));
        // Persist migrated state and reopen a SECOND time to verify durability!
        let snap_c = reopened_c1.snapshot();
        set_state(&reopened_c1, |s| *s = snap_c.clone())?;
        drop(reopened_c1);
        let reopened = open_host_with_cfg(cfg.clone())?;
        assert!(
            reopened.lock().submit_uncertain_items.contains("legacy-c"),
            "promoted Submit marker must survive a second restart despite stale mismatched Submit"
        );

        // 2. Monotonic starvation origin preserves the exact initial `Instant`
        // across rapid keyed replacements (zero sub-millisecond truncation!).
        let orig_anchor = Instant::now() - Duration::from_millis(500);
        let newer = orig_anchor + Duration::from_micros(900);
        let winner = oldest_origin((orig_anchor, 10), (newer, 10), Instant::now());
        assert_eq!(winner, (orig_anchor, 10));

        // 3. Distinct `consumer_id` from the SAME live PID cannot displace an
        // existing live lease holder; poisoned storage rejects `op_consumer_reconcile`
        // fail-closed (`host_storage_unavailable`, NEVER `"unacked"`!).
        let my_pid = i64::from(std::process::id());
        let st = reopened.snapshot();
        reopened
            .op_consumer_acquire(
                &Request {
                    op: "consumer.acquire".into(),
                    execution: st.execution.clone(),
                    epoch: st.epoch,
                    consumer_id: "el-p".into(),
                    ..Request::default()
                },
                my_pid,
            )
            .await?;
        let displace = reopened
            .op_consumer_acquire(
                &Request {
                    op: "consumer.acquire".into(),
                    execution: st.execution.clone(),
                    epoch: st.epoch,
                    consumer_id: "el-competing".into(),
                    ..Request::default()
                },
                my_pid,
            )
            .await;
        assert_eq!(
            displace.err().map(|e| e.code().to_owned()).as_deref(),
            Some("exec_loop_already_active"),
            "distinct consumer_id from the same live PID must not displace live holder"
        );
        let st2 = reopened.snapshot();
        reopened.lock().poisoned = true;
        let rec = reopened.op_consumer_reconcile(
            &Request {
                op: "consumer.reconcile".into(),
                execution: st2.execution.clone(),
                epoch: st2.epoch,
                consumer_id: "el-p".into(),
                expected_session_id: st2.session_id.clone(),
                delivery_id: "wd-1".into(),
                item_id: "x".into(),
                item_rev: 1,
                ..Request::default()
            },
            my_pid,
        );
        assert_eq!(
            rec.err().map(|e| e.code().to_owned()).as_deref(),
            Some("host_storage_unavailable"),
            "poisoned host must NEVER report unacked on consumer.reconcile"
        );
        Ok(())
    }
}
