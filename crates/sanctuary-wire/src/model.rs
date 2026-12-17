//! Persisted Go schemas. Declaration order follows the Go JSON field order.
use crate::{
    codec::{is_zero, zero_time},
    *,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::collections::BTreeMap;

/// A single execution path component, validated at the trust boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionId(String);

impl ExecutionId {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        Self::try_from(value.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExecutionId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_scalar(&value) || value.contains('/') || matches!(value.as_str(), "." | "..") {
            return Err("invalid_execution");
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Notice {
    pub id: String,
    pub reference: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interrupt: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coalesce_key: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_count: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub preserve_prompt: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub notice: Notice,
    pub digest: String,
    pub sequence: u64,
    pub state: WireRecordState,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub native_accepted: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_turn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_receipt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub effective_urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub effective_interrupt: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub version: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notice_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<GoRawJson>,
    pub execution: String,
    pub runner_instance: String,
    pub adapter: String,
    pub selection: Selection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_selection: Option<Selection>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revert_on_event: String,
    pub epoch: u64,
    pub sequence: u64,
    #[serde(with = "crate::codec::empty_enum")]
    pub fence: Option<WireFence>,
    pub records: GoSlice<Record>,
    pub stop_requested: bool,
    #[serde(with = "crate::codec::empty_enum")]
    pub input_state: Option<WireInputState>,
    pub security_stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<GoRawJson>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub debug_attach: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug: Option<GoRawJson>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub mode: Option<WireMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub access_mode: Option<WireAccessMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Features>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interactive_scrollback_lines: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_scroll_mode: Option<WireScrollMode>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interactive_detach_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_delivery: Option<WireInteractiveDelivery>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<GoalStatus>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub unstuck_events: GoSlice<UnstuckEvent>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub wake_hooks: GoSlice<WakeHook>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub reminders: GoSlice<Reminder>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub pending_interactive: GoSlice<InteractiveQueueItem>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub background_work: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    /// RFC 3339 start instant of `runner_pid`, recorded with the PID so
    /// liveness probes can reject a recycled PID (absent in legacy state).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runner_started_at: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub frozen: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub frozen_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub freeze_reason: String,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub frozen_pids: GoSlice<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub pre_freeze_fence: Option<WireFence>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wait_subscribers: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status: Option<crate::osc7501::ProgramStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_attachments: Option<StartupAttachments>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub ingress: GoSlice<IngressStatus>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub item_rev_seq: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub starvation_episode_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starvation: Option<QueueStarvationFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pty_submit: Option<PendingPtySubmit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_pty_submits: Vec<PendingPtySubmit>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_consumer: Option<ExclusiveConsumer>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolState {
    pub boundary_version: i64,
    pub observed_release: String,
    pub checkpoint: GoRawJson,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub refusal: String,
    pub wire_sequence: u64,
    pub pending: GoSlice<WireAction>,
    pub view: DriverView,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub attention: GoSlice<DriverAttention>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<DriverUsage>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireAction {
    pub sequence: u64,
    pub key: String,
    pub input_id: String,
    pub data: GoBytes,
    pub digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub receipt: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Features {
    pub auto_unstuck: bool,
    pub auto_supervisor_hook: bool,
    pub goal_chain: bool,
    pub agent_self_goals: bool,
    pub wake_hooks: bool,
    pub reminders: bool,
    pub model_switch: bool,
    pub live_mode_switch: bool,
    pub external_attach: bool,
    pub external_prompt: bool,
    pub external_goals: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(skip_serializing_if = "is_zero")]
    pub interactive_scrollback_lines: i64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_scroll_mode: Option<WireScrollMode>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interactive_detach_key: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_delivery: Option<WireInteractiveDelivery>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalConfig {
    pub default_access: WireAccessMode,
    pub max_access: WireAccessMode,
    pub features: Features,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InteractiveQueueItem {
    pub id: String,
    pub source: String,
    pub prompt: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interrupt: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_pending_at: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coalesce_key: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_count: u64,
}

/// Host-enforced opt-in exclusive consumer lease for stateless `exec-loop`
/// consumers (`HS-RSHELL-018`). Omitted from legacy sessions (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExclusiveConsumer {
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_acked_delivery_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_acked_item_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_acked_item_rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_turn_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub active_turn_rev: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueStarvationFinding {
    pub episode_id: u64,
    pub oldest_age_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub oldest_item_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub blocking_reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub first_seen_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub escalated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub escalation_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_notice_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_payload: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub escalation_rendered: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_escalation_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingPtySubmitItem {
    pub id: String,
    pub rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt_digest: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PendingSubmitPhase {
    Pasted,
    Submit,
    /// Legacy persisted marker whose `"phase"` field was omitted (or empty).
    /// Semantically identical to `Submit` (submit-uncertain), while re-serializing
    /// with `"phase"` omitted so capacity-boundary legacy snapshots never expand.
    #[default]
    LegacyOmitted,
}

impl PendingSubmitPhase {
    pub const fn is_legacy_omitted(&self) -> bool {
        matches!(self, Self::LegacyOmitted)
    }

    pub const fn is_pasted(self) -> bool {
        matches!(self, Self::Pasted)
    }

    pub const fn is_submit_uncertain(self) -> bool {
        matches!(self, Self::Submit | Self::LegacyOmitted)
    }
}

impl Serialize for PendingSubmitPhase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Pasted => serializer.serialize_str("pasted"),
            Self::Submit => serializer.serialize_str("submit"),
            Self::LegacyOmitted => serializer.serialize_str(""),
        }
    }
}

impl<'de> Deserialize<'de> for PendingSubmitPhase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "pasted" => Ok(Self::Pasted),
            "submit" => Ok(Self::Submit),
            "" => Ok(Self::LegacyOmitted),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["pasted", "submit"],
            )),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingPtySubmit {
    pub token: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<PendingPtySubmitItem>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    /// Fixed-width lifecycle phase: `"pasted"` (Phase-1 reservation persisted
    /// BEFORE paste; blocks blind Tier-2 re-paste across restart while keeping
    /// Tier-1 recovery open) or `"submit"` (Phase-2 Enter in-flight; blocks
    /// BOTH tiers across restart). Legacy omitted phase preserves omitted wire
    /// representation with submit-uncertain semantics.
    #[serde(default, skip_serializing_if = "PendingSubmitPhase::is_legacy_omitted")]
    pub phase: PendingSubmitPhase,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reminder {
    pub id: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub every_seconds: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub after_seconds: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trigger_event: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_fire_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_fired_at: String,
    pub fired_count: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub once: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WakeHook {
    pub id: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub events: GoSlice<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_execution: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_socket: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub prompt_template: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub once: bool,
    pub fired_count: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_fired_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_trigger_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_delivery_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnstuckEvent {
    pub rule_id: String,
    pub action: String,
    pub payload: String,
    pub attempt: i64,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StandaloneTmuxFreezeRecord {
    pub session: String,
    pub pane_pid: i64,
    pub pids: GoSlice<i64>,
    pub frozen_at: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackFreezeRecord {
    pub execution: String,
    pub reason: String,
    pub frozen_at: String,
    pub pids: GoSlice<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorFinding {
    pub code: String,
    pub severity: String,
    pub execution: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorSessionStatus {
    pub execution: String,
    pub host_socket_exists: bool,
    pub host_alive: bool,
    pub runner_alive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    pub wake_hook_count: i64,
    pub broken_symlinks: i64,
    pub finding_count: i64,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub ingress: GoSlice<IngressStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorReport {
    pub home_dir: String,
    pub checked_at: String,
    pub sessions_total: i64,
    pub active_sessions: i64,
    pub healthy: bool,
    pub error_count: i64,
    pub warn_count: i64,
    pub findings: GoSlice<DoctorFinding>,
    pub sessions: GoSlice<DoctorSessionStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clis: Option<GoRawJson>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSummary {
    pub execution: String,
    pub adapter: String,
    pub mode: WireMode,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(with = "crate::codec::empty_enum")]
    pub input_state: Option<WireInputState>,
    #[serde(with = "crate::codec::empty_enum")]
    pub fence: Option<WireFence>,
    pub epoch: u64,
    pub bg_children: i64,
    #[serde(with = "crate::codec::empty_enum")]
    pub goal_status: Option<WireGoalState>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub goal_objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    pub runner_alive: bool,
    pub host_alive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    pub unstuck_count: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub frozen: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub freeze_reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalStep {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub check_cmd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub axiloom_story: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub state: Option<WireGoalStepState>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalSpec {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub check_cmd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub axiloom_story: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub steps: GoSlice<GoalStep>,
    #[serde(skip_serializing_if = "is_zero")]
    pub grace_ms: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub max_nudges: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub self_goal: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalStatus {
    pub spec: GoalSpec,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub steps: GoSlice<GoalStep>,
    pub current_index: i64,
    pub state: WireGoalState,
    #[serde(skip_serializing_if = "is_zero")]
    pub completed: bool,
    pub nudges_sent: i64,
    pub active_background_work: i64,
    pub predicate_satisfied: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_reason: String,
    #[serde(default = "zero_time", serialize_with = "crate::codec::serialize_time")]
    pub idle_since: String,
    #[serde(default = "zero_time", serialize_with = "crate::codec::serialize_time")]
    pub last_nudge_at: String,
}

impl GoalStatus {
    /// Returns the objective for the active GoalChain step when `steps` is
    /// non-empty, falling back to `spec.objective` when `steps` is empty or the
    /// indexed step has an empty objective.
    #[must_use]
    pub fn active_objective(&self) -> &str {
        if !self.steps.is_empty() {
            if let Some(step) = usize::try_from(self.current_index)
                .ok()
                .and_then(|i| self.steps.get(i))
            {
                let obj = step.objective.trim();
                if !obj.is_empty() {
                    return obj;
                }
            }
            if (self.completed || self.state == WireGoalState::Satisfied)
                && let Some(last) = self.steps.last()
            {
                let obj = last.objective.trim();
                if !obj.is_empty() {
                    return obj;
                }
            }
        }
        self.spec.objective.as_str()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SeatAttachment {
    pub slot: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub required: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for SeatAttachment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            slot: String,
            #[serde(default)]
            required: bool,
            #[serde(default, deserialize_with = "deserialize_unique_strings")]
            params: BTreeMap<String, String>,
        }

        struct AttachmentVisitor;
        impl<'de> de::Visitor<'de> for AttachmentVisitor {
            type Value = SeatAttachment;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a seat attachment object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                let Fields { slot, required, params } =
                    Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(SeatAttachment { slot, required, params })
            }
        }
        deserializer.deserialize_map(AttachmentVisitor)
    }
}

fn deserialize_unique_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct UniqueStrings;
    impl<'de> de::Visitor<'de> for UniqueStrings {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with unique keys and string values")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut params = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                match params.entry(key) {
                    std::collections::btree_map::Entry::Vacant(entry) => { entry.insert(value); }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        return Err(de::Error::custom(format!("duplicate map key {:?}", entry.key())));
                    }
                }
            }
            Ok(params)
        }
    }
    deserializer.deserialize_map(UniqueStrings)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttachmentDiagnostic {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupAttachmentResult {
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provider: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub env_keys: GoSlice<String>,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub warnings: GoSlice<AttachmentDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AttachmentDiagnostic>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupAttachments {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ts: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub seat: String,
    pub overall_status: String,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub attachments: GoSlice<StartupAttachmentResult>,
}

/// Live status of a supervised `attachment-ingress/v1` bridge child surfaced
/// in `status` JSON and `doctor` checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IngressStatus {
    pub slot: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// `"running"` | `"restarting"` | `"stopped"`
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub restarts: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_event_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

/// One host-approved `ingress[]` entry emitted by `haligward attachment resolve`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedIngressEntry {
    pub slot: String,
    pub provider: String,
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_unique_strings")]
    pub env: BTreeMap<String, String>,
}

/// `haligward-attachments-resolved/v1` payload emitted by
/// `haligward attachment resolve --seat <seat> --json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedAttachments {
    pub protocol: String,
    pub seat: String,
    #[serde(default)]
    pub startup_attachments: Option<StartupAttachments>,
    #[serde(default)]
    pub ingress: Vec<ResolvedIngressEntry>,
}

/// Inbound JSONL event (`attachment-ingress/v1`) emitted on child `stdout`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IngressEvent {
    pub protocol: String,
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub urgent: bool,
}

/// Outbound JSONL ack (`attachment-ingress/v1`) written to child `stdin`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressAck {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LaunchSpec {
    pub version: String,
    pub seat: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub environment: String,
    pub harness: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub effort: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub permissions: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub workspaces: GoSlice<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resume: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub supervisor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub tags: GoSlice<String>,
    /// `""` (interactive), `"interactive"` or `"headless"`; omitted when empty
    /// so specs without it keep the exact 13-field JSON shape.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    /// Forwarded verbatim after `--` to `haligward run`; omitted when empty.
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub extra_args: GoSlice<String>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub attachments: GoSlice<SeatAttachment>,
    /// `""` (`auto`), `"auto"`, or `"wait_only"`; omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interactive_delivery: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeSnapshot {
    pub version: String,
    pub seat: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_conversation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub profile_rev: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_conversation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Selection {
    pub vendor: String,
    pub model: String,
    pub reasoning: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DriverView {
    #[serde(rename = "InputID")]
    pub input_id: String,
    #[serde(rename = "Activity", with = "crate::codec::empty_enum")]
    pub activity: Option<WireInputState>,
    #[serde(rename = "NativeSession")]
    pub native_session: String,
    #[serde(rename = "CurrentTurn")]
    pub current_turn: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DriverAttention {
    pub kind: String,
    pub key: String,
    pub class: String,
    pub owner_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DriverUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub native_session: String,
    pub native_turn: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_and_attachment_maps_require_unique_decoded_keys() -> serde_json::Result<()> {
        let entry: ResolvedIngressEntry = serde_json::from_str(r#"{"env":{"A":"1","B":"2"}}"#)?;
        assert_eq!(entry.env["B"], "2");
        assert!(serde_json::from_str::<ResolvedIngressEntry>(
            r#"{"env":{"A":"1","\u0041":"2"}}"#
        ).is_err());
        assert!(serde_json::from_str::<SeatAttachment>(
            r#"{"slot":"chat","params":{"k":"1","k":"2"}}"#
        ).is_err());
        Ok(())
    }

    #[test]
    fn pending_submit_phase_preserves_legacy_and_rejects_unknown() -> serde_json::Result<()> {
        for raw in [r#"{}"#, r#"{"phase":""}"#] {
            let marker: PendingPtySubmit = serde_json::from_str(raw)?;
            assert_eq!(marker.phase, PendingSubmitPhase::LegacyOmitted);
            assert!(marker.phase.is_submit_uncertain());
            assert!(!marker.phase.is_pasted());
            assert!(serde_json::to_value(&marker)?.get("phase").is_none());
        }
        let submit: PendingPtySubmit = serde_json::from_str(r#"{"phase":"submit"}"#)?;
        assert_eq!(submit.phase, PendingSubmitPhase::Submit);
        assert!(submit.phase.is_submit_uncertain());
        assert_eq!(serde_json::to_value(&submit)?["phase"], "submit");
        let pasted: PendingPtySubmit = serde_json::from_str(r#"{"phase":"pasted"}"#)?;
        assert_eq!(pasted.phase, PendingSubmitPhase::Pasted);
        assert!(!pasted.phase.is_submit_uncertain());
        assert_eq!(serde_json::to_value(&pasted)?["phase"], "pasted");
        assert_eq!(
            serde_json::to_string(&pasted)?.len(),
            serde_json::to_string(&submit)?.len()
        );
        assert!(serde_json::from_str::<PendingPtySubmit>(r#"{"phase":"other"}"#).is_err());
        Ok(())
    }
}
