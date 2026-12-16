use sanctuary_core::types;
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {value}")]
pub struct WireEnumError {
    pub kind: &'static str,
    pub value: String,
}

macro_rules! wire_enum {
    ($name:ident, $default:ident, {$($variant:ident => $wire:literal $(| $alias:literal)?),+ $(,)?}) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $wire $(, alias = $alias)?)] $variant),+
        }
        impl Default for $name {
            fn default() -> Self { Self::$default }
        }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl FromStr for $name {
            type Err = WireEnumError;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($wire $(| $alias)? => Ok(Self::$variant)),+,
                    _ => Err(WireEnumError { kind: stringify!($name), value: value.to_owned() }),
                }
            }
        }
    };
}

wire_enum!(WireFence, Unknown, { Open => "open", Held => "held", Unknown => "unknown" });
wire_enum!(WireInputState, Unknown, {
    Idle => "idle", Busy => "busy", Draft => "draft", Approval => "approval",
    Unknown => "unknown", SecurityStop => "security-stop"
});
wire_enum!(WireRecordState, Queued, { Queued => "queued", Unknown => "unknown", Applied => "applied" });
wire_enum!(WireAccessMode, Local, { Locked => "locked", Local => "local", Remote => "remote" });
wire_enum!(WireGoalState, Inactive, {
    Inactive => "inactive", Active => "active", Satisfied => "satisfied",
    Completed => "completed", Exhausted => "exhausted"
});
wire_enum!(WireGoalStepState, Pending, { Pending => "pending", Active => "active", Satisfied => "satisfied" });
wire_enum!(WireMode, Headless, { Headless => "headless", Interactive => "interactive" });
wire_enum!(WireInteractiveBackend, Native, { Native => "native", Tmux => "tmux" });
wire_enum!(WireScrollMode, Passthrough, { Native => "native", Passthrough => "passthrough" });
wire_enum!(WireInteractiveDelivery, Auto, { Auto => "auto", WaitOnly => "wait_only" });
wire_enum!(WakeEvent, Quiescent, {
    Wildcard => "*", Quiescent => "quiescent", GoalStep => "goal_step", GoalCompleted => "goal_completed",
    GoalStalled => "goal_stalled", Unstuck => "unstuck",
    InterventionNeeded => "intervention_needed" | "supervisor_required"
});
wire_enum!(ControlOp, Status, {
    Status => "status", Observe => "observe", Enqueue => "enqueue", Hold => "hold",
    Release => "release", Stop => "stop", GoalSet => "goal.set", GoalClear => "goal.clear",
    GoalStatus => "goal.status", GoalAdvance => "goal.advance", SwitchMode => "switch_mode",
    Wait => "wait", Drain => "drain", Attach => "attach", HookAdd => "hook.add", HookList => "hook.list",
    HookRemove => "hook.remove", HookClear => "hook.clear", ReminderAdd => "reminder.add",
    ReminderList => "reminder.list", ReminderRemove => "reminder.remove",
    ReminderClear => "reminder.clear", ModelSet => "model.set", ModelRevert => "model.revert",
    ModelStatus => "model.status", Freeze => "freeze", Unfreeze => "unfreeze",
    ConsumerAcquire => "consumer.acquire", ConsumerReconcile => "consumer.reconcile",
    ConsumerComplete => "consumer.complete", ConsumerRelease => "consumer.release"
});

impl From<types::Fence> for WireFence {
    fn from(value: types::Fence) -> Self {
        match value {
            types::Fence::Open => Self::Open,
            types::Fence::Held => Self::Held,
            types::Fence::Unknown => Self::Unknown,
        }
    }
}

impl From<WireFence> for types::Fence {
    fn from(value: WireFence) -> Self {
        match value {
            WireFence::Open => Self::Open,
            WireFence::Held => Self::Held,
            WireFence::Unknown => Self::Unknown,
        }
    }
}

impl From<types::InputState> for WireInputState {
    fn from(value: types::InputState) -> Self {
        match value {
            types::InputState::Idle => Self::Idle,
            types::InputState::Busy => Self::Busy,
            types::InputState::Draft => Self::Draft,
            types::InputState::Approval => Self::Approval,
            types::InputState::Unknown => Self::Unknown,
            types::InputState::SecurityStop => Self::SecurityStop,
        }
    }
}

impl From<WireInputState> for types::InputState {
    fn from(value: WireInputState) -> Self {
        match value {
            WireInputState::Idle => Self::Idle,
            WireInputState::Busy => Self::Busy,
            WireInputState::Draft => Self::Draft,
            WireInputState::Approval => Self::Approval,
            WireInputState::Unknown => Self::Unknown,
            WireInputState::SecurityStop => Self::SecurityStop,
        }
    }
}

impl From<types::RecordState> for WireRecordState {
    fn from(value: types::RecordState) -> Self {
        match value {
            types::RecordState::Queued => Self::Queued,
            types::RecordState::Unknown => Self::Unknown,
            types::RecordState::Applied => Self::Applied,
        }
    }
}

impl From<WireRecordState> for types::RecordState {
    fn from(value: WireRecordState) -> Self {
        match value {
            WireRecordState::Queued => Self::Queued,
            WireRecordState::Unknown => Self::Unknown,
            WireRecordState::Applied => Self::Applied,
        }
    }
}

impl From<WireRecordState> for sanctuary_core::CandidateState {
    fn from(value: WireRecordState) -> Self {
        match value {
            WireRecordState::Queued => Self::Queued,
            WireRecordState::Unknown => Self::Unknown,
            WireRecordState::Applied => Self::Applied,
        }
    }
}

impl From<types::AccessMode> for WireAccessMode {
    fn from(value: types::AccessMode) -> Self {
        match value {
            types::AccessMode::Locked => Self::Locked,
            types::AccessMode::Local => Self::Local,
            types::AccessMode::Remote => Self::Remote,
        }
    }
}

impl From<WireAccessMode> for types::AccessMode {
    fn from(value: WireAccessMode) -> Self {
        match value {
            WireAccessMode::Locked => Self::Locked,
            WireAccessMode::Local => Self::Local,
            WireAccessMode::Remote => Self::Remote,
        }
    }
}

impl From<types::GoalState> for WireGoalState {
    fn from(value: types::GoalState) -> Self {
        match value {
            types::GoalState::Inactive => Self::Inactive,
            types::GoalState::Active => Self::Active,
            types::GoalState::Satisfied => Self::Satisfied,
            types::GoalState::Completed => Self::Completed,
            types::GoalState::Exhausted => Self::Exhausted,
        }
    }
}

impl From<WireGoalState> for types::GoalState {
    fn from(value: WireGoalState) -> Self {
        match value {
            WireGoalState::Inactive => Self::Inactive,
            WireGoalState::Active => Self::Active,
            WireGoalState::Satisfied => Self::Satisfied,
            WireGoalState::Completed => Self::Completed,
            WireGoalState::Exhausted => Self::Exhausted,
        }
    }
}

impl WakeEvent {
    pub fn parse(value: &str) -> Option<Self> {
        value.trim().to_lowercase().parse().ok()
    }
    pub const fn core_mask(self) -> u32 {
        match self {
            Self::Wildcard => types::WAKE_ALL_MASK,
            Self::Quiescent => types::WAKE_QUIESCENT,
            Self::GoalStep => types::WAKE_GOAL_STEP,
            Self::GoalCompleted => types::WAKE_GOAL_COMPLETED,
            Self::GoalStalled => types::WAKE_GOAL_STALLED,
            Self::Unstuck => types::WAKE_UNSTUCK,
            Self::InterventionNeeded => types::WAKE_INTERVENTION_NEEDED,
        }
    }
}

impl TryFrom<u32> for WakeEvent {
    type Error = WireEnumError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|event| event.core_mask() == value)
            .ok_or_else(|| WireEnumError {
                kind: "WakeEvent",
                value: value.to_string(),
            })
    }
}

/// A stable refusal code supplied by the verified core, with no parallel map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(transparent)]
#[error("{0}")]
pub struct RefusalCode(&'static str);

impl RefusalCode {
    pub const fn as_code(self) -> &'static str {
        self.0
    }
}

impl From<types::CoreError> for RefusalCode {
    fn from(error: types::CoreError) -> Self {
        Self(match error {
            types::CoreError::SequenceExhausted => "sequence_exhausted",
            types::CoreError::QueueCapacityExceeded => "queue_capacity_exceeded",
            types::CoreError::SecurityStopped => "security_stopped",
            types::CoreError::SessionStopped => "session_stopped",
            types::CoreError::SessionFrozen => "session_frozen",
            types::CoreError::ReconciliationRequired => "reconciliation_required",
            types::CoreError::FenceHeld => "fence_held",
            types::CoreError::InputIneligible => "input_ineligible",
            types::CoreError::LockedAccessImmutable => "locked_access_immutable",
            types::CoreError::AccessExceedsGlobalCeiling => "access_exceeds_global_ceiling",
            types::CoreError::InvalidGoalSpec => "invalid_goal_objective",
            types::CoreError::GoalNotActive => "goal_not_active",
            types::CoreError::GoalPredicateUnmet => "goal_predicate_unmet",
            types::CoreError::NotQuiescent => "not_quiescent",
            types::CoreError::AlreadyFrozen => "already_frozen",
            types::CoreError::NotFrozen => "not_frozen",
            types::CoreError::InvalidReminderSchedule => "invalid_reminder_schedule",
            types::CoreError::TimestampOverflow => "timestamp_overflow",
            types::CoreError::InvalidCompaction => "state_corrupt",
            types::CoreError::RunnerUnhealthy => "runner_unavailable",
            types::CoreError::RecordNotQueued => "record_not_queued",
        })
    }
}
