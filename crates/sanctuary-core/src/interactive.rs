//! Interactive Tier-2 delivery liveness, self-heal guard, and queue-starvation
//! watchdog FSM (`FSPEC-001`).
//!
//! Pure, `no_std`, total decision functions extracted to Lean 4 via Charon +
//! Aeneas. `action` and `health` are computed orthogonally so delivery attempts,
//! waiter presence, or guard refusals can never mask queue starvation.

use crate::fence::{SessionGuardState, admit_delivery, check_not_security_stopped, set_input_state};
use crate::types::{CoreError, InputState, MAX_U64};

/// Inclusive oldest-pending-item age (ms) at which queue health becomes `Warning`.
pub const STARVATION_WARN_MS: u64 = 60_000;
/// Inclusive oldest-pending-item age (ms) at which queue health becomes `Starved`.
pub const STARVATION_CRITICAL_MS: u64 = 180_000;

/// Freshness and disposition of child-reported OSC 7501 status authority.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum ChildAuthority {
    /// No fresh child status is active (absent or TTL-expired).
    AbsentOrExpired,
    /// Fresh child status explicitly permits idle input (`idle`, `done`, `error`).
    AllowsIdle,
    /// Fresh child status inhibits input (`working` or `blocked`).
    InhibitsInput,
}

/// Prompt readiness evidence captured by the transport layer for the current workload.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum PromptEvidence {
    /// No current screen capture is available for this workload.
    Unavailable,
    /// Screen capture is ineligible (user typing, generating, modal, or unknown prompt).
    Ineligible,
    /// Current screen capture shows an empty ready prompt (not yet quiescent across ticks).
    CurrentReady,
    /// Current screen capture shows an empty ready prompt stable across the quiescence window
    /// with unchanged workload, attach-input, program-status, and screen output revisions.
    StableReady,
}

/// Pure Tier-2 PTY delivery action proposed by the verified core.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum PtyAction {
    Hold,
    DeliverNow,
    SelfHealIdleAndDeliver,
}

/// Orthogonal interactive queue health classification.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum QueueHealth {
    Clear,
    Warning,
    Starved,
}

/// Interactive Tier-2 delivery policy (`Auto` allows PTY delivery; `WaitOnly` restricts to Tier-1).
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum DeliveryPolicy {
    Auto,
    WaitOnly,
}

/// Full pure-core observation input for interactive delivery and starvation evaluation.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct InteractiveProbe {
    pub guard: SessionGuardState,
    /// Age in ms of the oldest pending item in the entire queue (`None` = queue empty).
    pub oldest_pending_age_ms: Option<u64>,
    pub wait_subscribers: u32,
    pub delivery_policy: DeliveryPolicy,
    pub attach_input_cooling_down: bool,
    pub host_available: bool,
    pub claim_available: bool,
    pub eligible_batch_due: bool,
    pub child_authority: ChildAuthority,
    pub prompt: PromptEvidence,
}

/// Orthogonal Tier-2 action and queue-health verdict.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct InteractiveDecision {
    pub action: PtyAction,
    pub health: QueueHealth,
}

/// Durable episode-deduplication ADT for `QUEUE_STARVATION` findings and escalations.
/// Makes the impossible ghost state `(active: false, escalated: true)` unrepresentable.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum StarvationEpisode {
    Inactive { last_episode_id: u64 },
    ActiveUnescalated { episode_id: u64 },
    ActiveEscalated { episode_id: u64 },
}

/// Shell action emitted by `step_starvation_episode`.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum StarvationStepAction {
    None,
    PersistFinding,
    PersistAndEscalate,
    ClearFinding,
}

/// Updated starvation episode state plus shell action.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct StarvationStepOutcome {
    pub state: StarvationEpisode,
    pub action: StarvationStepAction,
}

/// Classifies queue health solely from the oldest pending obligation's age:
/// `Clear` for empty or `< 60_000 ms`, `Warning` for `[60_000, 180_000) ms`,
/// and `Starved` for `>= 180_000 ms`.
pub fn classify_queue_health(oldest_pending_age_ms: Option<u64>) -> QueueHealth {
    match oldest_pending_age_ms {
        None => QueueHealth::Clear,
        Some(age_ms) => {
            if age_ms >= STARVATION_CRITICAL_MS {
                QueueHealth::Starved
            } else if age_ms >= STARVATION_WARN_MS {
                QueueHealth::Warning
            } else {
                QueueHealth::Clear
            }
        }
    }
}

/// Attempts the strictly gated `Busy -> Idle` self-heal transition.
///
/// Precedence: `SecurityStopped` always dominates (matching `admit_delivery`),
/// then non-`Busy` input states (`Draft`, `Approval`, `Unknown`, `Idle`) are
/// refused with `InputIneligible`, and finally `set_input_state(guard, Idle)`
/// + `admit_delivery(healed)` enforce `SessionStopped > SessionFrozen >
/// ReconciliationRequired > FenceHeld`, preserving every non-input field.
pub fn heal_busy_to_idle(guard: SessionGuardState) -> Result<SessionGuardState, CoreError> {
    check_not_security_stopped(guard)?;
    match guard.input_state {
        InputState::Busy => {
            let healed = set_input_state(guard, InputState::Idle)?;
            admit_delivery(healed)?;
            Ok(healed)
        }
        _ => Err(CoreError::InputIneligible),
    }
}

fn pty_preconditions_met(probe: InteractiveProbe) -> bool {
    probe.host_available
        && probe.claim_available
        && probe.eligible_batch_due
        && matches!(probe.delivery_policy, DeliveryPolicy::Auto)
        && probe.wait_subscribers == 0
        && !probe.attach_input_cooling_down
}

fn decide_pty_action(probe: InteractiveProbe) -> PtyAction {
    if !pty_preconditions_met(probe) {
        return PtyAction::Hold;
    }
    match probe.oldest_pending_age_ms {
        None => PtyAction::Hold,
        Some(_) => match admit_delivery(probe.guard) {
            Ok(()) => {
                let auth_ok = matches!(
                    probe.child_authority,
                    ChildAuthority::AbsentOrExpired | ChildAuthority::AllowsIdle
                );
                let prompt_ok = matches!(
                    probe.prompt,
                    PromptEvidence::CurrentReady | PromptEvidence::StableReady
                );
                if auth_ok && prompt_ok {
                    PtyAction::DeliverNow
                } else {
                    PtyAction::Hold
                }
            }
            Err(_) => {
                let heal_evidence = matches!(
                    (probe.child_authority, probe.prompt),
                    (ChildAuthority::AbsentOrExpired, PromptEvidence::StableReady)
                );
                if !heal_evidence {
                    return PtyAction::Hold;
                }
                match heal_busy_to_idle(probe.guard) {
                    Ok(_) => PtyAction::SelfHealIdleAndDeliver,
                    Err(_) => PtyAction::Hold,
                }
            }
        },
    }
}

/// Evaluates Tier-2 delivery action and orthogonal queue health.
pub fn decide_interactive(probe: InteractiveProbe) -> InteractiveDecision {
    let health = classify_queue_health(probe.oldest_pending_age_ms);
    let action = decide_pty_action(probe);
    InteractiveDecision { action, health }
}

/// Advances the durable `QUEUE_STARVATION` episode deduplication FSM.
///
/// - Entering `Starved` from `Inactive` allocates a new `episode_id`
///   (`last_episode_id + 1`, saturating at `MAX_U64`) and requests `PersistAndEscalate`.
/// - `ActiveUnescalated` on `Starved` preserves `episode_id` and requests `PersistAndEscalate`.
/// - `ActiveEscalated` on `Starved` preserves `episode_id` and emits `PersistFinding`
///   (zero duplicate alerts across ticks/restarts).
/// - Recovering to `Clear` or `Warning` from an active episode clears to `Inactive`
///   preserving `episode_id` so any later independent episode allocates a fresh key
///   (whenever `< MAX_U64`); `Inactive` on `Clear`/`Warning` is a `None` no-op.
pub fn step_starvation_episode(
    state: StarvationEpisode,
    health: QueueHealth,
) -> StarvationStepOutcome {
    match health {
        QueueHealth::Starved => match state {
            StarvationEpisode::Inactive { last_episode_id } => {
                let next_id = if last_episode_id == MAX_U64 {
                    MAX_U64
                } else {
                    last_episode_id + 1
                };
                StarvationStepOutcome {
                    state: StarvationEpisode::ActiveEscalated {
                        episode_id: next_id,
                    },
                    action: StarvationStepAction::PersistAndEscalate,
                }
            }
            StarvationEpisode::ActiveUnescalated { episode_id } => StarvationStepOutcome {
                state: StarvationEpisode::ActiveEscalated { episode_id },
                action: StarvationStepAction::PersistAndEscalate,
            },
            StarvationEpisode::ActiveEscalated { episode_id } => StarvationStepOutcome {
                state: StarvationEpisode::ActiveEscalated { episode_id },
                action: StarvationStepAction::PersistFinding,
            },
        },
        QueueHealth::Clear | QueueHealth::Warning => match state {
            StarvationEpisode::Inactive { last_episode_id } => StarvationStepOutcome {
                state: StarvationEpisode::Inactive { last_episode_id },
                action: StarvationStepAction::None,
            },
            StarvationEpisode::ActiveUnescalated { episode_id }
            | StarvationEpisode::ActiveEscalated { episode_id } => StarvationStepOutcome {
                state: StarvationEpisode::Inactive {
                    last_episode_id: episode_id,
                },
                action: StarvationStepAction::ClearFinding,
            },
        },
    }
}
