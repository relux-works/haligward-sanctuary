//! Interactive Tier-2 delivery liveness, self-heal guard, and queue-starvation
//! watchdog FSM (`FSPEC-001`).
//!
//! Pure, `no_std`, total decision functions extracted to Lean 4 via Charon +
//! Aeneas. `action` and `health` are computed orthogonally so delivery attempts,
//! waiter presence, or guard refusals can never mask queue starvation.

use crate::fence::{SessionGuardState, admit_delivery, set_input_state};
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

/// Full pure-core observation input for interactive delivery and starvation evaluation.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct InteractiveProbe {
    pub guard: SessionGuardState,
    /// Age in ms of the oldest pending item in the entire queue (`None` = queue empty).
    pub oldest_pending_age_ms: Option<u64>,
    pub wait_subscribers: u32,
    pub auto_delivery: bool,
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

/// Durable episode-deduplication state for `QUEUE_STARVATION` findings and escalations.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct StarvationEpisodeState {
    pub active: bool,
    pub episode_id: u64,
    pub escalated: bool,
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
    pub state: StarvationEpisodeState,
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
/// Only `InputState::Busy` is eligible (`Draft`, `Approval`, `Unknown`, `Idle`,
/// and `SecurityStop` are refused with `InputIneligible`). The resulting guard
/// must pass `set_input_state(guard, Idle)` and `admit_delivery(healed)`,
/// preserving every non-input field.
pub fn heal_busy_to_idle(guard: SessionGuardState) -> Result<SessionGuardState, CoreError> {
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
        && probe.auto_delivery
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
/// - Entering `Starved` from an inactive episode allocates a new `episode_id`
///   (saturating at `MAX_U64`) and requests `PersistAndEscalate`.
/// - Repeated `Starved` ticks (or restarts reloading an active escalated episode)
///   retain the same `episode_id` and emit `PersistFinding` (zero duplicate alerts).
/// - Recovering to `Clear` or `Warning` clears the active episode while keeping
///   `episode_id` so any later independent episode allocates a fresh key.
pub fn step_starvation_episode(
    state: StarvationEpisodeState,
    health: QueueHealth,
) -> StarvationStepOutcome {
    match health {
        QueueHealth::Starved => {
            if !state.active {
                let next_id = if state.episode_id == MAX_U64 {
                    MAX_U64
                } else {
                    state.episode_id + 1
                };
                StarvationStepOutcome {
                    state: StarvationEpisodeState {
                        active: true,
                        episode_id: next_id,
                        escalated: true,
                    },
                    action: StarvationStepAction::PersistAndEscalate,
                }
            } else if !state.escalated {
                StarvationStepOutcome {
                    state: StarvationEpisodeState {
                        active: true,
                        episode_id: state.episode_id,
                        escalated: true,
                    },
                    action: StarvationStepAction::PersistAndEscalate,
                }
            } else {
                StarvationStepOutcome {
                    state: StarvationEpisodeState {
                        active: true,
                        episode_id: state.episode_id,
                        escalated: true,
                    },
                    action: StarvationStepAction::PersistFinding,
                }
            }
        }
        QueueHealth::Clear | QueueHealth::Warning => {
            if state.active {
                StarvationStepOutcome {
                    state: StarvationEpisodeState {
                        active: false,
                        episode_id: state.episode_id,
                        escalated: false,
                    },
                    action: StarvationStepAction::ClearFinding,
                }
            } else {
                StarvationStepOutcome {
                    state: StarvationEpisodeState {
                        active: false,
                        episode_id: state.episode_id,
                        escalated: false,
                    },
                    action: StarvationStepAction::None,
                }
            }
        }
    }
}
