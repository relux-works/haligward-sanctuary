use crate::harness::Vector;
use anyhow::{Context, Result, bail, ensure};
use sanctuary_core as c;
use sanctuary_wire::{
    RefusalCode, WireAccessMode, WireFence, WireGoalState, WireInputState, WireInteractiveDelivery,
};
use serde_json::{Value, json};

pub const VECTOR_COUNT: usize = 27;

fn n(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64()
        .with_context(|| format!("missing unsigned input {k}"))
}
fn u(v: &Value, k: &str) -> Result<u32> {
    Ok(u32::try_from(n(v, k)?)?)
}
fn b(v: &Value, k: &str) -> Result<bool> {
    v[k].as_bool().with_context(|| format!("missing bool {k}"))
}
fn decode<T: serde::de::DeserializeOwned>(v: &Value, k: &str) -> Result<T> {
    Ok(serde_json::from_value(v[k].clone())?)
}
fn guard(v: &Value) -> Result<c::SessionGuardState> {
    Ok(c::SessionGuardState {
        fence: v
            .get("fence")
            .map(|_| decode::<WireFence>(v, "fence"))
            .transpose()?
            .unwrap_or(WireFence::Open)
            .into(),
        pre_freeze_fence: c::Fence::Open,
        input_state: v
            .get("input_state")
            .map(|_| decode::<WireInputState>(v, "input_state"))
            .transpose()?
            .unwrap_or(WireInputState::Idle)
            .into(),
        access_mode: c::AccessMode::Local,
        frozen: v
            .get("frozen")
            .map(|_| b(v, "frozen"))
            .transpose()?
            .unwrap_or(false),
        stop_requested: b(v, "stop_requested")?,
        security_stopped: b(v, "security_stopped")?,
    })
}
fn verdict<T>(
    result: std::result::Result<T, c::CoreError>,
    success: impl FnOnce(T) -> Value,
) -> Value {
    match result {
        Ok(v) => success(v),
        Err(e) => json!({"ok":false,"code":RefusalCode::from(e).as_code()}),
    }
}

fn mailbox(v: &Value) -> Result<c::MailboxState> {
    Ok(c::MailboxState {
        sequence: n(v, "sequence")?,
        record_count: u(v, "record_count")?,
        applied_count: u(v, "applied_count")?,
        max_records: u(v, "max_records")?,
        notification_active: b(v, "notification_active")?,
    })
}

pub fn execute(vector: &Vector) -> Result<Value> {
    let v = &vector.input;
    let out = match vector.op.as_str() {
        "mailbox_enqueue" => verdict(
            c::enqueue_record(mailbox(v)?),
            |o| json!({"ok":true,"next_sequence":o.assigned_sequence,"record_count":o.state.record_count,"evicted":o.evicted_applied}),
        ),
        "mailbox_compact_applied_batch" => {
            verdict(c::compact_applied_batch(mailbox(v)?, u(v, "drop")?), |s| {
                json!({
                    "ok": true,
                    "sequence": s.sequence,
                    "record_count": s.record_count,
                    "applied_count": s.applied_count,
                    "max_records": s.max_records,
                    "notification_active": s.notification_active,
                })
            })
        }
        "mailbox_replace_queued" => {
            let candidate = match v["candidate"].as_str() {
                Some("queued") => c::CandidateState::Queued,
                Some("unknown") => c::CandidateState::Unknown,
                Some("applied") => c::CandidateState::Applied,
                _ => bail!("invalid candidate state"),
            };
            verdict(c::replace_queued_record(mailbox(v)?, candidate), |s| {
                json!({
                    "ok": true,
                    "sequence": s.sequence,
                    "record_count": s.record_count,
                    "applied_count": s.applied_count,
                    "max_records": s.max_records,
                    "notification_active": s.notification_active,
                })
            })
        }
        "decide_interactive" => {
            let decision = c::decide_interactive(c::InteractiveProbe {
                guard: guard(v)?,
                oldest_pending_age_ms: decode(v, "oldest_pending_age_ms")?,
                wait_subscribers: u(v, "wait_subscribers")?,
                delivery_policy: match decode(v, "delivery_policy")? {
                    WireInteractiveDelivery::Auto => c::DeliveryPolicy::Auto,
                    WireInteractiveDelivery::WaitOnly => c::DeliveryPolicy::WaitOnly,
                },
                attach_input_cooling_down: b(v, "attach_input_cooling_down")?,
                host_available: b(v, "host_available")?,
                claim_available: b(v, "claim_available")?,
                eligible_batch_due: b(v, "eligible_batch_due")?,
                child_authority: match v["child_authority"].as_str() {
                    Some("absent_or_expired") => c::ChildAuthority::AbsentOrExpired,
                    Some("allows_idle") => c::ChildAuthority::AllowsIdle,
                    Some("inhibits_input") => c::ChildAuthority::InhibitsInput,
                    _ => bail!("invalid child authority"),
                },
                prompt: match v["prompt"].as_str() {
                    Some("unavailable") => c::PromptEvidence::Unavailable,
                    Some("ineligible") => c::PromptEvidence::Ineligible,
                    Some("current_ready") => c::PromptEvidence::CurrentReady,
                    Some("stable_ready") => c::PromptEvidence::StableReady,
                    _ => bail!("invalid prompt evidence"),
                },
            });
            let action = match decision.action {
                c::PtyAction::Hold => "hold",
                c::PtyAction::DeliverNow => "deliver_now",
                c::PtyAction::SelfHealIdleAndDeliver => "self_heal_idle_and_deliver",
            };
            let health = match decision.health {
                c::QueueHealth::Clear => "clear",
                c::QueueHealth::Warning => "warning",
                c::QueueHealth::Starved => "starved",
            };
            json!({ "action": action, "health": health })
        }
        "step_starvation_episode" => {
            use c::StarvationEpisode::{ActiveEscalated, ActiveUnescalated, Inactive};
            let episode_id = n(v, "episode_id")?;
            let state = match v["state"].as_str() {
                Some("inactive") => Inactive {
                    last_episode_id: episode_id,
                },
                Some("active_unescalated") => ActiveUnescalated { episode_id },
                Some("active_escalated") => ActiveEscalated { episode_id },
                _ => bail!("invalid episode state"),
            };
            let health = match v["health"].as_str() {
                Some("clear") => c::QueueHealth::Clear,
                Some("warning") => c::QueueHealth::Warning,
                Some("starved") => c::QueueHealth::Starved,
                _ => bail!("invalid queue health"),
            };
            let step = c::step_starvation_episode(state, health);
            let (state, id) = match step.state {
                Inactive { last_episode_id } => ("inactive", last_episode_id),
                ActiveUnescalated { episode_id } => ("active_unescalated", episode_id),
                ActiveEscalated { episode_id } => ("active_escalated", episode_id),
            };
            let action = match step.action {
                c::StarvationStepAction::None => "none",
                c::StarvationStepAction::PersistFinding => "persist_finding",
                c::StarvationStepAction::PersistAndEscalate => "persist_and_escalate",
                c::StarvationStepAction::ClearFinding => "clear_finding",
            };
            json!({ "state": state, "episode_id": id, "action": action })
        }
        "admit_delivery" => verdict(c::admit_delivery(guard(v)?), |()| json!({"ok":true})),
        "reconcile_input_state" => verdict(
            c::apply_guard_command(
                guard(v)?,
                c::GuardCommand::ReconcileInputState {
                    runner_healthy: b(v, "runner_healthy")?,
                    in_flight_unknown: v
                        .get("in_flight_unknown")
                        .map(|_| u(v, "in_flight_unknown"))
                        .transpose()?
                        .unwrap_or(0),
                },
            ),
            |s| json!({"ok":true,"input_state":WireInputState::from(s.input_state)}),
        ),
        "set_access_mode" => {
            let s = c::SessionGuardState {
                fence: c::Fence::Open,
                pre_freeze_fence: c::Fence::Open,
                input_state: c::InputState::Idle,
                access_mode: decode::<WireAccessMode>(v, "current")?.into(),
                frozen: false,
                stop_requested: false,
                security_stopped: false,
            };
            verdict(
                c::apply_guard_command(
                    s,
                    c::GuardCommand::SetAccessMode {
                        requested: decode::<WireAccessMode>(v, "requested")?.into(),
                        global_max: decode::<WireAccessMode>(v, "global_max")?.into(),
                    },
                ),
                |s| json!({"ok":true,"access_mode":WireAccessMode::from(s.access_mode)}),
            )
        }
        "goal_advance" | "goal_nudge" => {
            let chain = c::GoalChainState {
                state: decode::<WireGoalState>(v, "state")?.into(),
                current_index: u(v, "current_index")?,
                step_count: u(v, "step_count")?,
                nudges_sent: u(v, "nudges_sent")?,
                max_nudges: u(v, "max_nudges")?,
                grace_ms: c::DEFAULT_GRACE_MS,
            };
            let result = if vector.op == "goal_advance" {
                c::goal_advance(chain, b(v, "predicate_ok")?)
            } else {
                c::goal_nudge(
                    chain,
                    c::QuiescenceProbe {
                        input_state: c::InputState::Idle,
                        background_work: 0,
                        frozen: false,
                        elapsed_idle_ms: if b(v, "quiescent")? {
                            c::DEFAULT_GRACE_MS
                        } else {
                            0
                        },
                    },
                )
            };
            verdict(
                result,
                |o| json!({"ok":true,"state":WireGoalState::from(o.state.state),"current_index":o.state.current_index,"nudges_sent":o.state.nudges_sent,"action":match o.action {c::GoalAction::None=>"none",c::GoalAction::AdvanceStep=>"advance_step",c::GoalAction::CompleteGoal=>"complete_goal",c::GoalAction::SendNudge=>"send_nudge",c::GoalAction::EmitStalled=>"emit_stalled"}}),
            )
        }
        "quiescence" => {
            json!({"quiescent":c::is_truly_quiescent(c::QuiescenceProbe {input_state:decode::<WireInputState>(v,"input_state")?.into(),background_work:u(v,"background_work")?,frozen:b(v,"frozen")?,elapsed_idle_ms:n(v,"elapsed_idle_ms")?},n(v,"grace_ms")?)})
        }
        "wakehook_settle" => {
            let fired = u(v, "fired_count")?;
            let o = c::settle_wake_hook(
                c::WakeHookState {
                    event_mask: c::WAKE_ALL_MASK,
                    once: b(v, "once")?,
                    fired_count: fired,
                    last_trigger_key: match &v["last_trigger_key"] {
                        Value::Null => None,
                        Value::String(key) if key.is_empty() => None,
                        Value::String(key) => Some(key.parse()?),
                        _ => Some(n(v, "last_trigger_key")?),
                    },
                },
                n(v, "trigger_key")?,
                outcome(v)?,
            );
            json!({"remove":o.remove,"fired_count":o.state.fired_count,"last_trigger_key":o.state.last_trigger_key})
        }
        "reminder_settle" => verdict(
            c::settle_reminder(
                c::ReminderState {
                    enabled: true,
                    once: b(v, "once")?,
                    every_secs: n(v, "every_secs")?,
                    after_secs: 0,
                    trigger_event_bit: if b(v, "has_trigger_event")? {
                        c::WAKE_GOAL_STEP
                    } else {
                        0
                    },
                    next_fire_ms: 0,
                    fired_count: u(v, "fired_count")?,
                },
                n(v, "now_ms")?,
                outcome(v)?,
            ),
            |o| json!({"ok":true,"remove":o.remove,"fired_count":o.state.fired_count}),
        ),
        "freeze_unfreeze" => verdict(
            c::freeze_session(guard(v)?).and_then(c::unfreeze_session),
            |s| json!({"ok":true,"restored_fence":WireFence::from(s.fence),"frozen_after_unfreeze":s.frozen}),
        ),
        op => bail!("unimplemented core vector op {op}"),
    };
    Ok(out)
}
fn outcome(v: &Value) -> Result<c::DeliveryOutcome> {
    match v["outcome"].as_str() {
        Some("delivered") => Ok(c::DeliveryOutcome::Delivered),
        Some("failed") => Ok(c::DeliveryOutcome::Failed),
        _ => bail!("invalid delivery outcome"),
    }
}
pub fn check(vector: &Vector) -> Result<()> {
    let actual = execute(vector)?;
    let expected = vector
        .expect
        .as_object()
        .context("vector has no expected object")?;
    ensure!(!expected.is_empty(), "empty expected verdict");
    for (key, value) in expected {
        ensure!(
            actual.get(key) == Some(value),
            "{} {key}: expected {value}, actual {actual}",
            vector.id
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample(op: &str, input: Value) -> Result<Value> {
        execute(&Vector {
            id: "test".into(),
            category: String::new(),
            op: op.into(),
            input,
            expect: Value::Null,
        })
    }

    #[test]
    fn key_presence_survives_failed_settlement() -> Result<()> {
        for (count, key, expected) in [
            (1, json!(""), Value::Null),
            (0, json!(0), json!(0)),
            (0, json!("0"), json!(0)),
            (4, Value::Null, Value::Null),
        ] {
            let result = sample(
                "wakehook_settle",
                json!({
                    "once": true, "fired_count": count, "last_trigger_key": key,
                    "trigger_key": 42, "outcome": "failed"
                }),
            )?;
            assert_eq!(result["last_trigger_key"], expected);
        }
        Ok(())
    }

    #[test]
    fn interactive_and_recovered_episode_vectors() -> Result<()> {
        let mut probe = json!({
            "input_state":"busy", "stop_requested":false, "security_stopped":false,
            "oldest_pending_age_ms":180000, "wait_subscribers":0, "delivery_policy":"auto",
            "attach_input_cooling_down":false, "host_available":true, "claim_available":true,
            "eligible_batch_due":true, "child_authority":"absent_or_expired", "prompt":"stable_ready"
        });
        assert_eq!(
            sample("decide_interactive", probe.clone())?,
            json!({"action":"self_heal_idle_and_deliver", "health":"starved"})
        );
        probe["delivery_policy"] = json!("wait_only");
        assert_eq!(
            sample("decide_interactive", probe)?,
            json!({"action":"hold", "health":"starved"})
        );
        let retry = json!({"state":"active_unescalated", "episode_id":7, "health":"starved"});
        assert_eq!(
            sample("step_starvation_episode", retry)?,
            json!({"state":"active_escalated", "episode_id":7, "action":"persist_and_escalate"})
        );
        Ok(())
    }

    #[test]
    fn all_core_vectors_and_wrong_expectation_control() -> Result<()> {
        let dir = crate::harness::resolve_vectors(None)?;
        let suite = crate::harness::load_suite(
            &dir,
            "CONF-006",
            "CONF-006-core-fsm.json",
            VECTOR_COUNT,
            "CORE",
        )?;
        for v in &suite.vectors {
            check(v)?;
        }
        let mut wrong = suite.vectors[0].clone();
        wrong.expect["next_sequence"] = json!(999);
        assert!(check(&wrong).is_err());
        Ok(())
    }
}
