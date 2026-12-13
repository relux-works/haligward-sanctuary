use sanctuary_core::*;

fn open_idle_guard() -> SessionGuardState {
    SessionGuardState {
        fence: Fence::Open,
        pre_freeze_fence: Fence::Open,
        input_state: InputState::Idle,
        access_mode: AccessMode::Local,
        frozen: false,
        stop_requested: false,
        security_stopped: false,
    }
}

fn ready_probe() -> InteractiveProbe {
    InteractiveProbe {
        guard: open_idle_guard(),
        oldest_pending_age_ms: Some(1_000),
        wait_subscribers: 0,
        delivery_policy: DeliveryPolicy::Auto,
        attach_input_cooling_down: false,
        host_available: true,
        claim_available: true,
        eligible_batch_due: true,
        child_authority: ChildAuthority::AbsentOrExpired,
        prompt: PromptEvidence::CurrentReady,
    }
}

#[test]
fn queue_health_exact_boundaries_and_orthogonality() {
    assert_eq!(classify_queue_health(None), QueueHealth::Clear);
    assert_eq!(classify_queue_health(Some(0)), QueueHealth::Clear);
    assert_eq!(classify_queue_health(Some(59_999)), QueueHealth::Clear);
    assert_eq!(classify_queue_health(Some(60_000)), QueueHealth::Warning);
    assert_eq!(classify_queue_health(Some(179_999)), QueueHealth::Warning);
    assert_eq!(classify_queue_health(Some(180_000)), QueueHealth::Starved);
    assert_eq!(classify_queue_health(Some(MAX_U64)), QueueHealth::Starved);

    // Simultaneous DeliverNow + Starved proves delivery choice never masks starvation.
    let mut p = ready_probe();
    p.oldest_pending_age_ms = Some(STARVATION_CRITICAL_MS);
    let d = decide_interactive(p);
    assert_eq!(d.action, PtyAction::DeliverNow);
    assert_eq!(d.health, QueueHealth::Starved);

    p.guard.input_state = InputState::Busy;
    p.prompt = PromptEvidence::StableReady;
    let d = decide_interactive(p);
    assert_eq!(d.action, PtyAction::SelfHealIdleAndDeliver);
    assert_eq!(d.health, QueueHealth::Starved);

    // Waiters present or frozen still classify Starved.
    p.wait_subscribers = 2;
    p.guard.frozen = true;
    let d = decide_interactive(p);
    assert_eq!(d.action, PtyAction::Hold);
    assert_eq!(d.health, QueueHealth::Starved);
}

#[test]
fn deliver_now_and_self_heal_positive_and_negative_gates() {
    let mut p = ready_probe();
    assert_eq!(decide_interactive(p).action, PtyAction::DeliverNow);

    // Fresh child AllowsIdle permits DeliverNow, InhibitsInput forces Hold.
    p.child_authority = ChildAuthority::AllowsIdle;
    assert_eq!(decide_interactive(p).action, PtyAction::DeliverNow);
    p.child_authority = ChildAuthority::InhibitsInput;
    assert_eq!(decide_interactive(p).action, PtyAction::Hold);

    // Busy -> SelfHealIdleAndDeliver requires StableReady + AbsentOrExpired.
    let mut busy = ready_probe();
    busy.guard.input_state = InputState::Busy;
    busy.prompt = PromptEvidence::CurrentReady;
    assert_eq!(decide_interactive(busy).action, PtyAction::Hold);

    busy.prompt = PromptEvidence::StableReady;
    busy.child_authority = ChildAuthority::AllowsIdle;
    assert_eq!(decide_interactive(busy).action, PtyAction::Hold);
    busy.child_authority = ChildAuthority::InhibitsInput;
    assert_eq!(decide_interactive(busy).action, PtyAction::Hold);

    busy.child_authority = ChildAuthority::AbsentOrExpired;
    assert_eq!(
        decide_interactive(busy).action,
        PtyAction::SelfHealIdleAndDeliver
    );
    let healed = heal_busy_to_idle(busy.guard).ok();
    assert_eq!(healed, Some(open_idle_guard()));

    // Draft, Approval, Unknown, SecurityStop can NEVER self-heal.
    for state in [
        InputState::Draft,
        InputState::Approval,
        InputState::Unknown,
        InputState::SecurityStop,
    ] {
        let mut q = busy;
        q.guard.input_state = state;
        q.oldest_pending_age_ms = Some(MAX_U64);
        assert_eq!(decide_interactive(q).action, PtyAction::Hold);
        q.guard.stop_requested = true;
        let expected = if state == InputState::SecurityStop {
            CoreError::SecurityStopped
        } else {
            CoreError::InputIneligible
        };
        assert_eq!(heal_busy_to_idle(q.guard), Err(expected));
        q.guard.security_stopped = true;
        assert_eq!(heal_busy_to_idle(q.guard), Err(CoreError::SecurityStopped));
    }

    // Hard guards force Hold even at max age + StableReady.
    for mutate in [
        (|q: &mut InteractiveProbe| q.guard.security_stopped = true) as fn(&mut InteractiveProbe),
        |q| q.guard.input_state = InputState::SecurityStop,
        |q| q.guard.stop_requested = true,
        |q| q.guard.frozen = true,
        |q| q.guard.fence = Fence::Held,
        |q| q.guard.fence = Fence::Unknown,
        |q| q.attach_input_cooling_down = true,
        |q| q.delivery_policy = DeliveryPolicy::WaitOnly,
        |q| q.wait_subscribers = 1,
        |q| q.claim_available = false,
        |q| q.host_available = false,
        |q| q.eligible_batch_due = false,
    ] {
        let mut q = busy;
        q.oldest_pending_age_ms = Some(MAX_U64);
        mutate(&mut q);
        assert_eq!(decide_interactive(q).action, PtyAction::Hold);
    }
}

#[test]
fn starvation_episode_dedup_and_reemission() {
    use StarvationEpisode::{ActiveEscalated, ActiveUnescalated, Inactive};
    use StarvationStepAction::{ClearFinding, PersistAndEscalate, PersistFinding};

    for id in [0, MAX_U64 - 1, MAX_U64] {
        let inactive = Inactive {
            last_episode_id: id,
        };
        let retry = ActiveUnescalated { episode_id: id };
        let active = ActiveEscalated { episode_id: id };
        for health in [QueueHealth::Warning, QueueHealth::Clear] {
            let cleared = step_starvation_episode(inactive, health);
            assert_eq!(cleared.state, inactive);
            assert_eq!(cleared.action, StarvationStepAction::None);
            for state in [retry, active] {
                let recovery = step_starvation_episode(state, health);
                assert_eq!(recovery.state, inactive);
                assert_eq!(recovery.action, ClearFinding);
                let fresh = step_starvation_episode(recovery.state, QueueHealth::Starved);
                assert_eq!(fresh.action, PersistAndEscalate);
                assert_eq!(
                    fresh.state,
                    ActiveEscalated {
                        episode_id: id.saturating_add(1)
                    }
                );
            }
        }
        let resumed = step_starvation_episode(retry, QueueHealth::Starved);
        assert_eq!(resumed.state, active);
        assert_eq!(resumed.action, PersistAndEscalate);
        let repeated = step_starvation_episode(resumed.state, QueueHealth::Starved);
        assert_eq!(repeated.state, active);
        assert_eq!(repeated.action, PersistFinding);
    }
}
