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
        auto_delivery: true,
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
        assert!(heal_busy_to_idle(q.guard).is_err());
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
        |q| q.auto_delivery = false,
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
    let s0 = StarvationEpisodeState {
        active: false,
        episode_id: 0,
        escalated: false,
    };
    let o1 = step_starvation_episode(s0, QueueHealth::Starved);
    assert_eq!(o1.action, StarvationStepAction::PersistAndEscalate);
    assert_eq!(o1.state.episode_id, 1);
    assert!(o1.state.active && o1.state.escalated);

    // Repeated starved ticks retain episode_id=1 and never re-escalate.
    let o2 = step_starvation_episode(o1.state, QueueHealth::Starved);
    assert_eq!(o2.action, StarvationStepAction::PersistFinding);
    assert_eq!(o2.state, o1.state);

    // Recovery clears active flag while keeping episode_id monotonic.
    let o3 = step_starvation_episode(o2.state, QueueHealth::Clear);
    assert_eq!(o3.action, StarvationStepAction::ClearFinding);
    assert!(!o3.state.active && !o3.state.escalated);
    assert_eq!(o3.state.episode_id, 1);

    // Subsequent independent starvation allocates episode_id=2 and escalates once.
    let o4 = step_starvation_episode(o3.state, QueueHealth::Starved);
    assert_eq!(o4.action, StarvationStepAction::PersistAndEscalate);
    assert_eq!(o4.state.episode_id, 2);
}
