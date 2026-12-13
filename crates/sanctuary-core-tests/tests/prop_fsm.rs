//! Property tests: FSM invariants over random command traces, checked against independent
//! reference models (wide integer arithmetic and explicit counters) rather than the code itself.

use proptest::prelude::*;
use sanctuary_core::*;

fn fence_s() -> impl Strategy<Value = Fence> {
    prop_oneof![Just(Fence::Open), Just(Fence::Held), Just(Fence::Unknown)]
}

fn input_s() -> impl Strategy<Value = InputState> {
    prop_oneof![
        Just(InputState::Idle),
        Just(InputState::Busy),
        Just(InputState::Draft),
        Just(InputState::Approval),
        Just(InputState::Unknown),
        Just(InputState::SecurityStop),
    ]
}

fn access_s() -> impl Strategy<Value = AccessMode> {
    prop_oneof![
        Just(AccessMode::Locked),
        Just(AccessMode::Local),
        Just(AccessMode::Remote)
    ]
}

fn guard_s() -> impl Strategy<Value = SessionGuardState> {
    (
        fence_s(),
        fence_s(),
        input_s(),
        access_s(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(
                fence,
                pre_freeze_fence,
                input_state,
                access_mode,
                frozen,
                stop_requested,
                security_stopped,
            )| {
                SessionGuardState {
                    fence,
                    pre_freeze_fence,
                    input_state,
                    access_mode,
                    frozen,
                    stop_requested,
                    security_stopped,
                }
            },
        )
}

fn command_s() -> impl Strategy<Value = GuardCommand> {
    prop_oneof![
        Just(GuardCommand::HoldFence),
        Just(GuardCommand::ReleaseFence),
        Just(GuardCommand::MarkFenceUnknown),
        Just(GuardCommand::TriggerSecurityStop),
        Just(GuardCommand::RequestStop),
        input_s().prop_map(GuardCommand::SetInputState),
        (any::<bool>(), 0u32..3).prop_map(|(h, n)| GuardCommand::ReconcileInputState {
            runner_healthy: h,
            in_flight_unknown: n
        }),
        (any::<bool>(), 0u32..3).prop_map(|(h, n)| GuardCommand::ReconcileFence {
            runner_healthy: h,
            in_flight_unknown: n
        }),
        (access_s(), access_s()).prop_map(|(r, g)| GuardCommand::SetAccessMode {
            requested: r,
            global_max: g
        }),
        Just(GuardCommand::Freeze),
        Just(GuardCommand::Unfreeze),
    ]
}

fn rank(m: AccessMode) -> u8 {
    match m {
        AccessMode::Locked => 1,
        AccessMode::Local => 2,
        AccessMode::Remote => 3,
    }
}

#[derive(Clone, Copy, Debug)]
enum MailOp {
    Enqueue,
    MarkApplied,
    Compact(u32),
    ToggleNotification,
}

fn mail_op_s() -> impl Strategy<Value = MailOp> {
    prop_oneof![
        4 => Just(MailOp::Enqueue),
        3 => Just(MailOp::MarkApplied),
        2 => (0u32..7).prop_map(MailOp::Compact),
        1 => Just(MailOp::ToggleNotification),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    // Claim: admission succeeds iff open && !frozen && !stopped && !security_stopped && idle, for
    // every guard state (reference predicate written independently of the precedence chain).
    #[test]
    fn admit_iff_all_conditions(s in guard_s()) {
        let model = matches!(s.fence, Fence::Open) && !s.frozen && !s.stop_requested
            && !s.security_stopped && matches!(s.input_state, InputState::Idle);
        prop_assert_eq!(admit_delivery(s).is_ok(), model);
    }

    // Claim: across random command traces the security latch, the `SecurityStop` input latch and
    // the `Locked` access latch never clear, stop requests are never withdrawn, and admitted
    // access changes never exceed the requested ceiling.
    #[test]
    fn guard_latches_irreversible(start in guard_s(), cmds in proptest::collection::vec(command_s(), 1..40)) {
        let mut s = start;
        for cmd in cmds {
            let before = s;
            // Refusals return no state, so the trace keeps `before` unchanged.
            if let Ok(next) = apply_guard_command(s, cmd) {
                if before.security_stopped { prop_assert!(next.security_stopped); }
                if matches!(before.input_state, InputState::SecurityStop) {
                    prop_assert_eq!(next.input_state, InputState::SecurityStop);
                }
                if matches!(before.access_mode, AccessMode::Locked) {
                    prop_assert_eq!(next.access_mode, AccessMode::Locked);
                }
                if let GuardCommand::SetAccessMode { requested: r, global_max: g } = cmd {
                    prop_assert!(rank(r) <= rank(g));
                }
                if before.stop_requested { prop_assert!(next.stop_requested); }
                s = next;
            }
        }
    }

    // Claim (regression for the `Unknown -> Held -> Open` bypass): from every guard state,
    // `mark_fence_unknown -> hold_fence` refuses with `ReconciliationRequired`, and so does the
    // follow-up `release_fence`.
    #[test]
    fn hold_after_mark_unknown_refuses(s in guard_s()) {
        let unknown = mark_fence_unknown(s);
        prop_assert_eq!(hold_fence(unknown), Err(CoreError::ReconciliationRequired));
        prop_assert_eq!(
            apply_guard_command(unknown, GuardCommand::HoldFence),
            Err(CoreError::ReconciliationRequired)
        );
        prop_assert!(release_fence(unknown).is_err());
    }

    // Restored guards may have Held over a saved Open, or a latched Unknown input.
    #[test]
    fn unknown_fence_leaves_only_via_reconcile(
        start in guard_s(),
        cmds in proptest::collection::vec(command_s(), 1..40),
    ) {
        let mut s = if start.frozen && start.fence == Fence::Unknown {
            SessionGuardState { pre_freeze_fence: start.fence, ..start }
        } else {
            start
        };
        s.security_stopped |= s.input_state == InputState::SecurityStop;
        for cmd in cmds {
            let before = s;
            if let Ok(next) = apply_guard_command(s, cmd) {
                if matches!(before.fence, Fence::Unknown) && !matches!(next.fence, Fence::Unknown) {
                    prop_assert!(matches!(cmd, GuardCommand::ReconcileFence { runner_healthy: true, in_flight_unknown: 0 }), "{:?}", cmd);
                    prop_assert!(!before.frozen && !before.security_stopped && !before.stop_requested);
                }
                if next.frozen && next.fence == Fence::Unknown {
                    prop_assert_eq!(next.pre_freeze_fence, Fence::Unknown);
                }
                prop_assert!(next.input_state != InputState::SecurityStop || next.security_stopped);
                s = next;
            }
        }
    }

    // Claim: freeze followed by unfreeze restores the fence and every latch, from any unfrozen state.
    #[test]
    fn freeze_round_trip(s in guard_s()) {
        let s = SessionGuardState { frozen: false, ..s };
        let back = freeze_session(s).and_then(unfreeze_session);
        prop_assert_eq!(
            back.map(|b| (b.fence, b.frozen, b.security_stopped, b.stop_requested, b.input_state, b.access_mode)),
            Ok((s.fence, false, s.security_stopped, s.stop_requested, s.input_state, s.access_mode))
        );
    }

    // Claim: against an explicit counter model, the mailbox sequence grows by exactly one per
    // admitted enqueue, the window never exceeds `max_records`, and non-applied records are never
    // evicted (they only leave via `mark_applied`); refusals leave the state untouched.
    #[test]
    fn mailbox_model(max in 0u32..6, ops in proptest::collection::vec(mail_op_s(), 1..120)) {
        let mut s = MailboxState { sequence: 0, record_count: 0, applied_count: 0, max_records: max, notification_active: false };
        let mut pending: u32 = 0;
        let mut next_seq: u64 = 0;
        for op in ops {
            let before = s;
            match op {
                MailOp::Enqueue => match enqueue_record(s) {
                    Ok(o) => {
                        next_seq += 1;
                        pending += 1;
                        prop_assert_eq!(o.assigned_sequence, next_seq);
                        prop_assert!(o.evicted_applied <= 1);
                        s = o.state;
                    }
                    Err(e) => {
                        prop_assert_eq!(e, CoreError::QueueCapacityExceeded);
                        prop_assert!(before.record_count == max && (before.applied_count == 0 || before.notification_active));
                    }
                },
                MailOp::MarkApplied => if let Ok(n) = mark_applied(s) {
                    pending -= 1;
                    s = n;
                } else {
                    prop_assert_eq!(before.applied_count, before.record_count);
                },
                MailOp::Compact(drop) => match compact_applied_batch(s, drop) {
                    Ok(n) => {
                        prop_assert!(drop == 0 || (!before.notification_active && drop <= before.applied_count));
                        prop_assert_eq!(n.record_count + drop, before.record_count);
                        prop_assert_eq!(n.applied_count + drop, before.applied_count);
                        prop_assert_eq!(n.max_records, before.max_records);
                        prop_assert_eq!(n.notification_active, before.notification_active);
                        s = n;
                    }
                    Err(e) => {
                        prop_assert_eq!(e, CoreError::QueueCapacityExceeded);
                        prop_assert!(drop > 0 && (before.notification_active || drop > before.applied_count));
                    }
                },
                MailOp::ToggleNotification => s.notification_active = !s.notification_active,
            }
            prop_assert_eq!(s.sequence, next_seq);
            prop_assert!(s.applied_count <= s.record_count && s.record_count <= max);
            prop_assert_eq!(s.record_count - s.applied_count, pending);
        }
    }

    #[test]
    fn batch_compaction_matches_repeated_single_drops(
        sequence in any::<u64>(), applied_count in 0u32..=32,
        pending in 0u32..=32, notification_active in any::<bool>(), drop in 0u32..=33,
    ) {
        let record_count = applied_count + pending;
        let state = MailboxState {
            sequence, record_count, applied_count, max_records: 32, notification_active,
        };
        let singles = check_mailbox_consistent(state)
            .and_then(|()| (0..drop).try_fold(state, |current, _| compact_one_applied(current)));
        prop_assert_eq!(compact_applied_batch(state, drop), singles);
    }

    // Claim: `compute_next_fire_ms` equals the wide-integer model `now + secs * 1000` whenever it
    // fits in `u64`, and fails closed with `TimestampOverflow` exactly when it does not.
    #[test]
    fn next_fire_matches_u128_model(now in any::<u64>(), secs in prop_oneof![0u64..100_000, any::<u64>(), (MAX_REMINDER_SECS - 5)..=(MAX_REMINDER_SECS + 5)]) {
        let model = u128::from(now) + u128::from(secs) * 1000;
        match compute_next_fire_ms(now, secs) {
            Ok(v) => prop_assert_eq!(u128::from(v), model),
            Err(e) => {
                prop_assert_eq!(e, CoreError::TimestampOverflow);
                prop_assert!(model > u128::from(u64::MAX));
            }
        }
    }

    // Claim: goal chains terminate: any trace of quiescent nudges and advances reaches a terminal
    // state within `step_count * max_nudges` admitted steps, nudges never exceed
    // `max_nudges`, and the index stays within `step_count`.
    #[test]
    fn goal_chain_terminates(steps in 1u32..5, max in 1u32..5, advance in proptest::collection::vec(any::<bool>(), 1..200)) {
        let probe = QuiescenceProbe { input_state: InputState::Idle, background_work: 0, frozen: false, elapsed_idle_ms: 1 };
        let Ok(mut g) = goal_set(steps, max, 1) else { return Err(TestCaseError::fail("goal_set refused")); };
        let mut admitted = 0u32;
        let mut rank = steps * max;
        for adv in advance {
            let r = if adv { goal_advance(g, true) } else { goal_nudge(g, probe) };
            match r {
                Ok(o) => {
                    admitted += 1;
                    prop_assert!(o.state.nudges_sent <= o.state.max_nudges);
                    prop_assert!(o.state.current_index < o.state.step_count);
                    g = o.state;
                    let next = if g.state == GoalState::Active {
                        (steps - 1 - g.current_index) * max + (max - g.nudges_sent)
                    } else {
                        0
                    };
                    prop_assert!(next < rank);
                    rank = next;
                }
                Err(e) => {
                    prop_assert_eq!(e, CoreError::GoalNotActive);
                    prop_assert!(matches!(g.state, GoalState::Satisfied | GoalState::Exhausted));
                }
            }
            prop_assert!(admitted + rank <= steps * max);
            if admitted == steps * max {
                prop_assert!(matches!(g.state, GoalState::Satisfied | GoalState::Exhausted));
            }
        }
    }

    // Claim: wake-hook settlement never retires on `Failed` and never mutates the hook then; on
    // `Delivered` it retires exactly `once` hooks and deduplicates the delivered key.
    #[test]
    fn wake_hook_settlement(mask in 1u32..=WAKE_ALL_MASK, once in any::<bool>(), fired in any::<u32>(),
                            last in any::<u64>(), has in any::<bool>(), key in any::<u64>()) {
        let h = WakeHookState { event_mask: mask, once, fired_count: fired, last_trigger_key: has.then_some(last) };
        let f = settle_wake_hook(h, key, DeliveryOutcome::Failed);
        prop_assert_eq!(f, WakeSettleOutcome { state: h, remove: false });
        let d = settle_wake_hook(h, key, DeliveryOutcome::Delivered);
        prop_assert_eq!(d.remove, once);
        prop_assert_eq!(d.state.fired_count, fired.saturating_add(1));
        prop_assert_eq!(evaluate_wake_hook(d.state, mask, key, false, true), WakeDecision::Skip);
    }

    // Claim: reminder settlement on `Failed` always retains the reminder unchanged, and repeatable
    // event reminders are always retained on `Delivered`.
    #[test]
    fn reminder_retention(once in any::<bool>(), every in 0u64..10_000, bit in 0u32..=WAKE_ALL_MASK,
                          next in any::<u64>(), fired in any::<u32>(), now in 0u64..1_000_000_000) {
        let r = ReminderState { enabled: true, once, every_secs: every, after_secs: 0, trigger_event_bit: bit, next_fire_ms: next, fired_count: fired };
        prop_assert_eq!(settle_reminder(r, now, DeliveryOutcome::Failed), Ok(ReminderSettleOutcome { state: r, remove: false }));
        if !once && every == 0 && bit != 0 {
            prop_assert_eq!(settle_reminder(r, now, DeliveryOutcome::Delivered).map(|o| o.remove), Ok(false));
        }
        if once {
            prop_assert_eq!(settle_reminder(r, now, DeliveryOutcome::Delivered).map(|o| o.remove), Ok(true));
        }
    }
}

fn guard_error(g: SessionGuardState, heal: bool) -> Option<CoreError> {
    use CoreError::*;
    match () {
        _ if g.security_stopped || g.input_state == InputState::SecurityStop => {
            Some(SecurityStopped)
        }
        _ if heal && g.input_state != InputState::Busy => Some(InputIneligible),
        _ if g.stop_requested => Some(SessionStopped),
        _ if g.frozen => Some(SessionFrozen),
        _ if g.fence == Fence::Unknown => Some(ReconciliationRequired),
        _ if g.fence == Fence::Held => Some(FenceHeld),
        _ if !heal && g.input_state != InputState::Idle => Some(InputIneligible),
        _ => None,
    }
}

fn age_s() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..200_000u64,
        any::<u64>(),
        59_999..=60_001u64,
        179_999..=180_001u64
    ]
}

fn health_model(age: Option<u64>) -> QueueHealth {
    match age {
        None | Some(0..=59_999) => QueueHealth::Clear,
        Some(60_000..=179_999) => QueueHealth::Warning,
        Some(_) => QueueHealth::Starved,
    }
}

fn severity(health: QueueHealth) -> u8 {
    match health {
        QueueHealth::Clear => 0,
        QueueHealth::Warning => 1,
        QueueHealth::Starved => 2,
    }
}

fn secs_s() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        1..10_000u64,
        (MAX_REMINDER_SECS - 1)..=(MAX_REMINDER_SECS + 1),
        any::<u64>()
    ]
}

fn deadline(now: u64, secs: u64) -> Result<u64, CoreError> {
    u64::try_from(u128::from(now) + u128::from(secs) * 1000)
        .map_err(|_| CoreError::TimestampOverflow)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn delivery_and_healing_precedence(g in guard_s()) {
        prop_assert_eq!(admit_delivery(g), guard_error(g, false).map_or(Ok(()), Err));
        let healed = SessionGuardState { input_state: InputState::Idle, ..g };
        prop_assert_eq!(heal_busy_to_idle(g), guard_error(g, true).map_or(Ok(healed), Err));
    }

    #[test]
    fn interactive_partition_and_age_monotonicity(
        arbitrary in guard_s(), a in age_s(), b in age_s(),
        mask in prop_oneof![Just(0u8), any::<u8>()],
        child in prop_oneof![Just(ChildAuthority::AllowsIdle), Just(ChildAuthority::InhibitsInput),
                             Just(ChildAuthority::AbsentOrExpired)],
        prompt in prop_oneof![Just(PromptEvidence::StableReady), Just(PromptEvidence::CurrentReady),
                              Just(PromptEvidence::Unavailable), Just(PromptEvidence::Ineligible)],
    ) {
        let open = SessionGuardState {
            fence: Fence::Open, frozen: false, stop_requested: false, security_stopped: false,
            input_state: InputState::Idle, ..arbitrary
        };
        let younger = Some(a.min(b));
        let older = Some(a.max(b));
        let lo = classify_queue_health(younger);
        let hi = classify_queue_health(older);
        prop_assert_eq!((lo, hi), (health_model(younger), health_model(older)));
        prop_assert!(severity(lo) <= severity(hi));
        for guard in [arbitrary, open, SessionGuardState { input_state: InputState::Busy, ..open }] {
            let probe = InteractiveProbe {
                guard, oldest_pending_age_ms: younger, wait_subscribers: u32::from(mask & 1),
                delivery_policy: if mask & 2 == 0 { DeliveryPolicy::Auto } else { DeliveryPolicy::WaitOnly },
                attach_input_cooling_down: mask & 4 != 0, host_available: mask & 8 == 0,
                claim_available: mask & 16 == 0, eligible_batch_due: mask & 32 == 0,
                child_authority: child, prompt,
            };
            let action = if mask & 63 != 0 {
                PtyAction::Hold
            } else if guard_error(guard, false).is_none() && child != ChildAuthority::InhibitsInput
                && matches!(prompt, PromptEvidence::CurrentReady | PromptEvidence::StableReady) {
                PtyAction::DeliverNow
            } else if guard_error(guard, true).is_none() && child == ChildAuthority::AbsentOrExpired
                && prompt == PromptEvidence::StableReady {
                PtyAction::SelfHealIdleAndDeliver
            } else {
                PtyAction::Hold
            };
            for age in [None, younger, older, Some(u64::MAX)] {
                let d = decide_interactive(InteractiveProbe { oldest_pending_age_ms: age, ..probe });
                prop_assert_eq!(d.health, health_model(age));
                prop_assert_eq!(d.action, if age.is_none() { PtyAction::Hold } else { action });
            }
        }
    }

    #[test]
    fn episode_trace(
        start in prop_oneof![any::<u64>(), (u64::MAX - 2)..=u64::MAX],
        trace in proptest::collection::vec(prop_oneof![
            2 => Just(QueueHealth::Starved), 1 => Just(QueueHealth::Clear), 1 => Just(QueueHealth::Warning)
        ], 1..80),
    ) {
        use StarvationEpisode::{ActiveEscalated, ActiveUnescalated, Inactive};
        for (mut active, mut sent) in [(false, false), (true, false), (true, true)] {
            let mut id = start;
            let mut state = if sent { ActiveEscalated { episode_id: id } }
                else if active { ActiveUnescalated { episode_id: id } }
                else { Inactive { last_episode_id: id } };
            for &health in &trace {
                let step = step_starvation_episode(state, health);
                let starved = health == QueueHealth::Starved;
                let expected = match (starved, active, sent) {
                    (true, _, true) => StarvationStepAction::PersistFinding,
                    (true, _, false) => StarvationStepAction::PersistAndEscalate,
                    (false, true, _) => StarvationStepAction::ClearFinding,
                    _ => StarvationStepAction::None,
                };
                if starved && !active { id = id.saturating_add(1); }
                active = starved;
                sent = starved;
                state = if starved { ActiveEscalated { episode_id: id } }
                    else { Inactive { last_episode_id: id } };
                prop_assert_eq!(step.action, expected);
                prop_assert_eq!(step.state, state);
            }
        }
    }

    #[test]
    fn schedule_arm_due_and_settlement(
        after in secs_s(), every in secs_s(), now in prop_oneof![any::<u64>(), Just(u64::MAX)],
        trigger in prop_oneof![Just(0u32), 1..=63u32, any::<u32>()], bit in any::<u32>(),
        enabled in any::<bool>(), once in any::<bool>(), frozen in any::<bool>(), global in any::<bool>(),
        next in any::<u64>(), fired in prop_oneof![any::<u32>(), Just(u32::MAX)],
    ) {
        let r = ReminderState {
            enabled, once, after_secs: after, every_secs: every, trigger_event_bit: trigger,
            next_fire_ms: next, fired_count: fired,
        };
        let timed = after != 0 || every != 0;
        let valid = timed == (trigger == 0) && trigger & !63 == 0
            && every <= u64::MAX / 1000 && after <= u64::MAX / 1000;
        let validation = if valid { Ok(()) } else { Err(CoreError::InvalidReminderSchedule) };
        prop_assert_eq!(validate_reminder_schedule(r), validation);
        let armed = validation.and_then(|()| {
            if !timed { return Ok(r); }
            let delay = if after > 0 { after } else { every };
            deadline(now, delay).map(|next_fire_ms| ReminderState { next_fire_ms, ..r })
        });
        prop_assert_eq!(arm_reminder(r, now), armed);
        let decision = |due| if enabled && !frozen && global && due {
            ReminderDecision::Fire
        } else { ReminderDecision::Skip };
        prop_assert_eq!(evaluate_reminder_time(r, now, frozen, global), decision(timed && now >= next));
        prop_assert_eq!(evaluate_reminder_event(r, bit, frozen, global), decision(trigger & bit != 0));
        let due = if once || every == 0 { Ok(next) } else { deadline(now, every) };
        let delivered = due.map(|next_fire_ms| ReminderSettleOutcome {
            state: ReminderState { next_fire_ms, fired_count: fired.saturating_add(1), ..r },
            remove: once || (every == 0 && trigger == 0),
        });
        prop_assert_eq!(settle_reminder(r, now, DeliveryOutcome::Delivered), delivered);
        prop_assert_eq!(settle_reminder(r, now, DeliveryOutcome::Failed),
                        Ok(ReminderSettleOutcome { state: r, remove: false }));
    }

    #[test]
    fn mailbox_invalid_and_boundary_windows(
        sequence in prop_oneof![any::<u64>(), (u64::MAX - 2)..=u64::MAX],
        record_count in prop_oneof![0..5u32, Just(u32::MAX)],
        applied_count in prop_oneof![0..5u32, Just(u32::MAX)],
        max_records in prop_oneof![0..5u32, Just(u32::MAX)], notification_active in any::<bool>(),
    ) {
        let s = MailboxState { sequence, record_count, applied_count, max_records, notification_active };
        let invalid = applied_count > record_count || record_count > max_records;
        let blocked = notification_active || applied_count == 0;
        let expected = if sequence == u64::MAX { Some(CoreError::SequenceExhausted) }
            else if invalid { Some(CoreError::InvalidCompaction) }
            else if record_count == max_records && blocked { Some(CoreError::QueueCapacityExceeded) }
            else { None };
        let result = enqueue_record(s);
        prop_assert_eq!(result.err(), expected);
        if let Ok(o) = result {
            let evicted = u32::from(record_count == max_records);
            prop_assert_eq!(o.evicted_applied, evicted);
            prop_assert_eq!(o.assigned_sequence, sequence + 1);
            prop_assert_eq!(o.state, MailboxState {
                sequence: sequence + 1, applied_count: applied_count - evicted,
                record_count: record_count - evicted + 1, ..s
            });
        }
        let one = if invalid { Err(CoreError::InvalidCompaction) }
            else if blocked { Err(CoreError::QueueCapacityExceeded) }
            else { Ok(MailboxState { record_count: record_count - 1, applied_count: applied_count - 1, ..s }) };
        prop_assert_eq!(compact_one_applied(s), one);
        prop_assert_eq!(compact_applied_batch(s, 1), one);
        if let Some(drop) = applied_count.checked_add(1) {
            let code = if invalid { CoreError::InvalidCompaction } else { CoreError::QueueCapacityExceeded };
            prop_assert_eq!(compact_applied_batch(s, drop), Err(code));
        }
    }
}
