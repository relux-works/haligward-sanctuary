//! Delivery-liveness, burst-coalescing, nonblocking `drain`, persistent
//! `wait --stream`, and `model_only` core-to-shell seam equivalence tests.

mod common;
use common::*;
use sanctuary_core::{
    self as core, AccessMode, Fence, GuardCommand, InputState, MailboxState, SessionGuardState,
};
use sanctuary_transport::{DrainResult, WaitResult, WaitStreamEvent};
use sanctuary_wire::{
    Notice, Request, Response, WireAccessMode, WireFence, WireInputState, WireInteractiveBackend,
    WireInteractiveDelivery, WireMode, WireRecordState,
};
use std::time::{Duration, Instant};

async fn wait_for_waiters(cfg: &sanctuary_transport::HostConfig, n: i64) -> TestResult {
    wait_state(cfg, Duration::from_secs(10), |s| s.wait_subscribers >= n).await?;
    Ok(())
}

async fn rpc(cfg: &sanctuary_transport::HostConfig, op: &str) -> Result<sanctuary_wire::Response, Box<dyn std::error::Error>> {
    let st = status(cfg).await?.state;
    Ok(client(cfg)
        .request(&Request {
            op: op.to_owned(),
            execution: st.execution,
            epoch: st.epoch,
            ..Request::default()
        })
        .await?)
}

// Claim: two notices arriving 80ms apart coalesce into one WaitDelivery batch
// within the 300ms idle window (waking at deadline without a third arrival),
// while an `--interrupt` notice bypasses the burst timer immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_coalescing_pairs_notices_and_interrupt_bypasses() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "burst-pair")?).await?;
    let c = client(&host.cfg);
    let waiter = tokio::spawn(async move { c.wait("burst-pair", Duration::from_secs(10)).await });
    wait_for_waiters(&host.cfg, 1).await?;

    let t0 = Instant::now();
    assert_eq!(enqueue(&host.cfg, "b1", "first receipt").await?.code, "ok");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(enqueue(&host.cfg, "b2", "paired wakehook").await?.code, "ok");

    match waiter.await?? {
        WaitResult::Delivered { delivery, state } => {
            let elapsed = t0.elapsed();
            assert_eq!(delivery.items.len(), 2, "expected both notices coalesced: {:?}", delivery.items);
            assert!(delivery.combined.contains("first receipt"));
            assert!(delivery.combined.contains("paired wakehook"));
            assert!(elapsed >= Duration::from_millis(320), "delivered too early ({elapsed:?})");
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("expected coalesced delivery".into()),
    }

    // Positive control for `--interrupt`: bypasses the 300ms burst timer.
    let c2 = client(&host.cfg);
    let waiter2 = tokio::spawn(async move { c2.wait("burst-pair", Duration::from_secs(10)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    let st = status(&host.cfg).await?.state;
    let t_int = Instant::now();
    let resp = client(&host.cfg)
        .request(&Request {
            op: "enqueue".into(),
            execution: st.execution,
            epoch: st.epoch,
            notice: Notice {
                id: "int-fast".into(),
                reference: "int-fast".into(),
                prompt: "urgent interrupt".into(),
                urgent: true,
                interrupt: true,
                ..Notice::default()
            },
            ..Request::default()
        })
        .await?;
    assert_eq!(resp.code, "ok");
    match waiter2.await?? {
        WaitResult::Delivered { delivery, .. } => {
            assert_eq!(delivery.items.len(), 1);
            assert!(delivery.items[0].interrupt);
            assert!(
                t_int.elapsed() < Duration::from_millis(250),
                "interrupt did not bypass burst window: {:?}",
                t_int.elapsed()
            );
        }
        WaitResult::Timeout { .. } => return Err("expected immediate interrupt delivery".into()),
    }

    stop(host).await?;
    Ok(())
}

// Claim: `drain` is strictly nonblocking (`Empty` when queue empty, immediate
// two-phase delivery when queued), and persistent `wait --stream` emits an
// explicit `armed` frame before backlog inspection and stays registered across
// multiple ACKs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonblocking_drain_and_persistent_wait_stream_armed() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "drain-stream")?).await?;
    let c = client(&host.cfg);

    let stale = c
        .request(&Request {
            op: "drain".into(),
            execution: "drain-stream".into(),
            epoch: u64::MAX,
            ..Request::default()
        })
        .await?;
    assert_eq!(stale.code, "stale_session");
    for frame in [
        br#"{"op":"drain","execution":"drain-stream"}"#.as_slice(),
        br#"{"op":"drain","execution":"drain-stream","epoch":0}"#.as_slice(),
    ] {
        assert_eq!(c.raw_request(frame).await?.code, "empty");
    }

    // 1. Nonblocking drain on empty queue returns immediately.
    let t0 = Instant::now();
    match c.drain("drain-stream").await? {
        DrainResult::Empty { state } => {
            assert_eq!(state.execution, "drain-stream");
            assert!(t0.elapsed() < Duration::from_secs(1));
        }
        DrainResult::Delivered { .. } => return Err("expected empty drain".into()),
    }

    // 2. Open persistent wait_stream: receives `armed` immediately.
    let mut stream = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    assert_eq!(stream.armed_state().execution, "drain-stream");
    wait_for_waiters(&host.cfg, 1).await?;

    // 3. Deliver batch 1, ACK, stay registered, deliver batch 2, ACK.
    assert_eq!(enqueue(&host.cfg, "s1", "stream batch one").await?.code, "ok");
    let Some(WaitStreamEvent::Batch { delivery: d1, .. }) = stream.next_event().await? else {
        return Err("expected first stream batch".into());
    };
    assert_eq!(d1.combined, "stream batch one");
    let after_ack1 = stream.ack(&d1.delivery_id).await?;
    assert!(after_ack1.pending_interactive.is_empty());
    assert!(after_ack1.wait_subscribers >= 1, "stream dropped registration after ACK");

    assert_eq!(enqueue(&host.cfg, "s2", "stream batch two").await?.code, "ok");
    let Some(WaitStreamEvent::Batch { delivery: d2, .. }) = stream.next_event().await? else {
        return Err("expected second stream batch".into());
    };
    assert_eq!(d2.combined, "stream batch two");
    let after_ack2 = stream.ack(&d2.delivery_id).await?;
    assert!(after_ack2.pending_interactive.is_empty());
    drop(stream);
    wait_state(&host.cfg, Duration::from_secs(5), |s| s.wait_subscribers == 0).await?;

    // 4. Pre-existing backlog queued while fence held: `armed` frame carries
    // compact state (no leaked backlog), unacked stream drop preserves the
    // item for replay, and `drain_begin` preserves on drop until ACKed.
    assert_eq!(rpc(&host.cfg, "hold").await?.code, "ok");
    let c_bg = client(&host.cfg);
    let waiter = tokio::spawn(async move { c_bg.wait("drain-stream", Duration::from_millis(200)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "d1", "drain backlog item").await?.code, "ok");
    let _ = waiter.await?; // times out while fence held, leaving item queued
    // Compact `empty` response while fence held must not leak queued items.
    match c.drain_begin("drain-stream").await? {
        Err(st) => assert!(st.pending_interactive.is_empty()),
        Ok(_) => return Err("fence held should not claim drain".into()),
    }
    assert_eq!(rpc(&host.cfg, "release").await?.code, "ok");

    // Pre-existing backlog on wait_stream: `armed` arrives first (compact),
    // then batch arrives; dropping without ACK replays cleanly.
    let mut s_pre = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    assert!(s_pre.armed_state().pending_interactive.is_empty());
    let Some(WaitStreamEvent::Batch { delivery: unacked, .. }) = s_pre.next_event().await? else {
        return Err("expected pre-existing backlog batch".into());
    };
    assert_eq!(unacked.combined, "drain backlog item");
    drop(s_pre); // Drop WITHOUT ACK!
    wait_state(&host.cfg, Duration::from_secs(5), |s| s.wait_subscribers == 0).await?;

    // Unacked two-phase `drain_begin` drop also preserves the item.
    match c.drain_begin("drain-stream").await? {
        Ok(offer) => {
            assert_eq!(offer.delivery().combined, "drain backlog item");
            drop(offer); // Drop WITHOUT ACK!
        }
        Err(_) => return Err("unacked stream item was lost".into()),
    }
    match c.drain_begin("drain-stream").await? {
        Ok(offer) => {
            assert_eq!(offer.delivery().combined, "drain backlog item");
            let state = offer.ack().await?;
            assert!(state.pending_interactive.is_empty());
        }
        Err(_) => return Err("unacked drain offer was lost".into()),
    }

    // 5. Orderly host shutdown sends an explicit terminal `"shutdown"` frame so
    // `wait --stream` exits cleanly (`Ok(None)`) rather than as a disconnect.
    let mut s_shutdown = c
        .wait_stream("drain-stream", Duration::from_secs(10))
        .await?;
    wait_for_waiters(&host.cfg, 1).await?;
    let stop_task = tokio::spawn(async move { stop(host).await.map_err(|e| e.to_string()) });
    let end_ev = s_shutdown.next_event().await?;
    assert!(
        end_ev.is_none(),
        "expected clean Ok(None) on orderly host shutdown, got {end_ev:?}"
    );
    stop_task.await?.map_err(std::io::Error::other)?;
    Ok(())
}

// Seam equivalence test (`model_only` proof binding): live Host guard RPCs
// (`hold`, `release`, `freeze`, `unfreeze`, `stop`) match
// `sanctuary_core::fence::apply_guard_command` field-for-field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seam_apply_guard_command_matches_host_guard_ops() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "seam-guard")?).await?;
    let initial = status(&host.cfg).await?.state;
    let mut model = SessionGuardState {
        fence: initial.fence.unwrap_or_default().into(),
        pre_freeze_fence: initial.pre_freeze_fence.unwrap_or(WireFence::Open).into(),
        input_state: initial.input_state.unwrap_or_default().into(),
        access_mode: initial.access_mode.unwrap_or_default().into(),
        frozen: initial.frozen,
        stop_requested: initial.stop_requested,
        security_stopped: initial.security_stopped,
    };

    let check_eq = |s: &sanctuary_wire::State, g: SessionGuardState, step: &str| {
        assert_eq!(Fence::from(s.fence.unwrap_or_default()), g.fence, "{step}: fence");
        let wire_pre: Fence = s.pre_freeze_fence.unwrap_or(WireFence::Open).into();
        if g.frozen {
            assert_eq!(wire_pre, g.pre_freeze_fence, "{step}: pre_freeze_fence");
        }
        assert_eq!(InputState::from(s.input_state.unwrap_or_default()), g.input_state, "{step}: input_state");
        assert_eq!(s.frozen, g.frozen, "{step}: frozen");
        assert_eq!(s.stop_requested, g.stop_requested, "{step}: stop_requested");
        assert_eq!(s.security_stopped, g.security_stopped, "{step}: security_stopped");
        assert_eq!(AccessMode::from(s.access_mode.unwrap_or_default()), g.access_mode, "{step}: access");
    };

    // Hold -> Freeze -> Unfreeze (restores Held) -> Release (opens) -> Stop.
    model = core::apply_guard_command(model, GuardCommand::HoldFence)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "hold").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "hold");

    model = core::apply_guard_command(model, GuardCommand::Freeze)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "freeze").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "freeze");

    // Release while frozen must fail identically in core and host.
    assert!(core::apply_guard_command(model, GuardCommand::ReleaseFence).is_err());
    assert_eq!(rpc(&host.cfg, "release").await?.code, "session_frozen");

    model = core::apply_guard_command(model, GuardCommand::Unfreeze)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "unfreeze").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "unfreeze");
    assert_eq!(r.state.fence, Some(WireFence::Held));

    model = core::apply_guard_command(model, GuardCommand::ReleaseFence)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "release").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "release");
    assert_eq!(r.state.fence, Some(WireFence::Open));

    // RequestStop matches `stop` RPC and refuses subsequent delivery.
    model = core::apply_guard_command(model, GuardCommand::RequestStop)
        .map_err(|e| format!("{e:?}"))?;
    let r = rpc(&host.cfg, "stop").await?;
    assert_eq!(r.code, "ok");
    check_eq(&r.state, model, "stop");
    assert!(core::admit_delivery(model).is_err());

    let _ = host.handle.await;

    // Live Host security-stop seam: boot a security-stopped host and confirm
    // persisted guard fields and live `release` refusal match
    // `core::apply_guard_command(TriggerSecurityStop)` + `ReleaseFence`.
    let home_sec = tmp_home()?;
    let mut sec_cfg = cfg(home_sec.path(), "seam-sec")?;
    sec_cfg.input_state = Some(WireInputState::SecurityStop);
    let host_sec = start(sec_cfg).await?;
    let sec_model = core::apply_guard_command(
        SessionGuardState {
            fence: Fence::Open,
            pre_freeze_fence: Fence::Open,
            input_state: InputState::Idle,
            access_mode: AccessMode::Local,
            frozen: false,
            stop_requested: false,
            security_stopped: false,
        },
        GuardCommand::TriggerSecurityStop,
    )
    .map_err(|e| format!("{e:?}"))?;
    let sec_status = status(&host_sec.cfg).await?;
    assert_eq!(sec_status.code, "ok");
    check_eq(&sec_status.state, sec_model, "live-security-stop");
    assert!(core::apply_guard_command(sec_model, GuardCommand::ReleaseFence).is_err());
    assert_eq!(rpc(&host_sec.cfg, "release").await?.code, "security_stopped");
    stop(host_sec).await?;

    // Live Host locked-access seam: boot a `Locked` host, stop it, then
    // restart from the persisted locked state requesting wider modes (`Local`
    // and `Remote`) — the live host MUST refuse with `access_locked` matching
    // `core::apply_guard_command` AND retain `access_mode == "locked"` on disk.
    let home_lock = tmp_home()?;
    let mut lock_cfg = cfg(home_lock.path(), "seam-locked")?;
    lock_cfg.access_mode = WireAccessMode::Locked;
    let state_file = lock_cfg.state_dir.join("state.json");
    let host_lock = start(lock_cfg).await?;
    let lock_model = SessionGuardState {
        fence: Fence::Open,
        pre_freeze_fence: Fence::Open,
        input_state: InputState::Idle,
        access_mode: AccessMode::Locked,
        frozen: false,
        stop_requested: false,
        security_stopped: false,
    };
    let lock_status = status(&host_lock.cfg).await?;
    assert_eq!(lock_status.code, "ok");
    check_eq(&lock_status.state, lock_model, "live-locked-access");
    stop(host_lock).await?;

    for wider in [WireAccessMode::Local, WireAccessMode::Remote] {
        assert!(
            core::apply_guard_command(
                lock_model,
                GuardCommand::SetAccessMode {
                    requested: wider.into(),
                    global_max: AccessMode::Remote,
                }
            )
            .is_err()
        );
        let mut widen_cfg = cfg(home_lock.path(), "seam-locked")?;
        widen_cfg.access_mode = wider;
        let err = match sanctuary_transport::run_host(widen_cfg).await {
            Ok(()) => return Err(format!("live host allowed widening Locked -> {wider:?}").into()),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            "locked_access_immutable",
            "expected locked_access_immutable refusal when widening Locked -> {wider:?}, got {err}"
        );
        let persisted: sanctuary_wire::State =
            serde_json::from_slice(&std::fs::read(&state_file)?)?;
        assert_eq!(
            persisted.access_mode,
            Some(WireAccessMode::Locked),
            "on-disk state.json lost Locked mode after rejected widening"
        );
    }
    Ok(())
}

/// Project the contiguous evictable prefix. A later Applied record cannot
/// compensate for an earlier gap or for a still-referenced input.
fn projected_mailbox(state: &sanctuary_wire::State) -> Res<MailboxState> {
    let pending = state.protocol.as_ref().map(|p| p.pending.as_slice()).unwrap_or_default();
    let mut prefix = 0;
    for record in state.records.iter() {
        if record.state != WireRecordState::Applied
            || pending.iter().any(|action| action.input_id == record.notice.id)
        {
            break;
        }
        prefix += 1;
    }
    Ok(MailboxState {
        sequence: state.sequence,
        record_count: u32::try_from(state.records.len())?,
        applied_count: prefix,
        max_records: u32::try_from(sanctuary_wire::MAX_RECORDS)?,
        notification_active: state.notification.is_some(),
    })
}

// Seam equivalence test (`model_only` proof binding): headless Host mailbox
// compaction evicts exactly 1 `Applied` record when full, matching
// `sanctuary_core::mailbox::compact_one_applied` + `enqueue_record`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seam_compact_one_applied_matches_host_mailbox_eviction() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "seam-mbx")?).await?;
    for i in 1..=32u32 {
        let r = enqueue(&host.cfg, &format!("m-{i}"), &format!("msg {i}")).await?;
        assert_eq!(r.code, "ok", "enqueue {i}");
    }
    let full = wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 32 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    let before = projected_mailbox(&full)?;
    let compacted = core::compact_one_applied(before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(compacted.record_count, 31);
    assert_eq!(compacted.applied_count, 31);
    assert_eq!(compacted.sequence, before.sequence);

    let expected = core::enqueue_record(before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(expected.evicted_applied, 1);

    let r33 = enqueue(&host.cfg, "m-33", "msg 33").await?;
    assert_eq!(r33.code, "ok");
    assert_eq!(r33.state.sequence, expected.assigned_sequence);
    assert_eq!(r33.state.records.len(), usize::try_from(expected.state.record_count)?);
    assert_eq!(r33.state.records.first().map(|r| r.sequence), Some(2));
    assert_eq!(r33.state.records.last().map(|r| r.sequence), Some(33));

    // Mixed-state & zero-evictable refusal seam check: hold fence on a fresh
    // host after 1 Applied record, fill remaining 31 slots with Queued records
    // (total 32 = 1 Applied + 31 Queued), verify enqueue #33 evicts ONLY the
    // 1 Applied record (preserving all 31 Queued), and enqueue #34 refuses
    // identically to `core::compact_one_applied` / `core::enqueue_record`!
    stop(host).await?;
    let home2 = tmp_home()?;
    let host2 = start(cfg(home2.path(), "seam-mbx-mixed")?).await?;
    assert_eq!(enqueue(&host2.cfg, "mx-1", "applied one").await?.code, "ok");
    wait_state(&host2.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 1 && s.records[0].state == WireRecordState::Applied
    })
    .await?;
    assert_eq!(rpc(&host2.cfg, "hold").await?.code, "ok");
    for i in 2..=32u32 {
        assert_eq!(
            enqueue(&host2.cfg, &format!("mx-{i}"), &format!("queued {i}"))
                .await?
                .code,
            "ok"
        );
    }
    let mixed = status(&host2.cfg).await?.state;
    let mixed_before = projected_mailbox(&mixed)?;
    assert_eq!(mixed_before.applied_count, 1);
    let mixed_compacted =
        core::compact_one_applied(mixed_before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(mixed_compacted.record_count, 31);
    assert_eq!(mixed_compacted.applied_count, 0);
    let mixed_enq = core::enqueue_record(mixed_before).map_err(|e| format!("{e:?}"))?;
    assert_eq!(mixed_enq.evicted_applied, 1);

    let r_mx33 = enqueue(&host2.cfg, "mx-33", "queued 33").await?;
    assert_eq!(r_mx33.code, "ok");
    assert_eq!(r_mx33.state.sequence, mixed_enq.assigned_sequence);
    assert_eq!(r_mx33.state.records.len(), 32);
    assert_eq!(r_mx33.state.records.first().map(|r| r.sequence), Some(2));
    assert!(
        r_mx33
            .state
            .records
            .iter()
            .all(|r| r.state == WireRecordState::Queued),
        "live Queued record was erroneously evicted"
    );

    // Now 0 Applied records remain: BOTH core and live host MUST refuse #34.
    let zero_evict = projected_mailbox(&r_mx33.state)?;
    assert_eq!(zero_evict.applied_count, 0);
    assert!(core::compact_one_applied(zero_evict).is_err());
    assert!(core::enqueue_record(zero_evict).is_err());
    let r_mx34 = enqueue(&host2.cfg, "mx-34", "overflow 34").await?;
    assert_ne!(r_mx34.code, "ok", "full queued mailbox must refuse compaction");

    let config = host2.cfg.clone();
    stop(host2).await?;

    // Restore successive checkpoints of out-of-order reconciliation with
    // delivery held. Record 3 settles first but remains referenced by a
    // pending action until the final checkpoint. Record 5 has no pending
    // reference, but queued record 4 keeps it outside the evictable prefix.
    use sanctuary_wire::{ProtocolState, WireAction};
    use sha2::{Digest, Sha256};
    let mut checkpoint = mixed;
    checkpoint.records[0].state = WireRecordState::Queued;
    checkpoint.records[2].state = WireRecordState::Applied;
    checkpoint.records[4].state = WireRecordState::Applied;
    let data = b"pending".to_vec();
    checkpoint.protocol = Some(ProtocolState {
        wire_sequence: 1,
        pending: vec![WireAction {
            sequence: 1,
            key: "pending-3".into(),
            input_id: checkpoint.records[2].notice.id.clone(),
            digest: hex::encode(Sha256::digest(&data)),
            data: data.into(),
            ..Default::default()
        }].into(),
        ..Default::default()
    });
    for expected_prefix in 0..=3u32 {
        match expected_prefix {
            1 => checkpoint.records[0].state = WireRecordState::Applied,
            2 => checkpoint.records[1].state = WireRecordState::Applied,
            3 => checkpoint.protocol.as_mut().ok_or("missing protocol")?.pending.make_mut().clear(),
            _ => {}
        }
        sanctuary_store::SessionStore::open(&config.state_dir)?.write(&checkpoint)?;
        let running = start(config.clone()).await?;
        let mut current = status(&running.cfg).await?.state;
        assert_eq!(current.records, checkpoint.records);
        assert_eq!(projected_mailbox(&current)?.applied_count, expected_prefix);
        for remaining in (0..=expected_prefix).rev() {
            let projection = projected_mailbox(&current)?;
            assert_eq!(projection.applied_count, remaining);
            let compacted = core::compact_one_applied(projection);
            let expected = core::enqueue_record(projection);
            let next = enqueue(&running.cfg, &format!("next-{remaining}"), "new").await?;
            if remaining == 0 {
                assert!(compacted.is_err() && expected.is_err());
                assert_eq!(next.code, "queue_capacity_exceeded");
                let unchanged = status(&running.cfg).await?.state;
                assert_eq!(unchanged.records, current.records);
                assert_eq!(unchanged.sequence, current.sequence);
                break;
            }
            let compacted = compacted.map_err(|e| format!("{e:?}"))?;
            let expected = expected.map_err(|e| format!("{e:?}"))?;
            assert_eq!(next.code, "ok");
            assert_eq!(next.state.sequence, expected.assigned_sequence);
            assert_eq!(next.state.protocol, current.protocol);
            assert_eq!(&next.state.records[..31], &current.records[1..]);
            assert_eq!(projected_mailbox(&next.state)?.applied_count, compacted.applied_count);
            current = next.state;
        }
        stop(running).await?;
    }
    Ok(())
}

#[tokio::test]
async fn drain_releases_rpc_permit_before_delayed_ack() -> TestResult {
    use sanctuary_wire::MAX_CONCURRENT_RPC;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let home = tmp_home()?;
    let mut c = cfg(home.path(), "drain-permits")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    c.io_timeout = Duration::from_secs(4);
    c.cmd = Some("exec /bin/cat".into());
    let host = start(c).await?;
    assert_eq!(enqueue(&host.cfg, "d-1", "hold me").await?.code, "ok");

    // Hold a single in-flight unacked drain (claims the item) while saturating
    // the remaining `MAX_CONCURRENT_RPC - 1` (31) ordinary RPC permits with
    // simultaneous open silent connections blocked inside `read_frame`.
    let stream = UnixStream::connect(&host.cfg.host_socket).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let req = serde_json::to_vec(&Request {
        op: "drain".into(),
        execution: host.cfg.execution.clone(),
        ..Request::default()
    })?;
    w.write_all(&req).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let offer: Response = serde_json::from_str(&line)?;
    assert_eq!(offer.code, "ok");
    let delivery_id = offer
        .wait_delivery
        .as_ref()
        .ok_or("expected drain offer")?
        .delivery_id
        .clone();

    let mut held_conns = Vec::with_capacity(MAX_CONCURRENT_RPC);
    for _ in 0..(MAX_CONCURRENT_RPC - 1) {
        let mut s = UnixStream::connect(&host.cfg.host_socket).await?;
        // Partial JSON line without `\n`: server accepts, acquires 1 RPC permit,
        // and holds it inside `ipc::read_frame` until closed or `io_timeout`.
        s.write_all(b"{").await?;
        s.flush().await?;
        held_conns.push(s);
    }
    // Give the accept loop a brief tick so all 31 silent clients hold permits.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // With 31 permits held + 1 delayed drain active, an additional ordinary
    // `status` RPC MUST complete immediately using the 32nd permit — proving
    // `serve_drain` released its ordinary RPC permit before awaiting ACK!
    let resp = tokio::time::timeout(Duration::from_secs(1), status(&host.cfg))
        .await
        .map_err(|_| std::io::Error::other("ordinary status blocked while 31 permits + drain active"))??;
    assert_eq!(resp.code, "ok");

    // Positive control: hold one more (32nd) ordinary permit simultaneously;
    // now all `MAX_CONCURRENT_RPC` slots are genuinely occupied, so an ordinary
    // `status` RPC MUST NOT complete within 250ms until a slot frees.
    let mut slot32 = UnixStream::connect(&host.cfg.host_socket).await?;
    slot32.write_all(b"{").await?;
    slot32.flush().await?;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), status(&host.cfg))
            .await
            .is_err(),
        "expected status to block when all 32 RPC permits are held"
    );
    drop(slot32);
    drop(held_conns);

    // Complete the delayed ACK cleanly.
    let ack = serde_json::to_vec(&serde_json::json!({ "delivery_id": delivery_id }))?;
    w.write_all(&ack).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    line.clear();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let acked: Response = serde_json::from_str(&line)?;
    assert_eq!(acked.code, "acked");

    stop(host).await?;
    Ok(())
}

#[tokio::test]
async fn shutdown_waits_for_inflight_drain_ack_before_closing_storage() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let home = tmp_home()?;
    let mut c = cfg(home.path(), "drain-shutdown")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    c.io_timeout = Duration::from_secs(3);
    c.cmd = Some("exec /bin/cat".into());
    let host = start(c).await?;
    assert_eq!(enqueue(&host.cfg, "ds-1", "settle before shutdown").await?.code, "ok");

    // Open a drain stream and claim the item without sending WaitAck yet.
    let stream = UnixStream::connect(&host.cfg.host_socket).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let req = serde_json::to_vec(&Request {
        op: "drain".into(),
        execution: host.cfg.execution.clone(),
        ..Request::default()
    })?;
    w.write_all(&req).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let offer: Response = serde_json::from_str(&line)?;
    assert_eq!(offer.code, "ok");
    let delivery_id = offer
        .wait_delivery
        .as_ref()
        .ok_or("expected drain offer")?
        .delivery_id
        .clone();

    // Initiate orderly shutdown while drain ACK is still in flight.
    let stop_resp = call(&host.cfg, "stop", |_| {}).await?;
    assert_eq!(stop_resp.code, "ok");

    // Give the accept loop time to exit and enter shutdown wait; the daemon
    // task must STILL be alive waiting on `StreamTracker` for our drain ACK.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !host.handle.is_finished(),
        "daemon exited before active drain ACK settled"
    );

    // Send the WaitAck; the daemon must settle and persist it before exiting.
    let ack = serde_json::to_vec(&serde_json::json!({ "delivery_id": delivery_id }))?;
    w.write_all(&ack).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    line.clear();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await??;
    let acked: Response = serde_json::from_str(&line)?;
    assert_eq!(acked.code, "acked");
    assert!(acked.state.pending_interactive.is_empty());

    // Now the daemon finishes cleanly, and persisted storage reflects the ACK.
    let state_dir = host.cfg.state_dir.clone();
    tokio::time::timeout(Duration::from_secs(5), host.handle)
        .await
        .map_err(|_| std::io::Error::other("daemon did not exit after drain settled"))???;
    let persisted = sanctuary_store::SessionStore::open(&state_dir)?
        .read()?
        .ok_or("missing persisted state after shutdown")?;
    assert!(
        persisted.pending_interactive.is_empty(),
        "drain ACK was not persisted before storage teardown"
    );
    Ok(())
}
