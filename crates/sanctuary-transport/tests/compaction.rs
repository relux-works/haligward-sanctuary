//! Byte-budget compaction and fail-closed capacity through the host RPCs.

mod common;

use common::*;
use sanctuary_store::{SessionStore, serialized_state_len};
use sanctuary_wire::{
    GoBytes, GoRawJson, GoalControl, MAX_FRAME_BYTES, MAX_RECORDS, ProtocolState, Record, Reminder,
    State, WakeHook, WireAction, WireFence, WireRecordState, digest_notice_mode,
};
use sha2::{Digest, Sha256};
use std::{fs, time::Duration};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
const ADMISSION_BYTES: usize = MAX_FRAME_BYTES - 4096;

fn snapshot_on_disk(host: &Running) -> Res<Vec<u8>> {
    let path = host.cfg.state_dir.join("state.json");
    let bytes = fs::read(path)?;
    assert!(bytes.len() <= MAX_FRAME_BYTES);
    assert!(!host.cfg.state_dir.join("state.pending").exists());
    Ok(bytes)
}

async fn apply(host: &Running, id: &str, prompt: &str, sequence: u64) -> Res<State> {
    let reply = enqueue(&host.cfg, id, prompt).await?;
    assert_eq!(reply.code, "ok", "{id}");
    assert_eq!(reply.state.sequence, sequence);
    wait_state(&host.cfg, DELIVERY_TIMEOUT, |state| {
        state.records.iter().any(|record| {
            record.sequence == sequence
                && record.notice.id == id
                && record.state == WireRecordState::Applied
        })
    })
    .await
}

fn record(state: &State, id: &str, prompt: &str, sequence: u64, status: WireRecordState) -> Record {
    let notice = notice(id, prompt);
    Record {
        digest: digest_notice_mode(&state.notice_mode, &notice, &state.selection),
        notice,
        sequence,
        state: status,
        ..Record::default()
    }
}

fn goal(objective: &str) -> GoalControl {
    GoalControl {
        objective: objective.to_owned(),
        check_cmd: "/usr/bin/false".to_owned(),
        grace_ms: 3_600_000,
        ..GoalControl::default()
    }
}

fn hook(prompt: &str) -> WakeHook {
    WakeHook {
        id: "hook".to_owned(),
        events: vec!["goal_stalled".to_owned()].into(),
        target_execution: "fixture-target".to_owned(),
        prompt_template: prompt.to_owned(),
        ..WakeHook::default()
    }
}

fn reminder(prompt: &str) -> Reminder {
    Reminder {
        id: "reminder".to_owned(),
        prompt: prompt.to_owned(),
        every_seconds: 3600,
        ..Reminder::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_one_hundred_applied_notices_and_reload() -> TestResult {
    let home = tmp_home()?;
    let mut config = cfg(home.path(), "long-lived")?;
    let host = start(config.clone()).await?;
    assert_eq!(
        call(&host.cfg, "goal.set", |r| r.goal =
            Some(goal("fixture objective")))
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        call(&host.cfg, "hook.add", |r| r.hook =
            Some(hook("fixture prompt")))
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        call(&host.cfg, "reminder.add", |r| r.reminder =
            Some(reminder("fixture prompt")))
        .await?
        .code,
        "ok"
    );

    let initial = status(&host.cfg).await?.state;
    let prompt = "x".repeat(4 * 1024);
    for sequence in 1..=100 {
        apply(&host, &format!("notice-{sequence}"), &prompt, sequence).await?;
    }
    let reply = status(&host.cfg).await?;
    assert_eq!(reply.code, "ok");
    let state = reply.state;
    assert_eq!(state.sequence, 100);
    assert!(state.records.len() < MAX_RECORDS);
    assert_eq!(state.records.last().map(|r| r.sequence), Some(100));
    assert!(
        state
            .records
            .windows(2)
            .all(|pair| pair[0].sequence + 1 == pair[1].sequence)
    );
    assert_eq!(state.epoch, initial.epoch);
    assert_eq!(
        state.goal.as_ref().map(|g| &g.spec),
        initial.goal.as_ref().map(|g| &g.spec)
    );
    assert_eq!(state.reminders, initial.reminders);
    assert_eq!(state.wake_hooks, initial.wake_hooks);
    snapshot_on_disk(&host)?;

    assert_eq!(stop(host).await?.code, "ok");
    config.resume_stopped = true;
    let host = start(config).await?;
    let reloaded = status(&host.cfg).await?.state;
    assert_eq!(reloaded.epoch, state.epoch + 1);
    assert_eq!(reloaded.sequence, 100);
    assert_eq!(reloaded.records, state.records);
    assert_eq!(
        reloaded.goal.as_ref().map(|g| &g.spec),
        state.goal.as_ref().map(|g| &g.spec)
    );
    assert_eq!(reloaded.reminders, state.reminders);
    assert_eq!(reloaded.wake_hooks, state.wake_hooks);
    assert_eq!(stop(host).await?.code, "ok");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_minimum_applied_prefix_and_keep_recent_dedup() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "minimum")?).await?;
    let prompt = "x".repeat(2700);
    for sequence in 1..=20 {
        apply(&host, &format!("notice-{sequence}"), &prompt, sequence).await?;
    }
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let mut candidate = status(&host.cfg).await?.state;
    assert_eq!(candidate.records.len(), 20);
    let large = "y".repeat(10 * 1024);
    let next = record(&candidate, "large", &large, 21, WireRecordState::Queued);
    candidate.sequence = 21;
    candidate.records.make_mut().push(next);

    let reply = enqueue(&host.cfg, "large", &large).await?;
    assert_eq!(reply.code, "ok");
    let dropped = candidate.records.len() - reply.state.records.len();
    assert!(dropped > 1 && dropped < 20);
    assert_eq!(&*reply.state.records, &candidate.records[dropped..]);
    candidate.records.make_mut().drain(..dropped - 1);
    assert!(serialized_state_len(&candidate).is_some_and(|n| n > ADMISSION_BYTES));
    let before = snapshot_on_disk(&host)?;

    let retry = enqueue(&host.cfg, "notice-20", &prompt).await?;
    assert_eq!(retry.code, "ok");
    assert_eq!(retry.state.sequence, 21);
    assert_eq!(
        enqueue(&host.cfg, "notice-20", "changed").await?.code,
        "request_conflict"
    );
    assert_eq!(snapshot_on_disk(&host)?, before);
    assert_eq!(stop(host).await?.code, "ok");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_to_empty_on_controls_and_reload_sequence() -> TestResult {
    for operation in ["goal.set", "hook.add", "reminder.add", "stop"] {
        let home = tmp_home()?;
        let mut config = cfg(home.path(), "controls")?;
        let host = start(config.clone()).await?;
        let before = apply(&host, "applied", &"<".repeat(9700), 1).await?;
        assert!(snapshot_on_disk(&host)?.len() >= 57 * 1024);
        if operation == "stop" {
            assert_eq!(stop(host).await?.code, "ok");
        } else {
            let extra = "x".repeat(4096);
            let response = call(&host.cfg, operation, |r| match operation {
                "goal.set" => r.goal = Some(goal(&extra)),
                "hook.add" => r.hook = Some(hook(&extra)),
                _ => r.reminder = Some(reminder(&extra)),
            })
            .await?;
            assert_eq!(response.code, "ok", "{operation}");
            assert_eq!(response.state.sequence, 1);
            assert!(response.state.records.is_empty(), "{operation}");
            assert_eq!(stop(host).await?.code, "ok");
        }

        let durable = SessionStore::open(&config.state_dir)?
            .read()?
            .ok_or("missing snapshot")?;
        assert_eq!(durable.sequence, 1);
        assert!(durable.stop_requested);
        if operation == "stop" {
            // Stopping reduces the serialized size of the latch.
            assert_eq!(durable.records, before.records);
        } else {
            assert!(durable.records.is_empty());
        }
        config.resume_stopped = true;
        let host = start(config).await?;
        let reloaded = status(&host.cfg).await?.state;
        assert_eq!(reloaded.records, durable.records);
        assert_eq!(reloaded.sequence, 1);
        assert_eq!(reloaded.epoch, before.epoch + 1);
        assert_eq!(
            reloaded.goal.as_ref().map(|g| &g.spec),
            durable.goal.as_ref().map(|g| &g.spec)
        );
        assert_eq!(reloaded.wake_hooks, durable.wake_hooks);
        assert_eq!(reloaded.reminders, durable.reminders);
        apply(&host, "after", "next", 2).await?;
        assert_eq!(stop(host).await?.code, "ok");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_never_evicts_a_full_queued_window() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "count-limit")?).await?;
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    for sequence in 1..=MAX_RECORDS {
        assert_eq!(
            enqueue(&host.cfg, &format!("queued-{sequence}"), "queued")
                .await?
                .code,
            "ok"
        );
    }
    let before = status(&host.cfg).await?.state;
    let durable = snapshot_on_disk(&host)?;
    let refused = enqueue(&host.cfg, "excess", "queued").await?;
    assert_eq!(refused.code, "queue_capacity_exceeded");
    assert_eq!(refused.state.sequence, MAX_RECORDS as u64);
    assert_eq!(refused.state.records, before.records);
    assert!(
        refused
            .state
            .records
            .iter()
            .all(|r| r.state == WireRecordState::Queued)
    );
    assert_eq!(snapshot_on_disk(&host)?, durable);
    assert_eq!(stop(host).await?.code, "ok");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_byte_refusal_preserves_live_queue_and_host_health() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "byte-limit")?).await?;
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let prompt = "x".repeat(29 * 1024);
    for id in ["first", "second"] {
        assert_eq!(enqueue(&host.cfg, id, &prompt).await?.code, "ok");
    }
    let before = snapshot_on_disk(&host)?;
    let saved = status(&host.cfg).await?.state;
    let refused = enqueue(&host.cfg, "third", &prompt).await?;
    assert_eq!(refused.code, "state_capacity_exceeded");
    assert_eq!(refused.state.sequence, 2);
    assert_eq!(refused.state.records, saved.records);
    assert_eq!(refused.state.fence, Some(WireFence::Held));
    assert_eq!(snapshot_on_disk(&host)?, before);

    assert_eq!(call(&host.cfg, "release", |_| {}).await?.code, "ok");
    wait_state(&host.cfg, DELIVERY_TIMEOUT, |s| {
        s.records
            .iter()
            .all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    apply(&host, "third", &prompt, 3).await?;
    assert_eq!(status(&host.cfg).await?.code, "ok");
    assert_eq!(stop(host).await?.code, "ok");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_mixed_window_delivers_queued_notices_in_order() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "mixed")?).await?;
    apply(&host, "terminal", &"x".repeat(6 * 1024), 1).await?;
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let prompt = "x".repeat(24 * 1024);
    assert_eq!(enqueue(&host.cfg, "second", &prompt).await?.code, "ok");
    let queued = enqueue(&host.cfg, "third", &prompt).await?.state;
    assert_eq!(queued.sequence, 3);
    let before = snapshot_on_disk(&host)?;
    let refused = enqueue(&host.cfg, "excess", &"x".repeat(22 * 1024)).await?;
    assert_eq!(refused.code, "state_capacity_exceeded");
    assert_eq!(refused.state.records, queued.records);
    assert_eq!(snapshot_on_disk(&host)?, before);

    let accepted = enqueue(&host.cfg, "fourth", &"x".repeat(10 * 1024)).await?;
    assert_eq!(accepted.code, "ok");
    assert_eq!(accepted.state.sequence, 4);
    assert_eq!(&accepted.state.records[..2], &queued.records[1..]);
    assert_eq!(accepted.state.records[2].sequence, 4);
    assert_eq!(accepted.state.records[2].state, WireRecordState::Queued);
    assert_eq!(call(&host.cfg, "release", |_| {}).await?.code, "ok");
    wait_state(&host.cfg, DELIVERY_TIMEOUT, |s| {
        s.records.len() == 3
            && s.records
                .iter()
                .all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    let observed = call(&host.cfg, "observe", |_| {}).await?;
    let runner = observed.runner.ok_or("missing runner observation")?;
    assert_eq!(runner.writes, 4);
    let ids = runner
        .data
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter(|line| line["kind"] == "applied")
        .filter_map(|line| line["notice"]["id"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    assert_eq!(ids, ["terminal", "second", "third", "fourth"]);
    assert_eq!(stop(host).await?.code, "ok");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_only_leading_applied_and_protect_notification_or_outbox() -> TestResult {
    for mode in [
        "ordinary",
        "notification",
        "pending-action",
        "pending-count",
    ] {
        let home = tmp_home()?;
        let config = cfg(home.path(), "retained-window")?;
        let host = start(config.clone()).await?;
        let mut seed = status(&config).await?.state;
        assert_eq!(stop(host).await?.code, "ok");
        seed.fence = Some(WireFence::Unknown);
        if mode == "notification" {
            seed.version = 4;
            seed.notice_mode = "work-reference".to_owned();
            seed.protocol = Some(ProtocolState::default());
            seed.notification = Some(GoRawJson::new(r#"{"attempts":[]}"#.to_owned())?);
        }
        if matches!(mode, "pending-action" | "pending-count") {
            let data = b"fixture".to_vec();
            seed.protocol = Some(ProtocolState {
                wire_sequence: 1,
                pending: vec![WireAction {
                    sequence: 1,
                    key: "fixture".to_owned(),
                    input_id: "retained-0".to_owned(),
                    digest: hex::encode(Sha256::digest(&data)),
                    data: GoBytes::from(data),
                    ..WireAction::default()
                }]
                .into(),
                ..ProtocolState::default()
            });
        }
        let prompt = "x".repeat(14 * 1024);
        seed.records = [
            WireRecordState::Applied,
            WireRecordState::Unknown,
            WireRecordState::Applied,
            WireRecordState::Queued,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, state)| {
            record(
                &seed,
                &format!("retained-{i}"),
                &prompt,
                i as u64 + 1,
                state,
            )
        })
        .collect::<Vec<_>>()
        .into();
        if mode == "pending-count" {
            seed.fence = Some(WireFence::Held);
            seed.records = (0..MAX_RECORDS)
                .map(|i| {
                    let state = if i == 0 {
                        WireRecordState::Applied
                    } else {
                        WireRecordState::Queued
                    };
                    record(
                        &seed,
                        &format!("retained-{i}"),
                        "fixture",
                        i as u64 + 1,
                        state,
                    )
                })
                .collect::<Vec<_>>()
                .into();
        }
        seed.sequence = seed.records.len() as u64;
        SessionStore::open(&config.state_dir)?.write(&seed)?;

        let host = start(config).await?;
        let before = snapshot_on_disk(&host)?;
        let reply = enqueue(&host.cfg, "new", &"x".repeat(12 * 1024)).await?;
        if mode != "ordinary" {
            let expected = if mode == "pending-count" {
                "queue_capacity_exceeded"
            } else {
                "state_capacity_exceeded"
            };
            assert_eq!(reply.code, expected);
            assert_eq!(reply.state.records, seed.records);
            assert_eq!(reply.state.sequence, seed.sequence);
            assert_eq!(snapshot_on_disk(&host)?, before);
        } else {
            assert_eq!(reply.code, "ok");
            assert_eq!(reply.state.sequence, 5);
            assert_eq!(&reply.state.records[..3], &seed.records[1..]);
            assert_eq!(reply.state.records[3].state, WireRecordState::Queued);
        }
        assert_eq!(reply.state.fence, seed.fence, "{mode}");
        assert_eq!(stop(host).await?.code, "ok");
    }
    Ok(())
}
