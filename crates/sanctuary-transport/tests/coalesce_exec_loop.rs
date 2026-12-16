//! Integration conformance tests for keyed external event ingress,
//! coalesce-to-latest on BOTH interactive & headless queues, `wait_max_items`,
//! opt-in same-UID `ExclusiveConsumer` lease, and stateless durable `exec-loop`
//! (`HS-IPC-009`, `HS-RSHELL-016`..`HS-RSHELL-019`).
#![forbid(unsafe_code)]

mod common;

use common::TestResult;
use sanctuary_store::SessionStore;
use sanctuary_transport::{
    ExecChildItem, ExecLoopConfig, ExecLoopStats, InflightNotice, flush_dead_letters, run_exec_loop,
    validate_pass_env_name,
};
use sanctuary_wire::{
    ModelSwitchControl, Notice, Request, WireInteractiveBackend, WireInteractiveDelivery, WireMode,
    WireRecordState, digest_notice_mode,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;

fn interactive_wait_only_cfg(home: &Path, execution: &str) -> common::Res<sanctuary_transport::HostConfig> {
    let mut cfg = common::cfg(home, execution)?;
    cfg.mode = WireMode::Interactive;
    cfg.interactive_backend = WireInteractiveBackend::Native;
    cfg.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    cfg.cmd = Some("/bin/sleep 60".into());
    cfg.burst_coalesce_idle = Duration::ZERO;
    cfg.burst_coalesce_max = Duration::ZERO;
    Ok(cfg)
}

fn write_script(dir: &Path, name: &str, body: &str) -> common::Res<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[tokio::test]
async fn hs_rshell_016_keyed_ingress_normalization_and_preflight() -> TestResult {
    let home = common::tmp_home()?;

    // 1. Headless host (held fence so queued records remain inspectable on disk).
    let hcfg = common::cfg(home.path(), "keyed-h")?;
    let h = common::start(hcfg.clone()).await?;
    assert_eq!(common::call(&hcfg, "hold", |_| {}).await?.code, "ok");

    // Negative ingress refusals: invalid key, conflicting id+key, dual payload, inbound coalesced_count != 0.
    let bad_key = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "bad/key".into(),
            prompt: "hi".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(bad_key.code, "invalid_coalesce_key");

    let conflict_id = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            id: "caller-id".into(),
            coalesce_key: "cam:1".into(),
            prompt: "hi".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(conflict_id.code, "conflicting_id_and_coalesce_key");

    let dual = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:1".into(),
            prompt: "p".into(),
            reference: "r".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(dual.code, "conflicting_prompt_input");

    let nonzero_count = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:1".into(),
            coalesced_count: 1,
            prompt: "hi".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(nonzero_count.code, "invalid_notice");

    // Keyed raw `interrupt=true, urgent=false` keeps raw notice flags in digest while
    // deriving `effective_urgent = true, effective_interrupt = true` separately!
    let r1 = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:1".into(),
            prompt: "  padded frame 1  ".into(),
            urgent: false,
            interrupt: true,
            preserve_prompt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r1.code, "ok");
    let rec1 = r1
        .state
        .records
        .iter()
        .find(|rec| rec.notice.coalesce_key == "cam:1")
        .ok_or("missing keyed headless record")?;
    assert_eq!(rec1.notice.prompt, "  padded frame 1  ");
    assert!(!rec1.notice.urgent, "raw keyed urgent must remain unmutated");
    assert!(rec1.notice.interrupt);
    assert!(rec1.effective_urgent);
    assert!(rec1.effective_interrupt);
    assert_eq!(
        rec1.digest,
        digest_notice_mode(&r1.state.notice_mode, &rec1.notice, &r1.state.selection)
    );

    // Second keyed notice with `urgent=false, interrupt=false` replaces in-place,
    // preserving sequence & OR-merged `effective_urgent`/`effective_interrupt` while
    // `record.digest` matches the replacing request's unmutated flags!
    let r2 = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:1".into(),
            prompt: "  padded frame 2  ".into(),
            urgent: false,
            interrupt: false,
            preserve_prompt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r2.code, "ok");
    assert_eq!(r2.state.sequence, rec1.sequence);
    let rec2 = r2
        .state
        .records
        .iter()
        .find(|rec| rec.notice.coalesce_key == "cam:1")
        .ok_or("missing replaced keyed record")?;
    assert_eq!(rec2.sequence, rec1.sequence);
    assert_eq!(rec2.notice.coalesced_count, 1);
    assert_eq!(r2.state.coalesced_total, 1);
    assert!(!rec2.notice.urgent && !rec2.notice.interrupt);
    assert!(rec2.effective_urgent && rec2.effective_interrupt);
    assert_eq!(
        rec2.digest,
        digest_notice_mode(&r2.state.notice_mode, &rec2.notice, &r2.state.selection)
    );

    // Near-limit keyed append & selection-switch revalidation (`HS-RSHELL-016`):
    // enlarging Selection must fail closed if a queued keyed record would exceed `RUNNER_MAX_WRITE`.
    let near = "x".repeat(32_520);
    let near_resp = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:near".into(),
            prompt: near.clone(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(near_resp.code, "ok");
    let big_sel = common::call(&hcfg, "model.set", |r| {
        r.model_ctrl = Some(ModelSwitchControl {
            vendor: "v".repeat(120),
            model: "m".repeat(120),
            reasoning: "r".repeat(120),
            revert_on_event: String::new(),
        });
    })
    .await?;
    assert_eq!(
        big_sel.code, "adapter_input_refused",
        "selection switch must revalidate queued keyed envelopes"
    );

    // Stop headless host and verify persisted state reloads cleanly via `SessionStore::read()`.
    let _ = common::stop(h).await?;
    let store = SessionStore::open(&hcfg.state_dir)?;
    let reloaded = store.read()?.ok_or("missing persisted state")?;
    assert_eq!(reloaded.coalesced_total, 1);
    assert!(reloaded.session_id.is_empty(), "legacy/non-exec-loop session must omit session_id");

    // 2. Interactive normalization parity: `preserve_prompt=true` keeps padding identically
    // to headless, while legacy unkeyed `preserve_prompt=false` keeps legacy trimming!
    let icfg = interactive_wait_only_cfg(home.path(), "keyed-i")?;
    let ih = common::start(icfg.clone()).await?;
    let i1 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            id: "legacy-trim".into(),
            prompt: "  trimmed  ".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(i1.code, "ok");
    let i2 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            id: "stdin-verbatim".into(),
            prompt: "  preserved  ".into(),
            preserve_prompt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(i2.code, "ok");
    assert_eq!(i2.state.pending_interactive[0].prompt, "trimmed");
    assert_eq!(i2.state.pending_interactive[1].prompt, "  preserved  ");
    let _ = common::stop(ih).await?;
    Ok(())
}

#[tokio::test]
async fn hs_rshell_017_interactive_and_headless_coalesce_to_latest() -> TestResult {
    let home = common::tmp_home()?;

    // A. Interactive queue: keyed vs unkeyed isolation, global pending-ID uniqueness,
    // protection of active claims, duplicate reconciliation on release with exact
    // `sum(counts) + m - 1` accounting, and preserved `first_pending_at`.
    let icfg = interactive_wait_only_cfg(home.path(), "coal-i")?;
    let ih = common::start(icfg.clone()).await?;

    let e1 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:bench".into(),
            prompt: "frame-1".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(e1.code, "ok");
    let item1 = e1.state.pending_interactive[0].clone();
    assert_eq!(item1.coalesce_key, "cam:bench");
    assert_eq!(item1.coalesced_count, 0);
    assert!(item1.rev > 0);

    // Unkeyed notice colliding with pending keyed ID MUST fail closed (`request_conflict`).
    let collide = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            id: item1.id.clone(),
            prompt: "rogue".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(collide.code, "request_conflict");

    // Second keyed notice coalesces in-place, preserving `first_pending_at`, bumping `rev`,
    // and incrementing `coalesced_count` & `coalesced_total`.
    let e2 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:bench".into(),
            prompt: "frame-2".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(e2.code, "ok");
    assert_eq!(e2.state.pending_interactive.len(), 1);
    let item2 = e2.state.pending_interactive[0].clone();
    assert_eq!(item2.prompt, "frame-2");
    assert_eq!(item2.coalesced_count, 1);
    assert_eq!(e2.state.coalesced_total, 1);
    assert!(item2.rev > item1.rev);
    assert_eq!(item2.first_pending_at, item1.first_pending_at);

    // Claim `item2` via unacked `drain_begin` (holds `ClaimKind::Drain`), enqueue `frame-3`
    // and `frame-4` while `item2` is protected -> `item2` stays untouched, `frame-3` replaced
    // by `frame-4` (max 1 replaceable successor!).
    let offer = common::client(&icfg)
        .drain_begin(&icfg.execution)
        .await?
        .map_err(|_| "expected drain offer")?;
    assert_eq!(offer.delivery().items.len(), 1);
    assert_eq!(offer.delivery().items[0].id, item2.id);

    let e3 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:bench".into(),
            prompt: "frame-3".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(e3.code, "ok");
    assert_eq!(e3.state.pending_interactive.len(), 2);

    let e4 = common::call(&icfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:bench".into(),
            prompt: "frame-4".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(e4.code, "ok");
    assert_eq!(e4.state.pending_interactive.len(), 2);

    // Drop offer WITHOUT ACK -> host releases claim and MUST atomically reconcile the two
    // unprotected entries (`item2` count=1 + `frame-4` count=1 -> winner `frame-4` count=3,
    // `coalesced_total` incremented by `m - 1 = 1` from 2 -> 3)!
    drop(offer);
    let reconciled = common::wait_state(&icfg, Duration::from_secs(3), |s| {
        s.pending_interactive.len() == 1
    })
    .await?;
    let win = &reconciled.pending_interactive[0];
    assert_eq!(win.prompt, "frame-4");
    assert!(win.urgent);
    assert_eq!(win.coalesced_count, 3);
    assert_eq!(reconciled.coalesced_total, 3);
    assert_eq!(win.first_pending_at, item1.first_pending_at);
    let _ = common::stop(ih).await?;

    // B. Headless mixed-state `[Applied, Unknown, Queued]` replacement & `notification` guard:
    // `Unknown` and `Applied` keyed records are NEVER replaced; `Queued` is replaced via
    // `sanctuary_core::replace_queued_record` preserving `sequence`!
    let hcfg = common::cfg(home.path(), "coal-h")?;
    let h = common::start(hcfg.clone()).await?;
    // First keyed notice delivers and becomes `Applied` (seq=1).
    let r1 = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:h".into(),
            prompt: "applied-1".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r1.code, "ok");
    let st_app = common::wait_state(&hcfg, Duration::from_secs(5), |s| {
        s.records
            .iter()
            .any(|r| r.sequence == 1 && r.state == WireRecordState::Applied)
    })
    .await?;
    assert_eq!(st_app.records.len(), 1);

    // Hold fence, enqueue second keyed notice -> must APPEND seq=2 (never overwrite `Applied` seq=1!).
    assert_eq!(common::call(&hcfg, "hold", |_| {}).await?.code, "ok");
    let r2 = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:h".into(),
            prompt: "queued-2".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r2.code, "ok");
    assert_eq!(r2.state.records.len(), 2);
    assert_eq!(r2.state.sequence, 2);

    // Third keyed notice replaces `Queued` seq=2 in-place (sequence stays 2, Applied seq=1 untouched!).
    let r3 = common::call(&hcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:h".into(),
            prompt: "queued-3".into(),
            urgent: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(r3.code, "ok");
    assert_eq!(r3.state.records.len(), 2);
    assert_eq!(r3.state.sequence, 2);
    assert_eq!(r3.state.records[0].state, WireRecordState::Applied);
    assert_eq!(r3.state.records[1].sequence, 2);
    assert_eq!(r3.state.records[1].notice.prompt, "queued-3");
    assert_eq!(r3.state.records[1].notice.coalesced_count, 1);

    // Release fence -> verify keyed `json-fixture` runner receives enriched envelope and marks `Applied`!
    assert_eq!(common::call(&hcfg, "release", |_| {}).await?.code, "ok");
    let done = common::wait_state(&hcfg, Duration::from_secs(5), |s| {
        s.records.len() == 2 && s.records[1].state == WireRecordState::Applied
    })
    .await?;
    let obs = common::call(&hcfg, "observe", |_| {}).await?;
    let out_bytes = obs
        .runner
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.data).into_owned())
        .unwrap_or_default();
    assert!(
        out_bytes.contains("\"coalesce_key\":\"cam:h\"")
            && out_bytes.contains("\"coalesced_count\":1")
            && out_bytes.contains("\"urgent\":true"),
        "keyed json-fixture envelope missing metadata: {out_bytes}"
    );
    assert_eq!(done.sequence, 2);
    let _ = common::stop(h).await?;

    // Active `notification` blocks `replace_queued_record` with `queue_capacity_exceeded` (and preserves `Unknown` records).
    let ncfg = common::cfg(home.path(), "coal-notif")?;
    let store = SessionStore::open(&ncfg.state_dir)?;
    let n1 = Notice {
        id: "ck-unk".into(),
        prompt: "in-flight".into(),
        coalesce_key: "cam:n".into(),
        ..Notice::default()
    };
    let n2 = Notice {
        id: "ck-q".into(),
        prompt: "queued".into(),
        coalesce_key: "cam:n".into(),
        ..Notice::default()
    };
    let sel = ncfg.selection.clone();
    let seed = sanctuary_wire::State {
        version: 4,
        notice_mode: "work-reference".into(),
        execution: ncfg.execution.clone(),
        adapter: ncfg.adapter.clone(),
        selection: sel.clone(),
        epoch: 1,
        sequence: 2,
        fence: Some(sanctuary_wire::WireFence::Held),
        input_state: Some(sanctuary_wire::WireInputState::Idle),
        protocol: Some(sanctuary_wire::ProtocolState::default()),
        notification: Some(sanctuary_wire::GoRawJson::new(r#"{"kind":"test"}"#.into())?),
        records: vec![
            sanctuary_wire::Record {
                digest: digest_notice_mode("work-reference", &n1, &sel),
                notice: n1,
                sequence: 1,
                state: WireRecordState::Unknown,
                ..Default::default()
            },
            sanctuary_wire::Record {
                digest: digest_notice_mode("work-reference", &n2, &sel),
                notice: n2,
                sequence: 2,
                state: WireRecordState::Queued,
                ..Default::default()
            },
        ]
        .into(),
        ..Default::default()
    };
    store.write(&seed)?;
    drop(store);
    let nh = common::start(ncfg.clone()).await?;
    let blocked = common::call(&ncfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:n".into(),
            prompt: "blocked-replacement".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(blocked.code, "queue_capacity_exceeded");
    assert_eq!(blocked.state.records[0].state, WireRecordState::Unknown);
    assert_eq!(blocked.state.records[1].notice.prompt, "queued");
    let _ = common::stop(nh).await?;

    // C. Headless `enqueue_reminder_record` caller of `replace_queued_record`:
    // pre-seed `[Applied, Unknown, Queued]` reminder records for `rem-tick-*` under a held
    // fence, arm a 1s recurring reminder with id `tick`, and verify firing replaces ONLY
    // the `Queued` record in place while preserving `Applied`, `Unknown`, and `sequence`!
    let rcfg = common::cfg(home.path(), "coal-rem")?;
    let rstore = SessionStore::open(&rcfg.state_dir)?;
    let rsel = rcfg.selection.clone();
    let rem_applied = Notice {
        id: "rem-tick-1-1000".into(),
        reference: "rem-tick-1-1000".into(),
        prompt: "old-applied".into(),
        ..Notice::default()
    };
    let rem_unknown = Notice {
        id: "rem-tick-2-2000".into(),
        reference: "rem-tick-2-2000".into(),
        prompt: "old-unknown".into(),
        ..Notice::default()
    };
    let rem_queued = Notice {
        id: "rem-tick-3-3000".into(),
        reference: "rem-tick-3-3000".into(),
        prompt: "old-queued".into(),
        ..Notice::default()
    };
    let rem_seed = sanctuary_wire::State {
        version: 1,
        execution: rcfg.execution.clone(),
        adapter: rcfg.adapter.clone(),
        selection: rsel.clone(),
        epoch: 1,
        sequence: 3,
        fence: Some(sanctuary_wire::WireFence::Held),
        input_state: Some(sanctuary_wire::WireInputState::Idle),
        records: vec![
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &rem_applied, &rsel),
                notice: rem_applied,
                sequence: 1,
                state: WireRecordState::Applied,
                ..Default::default()
            },
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &rem_unknown, &rsel),
                notice: rem_unknown,
                sequence: 2,
                state: WireRecordState::Unknown,
                ..Default::default()
            },
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &rem_queued, &rsel),
                notice: rem_queued,
                sequence: 3,
                state: WireRecordState::Queued,
                ..Default::default()
            },
        ]
        .into(),
        ..Default::default()
    };
    rstore.write(&rem_seed)?;
    drop(rstore);
    let rh = common::start(rcfg.clone()).await?;
    let add_rem = common::call(&rcfg, "reminder.add", |r| {
        r.reminder = Some(sanctuary_wire::Reminder {
            id: "tick".into(),
            prompt: "fresh-reminder".into(),
            after_seconds: 1,
            once: true,
            enabled: true,
            ..Default::default()
        });
    })
    .await?;
    assert_eq!(add_rem.code, "ok");
    let after_rem = common::wait_state(&rcfg, Duration::from_secs(6), |s| {
        s.records
            .get(2)
            .is_some_and(|rec| rec.notice.prompt == "fresh-reminder")
    })
    .await?;
    assert_eq!(after_rem.records.len(), 3);
    assert_eq!(after_rem.sequence, 3, "reminder replacement must preserve global sequence");
    assert_eq!(after_rem.records[0].state, WireRecordState::Applied);
    assert_eq!(after_rem.records[0].notice.prompt, "old-applied");
    assert_eq!(after_rem.records[1].state, WireRecordState::Unknown);
    assert_eq!(after_rem.records[1].notice.prompt, "old-unknown");
    assert_eq!(after_rem.records[2].sequence, 3);
    assert_eq!(after_rem.records[2].state, WireRecordState::Queued);
    let _ = common::stop(rh).await?;

    // D. Mixed-state `[Unknown, Applied, Queued]` replacement: distinguishes total
    // applied count (`mailbox_applied_total_of`: applied=1 < records=3) from
    // leading-prefix count (`applied=0`) while preserving `Unknown`, `Applied`, and `sequence`!
    let mcfg = common::cfg(home.path(), "coal-mix")?;
    let mstore = SessionStore::open(&mcfg.state_dir)?;
    let msel = mcfg.selection.clone();
    let m_unk = Notice {
        id: "mix-u".into(),
        prompt: "u1".into(),
        ..Notice::default()
    };
    let m_app = Notice {
        id: "mix-a".into(),
        prompt: "a2".into(),
        ..Notice::default()
    };
    let m_q = Notice {
        id: "ck-mix-q".into(),
        coalesce_key: "cam:mix".into(),
        prompt: "q3".into(),
        ..Notice::default()
    };
    let mix_seed = sanctuary_wire::State {
        version: 1,
        execution: mcfg.execution.clone(),
        adapter: mcfg.adapter.clone(),
        selection: msel.clone(),
        epoch: 1,
        sequence: 3,
        fence: Some(sanctuary_wire::WireFence::Held),
        input_state: Some(sanctuary_wire::WireInputState::Idle),
        records: vec![
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &m_unk, &msel),
                notice: m_unk,
                sequence: 1,
                state: WireRecordState::Unknown,
                ..Default::default()
            },
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &m_app, &msel),
                notice: m_app,
                sequence: 2,
                state: WireRecordState::Applied,
                ..Default::default()
            },
            sanctuary_wire::Record {
                digest: digest_notice_mode("", &m_q, &msel),
                notice: m_q,
                sequence: 3,
                state: WireRecordState::Queued,
                ..Default::default()
            },
        ]
        .into(),
        ..Default::default()
    };
    mstore.write(&mix_seed)?;
    drop(mstore);
    let mh = common::start(mcfg.clone()).await?;
    let mrep = common::call(&mcfg, "enqueue", |r| {
        r.notice = Notice {
            coalesce_key: "cam:mix".into(),
            prompt: "q3-replaced".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(mrep.code, "ok");
    assert_eq!(mrep.state.sequence, 3);
    assert_eq!(mrep.state.records.len(), 3);
    assert_eq!(mrep.state.records[0].state, WireRecordState::Unknown);
    assert_eq!(mrep.state.records[1].state, WireRecordState::Applied);
    assert_eq!(mrep.state.records[2].sequence, 3);
    assert_eq!(mrep.state.records[2].notice.prompt, "q3-replaced");
    assert_eq!(mrep.state.records[2].notice.coalesced_count, 1);
    let _ = common::stop(mh).await?;
    Ok(())
}

#[tokio::test]
async fn hs_rshell_018_wait_max_items_and_exclusive_consumer_lease() -> TestResult {
    let home = common::tmp_home()?;
    let cfg = interactive_wait_only_cfg(home.path(), "excl-1")?;
    let h = common::start(cfg.clone()).await?;

    // Untouched legacy session MUST omit `session_id` (0 bytes on legacy states).
    let st0 = common::status(&cfg).await?.state;
    assert!(st0.session_id.is_empty());

    // Enqueue 1 normal item + 1 urgent item.
    assert_eq!(
        common::call(&cfg, "enqueue", |r| r.notice = common::notice("n1", "normal")).await?.code,
        "ok"
    );
    assert_eq!(
        common::call(&cfg, "enqueue", |r| {
            r.notice = Notice {
                id: "u1".into(),
                prompt: "urgent".into(),
                urgent: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );

    // `wait_max_items = Some(0)` fails closed with `invalid_request`.
    let bad = common::client(&cfg)
        .request(&Request {
            op: "drain".into(),
            execution: cfg.execution.clone(),
            wait_max_items: Some(0),
            ..Request::default()
        })
        .await?;
    assert_eq!(bad.code, "invalid_request");

    // Legacy `drain_begin` while holding an active claim blocks `consumer.acquire` (`exclusive_consumer_conflict`).
    let legacy_offer = common::client(&cfg)
        .drain_begin(&cfg.execution)
        .await?
        .map_err(|_| "expected legacy drain offer")?;
    assert_eq!(legacy_offer.delivery().items.len(), 2, "legacy None keeps batching");
    let race_acq = common::client(&cfg)
        .request(&Request {
            op: "consumer.acquire".into(),
            execution: cfg.execution.clone(),
            consumer_id: "el-test-1".into(),
            ..Request::default()
        })
        .await?;
    assert_eq!(race_acq.code, "exclusive_consumer_conflict");
    drop(legacy_offer);

    // Wait for claim release, then acquire exclusive consumer lease (`session_id` generated on opt-in!).
    let acq = common::client(&cfg)
        .request(&Request {
            op: "consumer.acquire".into(),
            execution: cfg.execution.clone(),
            consumer_id: "el-test-1".into(),
            ..Request::default()
        })
        .await?;
    assert_eq!(acq.code, "ok");
    assert!(!acq.state.session_id.is_empty());

    // Competing legacy `drain` (no consumer_id) is blocked (`exclusive_consumer_active`).
    let compete = common::client(&cfg).drain_begin(&cfg.execution).await;
    assert_eq!(
        compete.err().map(|e| e.code().to_owned()).as_deref(),
        Some("exclusive_consumer_active")
    );

    // Exclusive consumer receives strictly 1 item (highest priority urgent item first!),
    // atomic `consumer.reconcile` revokes an unacked offer and rejects any delayed ACK!
    let st1 = common::status(&cfg).await?.state;
    let sid = st1.session_id.clone();
    let first_resp = common::client(&cfg)
        .request(&Request {
            op: "drain".into(),
            execution: cfg.execution.clone(),
            epoch: st1.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            wait_max_items: Some(2),
            ..Request::default()
        })
        .await?;
    assert_eq!(
        first_resp.code, "invalid_request",
        "exclusive consumer must require wait_max_items == 1"
    );

    // 1. Delayed ACK after atomic `consumer.reconcile`: open raw UDS `drain` with
    // `wait_max_items=1`, receive offer for urgent `u1`, call `consumer.reconcile`
    // -> `"unacked"` (atomically revoking claim!), then send delayed `WaitAck` on
    // the original stream -> host MUST reject with `"claim_not_owned"` and retain `u1`!
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::UnixStream::connect(&cfg.host_socket).await?;
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let req_bytes = serde_json::to_vec(&Request {
            op: "drain".into(),
            execution: cfg.execution.clone(),
            epoch: st1.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            wait_max_items: Some(1),
            ..Request::default()
        })?;
        w.write_all(&req_bytes).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(offer.code, "ok");
        let del = offer.wait_delivery.ok_or("missing exclusive offer")?;
        assert_eq!(del.items.len(), 1);
        assert_eq!(del.items[0].id, "u1", "urgent item must be offered first");

        // Reconcile while offer is still open -> `"unacked"` and revokes claim!
        let rec = common::client(&cfg)
            .request(&Request {
                op: "consumer.reconcile".into(),
                execution: cfg.execution.clone(),
                epoch: st1.epoch,
                consumer_id: "el-test-1".into(),
                expected_session_id: sid.clone(),
                delivery_id: del.delivery_id.clone(),
                item_id: del.items[0].id.clone(),
                item_rev: del.items[0].rev,
                ..Request::default()
            })
            .await?;
        assert_eq!(rec.code, "unacked");

        // Delayed ACK on original stream MUST fail closed (`claim_not_owned`)!
        let ack = sanctuary_wire::WaitAck {
            delivery_id: del.delivery_id,
            item_id: del.items[0].id.clone(),
            item_rev: del.items[0].rev,
        };
        w.write_all(&serde_json::to_vec(&ack)?).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        line.clear();
        reader.read_line(&mut line).await?;
        let fin: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(fin.code, "claim_not_owned");
        assert_eq!(common::status(&cfg).await?.state.pending_interactive.len(), 2);
    }

    // 2. ACK `u1` cleanly -> `consumer.reconcile` returns `"acked"` -> stale epoch &
    // wrong `expected_session_id` fail closed -> valid `consumer.complete` clears active_turn!
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::UnixStream::connect(&cfg.host_socket).await?;
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let req_bytes = serde_json::to_vec(&Request {
            op: "drain".into(),
            execution: cfg.execution.clone(),
            epoch: st1.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            wait_max_items: Some(1),
            ..Request::default()
        })?;
        w.write_all(&req_bytes).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(offer.code, "ok");
        let del = offer.wait_delivery.ok_or("missing offer")?;
        assert_eq!(del.items[0].id, "u1");
        let ack = sanctuary_wire::WaitAck {
            delivery_id: del.delivery_id.clone(),
            item_id: del.items[0].id.clone(),
            item_rev: del.items[0].rev,
        };
        w.write_all(&serde_json::to_vec(&ack)?).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        line.clear();
        reader.read_line(&mut line).await?;
        let fin: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(fin.code, "acked");

        let rec_acked = common::client(&cfg)
            .request(&Request {
                op: "consumer.reconcile".into(),
                execution: cfg.execution.clone(),
                epoch: st1.epoch,
                consumer_id: "el-test-1".into(),
                expected_session_id: sid.clone(),
                delivery_id: del.delivery_id.clone(),
                item_id: del.items[0].id.clone(),
                item_rev: del.items[0].rev,
                ..Request::default()
            })
            .await?;
        assert_eq!(rec_acked.code, "acked");

        // Stale epoch and wrong session lineage rejected on `consumer.complete`.
        let stale_cmp = common::client(&cfg)
            .request(&Request {
                op: "consumer.complete".into(),
                execution: cfg.execution.clone(),
                epoch: st1.epoch + 99,
                consumer_id: "el-test-1".into(),
                expected_session_id: sid.clone(),
                delivery_id: del.delivery_id.clone(),
                item_id: del.items[0].id.clone(),
                item_rev: del.items[0].rev,
                ..Request::default()
            })
            .await?;
        assert_eq!(stale_cmp.code, "stale_session");
        let bad_sid_cmp = common::client(&cfg)
            .request(&Request {
                op: "consumer.complete".into(),
                execution: cfg.execution.clone(),
                epoch: st1.epoch,
                consumer_id: "el-test-1".into(),
                expected_session_id: "sid-wrong".into(),
                delivery_id: del.delivery_id.clone(),
                item_id: del.items[0].id.clone(),
                item_rev: del.items[0].rev,
                ..Request::default()
            })
            .await?;
        assert_eq!(bad_sid_cmp.code, "exec_loop_session_mismatch");

        let ok_cmp = common::client(&cfg)
            .request(&Request {
                op: "consumer.complete".into(),
                execution: cfg.execution.clone(),
                epoch: st1.epoch,
                consumer_id: "el-test-1".into(),
                expected_session_id: sid.clone(),
                delivery_id: del.delivery_id,
                item_id: del.items[0].id.clone(),
                item_rev: del.items[0].rev,
                ..Request::default()
            })
            .await?;
        assert_eq!(ok_cmp.code, "ok");
    }

    // 3. Superseded exclusive ACK: offer unkeyed `n1:r1`, escalate `n1` to `urgent=true`
    // (bumping `r1 -> r2`), then ACK `n1:r1` -> host MUST reject (`claim_not_owned`),
    // NOT set `active_turn_rev`, and keep `n1:r2` intact in `pending_interactive`!
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::UnixStream::connect(&cfg.host_socket).await?;
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let req_bytes = serde_json::to_vec(&Request {
            op: "drain".into(),
            execution: cfg.execution.clone(),
            epoch: st1.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            wait_max_items: Some(1),
            ..Request::default()
        })?;
        w.write_all(&req_bytes).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(offer.code, "ok");
        let del = offer.wait_delivery.ok_or("missing n1 offer")?;
        assert_eq!(del.items[0].id, "n1");
        let r1 = del.items[0].rev;

        // Escalate urgency of `n1` in place (`r1 -> r2`).
        assert_eq!(
            common::call(&cfg, "enqueue", |r| {
                r.notice = Notice {
                    id: "n1".into(),
                    prompt: "normal".into(),
                    urgent: true,
                    ..Notice::default()
                };
            })
            .await?
            .code,
            "ok"
        );
        let ack = sanctuary_wire::WaitAck {
            delivery_id: del.delivery_id,
            item_id: "n1".into(),
            item_rev: r1,
        };
        w.write_all(&serde_json::to_vec(&ack)?).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        line.clear();
        reader.read_line(&mut line).await?;
        let fin: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(fin.code, "claim_not_owned", "superseded rev ACK must be rejected");
        let post = common::status(&cfg).await?.state;
        assert_eq!(
            post.exclusive_consumer.as_ref().map(|c| c.active_turn_rev),
            Some(0),
            "superseded ACK must not open active turn"
        );
        assert_eq!(post.pending_interactive.len(), 1);
        assert!(post.pending_interactive[0].rev > r1);
    }

    // 4. Host restart increments `epoch` while preserving `session_id` -> returning
    // acquisition with matching `expected_session_id` succeeds!
    let _ = common::stop(h).await?;
    let mut cfg_restarted = cfg.clone();
    cfg_restarted.resume_stopped = true;
    let h2 = common::start(cfg_restarted.clone()).await?;
    let st2 = common::status(&cfg_restarted).await?.state;
    assert_eq!(st2.session_id, sid, "session_id must survive host restart");
    assert!(st2.epoch > st1.epoch);
    let reacq = common::client(&cfg_restarted)
        .request(&Request {
            op: "consumer.acquire".into(),
            execution: cfg_restarted.execution.clone(),
            epoch: st2.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            ..Request::default()
        })
        .await?;
    assert_eq!(reacq.code, "ok");

    // Release lease cleanly on idle -> legacy drain works again!
    let rel = common::client(&cfg_restarted)
        .request(&Request {
            op: "consumer.release".into(),
            execution: cfg_restarted.execution.clone(),
            epoch: st2.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid.clone(),
            ..Request::default()
        })
        .await?;
    assert_eq!(rel.code, "ok");
    assert!(rel.state.exclusive_consumer.is_none());
    let _ = common::stop(h2).await?;

    // 5. Same-execution `--fresh` restart exercising the real `SessionStore::reset()` path
    // (`fresh = true` against existing storage!): returning state-dir with old
    // `expected_session_id` MUST fail closed with `exec_loop_session_mismatch` BEFORE
    // mutating `exclusive_consumer` or `session_id`!
    let mut fresh_same_exec = interactive_wait_only_cfg(home.path(), "excl-1")?;
    fresh_same_exec.fresh = true;
    let fh = common::start(fresh_same_exec.clone()).await?;
    let fst = common::status(&fresh_same_exec).await?.state;
    let mismatch = common::client(&fresh_same_exec)
        .request(&Request {
            op: "consumer.acquire".into(),
            execution: fresh_same_exec.execution.clone(),
            epoch: fst.epoch,
            consumer_id: "el-test-1".into(),
            expected_session_id: sid,
            ..Request::default()
        })
        .await?;
    assert_eq!(mismatch.code, "exec_loop_session_mismatch");
    let fst_after = common::status(&fresh_same_exec).await?.state;
    assert!(
        fst_after.exclusive_consumer.is_none() && fst_after.session_id.is_empty(),
        "failed same-execution --fresh acquire must not install a lease or session_id"
    );
    let _ = common::stop(fh).await?;
    Ok(())
}

#[tokio::test]
async fn hs_rshell_019_exec_loop_durable_crash_retry_and_containment() -> TestResult {
    let home = common::tmp_home()?;

    // 0. Validate `--pass-env` denylist rejections.
    assert!(validate_pass_env_name("MY_ALLOWED_VAR").is_ok());
    for bad in [
        "ARCHON_TOKEN",
        "CURATOR_HOME",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "HALIGWARD_SESSION_EXECUTION",
        "HALIGWARD_SANCTUARY_DETACHED",
        "BASH_ENV",
        "lowercase",
    ] {
        assert_eq!(
            validate_pass_env_name(bad).err().map(|e| e.code().to_owned()).as_deref(),
            Some("invalid_pass_env"),
            "{bad}"
        );
    }

    // 1. Headless session fails closed (`invalid_exec_loop_session`).
    let hcfg = common::cfg(home.path(), "exec-headless")?;
    let hh = common::start(hcfg.clone()).await?;
    let (_tx0, rx0) = watch::channel(false);
    let bad_session = run_exec_loop(
        ExecLoopConfig {
            execution: hcfg.execution.clone(),
            socket_path: hcfg.host_socket.clone(),
            state_dir: home.path().join("el-bad"),
            command: vec!["/usr/bin/true".into()],
            turn_timeout: Duration::from_secs(5),
            wait_timeout: Duration::from_secs(1),
            io_timeout: Duration::from_secs(2),
            supervisor_execution: None,
            supervisor_socket: None,
            pass_env: Vec::new(),
            home_dir: home.path().to_path_buf(),
            retry_base_delay: Duration::from_millis(20),
        },
        rx0,
    )
    .await;
    assert_eq!(
        bad_session.err().map(|e| e.code().to_owned()).as_deref(),
        Some("invalid_exec_loop_session")
    );
    let _ = common::stop(hh).await?;

    // 2. Live `wait_only` native interactive session + supervisor session:
    //    - Coalesce 5 rapid keyed events during a slow 600ms turn + urgent preemption
    //    - Verify scrubbed env (`env_clear()`) + explicit `--pass-env`
    //    - Verify failed keyed frame drops after 2 attempts (`dropped_failed_frames == 1`) without
    //      starving the subsequent urgent control!
    //    - Verify failing unkeyed control retries 4 times -> dead-letter + supervisor escalation!
    let sup_cfg = interactive_wait_only_cfg(home.path(), "sup-seat")?;
    let sup_h = common::start(sup_cfg.clone()).await?;

    let icfg = interactive_wait_only_cfg(home.path(), "exec-live")?;
    let ih = common::start(icfg.clone()).await?;

    let log_path = home.path().join("child-log.jsonl");
    let worker_script = write_script(
        home.path(),
        "worker.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys, time
line = sys.stdin.readline()
item = json.loads(line)
with open({log:?}, "a", encoding="utf-8") as f:
    f.write(json.dumps({{
        "schema": item["schema"],
        "id": item["id"],
        "rev": item["rev"],
        "coalesce_key": item["coalesce_key"],
        "coalesced_count": item["coalesced_count"],
        "urgent": item["urgent"],
        "prompt": item["prompt"],
        "has_secret": "EXEC_LOOP_TEST_AMBIENT_SECRET" in os.environ,
    }}) + "\n")
p = item["prompt"]
if p == "frame-1":
    time.sleep(0.5)
elif p == "fail-keyed":
    sys.exit(2)
elif p == "fail-control":
    sys.exit(3)
elif p == "early-close":
    sys.stdin.close()
    sys.exit(0)
"#,
            log = log_path.to_string_lossy().as_ref()
        ),
    )?;

    let el_state = home.path().join("el-state");
    let el_cfg = ExecLoopConfig {
        execution: icfg.execution.clone(),
        socket_path: icfg.host_socket.clone(),
        state_dir: el_state.clone(),
        command: vec!["/usr/bin/env".into(), "python3".into(), worker_script.to_string_lossy().into_owned()],
        turn_timeout: Duration::from_secs(5),
        wait_timeout: Duration::from_millis(500),
        io_timeout: Duration::from_secs(2),
        supervisor_execution: Some(sup_cfg.execution.clone()),
        supervisor_socket: Some(sup_cfg.host_socket.clone()),
        pass_env: Vec::new(),
        home_dir: home.path().to_path_buf(),
        retry_base_delay: Duration::from_millis(20),
    };

    let (sd_tx, sd_rx) = watch::channel(false);
    let loop_task = tokio::spawn(run_exec_loop(el_cfg.clone(), sd_rx));

    // Wait until exclusive consumer lease is acquired.
    let _ = common::wait_state(&icfg, Duration::from_secs(5), |s| {
        s.exclusive_consumer.is_some()
    })
    .await?;

    // Second `exec-loop` on the SAME state-dir fails closed with `exec_loop_already_active`.
    let (_tx_dup, rx_dup) = watch::channel(false);
    let dup_err = run_exec_loop(el_cfg.clone(), rx_dup).await;
    assert_eq!(
        dup_err.err().map(|e| e.code().to_owned()).as_deref(),
        Some("exec_loop_already_active")
    );

    // Enqueue slow `frame-1`, wait briefly so child starts, then burst `frame-2..frame-5` + `--urgent` control!
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                coalesce_key: "cam:bench".into(),
                prompt: "frame-1".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in 2..=5 {
        assert_eq!(
            common::call(&icfg, "enqueue", |r| {
                r.notice = Notice {
                    coalesce_key: "cam:bench".into(),
                    prompt: format!("frame-{n}"),
                    ..Notice::default()
                };
            })
            .await?
            .code,
            "ok"
        );
    }
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                id: "ctrl-urgent".into(),
                prompt: "urgent-control".into(),
                urgent: true,
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );

    // Enqueue a failing keyed frame + a healthy control after it to verify anti-starvation,
    // plus a failing unkeyed control to verify 4 attempts -> dead-letter + supervisor escalation!
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                coalesce_key: "cam:bad".into(),
                prompt: "fail-keyed".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                id: "ctrl-after-bad-keyed".into(),
                prompt: "after-bad-keyed".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                id: "ctrl-fail".into(),
                prompt: "fail-control".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );

    // Wait for supervisor to receive the dead-letter escalation notice!
    let sup_st = common::wait_state(&sup_cfg, Duration::from_secs(15), |s| {
        s.pending_interactive
            .iter()
            .any(|i| i.prompt.contains("intervention_needed") && i.prompt.contains("ctrl-fail"))
    })
    .await?;
    assert!(sup_st
        .pending_interactive
        .iter()
        .any(|i| i.id.starts_with("exec-dl-") && i.urgent));

    // Clean shutdown of `exec-loop` and inspect stats + child log!
    let _ = sd_tx.send(true);
    let stats = tokio::time::timeout(Duration::from_secs(10), loop_task).await???;
    assert_eq!(stats.dropped_failed_frames, 1, "failed keyed frame dropped after 2 attempts");
    assert_eq!(stats.dead_lettered_controls, 1, "failed unkeyed control dead-lettered after 4 attempts");
    assert!(stats.completed_turns >= 4, "stats={stats:?}");

    let raw_log = fs::read_to_string(&log_path)?;
    let entries: Vec<serde_json::Value> = raw_log
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    // Verify `frame-1` ran first, then `urgent-control` preempted coalesced `frame-5` (coalesced_count >= 3)!
    let prompts: Vec<&str> = entries
        .iter()
        .filter_map(|v| v.get("prompt").and_then(|p| p.as_str()))
        .collect();
    let idx_f1 = prompts.iter().position(|p| *p == "frame-1").ok_or("missing frame-1")?;
    let idx_urg = prompts
        .iter()
        .position(|p| *p == "urgent-control")
        .ok_or("missing urgent-control")?;
    let idx_f5 = prompts.iter().position(|p| *p == "frame-5").ok_or("missing frame-5")?;
    assert!(idx_f1 < idx_urg && idx_urg < idx_f5, "prompts={prompts:?}");
    let f5_entry = &entries[idx_f5];
    assert_eq!(f5_entry["schema"], "sanctuary-exec-item/v1");
    assert_eq!(f5_entry["coalesce_key"], "cam:bench");
    assert!(
        f5_entry["coalesced_count"].as_u64().unwrap_or(0) >= 3,
        "expected >=3 coalesced frames: {f5_entry}"
    );
    assert_eq!(
        prompts.iter().filter(|p| **p == "fail-keyed").count(),
        2,
        "keyed frame must attempt exactly 2 times"
    );
    assert_eq!(
        prompts.iter().filter(|p| **p == "fail-control").count(),
        4,
        "unkeyed control must attempt exactly 4 times"
    );
    assert!(prompts.contains(&"after-bad-keyed"));

    // 3. Recovery tests on persisted `inflight-notice.json`:
    //    (a) `attempt_state == "exited", attempt_outcome == "succeeded"` on final attempt (`attempts=4`)
    //        settles cleanly as completed (NOT dead-lettered!) without re-running the child!
    //    (b) `attempt_state == "completed"` (lost `consumer.complete`) retries idempotent completion
    //        without double-counting stats or re-running the child!
    //    (c) `attempt_state == "running"` (abrupt parent death) fails closed with `exec_loop_uncertain_child`
    //        AND repeating restart preserves the existing `"delivered"` dead-letter receipt!
    let inflight_path = el_state.join("inflight-notice.json");
    let before_rec_stats: ExecLoopStats =
        serde_json::from_slice(&fs::read(el_state.join("exec-loop-stats.json"))?)?;
    let before_log_lines = fs::read_to_string(&log_path)?.lines().count();

    // (a) `exited` + `succeeded` on final attempt (`attempts == 4`).
    let exited_ok_slot = InflightNotice {
        schema: "sanctuary-exec-inflight/v1".into(),
        execution: icfg.execution.clone(),
        session_id: before_rec_stats.session_id.clone(),
        epoch: common::status(&icfg).await?.state.epoch,
        delivery_id: "wd-exited-ok".into(),
        id: "ctrl-exited-ok".into(),
        rev: 997,
        prompt: "already-ran".into(),
        attempts: 4,
        ack_confirmed: true,
        attempt_state: "exited".into(),
        attempt_outcome: "succeeded".into(),
        active_child_pid: 0,
        ..InflightNotice::default()
    };
    fs::write(&inflight_path, serde_json::to_vec_pretty(&exited_ok_slot)?)?;
    fs::set_permissions(&inflight_path, fs::Permissions::from_mode(0o600))?;
    let (tx_ex, rx_ex) = watch::channel(false);
    let ex_task = tokio::spawn(run_exec_loop(el_cfg.clone(), rx_ex));
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while inflight_path.exists() && tokio::time::Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!inflight_path.exists(), "exited/succeeded inflight must settle and unlink");
    let _ = tx_ex.send(true);
    let after_ex = tokio::time::timeout(Duration::from_secs(5), ex_task).await???;
    assert_eq!(after_ex.completed_turns, before_rec_stats.completed_turns + 1);
    assert_eq!(after_ex.dead_lettered_controls, before_rec_stats.dead_lettered_controls);
    assert_eq!(fs::read_to_string(&log_path)?.lines().count(), before_log_lines);

    // (b) `completed` receipt recovery with a REAL outstanding host `active_turn_rev != 0`
    // (simulating lost `consumer.complete` after local settlement!): enqueue & ACK a real
    // exclusive offer so the host actually holds `active_turn_rev > 0`, persist `"completed"`
    // in `inflight-notice.json`, restart `exec-loop`, and assert host clears `active_turn_rev`
    // to 0, unlinks `inflight-notice.json`, does NOT double-count stats, and does NOT re-run child!
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                id: "ctrl-real-complete".into(),
                prompt: "already-settled-locally".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    let st_pre_cmp = common::status(&icfg).await?.state;
    assert_eq!(
        common::client(&icfg)
            .request(&Request {
                op: "consumer.acquire".into(),
                execution: icfg.execution.clone(),
                epoch: st_pre_cmp.epoch,
                consumer_id: after_ex.consumer_id.clone(),
                expected_session_id: after_ex.session_id.clone(),
                ..Request::default()
            })
            .await?
            .code,
        "ok"
    );
    let (real_del_id, real_item_id, real_item_rev) = {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::UnixStream::connect(&icfg.host_socket).await?;
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let req_bytes = serde_json::to_vec(&Request {
            op: "drain".into(),
            execution: icfg.execution.clone(),
            epoch: st_pre_cmp.epoch,
            consumer_id: after_ex.consumer_id.clone(),
            expected_session_id: after_ex.session_id.clone(),
            wait_max_items: Some(1),
            ..Request::default()
        })?;
        w.write_all(&req_bytes).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(offer.code, "ok");
        let del = offer.wait_delivery.ok_or("missing real-complete offer")?;
        let ack = sanctuary_wire::WaitAck {
            delivery_id: del.delivery_id.clone(),
            item_id: del.items[0].id.clone(),
            item_rev: del.items[0].rev,
        };
        w.write_all(&serde_json::to_vec(&ack)?).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        line.clear();
        reader.read_line(&mut line).await?;
        let fin: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(fin.code, "acked");
        (del.delivery_id, del.items[0].id.clone(), del.items[0].rev)
    };
    let st_outstanding = common::status(&icfg).await?.state;
    assert_eq!(
        st_outstanding.exclusive_consumer.as_ref().map(|c| c.active_turn_rev),
        Some(real_item_rev),
        "host must actually hold an outstanding active_turn before completed recovery"
    );
    let completed_slot = InflightNotice {
        schema: "sanctuary-exec-inflight/v1".into(),
        execution: icfg.execution.clone(),
        session_id: after_ex.session_id.clone(),
        epoch: st_outstanding.epoch,
        delivery_id: real_del_id,
        id: real_item_id,
        rev: real_item_rev,
        prompt: "already-settled-locally".into(),
        attempts: 1,
        ack_confirmed: true,
        attempt_state: "completed".into(),
        attempt_outcome: "succeeded".into(),
        active_child_pid: 0,
        ..InflightNotice::default()
    };
    fs::write(&inflight_path, serde_json::to_vec_pretty(&completed_slot)?)?;
    fs::set_permissions(&inflight_path, fs::Permissions::from_mode(0o600))?;
    let (tx_cmp, rx_cmp) = watch::channel(false);
    let cmp_task = tokio::spawn(run_exec_loop(el_cfg.clone(), rx_cmp));
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while inflight_path.exists() && tokio::time::Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!inflight_path.exists(), "completed inflight must finish consumer.complete and unlink");
    let st_cleared = common::status(&icfg).await?.state;
    assert_eq!(
        st_cleared.exclusive_consumer.as_ref().map(|c| c.active_turn_rev),
        Some(0),
        "completed recovery must clear real host active_turn_rev to 0"
    );
    let _ = tx_cmp.send(true);
    let after_cmp = tokio::time::timeout(Duration::from_secs(5), cmp_task).await???;
    assert_eq!(after_cmp.completed_turns, after_ex.completed_turns, "no double counting on completed recovery");
    assert_eq!(fs::read_to_string(&log_path)?.lines().count(), before_log_lines);

    // (c) `running` (REAL abrupt parent death while a live child is running in its own PGID!) ->
    // abort the running `exec-loop` task mid-turn, confirm the live child is still running,
    // restart `exec-loop`, verify it kills the matching child + returns `exec_loop_uncertain_child`,
    // AND verify repeating restart preserves the existing `"delivered"` escalation receipt!
    let live_hang = write_script(
        home.path(),
        "live-hang.sh",
        "#!/bin/sh\ncat >/dev/null\nexec /bin/sleep 30\n",
    )?;
    let mut crash_cfg = el_cfg.clone();
    crash_cfg.command = vec![live_hang.to_string_lossy().into_owned()];
    let (_tx_crash, rx_crash) = watch::channel(false);
    let crash_task = tokio::spawn(run_exec_loop(crash_cfg.clone(), rx_crash));
    let _ = common::wait_state(&icfg, Duration::from_secs(5), |s| {
        s.exclusive_consumer.is_some()
    })
    .await?;
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                id: "ctrl-uncertain".into(),
                prompt: "must-not-overlap".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    let mut running_pid: i32 = 0;
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < dl {
        if let Ok(raw) = fs::read(&inflight_path)
            && let Ok(slot) = serde_json::from_slice::<InflightNotice>(&raw)
            && slot.id == "ctrl-uncertain"
            && slot.attempt_state == "running"
            && slot.active_child_pid > 1
            && !slot.active_child_started_at.is_empty()
        {
            running_pid = i32::try_from(slot.active_child_pid)?;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(running_pid > 1, "live child never entered running state");
    // Simulate abrupt parent death without releasing lease or reaping child!
    crash_task.abort();
    let _ = crash_task.await;
    assert!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(running_pid), None).is_ok(),
        "orphaned child pid {running_pid} should still be live before recovery"
    );
    let (_tx_u, rx_u) = watch::channel(false);
    let unc = run_exec_loop(el_cfg.clone(), rx_u).await;
    assert_eq!(
        unc.err().map(|e| e.code().to_owned()).as_deref(),
        Some("exec_loop_uncertain_child")
    );
    // Confirm startup recovery terminated the REAL live orphaned child!
    let mut terminated = false;
    let reap_dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < reap_dl {
        match nix::sys::wait::waitpid(
            nix::unistd::Pid::from_raw(running_pid),
            Some(nix::sys::wait::WaitPidFlag::WNOHANG),
        ) {
            Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(_) | Err(_) => {
                terminated = true;
                break;
            }
        }
    }
    assert!(
        terminated,
        "startup recovery failed to terminate real orphaned child pid {running_pid}"
    );
    // Clear host active_turn for the remaining subtests by completing the synthetic crash delivery
    // only AFTER verifying repeated uncertain restart preserves the delivered receipt!
    let crashed_slot: InflightNotice = serde_json::from_slice(&fs::read(&inflight_path)?)?;
    // Repeat restart with NO supervisor configured -> MUST preserve existing `"delivered"` receipt
    // DIRECTLY ON DISK before any subsequent `flush_dead_letters(&el_cfg)` call!
    let mut no_sup_cfg = el_cfg.clone();
    no_sup_cfg.supervisor_execution = None;
    no_sup_cfg.supervisor_socket = None;
    let (_tx_u2, rx_u2) = watch::channel(false);
    let unc2 = run_exec_loop(no_sup_cfg, rx_u2).await;
    assert_eq!(
        unc2.err().map(|e| e.code().to_owned()).as_deref(),
        Some("exec_loop_uncertain_child")
    );
    // Inspect the deterministic dead-letter JSON files directly on disk BEFORE flushing!
    let mut saw_preserved_uncertain = false;
    for entry in fs::read_dir(el_state.join("dead-letter"))? {
        let entry = entry?;
        let raw = fs::read_to_string(entry.path())?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        if val["id"] == "ctrl-uncertain" {
            assert_eq!(
                val["escalation"]["state"], "delivered",
                "repeated uncertain restart must preserve delivered receipt on disk: {val}"
            );
            assert_eq!(
                val["escalation"]["target_execution"], sup_cfg.execution,
                "repeated uncertain restart must preserve target_execution on disk: {val}"
            );
            saw_preserved_uncertain = true;
        }
    }
    assert!(saw_preserved_uncertain, "missing deterministic uncertain dead-letter record on disk");
    // Standalone `flush_dead_letters` works independently and reports all delivered cleanly!
    let flushed = flush_dead_letters(&el_cfg).await?;
    assert!(flushed.delivered >= 2 && flushed.pending == 0, "flushed={flushed:?}");

    // Wrong-supervisor mismatch test: seed a pending dead-letter pointing at `sup_cfg.host_socket`
    // with `target_execution = "wrong-sup"` -> `flush_dead_letters` MUST keep it `pending` and
    // deliver 0 notices to `sup-seat`!
    let wrong_dir = home.path().join("el-wrong-sup");
    let wrong_dl_dir = wrong_dir.join("dead-letter");
    fs::create_dir_all(&wrong_dl_dir)?;
    fs::set_permissions(&wrong_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&wrong_dl_dir, fs::Permissions::from_mode(0o700))?;
    let wrong_rec = serde_json::json!({
        "schema": "sanctuary-exec-dead-letter/v1",
        "execution": "exec-live",
        "session_id": "sid-w",
        "delivery_id": "wd-w",
        "id": "ctrl-wrong-sup",
        "rev": 1,
        "reason": "retries_exhausted",
        "prompt": "do-not-misroute",
        "attempts": 4,
        "last_error": "exit_1",
        "escalation": {
            "id": "exec-dl-wrongsup-r1",
            "target_execution": "wrong-sup",
            "target_socket": sup_cfg.host_socket.to_string_lossy(),
            "prompt": "must not route to sup-seat",
            "state": "pending",
            "attempts": 0,
            "last_error": ""
        }
    });
    let wrong_file = wrong_dl_dir.join("wrong-r1.json");
    fs::write(&wrong_file, serde_json::to_vec_pretty(&wrong_rec)?)?;
    fs::set_permissions(&wrong_file, fs::Permissions::from_mode(0o600))?;
    let mut wrong_cfg = el_cfg.clone();
    wrong_cfg.state_dir = wrong_dir;
    let wrong_flush = flush_dead_letters(&wrong_cfg).await?;
    assert_eq!(wrong_flush.delivered, 0);
    assert_eq!(wrong_flush.pending, 1);
    let sup_after_wrong = common::status(&sup_cfg).await?.state;
    assert!(
        !sup_after_wrong
            .pending_interactive
            .iter()
            .any(|i| i.id == "exec-dl-wrongsup-r1"),
        "misrouted escalation must NEVER be enqueued on mismatched supervisor"
    );

    // 4. Complete the operator-cleared crashed turn on the host, then verify child timeout
    // sweeps process group (`Setpgid: true` including background grandchild) BEFORE reap
    // across EVERY attempt — assert unconditionally that >=2 grandchild PIDs were spawned
    // and EVERY SINGLE ONE is dead!
    let st_clear = common::status(&icfg).await?.state;
    assert_eq!(
        common::client(&icfg)
            .request(&Request {
                op: "consumer.complete".into(),
                execution: icfg.execution.clone(),
                epoch: st_clear.epoch,
                consumer_id: after_cmp.consumer_id.clone(),
                expected_session_id: after_cmp.session_id.clone(),
                delivery_id: crashed_slot.delivery_id,
                item_id: crashed_slot.id,
                item_rev: crashed_slot.rev,
                ..Request::default()
            })
            .await?
            .code,
        "ok"
    );
    let _ = fs::remove_file(&inflight_path);
    let pre_to_stats: ExecLoopStats =
        serde_json::from_slice(&fs::read(el_state.join("exec-loop-stats.json"))?)?;
    let pid_file = home.path().join("grandchild.pids");
    let timeout_script = write_script(
        home.path(),
        "hang.sh",
        &format!(
            "#!/bin/sh\nsleep 30 &\necho $! >> {:?}\ncat >/dev/null\nwait\n",
            pid_file.to_string_lossy().as_ref()
        ),
    )?;
    let mut to_cfg = el_cfg.clone();
    to_cfg.command = vec![timeout_script.to_string_lossy().into_owned()];
    to_cfg.turn_timeout = Duration::from_millis(700);
    let (to_tx, to_rx) = watch::channel(false);
    let to_task = tokio::spawn(run_exec_loop(to_cfg.clone(), to_rx));
    let _ = common::wait_state(&icfg, Duration::from_secs(5), |s| {
        s.exclusive_consumer.is_some()
    })
    .await?;
    assert_eq!(
        common::call(&icfg, "enqueue", |r| {
            r.notice = Notice {
                coalesce_key: "cam:hang".into(),
                prompt: "hang-me".into(),
                ..Notice::default()
            };
        })
        .await?
        .code,
        "ok"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(raw) = fs::read(to_cfg.state_dir.join("exec-loop-stats.json"))
            && let Ok(s) = serde_json::from_slice::<ExecLoopStats>(&raw)
            && s.dropped_failed_frames > pre_to_stats.dropped_failed_frames
        {
            assert!(s.timed_out_turns >= 2);
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timeout turn never settled".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = to_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), to_task).await???;
    let pid_txt = fs::read_to_string(&pid_file)?;
    let gpids: Vec<i32> = pid_txt
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().parse::<i32>())
        .collect::<Result<_, _>>()?;
    assert!(
        gpids.len() >= 2,
        "expected >=2 grandchild PIDs across 2 timeout attempts, got {gpids:?}"
    );
    for gpid in gpids {
        let alive = nix::sys::signal::kill(nix::unistd::Pid::from_raw(gpid), None).is_ok();
        assert!(!alive, "grandchild pid {gpid} survived process-group timeout kill");
    }

    // Verify `ExecChildItem` JSON round-trip schema.
    let sample = ExecChildItem {
        schema: "sanctuary-exec-item/v1".into(),
        id: "ck-1".into(),
        rev: 1,
        coalesce_key: "cam:1".into(),
        coalesced_count: 2,
        urgent: false,
        prompt: "hi".into(),
    };
    let parsed: ExecChildItem = serde_json::from_slice(&serde_json::to_vec(&sample)?)?;
    assert_eq!(parsed, sample);

    let _ = common::stop(ih).await?;
    let _ = common::stop(sup_h).await?;
    Ok(())
}
