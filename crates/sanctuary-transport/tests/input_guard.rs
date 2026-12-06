//! Pre-submit hot-reloadable `input_guard` E2E tests (`DIR-074`): verifies
//! `enqueue`/`send`, `WakeHooks`, `reminders`, and hot-reload on live hosts.

mod common;
use common::*;
use sanctuary_wire::{GoSlice, Reminder, WakeHook, WireRecordState};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_guard_blocks_warns_and_hot_reloads_across_enqueue_hooks_and_reminders() -> TestResult {
    let home = tmp_home()?;
    let guard_cfg = home.path().join("unstuck.toml");
    std::fs::write(
        &guard_cfg,
        r#"
[input_guard]
enabled = true

[[input_guard.rules]]
id = "no-poison-submit"
harness = "*"
match = "(?i)poison-trigger"
action = "block"
message = "Rephrase before forwarding to harness."

[[input_guard.rules]]
id = "warn-soft-submit"
harness = "*"
match = "(?i)soft-caution"
action = "warn"
message = "Double-check wording."
"#,
    )?;

    let mut target_cfg = cfg(home.path(), "guard-target")?;
    target_cfg.unstuck_config = Some(guard_cfg.clone());
    let target = start(target_cfg).await?;

    let mut source_cfg = cfg(home.path(), "guard-source")?;
    source_cfg.unstuck_config = Some(guard_cfg.clone());
    let source = start(source_cfg).await?;

    // 1. Blocked enqueue/send is refused with soft actionable notice and zero records written.
    let blocked = enqueue(&source.cfg, "blk-1", "please send poison-trigger now").await?;
    assert!(
        blocked.code.starts_with("input_guard_blocked:"),
        "expected input_guard_blocked, got: {}",
        blocked.code
    );
    assert!(blocked.code.contains("no-poison-submit"));
    assert!(blocked.code.contains("Rephrase before forwarding"));
    assert!(status(&source.cfg).await?.state.records.is_empty());

    // 2. Warn enqueue/send is forwarded and logged to host.log.
    let warned = enqueue(&source.cfg, "warn-1", "please check soft-caution now").await?;
    assert_eq!(warned.code, "ok");
    wait_state(&source.cfg, Duration::from_secs(5), |s| {
        s.records
            .iter()
            .any(|r| r.notice.id == "warn-1" && r.state == WireRecordState::Applied)
    })
    .await?;

    // 3. Blocked WakeHook is suppressed before forwarding to target seat.
    let hook = WakeHook {
        id: "hk-blocked".into(),
        events: GoSlice::from(vec!["intervention_needed".into()]),
        target_execution: "guard-target".into(),
        prompt_template: "escalate poison-trigger to supervisor".into(),
        once: false,
        ..WakeHook::default()
    };
    assert_eq!(
        call(&source.cfg, "hook.add", |r| r.hook = Some(hook)).await?.code,
        "ok"
    );
    assert_eq!(call(&source.cfg, "hold", |_| {}).await?.code, "ok");
    wait_state(&source.cfg, Duration::from_secs(5), |s| {
        s.wake_hooks
            .iter()
            .any(|h| h.id == "hk-blocked" && h.last_delivery_error.contains("input_guard_blocked"))
    })
    .await?;
    assert!(
        status(&target.cfg).await?.state.records.is_empty(),
        "blocked WakeHook must not forward into target seat"
    );

    // 4. Blocked Reminder is suppressed before enqueueing into records.
    assert_eq!(call(&source.cfg, "release", |_| {}).await?.code, "ok");
    let rem = Reminder {
        id: "rem-blocked".into(),
        prompt: "periodic poison-trigger check".into(),
        after_seconds: 1,
        once: true,
        enabled: true,
        ..Reminder::default()
    };
    assert_eq!(
        call(&source.cfg, "reminder.add", |r| r.reminder = Some(rem))
            .await?
            .code,
        "ok"
    );
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let st = status(&source.cfg).await?.state;
    assert!(
        !st.records
            .iter()
            .any(|r| r.notice.prompt.contains("poison-trigger")),
        "blocked reminder must not be enqueued"
    );

    // 5. Hot-reload: replacing unstuck.toml on disk updates live enforcement without restart.
    std::fs::write(
        &guard_cfg,
        r#"
[input_guard]
enabled = true

[[input_guard.rules]]
id = "reloaded-rule"
harness = "*"
match = "(?i)newly-blocked"
action = "block"
message = "Hot-reloaded block."
"#,
    )?;
    let now_allowed = enqueue(&source.cfg, "post-reload-ok", "poison-trigger now allowed").await?;
    assert_eq!(now_allowed.code, "ok");
    let now_blocked = enqueue(&source.cfg, "post-reload-blk", "contains newly-blocked").await?;
    assert!(
        now_blocked.code.starts_with("input_guard_blocked:"),
        "hot-reloaded rule must block, got: {}",
        now_blocked.code
    );
    assert!(now_blocked.code.contains("reloaded-rule"));

    // Verify structured host.log records exist for blocked + warned events.
    let host_log = std::fs::read_to_string(source.cfg.state_dir.join("host.log"))?;
    assert!(host_log.contains("input_guard event=blocked source=enqueue rule=no-poison-submit"));
    assert!(host_log.contains("input_guard event=warn source=enqueue rule=warn-soft-submit"));
    assert!(host_log.contains("input_guard event=blocked source=wake_hook:hk-blocked"));
    assert!(host_log.contains("input_guard event=blocked source=reminder:rem-blocked"));

    // 6. Auto-discovery from Sanctuary home_dir/unstuck.toml when unstuck_config is None.
    let auto_host = start(cfg(home.path(), "guard-auto")?).await?;
    let auto_blocked = enqueue(&auto_host.cfg, "auto-blk", "contains newly-blocked").await?;
    assert!(
        auto_blocked.code.starts_with("input_guard_blocked:"),
        "expected home_dir/unstuck.toml auto-discovery to block, got: {}",
        auto_blocked.code
    );
    stop(auto_host).await?;

    stop(source).await?;
    stop(target).await?;
    Ok(())
}
