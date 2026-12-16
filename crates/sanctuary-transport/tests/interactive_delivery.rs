//! Interactive delivery policy (`auto` vs `wait_only`) and attached-human
//! input cooldown integration tests (`DIR-078` P0 wait-only addendum).

mod common;
use common::*;
use sanctuary_transport::{DEFAULT_ATTACH_INPUT_COOLDOWN, WaitResult, build_up_launch};
use sanctuary_wire::{
    AttachFrame, GoBytes, LaunchSpec, Notice, WireInputState, WireInteractiveBackend,
    WireInteractiveDelivery, WireMode,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

fn pty_recorder_cmd(log_path: &Path) -> String {
    // Disables echo/canonical buffering so raw bytes written to the PTY slave
    // (including bracketed pastes and single keystrokes like <Esc> or 'a') are
    // captured immediately, while printing a clean empty prompt `❯ ` on stdout.
    format!(
        "stty raw -echo 2>/dev/null || true; printf 'ready\\r\\n\\342\\235\\257 \\r\\n'; exec cat >> '{}'",
        log_path.display()
    )
}

async fn read_log(path: &Path) -> Res<Vec<u8>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Box::new(e)),
    }
}

async fn wait_log_contains(path: &Path, needle: &[u8], timeout: Duration) -> Res<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    loop {
        let bytes = read_log(path).await?;
        if bytes.windows(needle.len()).any(|w| w == needle) {
            return Ok(bytes);
        }
        if Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for {:?} in PTY log; got {:?}",
                String::from_utf8_lossy(needle),
                String::from_utf8_lossy(&bytes)
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

// Claim (DIR-078 P0): in `wait_only` mode on a real native PTY seat whose
// prompt is `input_empty` and `wait_subscribers == 0`, queued notices
// (including `--interrupt`) MUST write zero bytes to the PTY across repeated
// supervision ticks, persist `interactive_delivery = "wait_only"` in
// `state.json`, and deliver cleanly out-of-band once a Tier-1 `wait`
// subscriber connects (still with zero PTY bytes written).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_only_zero_waiters_writes_zero_pty_bytes_then_delivers_via_wait() -> TestResult {
    let home = tmp_home()?;
    let log_path = home.path().join("pty-in.log");
    let mut c = cfg(home.path(), "wait-only-seat")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    c.cmd = Some(pty_recorder_cmd(&log_path));
    c.poll_interval = Duration::from_millis(25);
    c.input_state = Some(WireInputState::Idle);
    let host = start(c).await?;

    // Wait for the child to paint its empty prompt and the host to observe Idle.
    let st = wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.input_state == Some(WireInputState::Idle)
            && s.interactive_delivery == Some(WireInteractiveDelivery::WaitOnly)
    })
    .await?;
    assert_eq!(st.wait_subscribers, 0);

    // Verify `state.json` on disk persists `interactive_delivery: "wait_only"`.
    let raw_state = tokio::fs::read_to_string(host.cfg.state_dir.join("state.json")).await?;
    assert!(
        raw_state.contains(r#""interactive_delivery":"wait_only""#)
            || raw_state.contains(r#""interactive_delivery": "wait_only""#),
        "state.json missing wait_only: {raw_state}"
    );

    // Enqueue both a normal notice and an --interrupt notice with 0 waiters.
    assert_eq!(
        enqueue(&host.cfg, "wo-1", "normal queued notice").await?.code,
        "ok"
    );
    let interrupt_notice = Notice {
        id: "wo-2".to_owned(),
        reference: "wo-2".to_owned(),
        prompt: "urgent interrupt notice".to_owned(),
        urgent: true,
        interrupt: true,
        ..Notice::default()
    };
    assert_eq!(
        call(&host.cfg, "enqueue", |r| r.notice = interrupt_notice).await?.code,
        "ok"
    );

    // Let many 25ms supervision ticks run; ZERO bytes may touch the PTY.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let bytes = read_log(&log_path).await?;
    assert!(
        bytes.is_empty(),
        "wait_only wrote unexpected PTY bytes with 0 waiters: {bytes:?}"
    );
    let queued = status(&host.cfg).await?.state;
    assert_eq!(queued.pending_interactive.len(), 2);

    // Connect a Tier-1 `wait` subscriber and verify clean out-of-band delivery.
    let delivered = client(&host.cfg)
        .wait("wait-only-seat", Duration::from_secs(10))
        .await?;
    match delivered {
        WaitResult::Delivered { delivery, state } => {
            assert!(delivery.combined.contains("normal queued notice"));
            assert!(delivery.combined.contains("urgent interrupt notice"));
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("wait_only did not deliver to Tier-1 waiter".into()),
    }
    let bytes_after = read_log(&log_path).await?;
    assert!(
        bytes_after.is_empty(),
        "wait_only wrote PTY bytes after wait delivery: {bytes_after:?}"
    );

    stop(host).await?;
    Ok(())
}

// Claim (DIR-078 P0): in `auto` mode, an attached human typing into the PTY
// via `serve_attach` defers Tier-2 `flush_interactive()` for
// `attach_input_cooldown` (default 15s), writing ZERO Tier-2 paste bytes while
// the cooldown is active, and delivers cleanly once the cooldown expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_mode_attach_input_cooldown_defers_tier2_paste_then_delivers() -> TestResult {
    assert_eq!(DEFAULT_ATTACH_INPUT_COOLDOWN, Duration::from_secs(15));
    let home = tmp_home()?;
    let log_path = home.path().join("pty-auto.log");
    let mut c = cfg(home.path(), "auto-cooldown-seat")?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Native;
    c.interactive_delivery = WireInteractiveDelivery::Auto;
    c.attach_input_cooldown = Duration::from_millis(900);
    c.cmd = Some(pty_recorder_cmd(&log_path));
    c.poll_interval = Duration::from_millis(25);
    c.input_state = Some(WireInputState::Idle);
    let host = start(c).await?;

    wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.input_state == Some(WireInputState::Idle)
    })
    .await?;

    // Attach over real UDS (matching 40x120 PTY dims so non-SIGWINCH `cat`
    // retains its prompt rows) and send one human keystroke (`h`).
    let (resp, mut stream) = client(&host.cfg)
        .attach_stream("auto-cooldown-seat", 40, 120)
        .await?;
    assert_eq!(resp.code, "ok");
    stream
        .send_frame(&AttachFrame {
            kind: "input".to_owned(),
            data: GoBytes::from(b"h".to_vec()),
            ..AttachFrame::default()
        })
        .await?;
    wait_log_contains(&log_path, b"h", Duration::from_secs(5)).await?;
    stream
        .send_frame(&AttachFrame {
            kind: "detach".to_owned(),
            ..AttachFrame::default()
        })
        .await?;
    drop(stream);

    // Immediately enqueue a notice while still inside the attach-input cooldown.
    assert_eq!(
        enqueue(&host.cfg, "cd-1", "deferred_until_cooldown_expires")
            .await?
            .code,
        "ok"
    );

    // While inside the cooldown window (< 900ms), Tier-2 paste MUST NOT fire.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let during = read_log(&log_path).await?;
    assert_eq!(
        during, b"h",
        "Tier-2 pasted during attach-input cooldown: {:?}",
        String::from_utf8_lossy(&during)
    );
    assert_eq!(status(&host.cfg).await?.state.pending_interactive.len(), 1);

    // Once the cooldown expires, Tier-2 paste delivers cleanly to the empty prompt.
    let after = wait_log_contains(
        &log_path,
        b"deferred_until_cooldown_expires",
        Duration::from_secs(5),
    )
    .await?;
    assert!(
        after
            .windows(b"\x1b[200~deferred_until_cooldown_expires\x1b[201~".len())
            .any(|w| w == b"\x1b[200~deferred_until_cooldown_expires\x1b[201~"),
        "expected bracketed paste after cooldown, got {after:?}"
    );
    wait_state(&host.cfg, Duration::from_secs(5), |s| {
        s.pending_interactive.is_empty()
    })
    .await?;

    stop(host).await?;
    Ok(())
}

// Claim (DIR-078 P0): `build_up_launch` forwards `--interactive-delivery` for
// interactive `native` and `tmux` specs while preserving `--cmd` as the final
// argument for native launches, and omits it when empty.
#[test]
fn up_launch_forwards_interactive_delivery_before_cmd() -> TestResult {
    let home = Path::new("/tmp/sanctuary-home");
    let spec = serde_json::from_value::<LaunchSpec>(serde_json::json!({
        "version": "launch-spec/v1",
        "seat": "cto",
        "harness": "agy",
        "interactive_delivery": "wait_only"
    }))?
    .validate()?;

    let native = build_up_launch(home, "haligward", &spec, "native", None, Path::new("/tmp"), &[]);
    let idx = native
        .sanctuary_args
        .windows(2)
        .position(|w| w == ["--interactive-delivery", "wait_only"])
        .ok_or("missing --interactive-delivery wait_only in native launch")?;
    let cmd_idx = native
        .sanctuary_args
        .iter()
        .position(|a| a == "--cmd")
        .ok_or("missing --cmd")?;
    assert!(idx + 2 <= cmd_idx, "delivery flag must precede --cmd: {:?}", native.sanctuary_args);
    assert_eq!(cmd_idx + 2, native.sanctuary_args.len(), "--cmd value must remain last");

    let tmux = build_up_launch(home, "haligward", &spec, "tmux", None, Path::new("/tmp"), &[]);
    assert!(
        tmux.sanctuary_args
            .windows(2)
            .any(|w| w == ["--interactive-delivery", "wait_only"]),
        "missing --interactive-delivery wait_only in tmux launch: {:?}",
        tmux.sanctuary_args
    );
    Ok(())
}
