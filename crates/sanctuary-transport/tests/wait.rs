//! Tier-1 `wait` two-phase delivery (HS-RSHELL-004) and non-starvation.

mod common;
use common::*;
use sanctuary_transport::WaitResult;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

async fn wait_for_waiters(cfg: &sanctuary_transport::HostConfig, n: i64) -> TestResult {
    wait_state(cfg, Duration::from_secs(10), |s| s.wait_subscribers >= n).await?;
    Ok(())
}

// Claim: a notice enqueued while a waiter is registered is offered as a
// WaitDelivery, removed only after the matching WaitAck (`acked`), and is
// not delivered to the headless runner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_phase_ack_removes_items() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-ack")?).await?;
    let c = client(&host.cfg);
    let waiter = tokio::spawn(async move { c.wait("wait-ack", Duration::from_secs(20)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "w1", "hello waiter").await?.code, "ok");
    match waiter.await?? {
        WaitResult::Delivered { delivery, state } => {
            assert_eq!(delivery.combined, "hello waiter");
            assert!(state.pending_interactive.is_empty());
            assert!(state.records.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("expected delivery".into()),
    }
    stop(host).await?;
    Ok(())
}

// Claim: a waiter that disconnects after receiving a delivery without ACK
// leaves the items queued; the next waiter receives the same items.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unacked_disconnect_retains_items() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-drop")?).await?;
    let mut raw = tokio::net::UnixStream::connect(&host.cfg.host_socket).await?;
    raw.write_all(b"{\"op\":\"wait\",\"execution\":\"wait-drop\",\"wait_timeout_ms\":20000}\n").await?;
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "keep", "must survive").await?.code, "ok");
    let mut reader = BufReader::new(raw);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
    assert!(offer.wait_delivery.is_some());
    drop(reader);
    let st = wait_state(&host.cfg, Duration::from_secs(10), |s| s.wait_subscribers == 0).await?;
    assert_eq!(st.pending_interactive.len(), 1);
    let again = client(&host.cfg).wait("wait-drop", Duration::from_secs(10)).await?;
    assert!(matches!(again, WaitResult::Delivered { ref delivery, .. } if delivery.combined == "must survive"));
    stop(host).await?;
    Ok(())
}

// Claim: 16 blocked waiters do not consume RPC slots or starve `status`; the
// 17th waiter is refused with `wait_capacity_exceeded`; an idle wait returns
// `Timeout` (positive control for the timeout path).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_not_starved_by_waiters() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-cap")?).await?;
    let mut waiters = Vec::new();
    for _ in 0..16 {
        let c = client(&host.cfg);
        waiters.push(tokio::spawn(async move { c.wait("wait-cap", Duration::from_secs(30)).await }));
    }
    wait_for_waiters(&host.cfg, 16).await?;
    let started = Instant::now();
    for _ in 0..40 {
        assert_eq!(status(&host.cfg).await?.code, "ok");
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    let refused = client(&host.cfg).wait("wait-cap", Duration::from_secs(1)).await;
    assert!(matches!(refused, Err(ref e) if e.code() == "wait_capacity_exceeded"));
    for w in &waiters {
        w.abort();
    }
    wait_state(&host.cfg, Duration::from_secs(10), |s| s.wait_subscribers == 0).await?;
    let idle = client(&host.cfg).wait("wait-cap", Duration::from_millis(300)).await?;
    assert!(matches!(idle, WaitResult::Timeout { .. }));
    stop(host).await?;
    Ok(())
}

// Claim: with the fence `Held`, a parked waiter is NOT offered the queued
// item (it times out and the item stays queued); after `release`, a waiter
// receives exactly that item (positive control: the gate is the fence, not
// a broken queue).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_withheld_while_fence_held() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-held")?).await?;
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let c = client(&host.cfg);
    let parked = tokio::spawn(async move { c.wait("wait-held", Duration::from_millis(1500)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "held-1", "not while held").await?.code, "ok");
    match parked.await?? {
        WaitResult::Timeout { state } => assert_eq!(state.pending_interactive.len(), 1),
        WaitResult::Delivered { .. } => return Err("delivered through a held fence".into()),
    }
    let c = client(&host.cfg);
    let waiter = tokio::spawn(async move { c.wait("wait-held", Duration::from_secs(15)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(call(&host.cfg, "release", |_| {}).await?.code, "ok");
    match waiter.await?? {
        WaitResult::Delivered { delivery, state } => {
            assert_eq!(delivery.combined, "not while held");
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("release did not unblock the waiter".into()),
    }
    stop(host).await?;
    Ok(())
}

// Claim: a security-stopped session never hands queued items to a Tier-1
// waiter: the wait times out and the item remains queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_withheld_after_security_stop() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "wait-sec")?;
    c.input_state = Some(sanctuary_wire::WireInputState::SecurityStop);
    let host = start(c).await?;
    assert!(status(&host.cfg).await?.state.security_stopped);
    let cl = client(&host.cfg);
    let parked = tokio::spawn(async move { cl.wait("wait-sec", Duration::from_millis(1500)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "sec-1", "never after security stop").await?.code, "ok");
    assert_eq!(status(&host.cfg).await?.state.pending_interactive.len(), 1);
    match parked.await?? {
        WaitResult::Timeout { state } => assert_eq!(state.pending_interactive.len(), 1),
        WaitResult::Delivered { .. } => return Err("delivered after security stop".into()),
    }
    stop(host).await?;
    Ok(())
}

// Regression test for BUG-005 (P0-C): a ControlClient constructed with
// Duration::ZERO I/O timeout calling wait() with Duration::ZERO (unlimited
// wait) must fall back to DEFAULT_IO_TIMEOUT for connect/write/ACK instead of
// failing immediately with `host_response_unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_with_zero_io_and_unlimited_wait_timeout_delivers_and_acks() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-zero-io")?).await?;
    let c = sanctuary_transport::ControlClient::unix(&host.cfg.host_socket, Duration::ZERO);
    assert!(
        !c.timeout().is_zero(),
        "ControlClient::unix must normalize Duration::ZERO I/O timeout"
    );
    let waiter = tokio::spawn(async move { c.wait("wait-zero-io", Duration::ZERO).await });
    let outcome: TestResult = async {
        wait_for_waiters(&host.cfg, 1).await?;
        assert_eq!(enqueue(&host.cfg, "z1", "unlimited wait works").await?.code, "ok");
        match tokio::time::timeout(Duration::from_secs(10), waiter).await??? {
            WaitResult::Delivered { delivery, state } => {
                assert_eq!(delivery.combined, "unlimited wait works");
                assert!(state.pending_interactive.is_empty());
                Ok(())
            }
            WaitResult::Timeout { .. } => Err("expected delivery".into()),
        }
    }
    .await;
    let stop_res = stop(host).await;
    outcome?;
    stop_res?;
    Ok(())
}

// Regression test for BUG-022: a queue of 11 large notices (~31 KiB total,
// reproducing the live CTO deadlock where `state + items + combined > 64 KiB`
// caused `ipc::encode` to fail and close the socket with `host_response_unknown`)
// must drain cleanly across bounded `<= MAX_FRAME_BYTES` batches with zero
// loss, zero duplicates, and preserved FIFO order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_drains_large_multi_item_queue_across_bounded_batches() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-batch")?).await?;
    // Hold fence and park a waiter so all 11 notices route into
    // `pending_interactive` without flushing until we drain them.
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let c = client(&host.cfg);
    let parked = tokio::spawn(async move { c.wait("wait-batch", Duration::from_secs(30)).await });
    wait_for_waiters(&host.cfg, 1).await?;

    let mut expected = Vec::new();
    for i in 0..11usize {
        let id = format!("b-{i:02}");
        let fill = char::from(b'a' + u8::try_from(i).unwrap_or(0));
        let prompt = format!(
            "[batch-{i:02}] {}{}",
            "<\"&>\n".repeat(40),
            fill.to_string().repeat(2700)
        );
        let resp = enqueue(&host.cfg, &id, &prompt).await?;
        assert_eq!(resp.code, "ok", "enqueue {id} failed: {}", resp.code);
        expected.push(prompt);
    }
    assert_eq!(status(&host.cfg).await?.state.pending_interactive.len(), 11);

    parked.abort();
    wait_state(&host.cfg, Duration::from_secs(10), |s| s.wait_subscribers == 0).await?;
    assert_eq!(call(&host.cfg, "release", |_| {}).await?.code, "ok");

    // Verify unacked disconnect on batch 1 retains all 11 items and emits a
    // wire frame strictly <= MAX_FRAME_BYTES.
    {
        let mut raw = tokio::net::UnixStream::connect(&host.cfg.host_socket).await?;
        raw.write_all(b"{\"op\":\"wait\",\"execution\":\"wait-batch\",\"wait_timeout_ms\":10000}\n")
            .await?;
        let mut reader = BufReader::new(raw);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        assert!(!line.is_empty(), "server closed socket without sending offer");
        assert!(
            line.len() <= sanctuary_wire::MAX_FRAME_BYTES,
            "offer frame exceeded MAX_FRAME_BYTES: {}",
            line.len()
        );
        let offer: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(offer.code, "ok");
        let wd = offer.wait_delivery.ok_or("missing wait_delivery")?;
        assert!(!wd.items.is_empty());
        assert!(
            wd.items.len() < 11,
            "expected multi-batch split on 11 large items, got all {}",
            wd.items.len()
        );
    }
    wait_state(&host.cfg, Duration::from_secs(10), |s| s.wait_subscribers == 0).await?;
    assert_eq!(status(&host.cfg).await?.state.pending_interactive.len(), 11);

    // Drain sequentially via ControlClient::wait until empty.
    let mut delivered = Vec::new();
    let mut batches = 0usize;
    loop {
        match client(&host.cfg)
            .wait("wait-batch", Duration::from_millis(400))
            .await?
        {
            WaitResult::Delivered { delivery, .. } => {
                assert!(!delivery.items.is_empty());
                assert!(!delivery.combined.is_empty());
                for item in delivery.items.iter() {
                    delivered.push(item.prompt.clone());
                }
                batches += 1;
            }
            WaitResult::Timeout { state } => {
                assert!(state.pending_interactive.is_empty());
                break;
            }
        }
    }
    assert!(batches >= 2, "expected >=2 batches, got {batches}");
    assert_eq!(delivered, expected);
    assert!(status(&host.cfg).await?.state.pending_interactive.is_empty());
    stop(host).await?;
    Ok(())
}

// Regression test for BUG-022: a single near-MAX_NOTICE_PAYLOAD item (32,700 B)
// and a single heavily JSON-escaped item (9,000 `<` chars -> 54,000 JSON bytes)
// followed by another item must both deliver cleanly via `wait` with lossless
// `items` and client-reconstructed `combined`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_delivers_single_near_max_and_escaped_notices() -> TestResult {
    let home = tmp_home()?;
    let host = start(cfg(home.path(), "wait-max")?).await?;

    // 1. Single near-MAX_NOTICE_PAYLOAD ASCII notice (32,700 B).
    let max_ascii = "m".repeat(32_700);
    let c = client(&host.cfg);
    let waiter = tokio::spawn(async move { c.wait("wait-max", Duration::from_secs(15)).await });
    wait_for_waiters(&host.cfg, 1).await?;
    assert_eq!(enqueue(&host.cfg, "max1", &max_ascii).await?.code, "ok");
    match waiter.await?? {
        WaitResult::Delivered { delivery, state } => {
            assert_eq!(delivery.items.len(), 1);
            assert_eq!(delivery.items[0].prompt, max_ascii);
            assert_eq!(delivery.combined, max_ascii);
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("near-max ASCII notice timed out".into()),
    }

    // 2. Heavily JSON-escaped notice (`<` -> `\u003c`, 54,000 JSON bytes) + trailing notice.
    assert_eq!(call(&host.cfg, "hold", |_| {}).await?.code, "ok");
    let c = client(&host.cfg);
    let parked = tokio::spawn(async move { c.wait("wait-max", Duration::from_secs(30)).await });
    wait_for_waiters(&host.cfg, 1).await?;

    let escaped = "<".repeat(9_000);
    assert_eq!(enqueue(&host.cfg, "esc1", &escaped).await?.code, "ok");
    assert_eq!(enqueue(&host.cfg, "esc2", "after-escaped").await?.code, "ok");
    parked.abort();
    wait_state(&host.cfg, Duration::from_secs(10), |s| s.wait_subscribers == 0).await?;
    assert_eq!(call(&host.cfg, "release", |_| {}).await?.code, "ok");

    match client(&host.cfg).wait("wait-max", Duration::from_secs(10)).await? {
        WaitResult::Delivered { delivery, state } => {
            assert_eq!(delivery.items.len(), 1);
            assert_eq!(delivery.items[0].prompt, escaped);
            assert_eq!(delivery.combined, escaped);
            assert_eq!(state.pending_interactive.len(), 1);
        }
        WaitResult::Timeout { .. } => return Err("escaped notice batch 1 timed out".into()),
    }
    match client(&host.cfg).wait("wait-max", Duration::from_secs(10)).await? {
        WaitResult::Delivered { delivery, state } => {
            assert_eq!(delivery.items.len(), 1);
            assert_eq!(delivery.items[0].prompt, "after-escaped");
            assert_eq!(delivery.combined, "after-escaped");
            assert!(state.pending_interactive.is_empty());
        }
        WaitResult::Timeout { .. } => return Err("trailing notice batch 2 timed out".into()),
    }

    stop(host).await?;
    Ok(())
}
