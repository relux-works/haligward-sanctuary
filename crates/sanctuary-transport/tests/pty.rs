//! Native PTY backend lifecycle and attach streaming (HS-RSHELL-007.3).

mod common;
use common::*;
use sanctuary_transport::{AttachClientStream, run_host};
use sanctuary_wire::{AttachFrame, GoBytes, WireMode, WireScrollMode};
use std::time::{Duration, Instant};

async fn read_until(stream: &mut AttachClientStream, needle: &str, limit: Duration) -> Res<String> {
    let deadline = Instant::now() + limit;
    let mut seen = String::new();
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), stream.recv_frame()).await {
            Ok(Ok(Some(frame))) => {
                seen.push_str(&String::from_utf8_lossy(&frame.data));
                if seen.contains(needle) {
                    return Ok(seen);
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(Box::new(e)),
            Err(_) => {}
        }
    }
    Err(format!("never saw {needle:?}; got {seen:?}").into())
}

fn input(text: &str) -> AttachFrame {
    AttachFrame { kind: "input".to_owned(), data: GoBytes::from(text.as_bytes().to_vec()), ..AttachFrame::default() }
}

async fn wait_for_scrollback(cfg: &sanctuary_transport::HostConfig, marker: &str) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let obs = call(cfg, "observe", |_| {}).await?;
            if obs
                .runner
                .is_some_and(|r| String::from_utf8_lossy(&r.data).contains(marker))
            {
                return Ok::<(), Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    Ok(())
}

async fn attach(host: &Running, execution: &str, rows: u16, cols: u16) -> Res<AttachClientStream> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match client(&host.cfg).attach_stream(execution, rows, cols).await {
                Ok((resp, stream)) if resp.code == "ok" => return Ok(stream),
                Ok((resp, _)) => return Err(resp.code.into()),
                Err(e) if e.code() == "attach_in_use" => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(Box::new(e) as Box<dyn std::error::Error>),
            }
        }
    })
    .await?
}

async fn live_resize(stream: &mut AttachClientStream, rows: u16, cols: u16) -> TestResult {
    stream
        .send_frame(&AttachFrame {
            kind: "resize".to_owned(),
            rows,
            cols,
            ..AttachFrame::default()
        })
        .await?;
    Ok(())
}

async fn detach(mut stream: AttachClientStream) -> TestResult {
    stream
        .send_frame(&AttachFrame {
            kind: "detach".to_owned(),
            ..AttachFrame::default()
        })
        .await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = stream.recv_frame().await? {
            if frame.kind == "detach" {
                return Ok::<(), Box<dyn std::error::Error>>(());
            }
        }
        Err("missing detach response".into())
    })
    .await??;
    Ok(())
}

async fn read_briefly(stream: &mut AttachClientStream) -> Res<String> {
    let mut seen = String::new();
    // Include any delayed duplicate signal output in the assertions.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    while let Ok(result) = tokio::time::timeout_at(deadline, stream.recv_frame()).await {
        let frame = result?.ok_or("attach closed during redraw")?;
        seen.push_str(&String::from_utf8_lossy(&frame.data));
    }
    Ok(seen)
}

async fn read_redraw(stream: &mut AttachClientStream, marker: &str) -> Res<String> {
    let mut seen = read_until(stream, marker, Duration::from_secs(10)).await?;
    seen.push_str(&read_briefly(stream).await?);
    Ok(seen)
}

// Claim: attach streams PTY output, forwards input, applies TIOCSWINSZ
// resize (seen by `stty size` in the child), refuses a second concurrent
// attach, and `detach` ends the stream; `stop` then terminates the PTY child
// and returns from `run_host`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_pty_attach_and_stop() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some("PS1='pty$ ' exec /bin/sh".to_owned());
    let host = start(c).await?;
    let pid = status(&host.cfg).await?.state.runner_pid;
    assert!(pid > 1);
    let (resp, mut stream) = client(&host.cfg).attach_stream("pty", 24, 80).await?;
    assert_eq!(resp.code, "ok");
    assert_eq!(
        resp.state.interactive_scroll_mode,
        Some(WireScrollMode::Passthrough)
    );
    stream.send_frame(&input("echo hel''lo-pty\n")).await?;
    read_until(&mut stream, "hello-pty", Duration::from_secs(10)).await?;
    let busy = client(&host.cfg).attach_stream("pty", 24, 80).await;
    assert_eq!(busy.err().map(|e| e.code().to_owned()).as_deref(), Some("attach_in_use"));
    stream
        .send_frame(&AttachFrame { kind: "resize".to_owned(), rows: 33, cols: 101, ..AttachFrame::default() })
        .await?;
    stream.send_frame(&input("stty size\n")).await?;
    read_until(&mut stream, "33 101", Duration::from_secs(10)).await?;
    stream.send_frame(&AttachFrame { kind: "detach".to_owned(), ..AttachFrame::default() }).await?;
    read_until(&mut stream, "", Duration::from_secs(5)).await.ok();
    stop(host).await?;
    let gone = nix::sys::signal::kill(nix::unistd::Pid::from_raw(i32::try_from(pid)?), None).is_err();
    assert!(gone, "PTY child {pid} still alive after stop");
    Ok(())
}

// Claim: when the PTY child exits on its own, the host loop exits too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pty_child_exit_closes_host() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty-exit")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some("sleep 1".to_owned());
    let host = start(c).await?;
    tokio::time::timeout(Duration::from_secs(10), host.handle).await???;
    assert!(!host.cfg.host_socket.exists());
    Ok(())
}

// Claim: interactive native mode without a command fails closed
// (`invalid_interactive_command`) and leaves no socket behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_requires_command() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty-nocmd")?;
    c.mode = WireMode::Interactive;
    let err = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(err.err().map(|e| e.code().to_owned()).as_deref(), Some("invalid_interactive_command"));
    assert!(!c.host_socket.exists());
    Ok(())
}

// Claim: the tmux backend fails closed with `tmux_unavailable` when tmux is
// not on PATH (never a silent no-op).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tmux_missing_fails_closed() -> TestResult {
    let home = tmp_home()?;
    let fx = write_fixture(home.path(), &serde_json::json!({"execution": "tm", "home": home.path(), "mode": "interactive", "backend": "tmux", "cmd": "true"}))?;
    let out = std::process::Command::new(fixture_bin()).arg("host").arg(&fx).env("PATH", "/nonexistent").output()?;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tmux_unavailable"));
    Ok(())
}

// A TUI in a separate PGID gets exactly one SIGWINCH for each size change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_resizes_running_nested_pgid_tui_on_initial_and_live_resize() -> TestResult {
    let home = tmp_home()?;
    let script_path = home.path().join("nested_tui.py");
    let script = r#"import fcntl, os, signal, struct, sys, termios, time

def winsize():
    buf = fcntl.ioctl(0, termios.TIOCGWINSZ, b'\x00' * 8)
    r, c, _, _ = struct.unpack('HHHH', buf)
    return r, c

pid = os.fork()
if pid == 0:
    os.setpgrp()
    fd = os.open('/dev/tty', os.O_RDONLY)
    os.close(fd)
    count = [0]
    def on_winch(_sig, _frame):
        count[0] += 1
        r, c = winsize()
        sys.stdout.write(f'REDRAW#{count[0]}:{r}x{c}\n')
        sys.stdout.flush()
    signal.signal(signal.SIGWINCH, on_winch)
    r, c = winsize()
    sys.stdout.write(f'READY:{r}x{c}\n')
    sys.stdout.flush()
    while True:
        time.sleep(10)
else:
    os.waitpid(pid, 0)
"#;
    std::fs::write(&script_path, script)?;

    let mut c = cfg(home.path(), "pty-winch")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(format!("exec python3 -u {}", script_path.display()));
    let host = start(c).await?;

    wait_for_scrollback(&host.cfg, "READY:40x120\r\n").await?;

    let mut stream = attach(&host, "pty-winch", 45, 201).await?;
    assert_eq!(
        read_redraw(&mut stream, "REDRAW#1:45x201\r\n").await?,
        "READY:40x120\r\nREDRAW#1:45x201\r\n"
    );

    live_resize(&mut stream, 55, 180).await?;
    assert_eq!(
        read_redraw(&mut stream, "REDRAW#2:55x180\r\n").await?,
        "REDRAW#2:55x180\r\n"
    );
    live_resize(&mut stream, 55, 180).await?;
    assert_eq!(read_briefly(&mut stream).await?, "");
    detach(stream).await?;

    let mut stream = attach(&host, "pty-winch", 55, 180).await?;
    assert_eq!(
        read_redraw(&mut stream, "REDRAW#2:55x180\r\n").await?,
        "READY:40x120\r\nREDRAW#1:45x201\r\nREDRAW#2:55x180\r\n"
    );
    detach(stream).await?;

    let mut stream = attach(&host, "pty-winch", 50, 160).await?;
    assert_eq!(
        read_redraw(&mut stream, "REDRAW#3:50x160\r\n").await?,
        "READY:40x120\r\nREDRAW#1:45x201\r\nREDRAW#2:55x180\r\nREDRAW#3:50x160\r\n"
    );
    detach(stream).await?;
    stop(host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_replay_and_resize_settles_at_latest_without_oscillation() -> TestResult {
    let home = tmp_home()?;
    let script_path = home.path().join("redraw.py");
    let script = r#"import fcntl, os, signal, struct, termios

winch_count = 0
def on_winch(_sig, _frame):
    global winch_count
    winch_count += 1
    buf = fcntl.ioctl(0, termios.TIOCGWINSZ, b'\x00' * 8)
    r, c, _, _ = struct.unpack('HHHH', buf)
    os.write(1, f'\x1b[?2026h\x1b[2J\x1b[HRESIZED_{r}x{c}\nWINCH_COUNT={winch_count}\nFINAL_LATEST_MSG\n\x1b[?2026l'.encode())

signal.signal(signal.SIGWINCH, on_winch)
for i in range(8):
    os.write(1, f'\x1b[3J\x1b[2J\x1b[Hhistory\nOLD_FRAME_{i}\nLATEST_PRE_RESIZE\n'.encode())
while True:
    signal.pause()
"#;
    std::fs::write(&script_path, script)?;

    let mut c = cfg(home.path(), "pty-redraw")?;
    c.mode = WireMode::Interactive;
    c.scroll_mode = "native".parse()?;
    c.cmd = Some(format!("exec python3 -u {}", script_path.display()));
    let host = start(c).await?;
    assert_eq!(
        status(&host.cfg).await?.state.interactive_scroll_mode,
        Some(WireScrollMode::Native)
    );
    wait_for_scrollback(&host.cfg, "OLD_FRAME_7\r\nLATEST_PRE_RESIZE\r\n").await?;

    for _ in 0..2 {
        let mut stream = attach(&host, "pty-redraw", 55, 180).await?;
        let seen = read_redraw(&mut stream, "FINAL_LATEST_MSG\r\n\x1b[?2026l").await?;
        assert_eq!(
            seen,
            "\x1b[?2026h\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[2J\x1b[HRESIZED_55x180\r\nWINCH_COUNT=1\r\nFINAL_LATEST_MSG\r\n\x1b[?2026l"
        );
        detach(stream).await?;
    }
    stop(host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_preserves_plain_scrollback_at_any_size() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty-lines")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(
        r#"trap 'printf "resize line\n"' WINCH
printf "first line\n  second\tline\n\nlast line\n"
while IFS= read -r line; do :; done"#
            .to_owned(),
    );
    let host = start(c).await?;
    let lines = "first line\r\n  second\tline\r\n\r\nlast line\r\n";
    wait_for_scrollback(&host.cfg, lines).await?;

    for (rows, cols) in [(40, 120), (0, 120), (55, 180), (55, 180)] {
        let mut stream = attach(&host, "pty-lines", rows, cols).await?;
        let expected = if rows == 55 {
            format!("{lines}resize line\r\n")
        } else {
            lines.to_owned()
        };
        assert_eq!(read_redraw(&mut stream, &expected).await?, expected);
        detach(stream).await?;
    }
    stop(host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_lifecycle_logging_and_write_timeout_resilience() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty-log")?;
    c.mode = WireMode::Interactive;
    // Short RPC io_timeout (150ms) with default 30s attach_write_timeout:
    // momentary client read pauses > io_timeout must NOT silently drop attach.
    c.io_timeout = Duration::from_millis(150);
    c.cmd = Some(
        "echo READY; while IFS= read -r line; do echo \"ECHO:$line\"; done".to_owned(),
    );
    let host = start(c).await?;
    wait_for_scrollback(&host.cfg, "READY").await?;

    // 1. Clean detach logs attached + disconnected reason=detach, surviving a 350ms pause (> 150ms io_timeout).
    let mut stream = attach(&host, "pty-log", 40, 120).await?;
    let _ = read_until(&mut stream, "READY", Duration::from_secs(5)).await?;
    tokio::time::sleep(Duration::from_millis(350)).await;
    stream
        .send_frame(&AttachFrame {
            kind: "input".into(),
            data: GoBytes::from(b"alive\n".to_vec()),
            ..AttachFrame::default()
        })
        .await?;
    let echoed = read_until(&mut stream, "ECHO:alive", Duration::from_secs(5)).await?;
    assert!(echoed.contains("ECHO:alive"));
    detach(stream).await?;

    // 2. Abrupt client drop logs disconnected reason=eof.
    let stream_eof = attach(&host, "pty-log", 40, 120).await?;
    drop(stream_eof);
    let log_path = host.cfg.state_dir.join("host.log");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        if content.contains("reason=eof") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "missing reason=eof in host.log: {content}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Unknown frame kind logs disconnected reason=decode_err.
    let mut stream_bad = attach(&host, "pty-log", 40, 120).await?;
    stream_bad
        .send_frame(&AttachFrame {
            kind: "bogus_kind".into(),
            ..AttachFrame::default()
        })
        .await?;
    let _ = stream_bad.recv_frame().await;
    drop(stream_bad);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        if content.contains("reason=decode_err") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "missing reason=decode_err in host.log: {content}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 4. Host stop while attached logs disconnected reason=shutdown.
    let mut stream_stop = attach(&host, "pty-log", 40, 120).await?;
    let _ = read_until(&mut stream_stop, "READY", Duration::from_secs(5)).await?;
    stop(host).await?;
    drop(stream_stop);

    let meta = std::fs::metadata(&log_path)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let log = std::fs::read_to_string(&log_path)?;
    assert!(log.contains("attach event=attached execution=pty-log"), "{log}");
    assert!(log.contains("attach event=disconnected execution=pty-log reason=detach"), "{log}");
    assert!(log.contains("attach event=disconnected execution=pty-log reason=eof"), "{log}");
    assert!(log.contains("attach event=disconnected execution=pty-log reason=decode_err"), "{log}");
    assert!(log.contains("attach event=disconnected execution=pty-log reason=shutdown"), "{log}");

    // 5. Short attach_write_timeout triggers disconnected reason=send_timeout on stalled reader.
    let mut c_stall = cfg(home.path(), "pty-stall")?;
    c_stall.mode = WireMode::Interactive;
    c_stall.attach_write_timeout = Duration::from_millis(120);
    c_stall.cmd = Some(
        "echo READY; while IFS= read -r _; do python3 -c \"import sys; sys.stdout.write('X' * 524288); sys.stdout.flush()\"; done"
            .to_owned(),
    );
    let stall_host = start(c_stall).await?;
    wait_for_scrollback(&stall_host.cfg, "READY").await?;
    let mut stall_stream = attach(&stall_host, "pty-stall", 40, 120).await?;
    let _ = read_until(&mut stall_stream, "READY", Duration::from_secs(5)).await?;
    // Trigger >512 KiB burst without reading from `stall_stream` so socket send buffer blocks.
    stall_stream
        .send_frame(&AttachFrame {
            kind: "input".into(),
            data: GoBytes::from(b"burst\n".to_vec()),
            ..AttachFrame::default()
        })
        .await?;
    let stall_log_path = stall_host.cfg.state_dir.join("host.log");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let content = std::fs::read_to_string(&stall_log_path).unwrap_or_default();
        if content.contains("reason=send_timeout") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "missing reason=send_timeout in host.log: {content}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(stall_stream);
    stop(stall_host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_attach_output_still_allows_input_and_detach() -> TestResult {
    let home = tmp_home()?;
    let burst_done = home.path().join("burst-done");
    let received = home.path().join("received");
    let mut c = cfg(home.path(), "pty-backpressure")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(format!(
        "echo READY; read -r start; /bin/dd if=/dev/zero bs=65536 count=32 2>/dev/null; \
         touch '{}'; IFS= read -r line; printf %s \"$line\" > '{}'; exec /bin/sleep 20",
        burst_done.display(), received.display()
    ));
    let host = start(c).await?;
    let mut stream = attach(&host, "pty-backpressure", 40, 120).await?;
    read_until(&mut stream, "READY", Duration::from_secs(5)).await?;
    stream.send_frame(&input("burst\n")).await?;
    let result = async {
        tokio::time::timeout(Duration::from_secs(6), async {
            while !burst_done.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await?;
        // Keep the read half open and unread through both acknowledgements.
        tokio::time::timeout(Duration::from_secs(2), async {
            stream.send_frame(&input("after-burst\n")).await?;
            while std::fs::read(&received).unwrap_or_default() != b"after-burst" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            stream.send_frame(&AttachFrame { kind: "detach".into(), ..Default::default() }).await?;
            let log = host.cfg.state_dir.join("host.log");
            while !std::fs::read_to_string(&log)?.contains("execution=pty-backpressure reason=detach") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }).await?
    }.await;
    drop(stream);
    stop(host).await?;
    result
}

// Regression test (DIR-081): a child that enables DECSET 2004 once at boot
// (even via a combined private-mode CSI `\x1b[?25;2004h`) and later clears the
// screen (`\x1b[2J`, both before attach and on SIGWINCH redraw) MUST still
// deliver `\x1b[?2004h` to newly attached clients; once the child disables
// DECSET 2004 (`\x1b[?1004;2004l`), subsequent attaches MUST NOT emit
// `\x1b[?2004h`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_replays_bracketed_paste_across_redraws_and_respects_disable() -> TestResult {
    let home = tmp_home()?;
    let script_path = home.path().join("bp_child.py");
    let script = r#"import os, select, signal, sys, termios, tty

fd = sys.stdin.fileno()
tty.setraw(fd)

def on_winch(_sig, _frame):
    # Full-screen redraw WITHOUT re-emitting ?2004h.
    os.write(1, b'\x1b[?2026h\x1b[2J\x1b[HREDRAW_AFTER_WINCH\r\n\x1b[?2026l')

signal.signal(signal.SIGWINCH, on_winch)
# Enable bracketed paste via combined CSI once at boot, then clear screen.
os.write(1, b'\x1b[?25;2004hboot banner\r\n\x1b[2J\x1b[HREADY_BP_ON\r\n')

buf = b''
while True:
    r, _, _ = select.select([fd], [], [], 0.2)
    if not r:
        continue
    chunk = os.read(fd, 4096)
    if not chunk:
        break
    buf += chunk
    if b'\x1b[200~hello\nworld\x1b[201~' in buf:
        buf = b''
        os.write(1, b'PASTE_RECEIVED\r\n')
    if b'DISABLE_NOW' in buf:
        buf = b''
        os.write(1, b'\x1b[?1004;2004l\x1b[2J\x1b[HREADY_BP_OFF\r\n')
"#;
    std::fs::write(&script_path, script)?;

    let mut c = cfg(home.path(), "pty-bp")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(format!("exec python3 -u {}", script_path.display()));
    let host = start(c).await?;
    wait_for_scrollback(&host.cfg, "READY_BP_ON").await?;

    // 1. Same-size attach (no resize): boot ?2004h was stripped by \x1b[2J, so
    //    attach replay MUST re-emit \x1b[?2004h!
    let mut s1 = attach(&host, "pty-bp", 40, 120).await?;
    let out1 = read_until(&mut s1, "\x1b[?2004h", Duration::from_secs(5)).await?;
    assert!(out1.contains("READY_BP_ON"), "{out1:?}");
    assert!(out1.ends_with("\x1b[?2004h"), "{out1:?}");
    detach(s1).await?;

    // 2. Resizing attach triggers full-screen SIGWINCH redraw without ?2004h:
    //    attach replay MUST still emit \x1b[?2004h, and an atomic bracketed
    //    paste input frame reaches the child verbatim.
    let mut s2 = attach(&host, "pty-bp", 50, 140).await?;
    let out2 = read_until(&mut s2, "\x1b[?2004h", Duration::from_secs(5)).await?;
    assert!(out2.contains("REDRAW_AFTER_WINCH"), "{out2:?}");
    assert!(out2.ends_with("\x1b[?2004h"), "{out2:?}");
    s2.send_frame(&AttachFrame {
        kind: "input".into(),
        data: GoBytes::from(b"\x1b[200~hello\nworld\x1b[201~".to_vec()),
        ..AttachFrame::default()
    })
    .await?;
    let pasted = read_until(&mut s2, "PASTE_RECEIVED", Duration::from_secs(5)).await?;
    assert!(pasted.contains("PASTE_RECEIVED"), "{pasted:?}");

    // Trigger combined DECSET 2004 disable (\x1b[?1004;2004l) + screen clear.
    s2.send_frame(&AttachFrame {
        kind: "input".into(),
        data: GoBytes::from(b"DISABLE_NOW".to_vec()),
        ..AttachFrame::default()
    })
    .await?;
    let disabled = read_until(&mut s2, "READY_BP_OFF", Duration::from_secs(5)).await?;
    assert!(disabled.contains("READY_BP_OFF"), "{disabled:?}");
    detach(s2).await?;

    // 3. Re-attach after ?2004l: replay MUST NOT contain \x1b[?2004h!
    let mut s3 = attach(&host, "pty-bp", 50, 140).await?;
    let out3 = read_redraw(&mut s3, "READY_BP_OFF\r\n").await?;
    assert!(out3.contains("READY_BP_OFF"), "{out3:?}");
    assert!(
        !out3.contains("\x1b[?2004h"),
        "attach emitted ?2004h after child disabled it: {out3:?}"
    );
    detach(s3).await?;

    stop(host).await?;
    Ok(())
}

// Regression test for BUG-023 (secondary symptom): `observe` on a native PTY
// whose scrollback exceeds MAX_FRAME_BYTES (>128 KiB) must return `code=ok`
// with the bounded newest tail instead of failing with `host_response_unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observe_bounds_large_native_replay_within_frame_limit() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "pty-obs-big")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(
        "/bin/sh -c 'i=0; while [ $i -lt 1600 ]; do printf \"line-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n\" $i; i=$((i+1)); done; printf \"OBSERVE_TAIL_OK\\n\"; sleep 30'"
            .into(),
    );
    let host = start(c).await?;
    wait_for_scrollback(&host.cfg, "OBSERVE_TAIL_OK").await?;
    let obs = call(&host.cfg, "observe", |_| {}).await?;
    assert_eq!(obs.code, "ok");
    let data = obs.runner.ok_or("missing runner")?.data;
    let text = String::from_utf8_lossy(&data);
    assert!(text.contains("OBSERVE_TAIL_OK"), "missing tail marker in bounded observe");
    stop(host).await?;
    Ok(())
}

// Regression test for BUG-023 (primary): Tier-2 auto-paste fires cleanly on a
// native PTY displaying a real Antigravity CLI (`agy` 1.5.26) idle screen
// (after exiting alt-screen trust modal + Kitty keyboard CSI + mode
// placeholder), while still refusing delivery when a user draft is visible.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier2_auto_paste_fires_on_idle_agy_placeholder_and_blocks_on_draft() -> TestResult {
    let home = tmp_home()?;
    let paste_log = home.path().join("pasted.log");
    let script = home.path().join("fake-agy.py");
    std::fs::write(
        &script,
        format!(
            r#"import sys, time
out = sys.stdout.buffer
rule = ("─" * 80).encode("utf-8")
# 1. Boot trust modal on alt-screen, then exit alt-screen with Kitty CSI + idle auto placeholder.
out.write(b"\x1b[?1049h\x1b[H\x1b[2J> Yes, I trust this folder\r\n  \xe2\x86\x91/\xe2\x86\x93 Navigate \xc2\xb7 enter Confirm")
out.flush()
time.sleep(0.05)
out.write(
    b"\x1b[>4m\x1b[<1u\x1b[?1049l\x1b[>4;2m\x1b[>5u\x1b[?u\x1b[0 q\r\n"
    + rule + b"\r\n"
    + b"> Auto mode: edits & safe commands auto-approved (shift+tab to cycle)\r\n"
    + rule + b"\r\n"
    + b"? for shortcuts                                    auto \xc2\xb7 Gemini 4 Neon \xc2\xb7 xhigh\r\n"
)
out.flush()
line = sys.stdin.readline()
with open({:?}, "a", encoding="utf-8") as f:
    f.write(line)
# 2. Switch screen to active user draft: subsequent notice MUST stay queued.
out.write(
    b"\x1b[H\x1b[2J"
    + rule + b"\r\n"
    + b"> user draft in progress\r\n"
    + rule + b"\r\n"
    + b"? for shortcuts                                    auto \xc2\xb7 Gemini 4 Neon \xc2\xb7 xhigh\r\n"
)
out.flush()
time.sleep(30)
"#,
            paste_log.display().to_string()
        ),
    )?;
    let mut c = cfg(home.path(), "pty-agy-tier2")?;
    c.mode = WireMode::Interactive;
    c.interactive_delivery = sanctuary_wire::WireInteractiveDelivery::Auto;
    c.cmd = Some(format!("python3 {}", script.display()));
    let host = start(c).await?;

    // Wait for Sanctuary to classify idle `agy` screen as Idle.
    wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.input_state == Some(sanctuary_wire::WireInputState::Idle)
    })
    .await?;

    // Enqueue with 0 waiters -> Tier-2 must auto-paste and drain queue.
    assert_eq!(enqueue(&host.cfg, "agy-1", "tier2-auto-paste-works").await?.code, "ok");
    wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.pending_interactive.is_empty()
    })
    .await?;
    let pasted = std::fs::read_to_string(&paste_log)?;
    assert!(
        pasted.contains("tier2-auto-paste-works"),
        "expected Tier-2 paste in log, got {pasted:?}"
    );

    // Wait for child to render active user draft -> input_state becomes Busy,
    // and a second notice MUST remain queued (draft guard intact).
    wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.input_state == Some(sanctuary_wire::WireInputState::Busy)
    })
    .await?;
    assert_eq!(enqueue(&host.cfg, "agy-2", "must-wait-for-draft").await?.code, "ok");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let st = status(&host.cfg).await?.state;
    assert_eq!(
        st.pending_interactive.len(),
        1,
        "draft guard must hold agy-2 while user draft is visible"
    );

    stop(host).await?;
    Ok(())
}
