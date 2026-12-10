#![forbid(unsafe_code)]
use serde_json::Value;
use std::process::Command;

#[test]
fn binary_args_config_and_env_are_isolated() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("scli-")
        .tempdir_in("/tmp")?;
    let invoke = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_haligward-sanctuary"));
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .args(args)
            .arg("--home")
            .arg(home.path());
        c.output()
    };
    let list = invoke(&["features", "list"])?;
    assert!(list.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&list.stdout)?["code"], "ok");
    assert!(
        invoke(&["features", "set", "interactive_backend", "tmux"])?
            .status
            .success()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(
            &invoke(&["features", "get", "interactive_backend"])?.stdout
        )?["value"],
        "tmux"
    );
    assert_eq!(
        invoke(&["wait", "--format=invalid"])?.status.code(),
        Some(2)
    );
    assert_eq!(invoke(&["doctor", "--bogus"])?.status.code(), Some(2));
    let guide = invoke(&["guide"])?;
    assert!(guide.status.success());
    assert!(String::from_utf8(guide.stdout)?.contains("Tier 1"));
    let list = invoke(&["list"])?;
    assert!(list.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&list.stdout)?,
        serde_json::json!([])
    );
    Ok(())
}

#[test]
fn provider_bridge_executes_literal_argv() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new()
        .prefix("scli-")
        .tempdir_in("/tmp")?;
    let provider = root.path().join("provider with spaces");
    std::fs::write(&provider, b"#!/bin/sh\nprintf '%s\\n' \"$@\"\n")?;
    std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o700))?;
    let context = serde_json::json!({"executable":provider,"prefix":[],"env":{},"native_release":"literal-$(false)","permission_policy":"yolo"});
    let bridge = root.path().join("sanctuary-provider-bridge");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_haligward-sanctuary"), &bridge)?;
    std::fs::write(root.path().join("context.json"), context.to_string())?;
    let output = Command::new(&bridge)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("TMPDIR", "/tmp")
        .args([
            "driver",
            "--driver",
            "codex",
            "--config",
            r#"{"Workspace":"/tmp"}"#,
        ])
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    let args = stdout.lines().collect::<Vec<_>>();
    assert_eq!(args[0], "driver");
    assert_eq!(
        serde_json::from_str::<Value>(args[4])?["NativeRelease"],
        "literal-$(false)"
    );
    assert_eq!(&args[5..], &["--permission-policy", "yolo"]);
    Ok(())
}

// Regression test for BUG-005 (P0-C): `haligward-sanctuary wait` invoked with
// default `--timeout 0` (unlimited wait, no --timeout flag supplied) must
// connect with a healthy I/O timeout, block waiting, receive an enqueued
// notice, ACK cleanly (emptying pending_interactive), print text, and exit 0.
#[test]
fn cli_wait_default_zero_timeout_delivers_acks_and_exits_zero()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let home = tempfile::Builder::new()
        .prefix("scli-wait-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_haligward-sanctuary");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    // Ensure the detached host is stopped even if start or any assertion fails.
    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", "wait-cli", "--home", h])
                    .output();
            }
        }
    }
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
    };

    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "wait-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--cmd",
            "/bin/sh -c 'sleep 30'",
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );

    let mut waiter_guard = ChildGuard(Some(
        base_cmd()
            .args([
                "wait",
                "--execution",
                "wait-cli",
                "--home",
                home_str,
                "--format",
                "text",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    ));

    // Confirm `wait` connected and registered as a live waiter instead of
    // exiting immediately with `host_response_unknown`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut subscribed = false;
    while Instant::now() < deadline {
        if let Some(waiter) = waiter_guard.0.as_mut()
            && let Some(status) = waiter.try_wait()?
        {
            let child = waiter_guard.0.take().ok_or("missing waiter")?;
            let out = child.wait_with_output()?;
            return Err(format!(
                "wait exited early ({status:?}): stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let st = base_cmd()
            .args(["status", "--execution", "wait-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v["state"]["wait_subscribers"].as_i64().unwrap_or(0) >= 1 {
                subscribed = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(subscribed, "wait CLI never registered as wait_subscriber");

    let enq = base_cmd()
        .args([
            "enqueue",
            "--execution",
            "wait-cli",
            "--home",
            home_str,
            "--id",
            "p0c-1",
            "--prompt",
            "hello-from-p0c",
        ])
        .output()?;
    assert!(
        enq.status.success(),
        "enqueue failed: {}",
        String::from_utf8_lossy(&enq.stderr)
    );

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while waiter_guard
        .0
        .as_mut()
        .ok_or("missing waiter")?
        .try_wait()?
        .is_none()
    {
        if Instant::now() >= wait_deadline {
            return Err("wait CLI did not exit after enqueue".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let out = waiter_guard
        .0
        .take()
        .ok_or("missing waiter")?
        .wait_with_output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout.contains("hello-from-p0c"),
        "missing delivered prompt in stdout: {stdout:?}"
    );
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify two-phase ACK cleared pending_interactive on a valid status payload.
    let st = base_cmd()
        .args(["status", "--execution", "wait-cli", "--home", home_str])
        .output()?;
    assert!(st.status.success());
    let v: Value = serde_json::from_slice(&st.stdout)?;
    assert_eq!(v["code"], "ok", "unexpected status response: {v}");
    let state = v["state"].as_object().ok_or("missing state object")?;
    match state.get("pending_interactive") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            assert!(items.is_empty(), "pending_interactive not cleared: {v}");
        }
        Some(other) => {
            return Err(format!("unexpected pending_interactive shape: {other}").into());
        }
    }
    Ok(())
}

// Regression & conformance test for SPEC-012 / CONF-008 (`OSC-V09`, `OSC-V10`):
// 1. `--osc7501=bogus` fails closed with exit 2 (`invalid_osc7501_mode`).
// 2. `--osc7501=auto` on piped (non-TTY) stdout emits ZERO OSC 7501 escapes.
// 3. `--osc7501=off` emits ZERO OSC 7501 escapes.
// 4. `--osc7501=on` emits valid `app=sanctuary:id=<exec>` OSC 7501 state
//    updates reflecting live state changes AND always emits `state=clear` on
//    detach and on child exit.
#[test]
fn cli_attach_osc7501_modes_emission_and_clear() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let home = tempfile::Builder::new()
        .prefix("scli-osc-")
        .tempdir_in("/tmp")?;
    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let bin = env!("CARGO_BIN_EXE_haligward-sanctuary");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    // 1. Invalid --osc7501 value fails closed with exit code 2.
    let bad = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501",
            "bogus",
        ])
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("invalid_osc7501_mode"),
        "expected invalid_osc7501_mode, got {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
        exec: &'a str,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", self.exec, "--home", h])
                    .output();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
        exec: "osc-cli",
    };

    // Start interactive native workload that actively emits OSC 7501 (both `?`
    // capability query and status reports) and responds to stdin commands.
    let child_script = r#"printf 'HELLO-OSC\n\033]7501;?\033\\\033]7501;state=working:app=childapp\033\\'
while IFS= read -r line; do
  case "$line" in
    *block*) printf '\033]7501;state=blocked:kind=permission:app=childapp:msg=T0s=\033\\BLOCKED-ACK\n' ;;
    *quit*) printf '\033]7501;state=done:app=childapp\033\\DONE-ACK\n'; exit 0 ;;
  esac
done"#;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--cmd",
            child_script,
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );

    // Wait until HELLO-OSC has landed in scrollback AND host ingested child `working`.
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ready_deadline {
        let st = base_cmd()
            .args(["status", "--execution", "osc-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v.pointer("/state/program_status/app").and_then(Value::as_str) == Some("childapp") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Helper: wait bounded 5s for child exit (kill + fail on timeout so tests never hang).
    let wait_bounded = |child: &mut std::process::Child, label: &str| -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} timed out").into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    // 2. `--osc7501=auto` on piped (non-TTY) stdout MUST emit ZERO OSC 7501
    //    bytes — including stripping the child's own `?` and `working` frames!
    let mut auto_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=auto",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut auto_stdin = auto_child.stdin.take().ok_or("missing auto attach stdin")?;
    let mut auto_stdout = auto_child.stdout.take().ok_or("missing auto attach stdout")?;
    let (auto_tx, auto_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let auto_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut chunk = [0u8; 4096];
        loop {
            match auto_stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if auto_tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut auto_bytes = Vec::new();
    let auto_deadline = Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&auto_bytes).contains("HELLO-OSC")
        && Instant::now() < auto_deadline
    {
        if let Ok(chunk) = auto_rx.recv_timeout(Duration::from_millis(50)) {
            auto_bytes.extend_from_slice(&chunk);
        }
    }
    auto_stdin.write_all(b"\x1dd")?;
    auto_stdin.flush()?;
    let auto_status = wait_bounded(&mut auto_child, "attach --osc7501=auto")?;
    drop(auto_stdin);
    let _ = auto_reader.join();
    while let Ok(chunk) = auto_rx.try_recv() {
        auto_bytes.extend_from_slice(&chunk);
    }
    assert!(auto_status.success(), "attach --osc7501=auto failed: {auto_status}");
    let auto_str = String::from_utf8_lossy(&auto_bytes);
    assert!(auto_str.contains("HELLO-OSC"), "missing output: {auto_str:?}");
    assert!(
        !auto_str.contains("\x1b]7501;"),
        "non-TTY --osc7501=auto leaked OSC 7501 escapes: {auto_str:?}"
    );

    // 2b. `/dev/null` stdin EOF path (macOS POLLNVAL + Ok(0)) still exits 0 cleanly.
    let null_out = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=auto",
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        null_out.status.success(),
        "attach </dev/null failed: stderr={}",
        String::from_utf8_lossy(&null_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&null_out.stdout).contains("\x1b]7501;"),
        "attach </dev/null leaked OSC 7501 escapes"
    );

    // 3. `--osc7501=off` EVEN ON A REAL PTY STDOUT MUST emit ZERO OSC 7501
    //    bytes (both Sanctuary badges suppressed AND child OSC 7501 stripped!).
    let pty = nix::pty::openpty(None, None)?;
    let mut off_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=off",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(pty.slave))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut off_stdin = off_child.stdin.take().ok_or("missing off attach stdin")?;
    let mut pty_master = std::fs::File::from(pty.master);
    let (pty_tx, pty_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let pty_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut chunk = [0u8; 4096];
        loop {
            match pty_master.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pty_tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut off_bytes = Vec::new();
    let off_ready = Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&off_bytes).contains("HELLO-OSC")
        && Instant::now() < off_ready
    {
        if let Ok(chunk) = pty_rx.recv_timeout(Duration::from_millis(50)) {
            off_bytes.extend_from_slice(&chunk);
        }
    }
    off_stdin.write_all(b"\x1dd")?;
    off_stdin.flush()?;
    let off_status = wait_bounded(&mut off_child, "attach --osc7501=off on PTY")?;
    drop(off_stdin);
    let _ = pty_reader.join();
    while let Ok(chunk) = pty_rx.try_recv() {
        off_bytes.extend_from_slice(&chunk);
    }
    assert!(off_status.success(), "attach --osc7501=off failed: {off_status}");
    let off_str = String::from_utf8_lossy(&off_bytes);
    assert!(off_str.contains("HELLO-OSC"), "missing PTY output: {off_str:?}");
    assert!(
        !off_str.contains("\x1b]7501;"),
        "TTY --osc7501=off leaked OSC 7501 escapes: {off_str:?}"
    );

    // 4. `--osc7501=on` emits initial `app=sanctuary:id=osc-cli` badge, live
    //    child `blocked` transition mapped to `app=sanctuary` (stripping child's
    //    raw `app=childapp`), and `state=clear` on genuine `ctrl-] d` detach
    //    while stdin stays OPEN!
    let mut on_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=on",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut on_stdin = on_child.stdin.take().ok_or("missing attach stdin")?;
    let mut on_stdout = on_child.stdout.take().ok_or("missing attach stdout")?;
    let stdout_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = on_stdout.read_to_end(&mut buf);
        buf
    });
    // Trigger child transition `working -> blocked:kind=permission`.
    std::thread::sleep(Duration::from_millis(150));
    on_stdin.write_all(b"\nblock\n")?;
    on_stdin.flush()?;
    // Wait until host reflects `blocked`, then allow attach's stripped-frame
    // status refresh to emit the updated badge before detaching with `ctrl-] d`.
    let blk_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < blk_deadline {
        let st = base_cmd()
            .args(["status", "--execution", "osc-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v.pointer("/state/program_status/state").and_then(Value::as_str) == Some("blocked") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(250));
    // Send genuine detach chord `ctrl-] d` while keeping `on_stdin` OPEN!
    on_stdin.write_all(b"\x1dd")?;
    on_stdin.flush()?;
    let on_status = wait_bounded(&mut on_child, "attach --osc7501=on detach")?;
    drop(on_stdin);
    assert!(on_status.success(), "attach --osc7501=on detach failed: {on_status}");
    let on_bytes = stdout_reader.join().map_err(|_| "stdout_reader_panicked")?;
    let mut parser = sanctuary_wire::Osc7501StreamParser::new();
    let events = parser.feed_vec(&on_bytes);
    assert!(
        events.len() >= 3,
        "expected initial + blocked transition + clear OSC 7501 events, got {events:?} (raw={:?})",
        String::from_utf8_lossy(&on_bytes)
    );
    // Zero raw child OSC 7501 frames (`app=childapp` or `Query`) may leak!
    for ev in &events {
        match ev {
            sanctuary_wire::Osc7501Event::Query => {
                return Err(format!("child capability query leaked to attach stdout: {events:?}").into());
            }
            sanctuary_wire::Osc7501Event::Report(r) => {
                assert_ne!(
                    r.app, "childapp",
                    "raw child OSC 7501 leaked to attach stdout: {events:?}"
                );
            }
        }
    }
    let saw_blocked = events.iter().any(|ev| {
        matches!(
            ev,
            sanctuary_wire::Osc7501Event::Report(r)
                if r.state == sanctuary_wire::Osc7501State::Blocked
                    && r.kind == Some(sanctuary_wire::Osc7501Kind::Permission)
                    && r.app == "sanctuary"
                    && r.id == "osc-cli"
        )
    });
    assert!(
        saw_blocked,
        "live child blocked transition must emit Sanctuary badge: {events:?}"
    );
    assert_eq!(
        events.last(),
        Some(&sanctuary_wire::Osc7501Event::Report(
            sanctuary_wire::ProgramStatus {
                state: sanctuary_wire::Osc7501State::Clear,
                ..Default::default()
            }
        )),
        "attach must always emit state=clear on detach: {events:?}"
    );

    // 5. Child self-exit path (stdin stays OPEN, no detach chord): attach exits
    //    cleanly and STILL emits final `state=clear`.
    let mut exit_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=on",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut exit_stdin = exit_child.stdin.take().ok_or("missing exit attach stdin")?;
    let mut exit_stdout = exit_child.stdout.take().ok_or("missing exit attach stdout")?;
    let exit_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = exit_stdout.read_to_end(&mut buf);
        buf
    });
    std::thread::sleep(Duration::from_millis(150));
    exit_stdin.write_all(b"\nquit\n")?;
    exit_stdin.flush()?;
    let exit_status = wait_bounded(&mut exit_child, "attach --osc7501=on child exit")?;
    drop(exit_stdin);
    assert!(
        exit_status.success(),
        "attach --osc7501=on child exit failed: {exit_status}"
    );
    let exit_bytes = exit_reader.join().map_err(|_| "exit_reader_panicked")?;
    let mut exit_parser = sanctuary_wire::Osc7501StreamParser::new();
    let exit_events = exit_parser.feed_vec(&exit_bytes);
    assert!(
        exit_events.len() >= 2,
        "expected initial + clear on child exit, got {exit_events:?}"
    );
    assert_eq!(
        exit_events.last(),
        Some(&sanctuary_wire::Osc7501Event::Report(
            sanctuary_wire::ProgramStatus {
                state: sanctuary_wire::Osc7501State::Clear,
                ..Default::default()
            }
        )),
        "attach must always emit state=clear on child self-exit: {exit_events:?}"
    );
    Ok(())
}

// Regression test for BUG-006: operator CLI exposes `hold` and `release`
// commands cleanly against a live headless session.
#[test]
fn cli_hold_and_release_fence_commands() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("sfence-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_haligward-sanctuary");
    let home_str = home.path().to_str().ok_or("non-utf8 tempdir")?;
    let invoke = |args: &[&str]| {
        Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .args(args)
            .output()
    };
    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
        exec: &'a str,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", self.exec, "--home", h])
                    .output();
            }
        }
    }
    let _guard = StopGuard {
        bin,
        home: home.path(),
        exec: "fence-cli",
    };

    let plan_path = home.path().join("plan.json");
    std::fs::write(
        &plan_path,
        serde_json::json!({
            "binary": bin,
            "args": ["__nop-runner"],
            "cwd": home_str,
        })
        .to_string(),
    )?;
    let plan_str = plan_path.to_str().ok_or("non-utf8 plan path")?;
    let started = invoke(&[
        "start",
        "--execution",
        "fence-cli",
        "--home",
        home_str,
        "--adapter",
        "json-fixture",
        "--plan",
        plan_str,
        "--fresh",
        "--detach",
    ])?;
    assert!(
        started.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );

    let held = invoke(&["hold", "--execution", "fence-cli", "--home", home_str])?;
    assert!(
        held.status.success(),
        "hold failed: {}",
        String::from_utf8_lossy(&held.stderr)
    );
    let held_json: Value = serde_json::from_slice(&held.stdout)?;
    assert_eq!(held_json["code"], "ok");
    assert_eq!(held_json["state"]["fence"], "held");

    // Enqueue while held: stays queued until `release`.
    let enq = invoke(&[
        "enqueue",
        "--execution",
        "fence-cli",
        "--home",
        home_str,
        "--id",
        "held-1",
        "--prompt",
        "wait for release",
    ])?;
    assert!(enq.status.success());
    std::thread::sleep(std::time::Duration::from_millis(200));
    let mid: Value = serde_json::from_slice(
        &invoke(&["status", "--execution", "fence-cli", "--home", home_str])?.stdout,
    )?;
    assert_eq!(mid["state"]["records"][0]["state"], "queued");

    let released = invoke(&["release", "--execution", "fence-cli", "--home", home_str])?;
    assert!(
        released.status.success(),
        "release failed: {}",
        String::from_utf8_lossy(&released.stderr)
    );
    let rel_json: Value = serde_json::from_slice(&released.stdout)?;
    assert_eq!(rel_json["code"], "ok");
    assert_eq!(rel_json["state"]["fence"], "open");

    // Wait for `held-1` to flush to `applied` after release.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut applied = false;
    while std::time::Instant::now() < deadline {
        let st: Value = serde_json::from_slice(
            &invoke(&["status", "--execution", "fence-cli", "--home", home_str])?.stdout,
        )?;
        if st["state"]["records"][0]["state"] == "applied" {
            applied = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(applied, "queued notice did not flush after CLI release");
    Ok(())
}

// Regression test for BUG-022: black-box `haligward-sanctuary wait` must drain
// both an 11-item ~31 KiB backlog across bounded batches and a single near-max
// (32,700 B) notice with exit 0 and zero `host_response_unknown` errors.
#[test]
fn cli_wait_drains_large_queue_and_near_max_notice_without_frame_overflow()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("scli-wait-batch-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_haligward-sanctuary");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", "wait-batch-cli", "--home", h])
                    .output();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
    };

    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--cmd",
            "/bin/sh -c 'sleep 30'",
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );

    // Enqueue 11 large notices (~32 KiB raw, ~41 KiB JSON-escaped so
    // `items + combined` alone exceeds 64 KiB and requires multi-batching).
    let mut expected = Vec::new();
    for i in 0..11usize {
        let id = format!("cli-b-{i:02}");
        let fill = char::from(b'a' + u8::try_from(i).unwrap_or(0));
        let prompt = format!(
            "[cli-batch-{i:02}] {}{}",
            "<\"&>\n".repeat(40),
            fill.to_string().repeat(2700)
        );
        let enq = base_cmd()
            .args([
                "enqueue",
                "--execution",
                "wait-batch-cli",
                "--home",
                home_str,
                "--id",
                &id,
                "--prompt",
                &prompt,
            ])
            .output()?;
        assert!(
            enq.status.success(),
            "enqueue {id} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&enq.stdout),
            String::from_utf8_lossy(&enq.stderr)
        );
        expected.push(prompt);
    }

    // Drain sequentially via `wait --format json` until exit 124 (timeout).
    let mut delivered = Vec::new();
    let mut batches = 0usize;
    for _ in 0..16 {
        let out = base_cmd()
            .args([
                "wait",
                "--execution",
                "wait-batch-cli",
                "--home",
                home_str,
                "--format",
                "json",
                "--timeout",
                "400ms",
            ])
            .output()?;
        if out.status.code() == Some(124) {
            break;
        }
        assert_eq!(
            out.status.code(),
            Some(0),
            "wait batch {batches} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["code"], "ok");
        assert!(
            v["combined"].as_str().is_some_and(|s| !s.is_empty()),
            "missing combined in batch {batches}"
        );
        let items = v["items"].as_array().ok_or("missing items array")?;
        assert!(!items.is_empty());
        for item in items {
            let prompt = item["prompt"].as_str().ok_or("missing prompt")?;
            delivered.push(prompt.to_owned());
        }
        batches += 1;
    }
    assert!(batches >= 2, "expected >=2 CLI wait batches, got {batches}");
    assert_eq!(delivered, expected);

    // Enqueue and drain a single near-MAX_NOTICE_PAYLOAD (32,700 B) notice via `--format text`.
    let max_prompt = "z".repeat(32_700);
    let enq_max = base_cmd()
        .args([
            "enqueue",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--id",
            "cli-max",
            "--prompt",
            &max_prompt,
        ])
        .output()?;
    assert!(
        enq_max.status.success(),
        "enqueue near-max failed: {}",
        String::from_utf8_lossy(&enq_max.stderr)
    );
    let max_out = base_cmd()
        .args([
            "wait",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--format",
            "text",
            "--timeout",
            "5s",
        ])
        .output()?;
    assert_eq!(
        max_out.status.code(),
        Some(0),
        "near-max wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&max_out.stdout),
        String::from_utf8_lossy(&max_out.stderr)
    );
    let text = String::from_utf8(max_out.stdout)?;
    assert!(text.contains(&max_prompt), "near-max text payload mismatch");
    assert!(max_out.stderr.is_empty());

    // Confirm queue is completely empty.
    let st = base_cmd()
        .args(["status", "--execution", "wait-batch-cli", "--home", home_str])
        .output()?;
    assert!(st.status.success());
    let v: Value = serde_json::from_slice(&st.stdout)?;
    assert!(
        v["state"]
            .get("pending_interactive")
            .is_none_or(|p| p.is_null() || p.as_array().is_some_and(Vec::is_empty)),
        "pending_interactive not empty: {v}"
    );
    Ok(())
}

// Executable conformance gate for `HS-RSHELL-010`: inspects an actual staged
// release artifact (NEVER self-signing inside the test!) — either supplied via
// `SANCTUARY_STAGED_BIN` or produced by the repository's `scripts/stage-release.sh`
// staging entrypoint from a real `--release` build — verifying its existing
// `codesign` signature, `aarch64` Mach-O architecture, recorded `.sha256`
// digest match, live execution, tamper detection, and live-path isolation.
#[test]
fn hs_rshell_010_staged_release_artifact_signing_digest_and_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let repo_root = if manifest.join("scripts/stage-release.sh").is_file() {
        manifest
    } else {
        manifest
            .parent()
            .and_then(|p| p.parent())
            .ok_or("cannot resolve repo root from CARGO_MANIFEST_DIR")?
            .to_path_buf()
    };
    let stage_script = repo_root.join("scripts/stage-release.sh");
    assert!(
        stage_script.is_file(),
        "release staging script missing: {}",
        stage_script.display()
    );

    let stage_dir = tempfile::Builder::new()
        .prefix("sanctuary-stage-010-")
        .tempdir_in("/tmp")?;
    let live_sentinel = stage_dir.path().join("haligward-sanctuary");
    std::fs::write(&live_sentinel, b"live-binary-sentinel-untouched")?;

    let (staged, receipt_path, expected_override) = if let Some(env_bin) =
        std::env::var_os("SANCTUARY_STAGED_BIN").filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(env_bin);
        let receipt = PathBuf::from(format!("{}.sha256", p.display()));
        let exp = std::env::var("SANCTUARY_STAGED_SHA256")
            .ok()
            .filter(|s| !s.is_empty());
        (p, receipt, exp)
    } else {
        // Build (or reuse warm) real release binary via Cargo and invoke the
        // production staging script `scripts/stage-release.sh` (test itself
        // NEVER signs anything).
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root.join("target"));
        let release_bin = target_dir.join("release/haligward-sanctuary");
        if !release_bin.is_file() {
            let build = Command::new("cargo")
                .args(["build", "--release", "--bin", "haligward-sanctuary"])
                .current_dir(&repo_root)
                .output()?;
            assert!(
                build.status.success(),
                "release build failed: {}",
                String::from_utf8_lossy(&build.stderr)
            );
        }
        assert!(
            release_bin.is_file(),
            "release binary missing at {}",
            release_bin.display()
        );

        // Negative control 1: staging script MUST fail closed if asked to overwrite
        // the live destination path.
        let collide = Command::new(&stage_script)
            .arg("--release-bin")
            .arg(&release_bin)
            .arg("--out")
            .arg(&live_sentinel)
            .arg("--live-bin")
            .arg(&live_sentinel)
            .output()?;
        assert!(
            !collide.status.success(),
            "stage-release.sh must fail closed when targeting the live binary path"
        );
        assert_eq!(
            std::fs::read(&live_sentinel)?,
            b"live-binary-sentinel-untouched",
            "failed staging mutated live sentinel"
        );

        let staged_out = stage_dir.path().join("haligward-sanctuary.staged");
        let stage = Command::new(&stage_script)
            .arg("--release-bin")
            .arg(&release_bin)
            .arg("--out")
            .arg(&staged_out)
            .arg("--live-bin")
            .arg(&live_sentinel)
            .output()?;
        assert!(
            stage.status.success(),
            "stage-release.sh failed: stdout={} stderr={}",
            String::from_utf8_lossy(&stage.stdout),
            String::from_utf8_lossy(&stage.stderr)
        );
        let receipt = PathBuf::from(format!("{}.sha256", staged_out.display()));
        (staged_out, receipt, None)
    };

    assert!(staged.is_file(), "staged release artifact missing: {}", staged.display());
    assert!(
        receipt_path.is_file(),
        "staged release .sha256 receipt missing: {}",
        receipt_path.display()
    );

    // Verify destination is strictly distinct from live sentinel & `~/.local/bin/haligward-sanctuary`.
    let staged_meta = std::fs::metadata(&staged)?;
    let live_meta = std::fs::metadata(&live_sentinel)?;
    assert_ne!(
        (staged_meta.dev(), staged_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "staged artifact shares inode with live sentinel"
    );
    if let Some(home) = std::env::var_os("HOME") {
        let live_op = PathBuf::from(home).join(".local/bin/haligward-sanctuary");
        assert_ne!(
            std::fs::canonicalize(&staged)?,
            live_op,
            "staged artifact must not point at live ~/.local/bin/haligward-sanctuary"
        );
        if let Ok(op_meta) = std::fs::metadata(&live_op) {
            assert_ne!(
                (staged_meta.dev(), staged_meta.ino()),
                (op_meta.dev(), op_meta.ino()),
                "staged artifact shares inode with live operator binary"
            );
        }
    }

    // Verify native 64-bit executable architecture via `file`.
    let file_out = Command::new("file").arg(&staged).output()?;
    assert!(file_out.status.success(), "file inspection failed");
    let file_desc = String::from_utf8(file_out.stdout)?;
    assert!(
        file_desc.contains("64-bit") && file_desc.contains("executable"),
        "unexpected binary architecture: {file_desc}"
    );
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    assert!(
        file_desc.contains("Mach-O 64-bit executable arm64"),
        "expected arm64 Mach-O executable, got: {file_desc}"
    );

    // Verify EXISTING codesign signature on the staged artifact (never sign here!).
    #[cfg(target_os = "macos")]
    {
        let verify = Command::new("codesign")
            .args(["--verify", "--verbose=2"])
            .arg(&staged)
            .output()?;
        assert!(
            verify.status.success(),
            "existing codesign signature invalid on {}: {}",
            staged.display(),
            String::from_utf8_lossy(&verify.stderr)
        );
    }

    // Verify computed SHA-256 equals recorded digest in `<staged>.sha256`
    // (and `SANCTUARY_STAGED_SHA256` when supplied).
    let receipt_text = std::fs::read_to_string(&receipt_path)?;
    let recorded_digest = receipt_text
        .split_whitespace()
        .next()
        .ok_or("empty .sha256 receipt")?;
    assert_eq!(recorded_digest.len(), 64, "malformed receipt digest: {receipt_text}");
    let digest_out = Command::new("shasum").args(["-a", "256"]).arg(&staged).output()?;
    assert!(digest_out.status.success(), "shasum failed");
    let digest_line = String::from_utf8(digest_out.stdout)?;
    let computed_digest = digest_line.split_whitespace().next().unwrap_or("");
    assert_eq!(
        computed_digest, recorded_digest,
        "staged binary SHA-256 drifted from recorded receipt"
    );
    if let Some(exp) = expected_override {
        assert_eq!(
            computed_digest, exp,
            "staged binary SHA-256 does not match SANCTUARY_STAGED_SHA256"
        );
    }

    // Negative control 2: tampering a byte inside the code segment of a copy
    // breaks BOTH digest match and macOS `codesign --verify`.
    let tampered = stage_dir.path().join("haligward-sanctuary.tampered");
    let mut bytes = std::fs::read(&staged)?;
    let mid = bytes.len() / 3;
    if let Some(slot) = bytes.get_mut(mid) {
        *slot ^= 0xff;
    }
    std::fs::write(&tampered, &bytes)?;
    let tampered_sha = Command::new("shasum").args(["-a", "256"]).arg(&tampered).output()?;
    let tampered_hex = String::from_utf8(tampered_sha.stdout)?;
    assert_ne!(
        tampered_hex.split_whitespace().next().unwrap_or(""),
        recorded_digest,
        "tampered binary unexpectedly matched recorded digest"
    );
    #[cfg(target_os = "macos")]
    {
        let bad_sig = Command::new("codesign")
            .args(["--verify", "--verbose=2"])
            .arg(&tampered)
            .output()?;
        assert!(
            !bad_sig.status.success(),
            "tampered binary unexpectedly passed codesign --verify"
        );
    }

    // Live execution smoke on the staged artifact itself (isolated env).
    let help = Command::new(&staged).arg("--help").output()?;
    assert!(
        help.status.success(),
        "staged release binary --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    assert_eq!(
        std::fs::read(&live_sentinel)?,
        b"live-binary-sentinel-untouched",
        "staging verification mutated live sentinel"
    );
    Ok(())
}

// Separate-daemon-process regression test (`server.rs` StreamTracker):
// orderly `stop` of a real detached daemon process MUST flush the terminal
// `"shutdown"` frame to an idle `wait --stream` child BEFORE daemon process
// exit so the client exits cleanly (`exit 0`, zero `stream_disconnected`).
#[test]
fn separate_daemon_process_orderly_stop_flushes_wait_stream_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = tempfile::Builder::new()
        .prefix("sanctuary-stream-stop-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("h");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&ws)?;
    let bin = env!("CARGO_BIN_EXE_haligward-sanctuary");
    let seat = "stream-stop-proc";

    let start_out = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--workspace",
            &ws.to_string_lossy(),
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--auto-supervisor-hook=false",
            "--detach",
            "--cmd",
            "/bin/cat",
        ])
        .output()?;
    assert!(
        start_out.status.success(),
        "detached daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    let mut stream_child = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "wait",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--stream",
            "--timeout",
            "15s",
            "--format",
            "json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut reader = BufReader::new(
        stream_child
            .stdout
            .take()
            .ok_or("missing wait --stream stdout")?,
    );
    let mut armed = String::new();
    reader.read_line(&mut armed)?;
    let armed_v: Value = serde_json::from_str(&armed)?;
    assert_eq!(armed_v["code"], "armed", "expected armed frame: {armed}");

    // Stop the separate daemon process while the stream is completely idle.
    let stop_out = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output()?;
    assert!(
        stop_out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = stream_child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = stream_child.kill();
            return Err("wait --stream did not exit after orderly daemon stop".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let mut stderr = String::new();
    if let Some(mut err) = stream_child.stderr.take() {
        use std::io::Read;
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(
        status.success(),
        "wait --stream exited non-zero after orderly daemon stop: status={status} stderr={stderr}"
    );
    assert!(
        !stderr.contains("stream_disconnected"),
        "orderly daemon stop misclassified as disconnect: {stderr}"
    );
    Ok(())
}
