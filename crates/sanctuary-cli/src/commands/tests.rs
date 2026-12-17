use super::*;
use crate::{
    bootstrap::driver_args,
    duration::{duration, parse_go_duration},
    first_env_with,
    terminal::{DetachFilter, OutputCoalescer, ScrollModeFilter},
};
use std::time::Instant;
fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| s.to_string()).collect()
}
fn tmp() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix("scli-").tempdir_in("/tmp")
}

#[test]
fn go_flags_alias_order_and_boolean_values() -> Result<()> {
    let f = Flags::parse(
        &argv(&[
            "-execution=a",
            "--session",
            "b",
            "-urgent",
            "--auto-supervisor-hook=false",
            "--step=x",
            "-step",
            "y",
        ]),
        "execution session step",
        "urgent auto-supervisor-hook",
    )?;
    assert_eq!(f.string("execution"), "b");
    assert!(f.boolean("urgent", false));
    assert!(!f.boolean("auto-supervisor-hook", true));
    assert_eq!(f.all("step"), &["x", "y"]);
    for args in [
        &["--bad"][..],
        &["---execution=x"],
        &["--execution"],
        &["--urgent=maybe"],
    ] {
        assert!(Flags::parse(&argv(args), "execution", "urgent").is_err());
    }
    assert_eq!(
        Flags::parse(&argv(&["--", "-literal"]), "", "")?.positional,
        vec!["-literal"]
    );
    Ok(())
}
#[test]
fn go_durations_are_exact_and_bounded() -> Result<()> {
    for (input, nanos) in [
        ("0", 0),
        ("500ms", 500_000_000),
        ("1h30m", 5_400_000_000_000),
        ("1m30s", 90_000_000_000),
        (".5s", 500_000_000),
        ("1.s", 1_000_000_000),
        ("1ns", 1),
        ("1us", 1000),
        ("1µs", 1000),
        ("1μs", 1000),
        ("-1s", -1_000_000_000),
        ("+1.5ms", 1_500_000),
        ("9223372036854775807ns", i64::MAX),
        ("-9223372036854775808ns", i64::MIN),
    ] {
        assert_eq!(parse_go_duration(input)?, nanos, "{input}");
    }
    for bad in [
        "",
        "1",
        "1d",
        "1..2s",
        ".s",
        "1m 30s",
        " 1s",
        "NaNs",
        "9223372036854775808ns",
        "1e3s",
    ] {
        assert!(parse_go_duration(bad).is_err(), "{bad}");
    }
    assert!(duration("-1s").is_err());
    assert!(reminder_seconds("500ms").is_err());
    assert_eq!(reminder_seconds("0")?, 0);
    assert_eq!(reminder_seconds("1.5s")?, 1);
    Ok(())
}
#[test]
fn compat_precedence_ignores_empty_values() {
    let values = [
        ("HALIGWARD_SESSION_EXECUTION", "  "),
        ("ARCHON_SESSION_EXECUTION", " old "),
        ("CURATOR_SESSION_EXECUTION", "older"),
    ];
    let lookup = |key: &str| {
        values
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    };
    assert_eq!(first_env_with(EXECUTION_ENV, lookup), "old");
    assert_eq!(
        first_env_with(EXECUTION_ENV, |_| Some("current".into())),
        "current"
    );
    assert_eq!(first_env_with(EXECUTION_ENV, |_| None), "");
    assert_eq!(
        first_env_with(SELF_TOKEN_ENV, |key| key
            .starts_with("CURATOR")
            .then(|| "legacy-token".into())),
        "legacy-token"
    );
}
#[test]
fn request_shapes_defaults_and_subcommands() -> Result<()> {
    let (_, req) = rpc_request("send", &argv(&["--interrupt", "--prompt", "text"]))?;
    assert_eq!(req.op, "enqueue");
    assert!(req.notice.urgent && req.notice.interrupt);
    assert!(req.notice.id.starts_with("msg-"));
    let (_, req) = rpc_request(
        "goal",
        &argv(&[
            "set",
            "-step",
            "one::check::arg",
            "--step=two",
            "--self-token",
            "t",
        ]),
    )?;
    let goal = req.goal.ok_or_else(|| CliError::args("missing goal"))?;
    assert_eq!(goal.steps.len(), 2);
    assert_eq!(goal.steps[0].check_cmd, "check::arg");
    assert_eq!(goal.grace_ms, 500);
    assert_eq!(req.self_token, "t");
    let (_, req) = rpc_request(
        "hooks",
        &argv(&["add", "--notify-socket=/tmp/target", "--repeatable=false"]),
    )?;
    let hook = req.hook.ok_or_else(|| CliError::args("missing hook"))?;
    assert!(hook.once);
    assert_eq!(hook.target_socket, "/tmp/target");
    assert_eq!(
        hook.events.as_slice(),
        &["intervention_needed", "goal_stalled", "goal_completed"]
    );
    for command in ["goal", "hooks", "reminders", "model"] {
        assert!(rpc_request(command, &argv(&["nonsense"])).is_err());
    }
    for duration in ["500ms", "-1s"] {
        assert!(rpc_request("reminders", &argv(&["add", "--every", duration])).is_err());
    }
    assert!(rpc_request("status", &argv(&["--urgent"])).is_err());
    assert!(rpc_request("goal", &argv(&["status", "--objective=x"])).is_err());
    assert_eq!(
        rpc_request("goal", &argv(&["complete"]))?.1.op,
        "goal.advance"
    );
    assert!(rpc_request("switch-mode", &argv(&["--mode=bad"])).is_err());
    assert_eq!(
        rpc_request(
            "switch-mode",
            &argv(&["--mode=interactive", "--interactive-backend=native"])
        )?
        .1
        .interactive_backend,
        "native"
    );
    assert_eq!(
        rpc_request("hold", &argv(&["--execution=demo"]))?.1.op,
        "hold"
    );
    assert_eq!(
        rpc_request("release", &argv(&["--execution=demo"]))?.1.op,
        "release"
    );
    assert!(rpc_request("hold", &argv(&["--urgent"])).is_err());
    Ok(())
}
#[test]
fn features_round_trip_and_private_config() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tmp()?;
    let h = tmp.path().to_string_lossy();
    let flags = |parts: &[&str]| {
        let mut a = argv(parts);
        a.extend(argv(&["--home", &h]));
        Flags::parse(&a, "home", "")
    };
    assert_eq!(
        features("list", &flags(&[])?)?["features"]["interactive_backend"],
        "native"
    );
    assert_eq!(
        features("set", &flags(&["interactive_backend", "tmux"])?)?["value"],
        "tmux"
    );
    assert_eq!(
        features("get", &flags(&["interactive_backend"])?)?["value"],
        "tmux"
    );
    assert_eq!(
        features("set", &flags(&["wake_hooks", "false"])?)?["value"],
        false
    );
    assert_eq!(
        features("get", &flags(&["interactive_delivery"])?)?["value"],
        "auto"
    );
    assert_eq!(
        features("set", &flags(&["interactive_delivery", "wait_only"])?)?["value"],
        "wait_only"
    );
    assert!(features("set", &flags(&["interactive_delivery", "bogus"])?).is_err());
    assert!(features("set", &flags(&["interactive_backend", "bogus"])?).is_err());
    assert!(
        flags(&["interactive_scrollback_lines", "-1"])
            .and_then(|f| features("set", &f))
            .is_err()
    );
    assert!(features("get", &flags(&["missing"])?).is_err());
    assert_eq!(
        std::fs::metadata(tmp.path().join("config.json"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    Ok(())
}
#[test]
fn wait_contract_and_doctor_findings() -> Result<()> {
    let state = State {
        execution: "x".into(),
        ..Default::default()
    };
    let (exit, text) = wait_output(
        WaitResult::Timeout {
            state: state.clone(),
        },
        "json",
    )?;
    assert_eq!(exit, 124);
    assert_eq!(serde_json::from_str::<Value>(&text)?["items"], json!([]));
    let (exit, text) = wait_output(
        WaitResult::Delivered {
            state: state.clone(),
            delivery: WaitDelivery {
                delivery_id: "d".into(),
                items: vec![InteractiveQueueItem {
                    prompt: "notice".into(),
                    urgent: true,
                    source: "goal".into(),
                    ..Default::default()
                }]
                .into(),
                combined: "notice".into(),
            },
        },
        "text",
    )?;
    assert_eq!(exit, 0);
    assert_eq!(text, "[URGENT] [goal] notice\n");
    let (exit, ingress_text) = wait_output(
        WaitResult::Delivered {
            state: state.clone(),
            delivery: WaitDelivery {
                delivery_id: "d-ing".into(),
                items: vec![
                    InteractiveQueueItem {
                        prompt: "hello from bus".into(),
                        urgent: false,
                        source: "ingress:comms:mock-a".into(),
                        ..Default::default()
                    },
                    InteractiveQueueItem {
                        prompt: "alert from board".into(),
                        urgent: true,
                        source: "ingress:board:mock-b".into(),
                        ..Default::default()
                    },
                ]
                .into(),
                combined: "hello from bus | alert from board".into(),
            },
        },
        "text",
    )?;
    assert_eq!(exit, 0);
    assert_eq!(
        ingress_text,
        "[ingress:comms:mock-a] hello from bus\n\n[URGENT] [ingress:board:mock-b] alert from board\n"
    );
    assert_eq!(
        wait_output(WaitResult::Timeout { state }, "bad")
            .err()
            .map(|e| e.exit),
        Some(2)
    );
    assert_eq!(
        CliError::from(transport::TransportError::coded("host_unavailable", "test")).exit,
        1
    );
    assert_eq!(doctor_exit(&DoctorReport::default(), true), 0);
    let report = DoctorReport {
        warn_count: 1,
        ..Default::default()
    };
    assert_eq!(doctor_exit(&report, false), 0);
    assert_eq!(doctor_exit(&report, true), 1);
    assert_eq!(
        doctor_exit(
            &DoctorReport {
                error_count: 1,
                ..Default::default()
            },
            false
        ),
        1
    );
    Ok(())
}
#[test]
fn guide_and_inspect_include_delivery_and_backend_contracts() {
    let text = render_guide(None, "seat");
    for s in [
        "seat",
        "Tier 1",
        "Tier 2",
        "--urgent",
        "--interrupt",
        "wait",
        "native",
    ] {
        assert!(text.contains(s), "{s}");
    }
    let view = inspection(
        &Response {
            code: "ok".into(),
            state: State {
                execution: "seat".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &store::default_global_config().features,
    );
    for key in [
        "code",
        "execution",
        "mode",
        "interactive_backend",
        "interactive_scrollback_lines",
        "interactive_scroll_mode",
        "interactive_detach_key",
        "interactive_delivery",
        "tmux_session",
        "native_session",
        "access_mode",
        "runner_pid",
        "wait_subscribers",
        "pending_interactive_count",
        "frozen",
        "features",
        "state",
    ] {
        assert!(view.get(key).is_some(), "{key}");
    }
}
#[test]
fn rules_builder_preserves_full_schema() -> Result<()> {
    let f = Flags::parse(
        &argv(&[
            "--id=r",
            "--match=error.*",
            "--action=keys",
            "--payload=Enter",
            "--notify-supervisor",
            "--match-when-modal",
            "--suggested-action=review",
        ]),
        "id match action payload suggested-action",
        "notify-supervisor match-when-modal",
    )?;
    let r = rule_from_flags(&f)?;
    assert_eq!(
        (r.harness.as_str(), r.cooldown_ms, r.max_retries),
        ("*", 5000, 3)
    );
    assert!(r.notify_supervisor && r.match_when_modal);
    assert_eq!(r.suggested_action, "review");
    assert!(rule_from_flags(&Flags::default()).is_err());
    Ok(())
}
#[tokio::test]
async fn list_and_cli_errors_are_isolated() -> Result<()> {
    let tmp = tmp()?;
    let h = tmp.path().to_string_lossy();
    assert_eq!(
        run(&argv(&[
            "list",
            "--home",
            &h,
            "--active",
            "--timeout=500ms"
        ]))
        .await?,
        0
    );
    assert_eq!(
        run(&argv(&["doctor", "--home", &h, "--timeout=-1s"]))
            .await
            .err()
            .map(|e| e.exit),
        Some(2)
    );
    assert_eq!(
        run(&argv(&[
            "wait",
            "--home",
            &h,
            "--execution=x",
            "--format=bad"
        ]))
        .await
        .err()
        .map(|e| e.exit),
        Some(2)
    );
    // Invalid args are checked before any attempt to use transport.
    assert_eq!(
        run(&argv(&[
            "reminders",
            "add",
            "--home",
            &h,
            "--execution=x",
            "--after=500ms"
        ]))
        .await
        .err()
        .map(|e| e.exit),
        Some(2)
    );
    Ok(())
}
#[test]
fn host_flags_and_provider_bridge() -> Result<()> {
    let tmp = tmp()?;
    let h = tmp.path().to_string_lossy();
    let f = host::flags(&argv(&[
        "-home",
        &h,
        "-execution=x",
        "--adapter=json-fixture",
        "--auto-supervisor-hook=false",
        "--socket-mode=0660",
        "--socket-group=staff",
        "--mode=interactive",
        "--cmd=cat",
        "--runtime-provider=/tmp/mock",
    ]))?;
    let cfg = host::config("start", &f, None)?;
    assert!(!cfg.auto_supervisor_hook);
    assert_eq!(cfg.input_state, Some(WireInputState::Idle));
    assert_eq!(cfg.socket_acl.socket_mode, 0o660);
    assert!(cfg.spawn_runner);
    assert!(
        host::config(
            "start",
            &host::flags(&argv(&[
                "--home",
                &h,
                "--execution=x",
                "--adapter=json-fixture",
                "--socket-mode=0660"
            ]))?,
            None
        )
        .is_err()
    );
    let out = driver_args(
        &argv(&[
            "driver",
            "--driver",
            "codex",
            "--config",
            r#"{"Workspace":"/tmp"}"#,
        ]),
        "1.2",
        "yolo",
    )?;
    let cfg: Value = serde_json::from_str(&out[4])?;
    assert_eq!(cfg["NativeRelease"], "1.2");
    assert_eq!(cfg["Workspace"], "/tmp");
    assert_eq!(&out[5..], &["--permission-policy", "yolo"]);
    Ok(())
}
#[test]
fn scroll_filter_handles_every_chunk_boundary_and_mixed_modes() {
    let input=b"hi\x1b[?1049;25;1000hthere\x1b[?47l\x1b[?1002;1003;1005;1006;1007;1015;1016l\x1b[31mred\x1b[?2004h\x1b[?2026hframe\x1b[?2026l";
    let want = b"hi\x1b[?25hthere\x1b[31mred\x1b[?2004h\x1b[?2026hframe\x1b[?2026l";
    for split in 0..=input.len() {
        let mut filter = ScrollModeFilter::new(WireScrollMode::Native);
        let mut out = filter.filter(&input[..split]);
        out.extend(filter.filter(&input[split..]));
        out.extend(filter.flush());
        assert_eq!(out, want, "split={split}");
    }
    let mut pass = ScrollModeFilter::new(WireScrollMode::Passthrough);
    assert_eq!(pass.filter(input), input);
    let mut f = ScrollModeFilter::new(WireScrollMode::Native);
    let title = b"\x1b]title \x1b[?1049h\x07";
    assert_eq!(f.filter(title), title);
}
#[test]
fn detach_cross_chunk_prefix_literal_and_disable() -> Result<()> {
    let mut f = DetachFilter::new("ctrl-] d")?;
    assert_eq!(f.filter(b"a\x1d"), (b"a".to_vec(), false));
    assert_eq!(f.filter(b"\x1d"), (vec![0x1d], false));
    assert_eq!(f.filter(b"\x1dx"), (b"\x1dx".to_vec(), false));
    assert_eq!(f.filter(b"\x1ddignored"), (vec![], true));
    assert_eq!(
        DetachFilter::new("none")?.filter(b"\x1dd"),
        (b"\x1dd".to_vec(), false)
    );
    assert_eq!(
        DetachFilter::new("ctrl-p ctrl-q")?.filter(b"\x10\x11"),
        (vec![], true)
    );
    for invalid in ["x", "ctrl-! d", "ctrl-a d extra"] {
        assert!(DetachFilter::new(invalid).is_err());
    }
    Ok(())
}
#[test]
fn coalescer_atomic_dec2026_deadline_and_burst() {
    let t = Instant::now();
    let mut c = OutputCoalescer::default();
    assert_eq!(c.push(b"key", t), b"key");
    assert!(c.push(b"a", t).is_empty());
    assert!(c.push(b"b", t).is_empty());
    assert_eq!(c.tick(t + Duration::from_millis(16)), b"ab");
    let t = t + Duration::from_secs(1);
    let frame = b"\x1b[?2026hdraw\x1b[?2026l";
    for split in 1..frame.len() {
        let mut c = OutputCoalescer::default();
        assert!(c.push(&frame[..split], t).is_empty());
        assert_eq!(c.push(&frame[split..], t), frame);
    }
    let mut c = OutputCoalescer::default();
    assert!(c.push(b"\x1b[?2026hnever ends", t).is_empty());
    assert!(c.tick(t + Duration::from_millis(47)).is_empty());
    assert_eq!(
        c.tick(t + Duration::from_millis(48)),
        b"\x1b[?2026hnever ends"
    );
    let mut c = OutputCoalescer::default();
    let mut large = b"\x1b[?2026h".to_vec();
    large.resize(256 * 1024, b'x');
    assert_eq!(c.push(&large, t), large);
}

#[test]
fn attach_coalescer_wraps_replay_and_flushes_first_interactive_echo_immediately() {
    let now = Instant::now();
    let later = |ms| now + Duration::from_millis(ms);
    let lines = b"0123456789abcdef0123456789abcdef\r\n";
    let raw = [lines.as_slice(), lines].concat();
    let wrapped = [b"\x1b[?2026h".as_slice(), &raw, b"\x1b[?2026l"].concat();
    for (wrap, expected) in [(true, wrapped.as_slice()), (false, raw.as_slice())] {
        let mut c = OutputCoalescer::for_attach(wrap);
        assert!(c.push(lines, now).is_empty());
        assert!(c.push(lines, later(10)).is_empty());
        assert_eq!(c.next_deadline(), Some(later(26)));
        assert!(c.tick(later(25)).is_empty());
        assert_eq!(c.tick(later(26)), expected);
        assert_eq!(c.push(b"key", later(26)), b"key");
        assert!(c.next_deadline().is_none());
        assert!(c.push(lines, later(27)).is_empty());
        assert!(c.push(lines, later(28)).is_empty());
        assert_eq!(c.tick(later(43)), expected);
    }
    let mut c = OutputCoalescer::for_attach(true);
    assert!(c.push(&raw, now).is_empty());
    assert_eq!(c.tick(later(16)), wrapped);
}

#[test]
fn attach_coalescer_bounds_replay_and_preserves_app_sync() {
    let now = Instant::now();
    let later = |ms| now + Duration::from_millis(ms);
    let mut c = OutputCoalescer::for_attach(false);
    for ms in [0, 10, 20, 30] {
        assert!(c.push(b"line\r\n", later(ms)).is_empty());
    }
    assert_eq!(c.next_deadline(), Some(later(32)));
    assert_eq!(c.tick(later(32)), b"line\r\nline\r\nline\r\nline\r\n");

    let mut c = OutputCoalescer::for_attach(false);
    let large = vec![b'x'; 256 * 1024];
    assert_eq!(c.push(&large, now), large);

    let body = vec![b'x'; 64];
    let app_frame = [b"\x1b[?2026h".as_slice(), &body, b"\x1b[?2026l"].concat();
    for split in 1..app_frame.len() {
        let mut c = OutputCoalescer::for_attach(true);
        assert!(c.push(&app_frame[..split], now).is_empty());
        assert_eq!(c.push(&app_frame[split..], later(5)), app_frame);
    }

    let mut c = OutputCoalescer::for_attach(true);
    let fake_frame = [b"\x1bP\x07".as_slice(), &app_frame, b"\x1b\\"].concat();
    assert!(c.push(&fake_frame, now).is_empty());
    assert_eq!(
        c.tick(later(16)),
        [b"\x1b[?2026h".as_slice(), &fake_frame, b"\x1b[?2026l"].concat()
    );
}

#[test]
fn attach_coalescer_keeps_sync_wrappers_outside_split_utf8() {
    let now = Instant::now();
    let mut c = OutputCoalescer::for_attach(true);
    let mut first = vec![b'x'; 64];
    first.extend_from_slice(b"\xe2\x82");
    assert!(c.push(&first, now).is_empty());
    let deadline = now + Duration::from_millis(16);
    assert_eq!(c.tick(deadline), first);
    assert!(!c.is_at_ground());
    assert_eq!(c.push(b"\xac", deadline), b"\xac");
    assert!(c.is_at_ground());
}

#[test]
fn wait_separates_io_timeout_from_wait_deadline() -> Result<()> {
    let home = tempfile::Builder::new().prefix("scli-w-").tempdir_in("/tmp")?;
    let home_str = home.path().to_str().ok_or_else(|| CliError::args("utf8"))?;
    let args = |extra: &[&str]| -> Vec<String> {
        let mut out = vec![
            "--execution".to_owned(),
            "demo".to_owned(),
            "--home".to_owned(),
            home_str.to_owned(),
        ];
        out.extend(extra.iter().map(|s| (*s).to_owned()));
        out
    };
    let f_default = Flags::parse(&args(&[]), "home execution session socket timeout format", "")?;
    let (c_default, d_default) = wait_client_and_deadline(&f_default)?;
    assert_eq!(d_default, Duration::ZERO);
    assert_eq!(c_default.timeout(), Duration::from_secs(5));

    let f_short = Flags::parse(
        &args(&["--timeout", "50ms"]),
        "home execution session socket timeout format",
        "",
    )?;
    let (c_short, d_short) = wait_client_and_deadline(&f_short)?;
    assert_eq!(d_short, Duration::from_millis(50));
    assert_eq!(c_short.timeout(), Duration::from_secs(5));
    Ok(())
}

fn pipe_pair() -> Result<(std::fs::File, std::fs::File)> {
    let (r, w) = nix::unistd::pipe().map_err(|e| CliError::runtime(e.to_string()))?;
    Ok((std::fs::File::from(r), std::fs::File::from(w)))
}

// Claim: the stdin request reader completes a request delivered in split
// writes (first bytes within the probe, the rest 150ms later on the same
// pipe), returns promptly with no bytes for an open silent pipe, ends early
// at EOF, and drops an oversized request. Every read is poll-gated on the
// calling thread, so no reader thread can stay blocked.
#[test]
fn pipe_window_completes_split_writes_and_bounds_silence() -> Result<()> {
    let probe = Duration::from_millis(50);
    let complete = Duration::from_millis(500);
    let (r, mut w) = pipe_pair()?;
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        w.write_all(br#"{"launch_specs":"#)?;
        std::thread::sleep(Duration::from_millis(150));
        w.write_all(br#"[{"seat":"cto"}]}"#)
    });
    let raw = read_pipe_window(&r, probe, complete, 1024);
    assert!(writer.join().is_ok_and(|w| w.is_ok()));
    assert_eq!(raw, br#"{"launch_specs":[{"seat":"cto"}]}"#.to_vec());

    let (r, w) = pipe_pair()?;
    let started = Instant::now();
    assert!(read_pipe_window(&r, probe, complete, 1024).is_empty());
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    drop(w);

    let (r, mut w) = pipe_pair()?;
    w.write_all(b"{}")?;
    drop(w);
    let started = Instant::now();
    assert_eq!(read_pipe_window(&r, probe, complete, 1024), b"{}".to_vec());
    assert!(started.elapsed() < Duration::from_millis(400), "EOF must end the window");

    let (r, mut w) = pipe_pair()?;
    w.write_all(&[b' '; 2048])?;
    drop(w);
    assert!(read_pipe_window(&r, probe, complete, 1024).is_empty());
    Ok(())
}

// Claim: on a non-blocking pipe whose data a competing reader drains after
// `poll` reported it readable, read_pipe_window does not block: the
// `WouldBlock` read returns to the deadline-bounded `poll`, so an open but
// emptied pipe still ends within the probe window. set_nonblocking really
// sets O_NONBLOCK and restore_flags puts the caller's flags back (positive
// control). Limit: the drain race is simulated by a second descriptor
// emptying the pipe before the read; the interleaving itself is not forced.
#[test]
fn pipe_window_survives_drained_nonblocking_pipe() -> Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::os::fd::AsRawFd;
    let (r, mut w) = pipe_pair()?;
    let before = fcntl(r.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| CliError::runtime(e.to_string()))?;
    let saved = set_nonblocking(&r).ok_or_else(|| CliError::runtime("set_nonblocking failed"))?;
    let now = fcntl(r.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| CliError::runtime(e.to_string()))?;
    assert!(OFlag::from_bits_truncate(now).contains(OFlag::O_NONBLOCK));
    // A competing reader (a dup of the same description) drains the byte.
    let thief = r.try_clone()?;
    w.write_all(b"x")?;
    let mut sink = [0u8; 8];
    assert_eq!((&thief).read(&mut sink)?, 1);
    let started = Instant::now();
    assert!(read_pipe_window(&r, Duration::from_millis(50), Duration::from_millis(500), 1024).is_empty());
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    restore_flags(&r, saved);
    let after = fcntl(r.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| CliError::runtime(e.to_string()))?;
    assert_eq!(after, before, "caller flags not restored");
    drop(w);
    Ok(())
}

#[test]
fn rules_test_input_evaluates_input_guard_and_rejects_conflict() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("unstuck.toml");
    std::fs::write(
        &cfg,
        r#"
[input_guard]
enabled = true

[[input_guard.rules]]
id = "guard-demo"
harness = "codex"
match = "(?i)blocked-token"
action = "block"
message = "Rephrase safely."
"#,
    )?;
    let cfg_s = cfg.display().to_string();
    let hit = rules(&[
        "test".into(),
        "--config".into(),
        cfg_s.clone(),
        "--harness".into(),
        "codex".into(),
        "--input".into(),
        "contains BLOCKED-TOKEN".into(),
    ])?;
    assert_eq!(hit, 0);

    let miss = rules(&[
        "test".into(),
        "--config".into(),
        cfg_s.clone(),
        "--harness".into(),
        "claude".into(),
        "--input".into(),
        "contains BLOCKED-TOKEN".into(),
    ])?;
    assert_eq!(miss, 1);

    let conflict = rules(&[
        "test".into(),
        "--config".into(),
        cfg_s,
        "--text".into(),
        "a".into(),
        "--input".into(),
        "b".into(),
    ]);
    assert!(conflict.is_err());
    Ok(())
}

#[test]
fn prompt_stdin_and_coalesce_key_cli_contracts() -> Result<()> {
    // `--prompt-stdin` strips at most ONE trailing `\r\n` or `\n`, preserves
    // leading/internal whitespace & second newline, sets `preserve_prompt=true`.
    let mut input = std::io::Cursor::new(b"  line1\nline2\n\r\n".to_vec());
    let (_, req) = rpc_request_with_stdin(
        "enqueue",
        &[
            "--execution".into(),
            "seat-1".into(),
            "--coalesce-key".into(),
            "cam:bench-01".into(),
            "--prompt-stdin".into(),
        ],
        &mut input,
    )?;
    assert_eq!(req.notice.id, "");
    assert_eq!(req.notice.coalesce_key, "cam:bench-01");
    assert_eq!(req.notice.prompt, "  line1\nline2\n");
    assert!(req.notice.preserve_prompt);

    // Keyed `--interrupt` leaves raw `notice.urgent == false` so host separates digest vs effective_urgent.
    let mut input2 = std::io::Cursor::new(b"urgent frame\n".to_vec());
    let (_, req_int) = rpc_request_with_stdin(
        "send",
        &[
            "--execution".into(),
            "seat-1".into(),
            "--coalesce-key".into(),
            "cam:bench-01".into(),
            "--interrupt".into(),
            "--prompt-stdin".into(),
        ],
        &mut input2,
    )?;
    assert!(req_int.notice.interrupt);
    assert!(!req_int.notice.urgent);

    // Mutual exclusion: `--prompt-stdin` with `--prompt` or `--ref`.
    for flag in ["--prompt", "--ref"] {
        let mut c = std::io::Cursor::new(b"hello\n".to_vec());
        let err = rpc_request_with_stdin(
            "enqueue",
            &[
                "--execution".into(),
                "seat-1".into(),
                "--prompt-stdin".into(),
                flag.into(),
                "x".into(),
            ],
            &mut c,
        )
        .err()
        .map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("conflicting_prompt_input"));
    }

    // `--coalesce-key` with explicit `--id` fails closed.
    let mut c = std::io::Cursor::new(b"hello\n".to_vec());
    let err = rpc_request_with_stdin(
        "enqueue",
        &[
            "--execution".into(),
            "seat-1".into(),
            "--id".into(),
            "manual-1".into(),
            "--coalesce-key".into(),
            "cam:bench".into(),
            "--prompt-stdin".into(),
        ],
        &mut c,
    )
    .err()
    .map(|e| e.to_string());
    assert_eq!(err.as_deref(), Some("conflicting_id_and_coalesce_key"));

    // Invalid coalesce key fails closed.
    let mut c = std::io::Cursor::new(b"hello\n".to_vec());
    let err = rpc_request_with_stdin(
        "enqueue",
        &[
            "--execution".into(),
            "seat-1".into(),
            "--coalesce-key".into(),
            "bad/key".into(),
            "--prompt-stdin".into(),
        ],
        &mut c,
    )
    .err()
    .map(|e| e.to_string());
    assert_eq!(err.as_deref(), Some("invalid_coalesce_key"));

    // Bounded 32,769-byte read: oversize -> `payload_too_large`; NUL -> `invalid_notice`;
    // invalid UTF-8 -> `invalid_utf8_prompt`; whitespace-only -> `empty_prompt`.
    let oversized = vec![b'a'; MAX_NOTICE_PAYLOAD + 1];
    assert_eq!(
        read_prompt_stdin(&mut std::io::Cursor::new(oversized))
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("payload_too_large")
    );
    assert_eq!(
        read_prompt_stdin(&mut std::io::Cursor::new(b"hi\0there".to_vec()))
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("invalid_notice")
    );
    assert_eq!(
        read_prompt_stdin(&mut std::io::Cursor::new(vec![0xff, 0xfe]))
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("invalid_utf8_prompt")
    );
    assert_eq!(
        read_prompt_stdin(&mut std::io::Cursor::new(b"   \t\r\n".to_vec()))
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("empty_prompt")
    );
    Ok(())
}

#[test]
fn dir176_compact_goal_response_fallback_guide_and_help_dispatch() {
    use crate::help::{default_execution_label_with, has_help_flag, try_command_help};

    // 1. Compact goal response omits bulky state/records while retaining execution, code, and goal fields.
    let mut bulky_records = Vec::new();
    for i in 0..8 {
        bulky_records.push(Record {
            notice: Notice {
                id: format!("msg-{i}"),
                prompt: "HUGE_HISTORY_PROMPT_".repeat(80),
                ..Notice::default()
            },
            sequence: i + 1,
            state: WireRecordState::Applied,
            ..Record::default()
        });
    }
    let state = State {
        execution: "demo-seat".into(),
        records: bulky_records.into(),
        goal: Some(GoalStatus {
            spec: GoalSpec {
                id: "goal-1".into(),
                objective: "STEP_1_OBJ".into(),
                ..Default::default()
            },
            steps: GoSlice::from(vec![
                GoalStep {
                    id: "step-1".into(),
                    objective: "STEP_1_OBJ".into(),
                    state: Some(WireGoalStepState::Satisfied),
                    ..Default::default()
                },
                GoalStep {
                    id: "step-2".into(),
                    objective: "STEP_2_OBJ".into(),
                    state: Some(WireGoalStepState::Active),
                    ..Default::default()
                },
            ]),
            current_index: 1,
            state: WireGoalState::Active,
            completed: false,
            ..Default::default()
        }),
        ..State::default()
    };
    let resp = Response {
        code: "ok".into(),
        state: state.clone(),
        ..Response::default()
    };
    let compact = compact_goal_response(&resp, "fallback");
    assert_eq!(compact["code"], "ok");
    assert_eq!(compact["execution"], "demo-seat");
    assert!(compact.get("state").is_none());
    assert!(compact.get("records").is_none());
    assert_eq!(compact["goal"]["current_index"], 1);
    assert_eq!(compact["goal"]["state"], "active");
    assert_eq!(compact["goal"]["completed"], false);
    assert_eq!(compact["goal"]["steps"][1]["objective"], "STEP_2_OBJ");
    let serialized = compact.to_string();
    assert!(!serialized.contains("HUGE_HISTORY_PROMPT_"));
    assert!(serialized.len() < 1024, "compact output too large: {}", serialized.len());

    // Error response / missing goal stays compact and preserves fallback execution.
    let err_compact = compact_goal_response(
        &Response {
            code: "no_active_goal".into(),
            ..Response::default()
        },
        "seat-fallback",
    );
    assert_eq!(err_compact["code"], "no_active_goal");
    assert_eq!(err_compact["execution"], "seat-fallback");
    assert!(err_compact["goal"].is_null());

    // 2. Fallback commands::render_guide uses active step objective (never stale step 1).
    let guide_step2 = render_guide(Some(&state), "demo-seat");
    assert!(guide_step2.contains("Goal: STEP_2_OBJ (active; step 2/2)\n"), "{guide_step2}");
    assert!(!guide_step2.contains("STEP_1_OBJ"), "{guide_step2}");

    // 3. Env execution label precedence.
    assert_eq!(default_execution_label_with(|_| None), "default");
    assert_eq!(
        default_execution_label_with(|k| (k == "HALIGWARD_SESSION_EXECUTION").then(|| "cto".into())),
        "cto"
    );
    assert_eq!(
        default_execution_label_with(|k| match k {
            "HALIGWARD_SESSION_EXECUTION" => Some("  ".into()),
            "ARCHON_SESSION_EXECUTION" => Some("legacy-seat".into()),
            _ => None,
        }),
        "legacy-seat"
    );

    // 4. has_help_flag respects value flags and `--` terminator.
    assert!(has_help_flag(&argv(&["--help"]), "prompt"));
    assert!(has_help_flag(&argv(&["-h"]), "prompt"));
    assert!(!has_help_flag(&argv(&["--prompt", "--help"]), "prompt"));
    assert!(!has_help_flag(&argv(&["--prompt", "-h"]), "prompt"));
    assert!(!has_help_flag(&argv(&["--", "child", "--help"]), "state-dir"));
    assert!(!has_help_flag(&argv(&["--unknown"]), "prompt"));

    // 5. Subcommand help coverage across all required commands + negative controls.
    for (cmd, args_slice, needle) in [
        ("goal", &["--help"][..], "haligward-sanctuary goal <subcommand>"),
        ("goal", &["-h"][..], "advance"),
        ("goal", &["set", "--help"][..], "--step"),
        ("goal", &["status", "-h"][..], "compact JSON"),
        ("goal", &["advance", "--help"][..], "goal advance|complete"),
        ("goal", &["complete", "-h"][..], "goal advance|complete"),
        ("goal", &["clear", "--help"][..], "goal clear"),
        ("enqueue", &["--help"][..], "--coalesce-key"),
        ("send", &["-h"][..], "--prompt-stdin"),
        ("wait", &["--help"][..], "--stream"),
        ("reminders", &["--help"][..], "reminders <add|list|remove|clear>"),
        ("reminders", &["add", "-h"][..], "--every"),
        ("hooks", &["--help"][..], "subscribe-supervisor"),
        ("hooks", &["add", "--help"][..], "--notify-execution"),
        ("start", &["--help"][..], "--interactive-delivery"),
        ("status", &["-h"][..], "status --execution live-seat"),
    ] {
        let usage = try_command_help(cmd, &argv(args_slice), "live-seat");
        assert!(
            usage.as_deref().is_some_and(|u| u.contains(needle)),
            "missing help for {cmd} {args_slice:?}: {usage:?}"
        );
    }
    assert!(try_command_help("goal", &argv(&["nonsense", "--help"]), "live-seat").is_none());
    assert!(try_command_help("send", &argv(&["--prompt", "--help"]), "live-seat").is_none());
    assert!(try_command_help("exec-loop", &argv(&["--state-dir", "/tmp/x", "--", "bin", "--help"]), "live-seat").is_none());
}
