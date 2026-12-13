//! Fleet operations: list, doctor, up (dry-run), runtime-provider/v1.

mod common;
use common::*;
use sanctuary_transport::{DoctorOptions, UpOptions, list_sessions, run_doctor, run_up, runtime_provider_call};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, time::Duration};

// Claim: list reports every session with state and marks only live hosts as
// alive; `active_only` filters out the stopped one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_sessions_reports_liveness() -> TestResult {
    let home = tmp_home()?;
    let live = start(cfg(home.path(), "alive")?).await?;
    let gone = start(cfg(home.path(), "gone")?).await?;
    stop(gone).await?;
    let all = list_sessions(home.path(), false, Duration::from_secs(2)).await?;
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|s| s.execution == "alive" && s.host_alive));
    assert!(all.iter().any(|s| s.execution == "gone" && !s.host_alive));
    let active = list_sessions(home.path(), true, Duration::from_secs(2)).await?;
    assert_eq!(active.iter().map(|s| s.execution.as_str()).collect::<Vec<_>>(), vec!["alive"]);
    stop(live).await?;
    Ok(())
}

// Claim: doctor flags a stale socket, corrupt state.json, a broken symlink
// and a WakeHook without a target, reports unhealthy, and reports zero
// findings for the healthy live session (control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_findings() -> TestResult {
    let home = tmp_home()?;
    let live = start(cfg(home.path(), "healthy")?).await?;
    let stale = start(cfg(home.path(), "stale")?).await?;
    let h = sanctuary_wire::WakeHook { id: "lost".to_owned(), events: sanctuary_wire::GoSlice::from(vec!["goal_stalled".to_owned()]), target_execution: "nobody".to_owned(), ..Default::default() };
    assert_eq!(call(&stale.cfg, "hook.add", |r| r.hook = Some(h)).await?.code, "ok");
    let stale_sock = stale.cfg.host_socket.clone();
    let snapshot = stale.cfg.state_dir.join("state.json");
    stop(stale).await?;
    let mut persisted: sanctuary_wire::State = serde_json::from_slice(&std::fs::read(&snapshot)?)?;
    persisted.wake_hooks.make_mut().push(sanctuary_wire::WakeHook {
        id: "bad-target".into(),
        target_execution: "../escape".into(),
        ..Default::default()
    });
    std::fs::write(snapshot, serde_json::to_vec(&persisted)?)?;
    drop(std::os::unix::net::UnixListener::bind(&stale_sock)?);
    let corrupt = home.path().join("sessions").join("corrupt");
    std::fs::create_dir_all(&corrupt)?;
    std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(corrupt.join("state.json"), "{not json")?;
    std::os::unix::fs::symlink(home.path().join("missing-target"), corrupt.join("dangling"))?;
    let report = run_doctor(DoctorOptions {
        home_dir: home.path().to_path_buf(),
        execution: None,
        active_only: false,
        check_clis: false,
        timeout: Duration::from_secs(2),
        runtime_provider: None,
    })
    .await?;
    let codes: Vec<(&str, &str)> = report.findings.iter().map(|f| (f.code.as_str(), f.execution.as_str())).collect();
    assert!(codes.contains(&("stale_host_socket", "stale")), "{codes:?}");
    assert!(codes.contains(&("wakehook_missing_target", "stale")), "{codes:?}");
    assert!(codes.contains(&("wakehook_invalid_target", "stale")), "{codes:?}");
    assert!(codes.contains(&("corrupt_state_json", "corrupt")), "{codes:?}");
    assert!(codes.contains(&("broken_symlink", "corrupt")), "{codes:?}");
    assert!(!report.healthy);
    let healthy = report.sessions.iter().find(|s| s.execution == "healthy").ok_or("missing session")?;
    assert!(healthy.host_alive);
    assert_eq!(healthy.finding_count, 0);
    stop(live).await?;
    Ok(())
}

fn up(home: &std::path::Path) -> UpOptions {
    UpOptions {
        home_dir: home.to_path_buf(),
        dry_run: true,
        timeout: Duration::from_millis(300),
        haligward_bin: Some("/opt/fixture/bin/haligward".to_owned()),
        ..UpOptions::default()
    }
}

fn startup_report(seat: &str, overall: &str, status: &str) -> Value {
    json!({
        "seat": seat, "overall_status": overall,
        "attachments": [
            {"slot": "comms", "provider": "fixture", "status": status,
                "env_keys": ["SLOT_TOKEN"],
                "warnings": [{"code": "missing", "message": "Access\u{1b} unavailable",
                    "hint": "Refresh credentials"}],
                "env": {"SLOT_TOKEN": "private-value"}},
            {"slot": "board", "status": "ok"},
        ],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_attachments_refresh_on_tick_and_status_and_feed_doctor_and_up() -> TestResult {
    let home = tmp_home()?;
    let mut config = cfg(home.path(), "fixture")?;
    config.poll_interval = Duration::from_secs(60);
    let dir = config.state_dir.clone();
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let log = dir.join("startup.log");
    let state_file = dir.join("state.json");
    let degraded = startup_report("", "degraded", "unavailable");
    let configured = degraded;
    let other_seat = startup_report("other", "ok", "ok");
    std::fs::write(&log, format!("{configured}\n{other_seat}\n{{invalid\n"))?;
    let host = start(config).await?;
    let live = status(&host.cfg).await?.state;
    let summary = live.startup_attachments.as_ref().ok_or("missing boot summary")?;
    assert_eq!(summary.overall_status, "degraded");
    let stored: sanctuary_wire::State = serde_json::from_slice(&std::fs::read(&state_file)?)?;
    assert_eq!(stored.startup_attachments, live.startup_attachments);
    let raw = std::fs::read_to_string(&state_file)?;
    assert!(!raw.contains("private-value"));
    assert_eq!(summary.attachments[0].warnings[0].message, "Access unavailable");

    let offline = home.path().join("sessions/offline");
    std::fs::create_dir(&offline)?;
    std::fs::write(offline.join("startup.log"), startup_report("offline", "degraded", "degraded").to_string())?;
    std::fs::write(offline.join("launch.json"), json!({
        "version":"launch-spec/v1", "seat":"offline", "harness":"codex", "resume":"last",
        "attachments":[{"slot":"comms"}],
    }).to_string())?;
    let snapshot = json!({
        "version":"seat-runtime/v1", "seat":"offline", "last_conversation_id":"active-id",
        "quarantined_conversation_id":"previous-id", "quarantined_reason":"content_safety_poisoned",
    }).to_string();
    std::fs::write(offline.join("runtime.json"), &snapshot)?;
    std::fs::set_permissions(offline.join("runtime.json"), std::fs::Permissions::from_mode(0o600))?;
    let mut options = up(home.path());
    options.seats.push("offline".into());
    options.fresh = true;
    let reports = run_up(options).await?;
    let report = reports.first().ok_or("no up report")?;
    assert!(report.ok && report.action == "dry_run");
    assert!(report.quarantine_skipped.is_none());
    assert!(report.haligward_args.windows(2).any(|w| w == ["--resume", "new"]));
    assert!(!report.haligward_args.iter().any(|a| a == "--continue" || a == "active-id"));
    assert!(report.sanctuary_args.iter().any(|a| a == "--resume-stopped=true"));
    assert_eq!(report.startup_attachments.as_ref().map(|s| s.overall_status.as_str()), Some("degraded"));
    assert_eq!(std::fs::read_to_string(offline.join("runtime.json"))?, snapshot);
    assert!(!offline.join("up.lock").exists());

    let doctor = || DoctorOptions {
        home_dir: home.path().to_path_buf(),
        execution: None,
        active_only: false,
        check_clis: false,
        timeout: Duration::from_secs(2),
        runtime_provider: None,
    };
    let report = run_doctor(doctor()).await?;
    let findings: Vec<_> = report.findings.iter().filter(|f| f.code == "degraded_attachment").collect();
    assert_eq!(findings.len(), 2);
    for finding in findings {
        assert_eq!((finding.subject.as_str(), finding.severity.as_str()), ("comms", "warn"));
        assert!(finding.detail.contains("Access unavailable"));
        assert_eq!(finding.hint, "Refresh credentials");
    }
    let good = startup_report("fixture", "ok", "ok");
    std::fs::write(&log, serde_json::to_vec_pretty(&good)?)?;
    let live = status(&host.cfg).await?.state;
    let stored: sanctuary_wire::State = serde_json::from_slice(&std::fs::read(&state_file)?)?;
    assert_eq!(stored.startup_attachments, live.startup_attachments);
    assert_eq!(live.startup_attachments.as_ref().map(|s| s.overall_status.as_str()), Some("ok"));
    let report = run_doctor(doctor()).await?;
    assert!(report.findings.iter().all(|f| f.code != "degraded_attachment" || f.execution == "offline"));
    stop(host).await?;

    let tick = start(cfg(home.path(), "tick")?).await?;
    let tick_state = tick.cfg.state_dir.join("state.json");
    std::fs::write(tick.cfg.state_dir.join("startup.log"), configured.to_string())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let state: sanctuary_wire::State = serde_json::from_slice(&std::fs::read(&tick_state)?)?;
        if state.startup_attachments.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "supervision did not persist the startup log");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop(tick).await?;
    Ok(())
}

#[test]
fn startup_attachment_input_is_bounded_and_does_not_follow_special_files() -> TestResult {
    use sanctuary_transport::parse_startup_attachments;
    let home = tmp_home()?;
    let file = home.path().join("reports");
    let summary = startup_report("fixture", "degraded", "unavailable");
    assert!(parse_startup_attachments(&summary.to_string()).is_err());
    assert!(parse_startup_attachments(r#"{"overall_status":"ok","\u0065nv":{}}"#).is_err());
    assert!(parse_startup_attachments(r#"{"overall_status":"ok","ignored":{"env":{}},"ignored":{}}"#).is_err());
    assert!(parse_startup_attachments(r#"{"overall_status":"ok","ignored":"env"}"#).is_ok());
    assert!(parse_startup_attachments(&format!("{{\"overall_status\":\"ok\"}}{}", " ".repeat(16 * 1024))).is_err());
    let clean = json!({"overall_status":"ok", "attachments":[{"slot":"identity","status":"ok"}]});
    assert!(parse_startup_attachments(&clean.to_string()).is_ok());
    std::fs::write(&file, format!("{}\n{summary}\n  \n", "x".repeat(70 * 1024)))?;
    let path = file.to_str().ok_or("UTF-8 path")?;
    assert!(parse_startup_attachments(path).is_err());
    std::fs::write(&file, serde_json::to_vec_pretty(&summary)?)?;
    assert!(parse_startup_attachments(path).is_err());
    std::fs::write(&file, format!("{}\n{clean}\n  \n", "x".repeat(70 * 1024)))?;
    assert_eq!(parse_startup_attachments(path)?.overall_status, "ok");
    let empty = r#"{"overall_status":"ok","ignored":""}"#;
    let at_limit = format!(r#"{{"overall_status":"ok","ignored":"{}"}}"#, "x".repeat(16_384 - empty.len()));
    std::fs::write(&file, &at_limit)?;
    assert!(parse_startup_attachments(path).is_ok());
    std::fs::write(&file, format!("{at_limit}\r\n"))?;
    assert!(parse_startup_attachments(path).is_ok());
    std::fs::write(&file, format!("{at_limit} "))?;
    assert!(parse_startup_attachments(path).is_err());
    std::fs::write(&file, format!("{{invalid}}\n{at_limit} \n"))?;
    assert!(parse_startup_attachments(path).is_err());
    std::fs::write(&file, format!("{summary}\n{{invalid}}\n"))?;
    assert!(parse_startup_attachments(path).is_err());
    let link = home.path().join("link");
    std::os::unix::fs::symlink(&file, &link)?;
    assert!(parse_startup_attachments(link.to_str().ok_or("UTF-8 link")?).is_err());
    let fifo = home.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
    assert!(parse_startup_attachments(fifo.to_str().ok_or("UTF-8 fifo")?).is_err());
    Ok(())
}

#[tokio::test]
async fn explicit_startup_report_precedes_existing_log_and_accepts_a_new_record() -> TestResult {
    let home = tmp_home()?;
    let mut config = cfg(home.path(), "separate")?;
    config.state_dir = home.path().join("state");
    config.poll_interval = Duration::from_secs(60);
    config.startup_attachments = Some(serde_json::from_value(json!({
        "seat": "separate", "overall_status": "ok",
    }))?);
    std::fs::create_dir_all(&config.seat_dir)?;
    std::fs::set_permissions(&config.seat_dir, std::fs::Permissions::from_mode(0o700))?;
    let log = config.seat_dir.join("startup.log");
    std::fs::write(&log, r#"{"overall_status":"degraded"}"#)?;
    let host = start(config).await?;
    assert_eq!(status(&host.cfg).await?.state.startup_attachments, host.cfg.startup_attachments);
    std::fs::write(host.cfg.state_dir.join("startup.log"), r#"{"overall_status":"ok","ts":"wrong-dir"}"#)?;
    assert_eq!(status(&host.cfg).await?.state.startup_attachments, host.cfg.startup_attachments);
    std::fs::write(&log, r#"{"overall_status":"unavailable","ts":"new"}"#)?;
    let state = status(&host.cfg).await?.state;
    let summary = state.startup_attachments.ok_or("missing replaced summary")?;
    assert_eq!((summary.overall_status.as_str(), summary.ts.as_str()), ("unavailable", "new"));
    let state: sanctuary_wire::State = serde_json::from_slice(&std::fs::read(host.cfg.state_dir.join("state.json"))?)?;
    assert_eq!(state.startup_attachments, Some(summary));
    assert!(!host.cfg.seat_dir.join("state.json").exists());
    stop(host).await?;
    Ok(())
}

#[tokio::test]
async fn doctor_reports_degraded_seat_without_degraded_slots() -> TestResult {
    let home = tmp_home()?;
    for (seat, raw) in [
        ("empty", json!({"overall_status":"degraded"})),
        ("all-ok", json!({"overall_status":"unavailable","attachments":[{"slot":"metrics","status":"ok"}]})),
        ("healthy", json!({"overall_status":"ok","attachments":[]})),
    ] {
        let dir = home.path().join("sessions").join(seat);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("startup.log"), raw.to_string())?;
    }
    let report = run_doctor(DoctorOptions {
        home_dir: home.path().to_path_buf(),
        execution: None,
        active_only: false,
        check_clis: false,
        timeout: Duration::from_secs(2),
        runtime_provider: None,
    }).await?;
    let findings: Vec<_> = report.findings.iter().filter(|f| f.code == "degraded_attachment").collect();
    assert_eq!(findings.len(), 2);
    for (seat, detail) in [("empty", "overall_status=degraded"), ("all-ok", "overall_status=unavailable")] {
        let finding = findings.iter().find(|f| f.execution == seat).ok_or("missing finding")?;
        assert_eq!((finding.subject.as_str(), finding.severity.as_str(), finding.detail.as_str(), finding.hint.as_str()),
            ("attachments", "warn", detail, "inspect startup.log"));
    }
    Ok(())
}

// Claim: `up --dry-run` plans the canonical `haligward run ... --no-save`
// argv for matching seats (never a provider `up --once`), honours `--tag`,
// rejects ambiguous selectors, and reports a seat/directory mismatch and a
// non-`launch-spec/v1` version as errors instead of starting them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_dry_run_plans_seats() -> TestResult {
    let home = tmp_home()?;
    for (dir, seat, tag, version) in [
        ("alpha", "alpha", "core", "launch-spec/v1"),
        ("beta", "beta", "edge", "launch-spec/v1"),
        ("gamma", "not-gamma", "core", "launch-spec/v1"),
        ("delta", "delta", "core", "1"),
    ] {
        let d = home.path().join("sessions").join(dir);
        std::fs::create_dir_all(&d)?;
        std::fs::write(d.join("launch.json"), serde_json::json!({"version": version, "seat": seat, "harness": "codex", "tags": [tag]}).to_string())?;
    }
    let mut ambiguous = up(home.path());
    ambiguous.all = true;
    ambiguous.seats = vec!["alpha".to_owned()];
    assert_eq!(run_up(ambiguous).await.err().map(|e| e.code().to_owned()).as_deref(), Some("invalid_request"));
    let mut tagged = up(home.path());
    tagged.tag = Some("CORE".to_owned());
    let plan = run_up(tagged).await?;
    let alpha = plan.iter().find(|r| r.seat == "alpha").ok_or("alpha not planned")?;
    assert_eq!(alpha.action, "dry_run");
    assert_eq!(
        alpha.haligward_args,
        ["run", "codex_cli", "--seat", "alpha", "--no-save"].map(str::to_owned)
    );
    let cmd = alpha.sanctuary_args.last().ok_or("missing --cmd value")?;
    assert_eq!(cmd, "/opt/fixture/bin/haligward run codex_cli --seat alpha --no-save");
    assert!(!alpha.message.contains(" up ") && !alpha.message.contains("--once"), "{}", alpha.message);
    assert!(!alpha.sanctuary_args.iter().any(|a| a == "--fresh"));
    assert!(plan.iter().all(|r| r.seat != "beta"));
    assert!(plan.iter().any(|r| r.seat == "gamma" && !r.ok && r.code == "invalid_seat_launch_spec"));
    let delta = plan.iter().find(|r| r.seat == "delta").ok_or("delta not reported")?;
    assert!(!delta.ok && delta.code == "invalid_seat_launch_spec" && delta.message.contains("version"), "{delta:?}");
    Ok(())
}

// Claim: a `sessions` path that exists but cannot be listed (here a regular
// file, ENOTDIR) fails list/doctor/up closed with `sessions_unreadable`
// instead of looking like an empty fleet, while an absent `sessions`
// directory is an empty fleet (positive control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_sessions_dir_propagates() -> TestResult {
    let home = tmp_home()?;
    assert!(list_sessions(home.path(), false, Duration::from_secs(1)).await?.is_empty());
    let mut all = up(home.path());
    all.all = true;
    assert!(run_up(all.clone()).await?.is_empty());
    std::fs::write(home.path().join("sessions"), b"not a directory")?;
    let code = |r: Result<(), sanctuary_transport::TransportError>| r.err().map(|e| e.code().to_owned());
    assert_eq!(
        code(list_sessions(home.path(), false, Duration::from_secs(1)).await.map(|_| ())).as_deref(),
        Some("sessions_unreadable")
    );
    assert_eq!(code(run_up(all).await.map(|_| ())).as_deref(), Some("sessions_unreadable"));
    let doctor = run_doctor(DoctorOptions {
        home_dir: home.path().to_path_buf(),
        execution: None,
        active_only: false,
        check_clis: false,
        runtime_provider: None,
        timeout: Duration::from_secs(1),
    })
    .await;
    assert_eq!(code(doctor.map(|_| ())).as_deref(), Some("sessions_unreadable"));
    Ok(())
}

// Claim: planning refuses, before any stop or spawn, a symlinked seat
// directory, a symlinked launch.json, a present-but-invalid runtime.json
// (corrupt, foreign seat, option-like conversation ID) and a headless runner
// plan whose JSON exceeds 65536 bytes, each as `invalid_seat_launch_spec`;
// the same seat with no runtime.json is planned (positive control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_refuses_unsafe_seat_files_and_oversized_plans() -> TestResult {
    let home = tmp_home()?;
    let sessions = home.path().join("sessions");
    let seat = |name: &str, spec: serde_json::Value| -> TestResult {
        let d = sessions.join(name);
        std::fs::create_dir_all(&d)?;
        std::fs::write(d.join("launch.json"), spec.to_string())?;
        Ok(())
    };
    seat("ok", serde_json::json!({"version": "launch-spec/v1", "seat": "ok", "harness": "codex", "resume": "last"}))?;
    let mut opts = up(home.path());
    opts.seats = vec!["ok".to_owned()];
    let planned = run_up(opts.clone()).await?;
    assert!(planned.first().is_some_and(|r| r.ok && r.haligward_args.contains(&"--continue".to_owned())), "{planned:?}");
    let rt = sessions.join("ok").join("runtime.json");
    for bad in [
        "{corrupt",
        r#"{"version":"seat-runtime/v1","seat":"other","last_conversation_id":"c"}"#,
        r#"{"version":"seat-runtime/v1","seat":"ok","last_conversation_id":"--exec"}"#,
    ] {
        std::fs::write(&rt, bad)?;
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o600))?;
        for (fresh, dry_run) in [(false, true), (true, true), (true, false)] {
            let r = run_up(UpOptions { fresh, dry_run, ..opts.clone() }).await?;
            assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("runtime.json")), "{bad}: {r:?}");
            assert_eq!(std::fs::read_to_string(&rt)?, bad);
        }
    }
    std::fs::remove_file(&rt)?;

    std::os::unix::fs::symlink(sessions.join("ok"), sessions.join("linked"))?;
    opts.seats = vec!["linked".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("symlink")), "{r:?}");

    std::fs::create_dir_all(sessions.join("lj"))?;
    std::os::unix::fs::symlink(sessions.join("ok").join("launch.json"), sessions.join("lj").join("launch.json"))?;
    opts.seats = vec!["lj".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("symlink")), "{r:?}");

    let big: Vec<String> = (0..20).map(|i| format!("{i}{}", "x".repeat(4000))).collect();
    seat("huge", serde_json::json!({"version": "launch-spec/v1", "seat": "huge", "harness": "codex", "mode": "headless"}))?;
    std::fs::write(
        sessions.join("huge").join("plan.json"),
        serde_json::json!({"binary": "/bin/sh", "args": big, "cwd": "/tmp", "env": []}).to_string(),
    )?;
    opts.seats = vec!["huge".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("65536")), "{r:?}");

    // Missing plan.json on headless seat fails closed.
    seat("missing-plan", serde_json::json!({"version": "launch-spec/v1", "seat": "missing-plan", "harness": "codex", "mode": "headless"}))?;
    opts.seats = vec!["missing-plan".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "headless_plan_not_found"), "{r:?}");

    // Valid headless plan.json is preserved verbatim.
    seat("small", serde_json::json!({"version": "launch-spec/v1", "seat": "small", "harness": "codex", "mode": "headless"}))?;
    std::fs::write(
        sessions.join("small").join("plan.json"),
        serde_json::json!({"binary": "/bin/sh", "args": ["-c", "echo hi"], "cwd": "/tmp", "env": ["FOO=bar"]}).to_string(),
    )?;
    opts.seats = vec!["small".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(
        r.first().is_some_and(|r| r.ok
            && r.action == "dry_run"
            && r.haligward_args.is_empty()
            && r.runner_plan.as_ref().is_some_and(|p| p.binary == "/bin/sh"
                && p.args.as_slice() == ["-c", "echo hi"]
                && p.env.as_slice() == ["FOO=bar"])),
        "{r:?}"
    );

    // Symlinked plan.json, relative binary, symlinked binary, non-executable binary, and unknown field all fail closed.
    seat("plan-link", serde_json::json!({"version": "launch-spec/v1", "seat": "plan-link", "harness": "codex", "mode": "headless"}))?;
    std::os::unix::fs::symlink(sessions.join("small").join("plan.json"), sessions.join("plan-link").join("plan.json"))?;
    opts.seats = vec!["plan-link".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("symlink")), "{r:?}");

    let bin_link = home.path().join("sh-link");
    std::os::unix::fs::symlink("/bin/sh", &bin_link)?;
    let non_exec = home.path().join("not-exec");
    std::fs::write(&non_exec, b"#!/bin/sh\n")?;
    for (case, body) in [
        ("rel-bin", serde_json::json!({"binary": "bin/sh", "args": []})),
        ("sym-bin", serde_json::json!({"binary": bin_link.display().to_string(), "args": []})),
        ("non-exec", serde_json::json!({"binary": non_exec.display().to_string(), "args": []})),
        ("bad-field", serde_json::json!({"binary": "/bin/sh", "unknown": true})),
    ] {
        seat(case, serde_json::json!({"version": "launch-spec/v1", "seat": case, "harness": "codex", "mode": "headless"}))?;
        std::fs::write(sessions.join(case).join("plan.json"), body.to_string())?;
        opts.seats = vec![case.to_owned()];
        let r = run_up(opts.clone()).await?;
        assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains("plan.json")), "{case}: {r:?}");
    }
    Ok(())
}

#[tokio::test]
async fn restart_revalidates_seat_files_under_up_lock_before_stop() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    for leaf in ["launch.json", "runtime.json", "plan.json"] {
        let home = tmp_home()?;
        let config = cfg(home.path(), "race")?;
        let dir = &config.seat_dir;
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("launch.json"), json!({
            "version":"launch-spec/v1", "seat":"race", "harness":"codex", "mode":"headless"
        }).to_string())?;
        std::fs::write(dir.join("plan.json"), json!({
            "binary":std::env::current_exe()?.canonicalize()?, "args":[]
        }).to_string())?;
        let listener = tokio::net::UnixListener::bind(&config.host_socket)?;
        let serve = async {
            let (stream, _) = listener.accept().await?;
            let mut stream = BufReader::new(stream);
            let mut raw = String::new();
            stream.read_line(&mut raw).await?;
            assert_eq!(serde_json::from_str::<Value>(&raw)?["op"], "status");
            assert!(dir.join("up.lock").is_file());
            std::fs::write(dir.join(leaf), b"{")?;
            std::fs::set_permissions(dir.join(leaf), std::fs::Permissions::from_mode(0o600))?;
            let reply = json!({"code":"ok","state":{"execution":"race","epoch":1}});
            stream.get_mut().write_all(format!("{reply}\n").as_bytes()).await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let opts = UpOptions {
            seats: vec!["race".into()],
            restart: true,
            dry_run: false,
            ..up(home.path())
        };
        let (served, report) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serve, run_up(opts))
        }).await?;
        served?;
        let report = report?;
        assert!(report.first().is_some_and(|r| {
            !r.ok && r.code == "invalid_seat_launch_spec" && r.message.contains(leaf)
        }), "{leaf}: {report:?}");
    }
    Ok(())
}

#[tokio::test]
async fn dry_run_uses_selector_free_hook_list_on_live_hosts() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let home = tmp_home()?;
    let config = cfg(home.path(), "older-host")?;
    std::fs::create_dir_all(&config.seat_dir)?;
    std::fs::write(config.seat_dir.join("launch.json"), json!({
        "version":"launch-spec/v1", "seat":config.execution, "harness":"codex",
    }).to_string())?;
    let listener = tokio::net::UnixListener::bind(&config.host_socket)?;
    let serve = async {
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut raw = String::new();
        stream.read_line(&mut raw).await?;
        let req: sanctuary_wire::Request = serde_json::from_str(&raw)?;
        let response = if req.op == "hook.list" && req.execution.is_empty() && req.epoch == 0 {
            json!({"code":"ok", "state":{"execution":config.execution,"epoch":1}})
        } else {
            json!({"code":"unsupported_operation","state":{}})
        };
        stream.get_mut().write_all(format!("{response}\n").as_bytes()).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let mut options = up(home.path());
    options.seats.push(config.execution.clone());
    let (served, outcome) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, run_up(options))
    }).await?;
    served?;
    let outcome = outcome?;
    assert!(outcome.first().is_some_and(|seat| seat.ok && seat.action == "already_running"), "{outcome:?}");
    assert!(!config.seat_dir.join("up.lock").exists());
    Ok(())
}

// Claim: run_up never plans or starts a seat whose host is indeterminate:
// with a regular file at host.sock it reports host_unavailable (and
// restart_stop_failed under --restart), for a dry run and for a real run
// (which then spawns nothing: no host.log appears); a positional-array
// launch.json is invalid_seat_launch_spec; the same seat with host.sock
// removed plans normally (positive control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_fails_closed_on_indeterminate_host() -> TestResult {
    let home = tmp_home()?;
    let dir = home.path().join("sessions").join("p");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(dir.join("launch.json"), serde_json::json!({"version": "launch-spec/v1", "seat": "p", "harness": "codex"}).to_string())?;
    std::fs::write(dir.join("host.sock"), b"not a socket")?;
    for (dry_run, restart, code) in [
        (true, false, "host_unavailable"),
        (true, true, "restart_stop_failed"),
        (false, false, "host_unavailable"),
        (false, true, "restart_stop_failed"),
    ] {
        let mut opts = up(home.path());
        opts.seats = vec!["p".to_owned()];
        opts.dry_run = dry_run;
        opts.restart = restart;
        let r = run_up(opts).await?;
        assert!(
            r.first().is_some_and(|r| !r.ok && r.code == code && r.message.contains("not a socket")),
            "dry_run={dry_run} restart={restart}: {r:?}"
        );
    }
    assert!(!dir.join("host.log").exists(), "an indeterminate seat was started");
    std::fs::write(dir.join("launch.json"), r#"["launch-spec/v1","p","","codex"]"#)?;
    let mut opts = up(home.path());
    opts.seats = vec!["p".to_owned()];
    let r = run_up(opts.clone()).await?;
    assert!(r.first().is_some_and(|r| !r.ok && r.code == "invalid_seat_launch_spec"), "{r:?}");
    std::fs::write(dir.join("launch.json"), serde_json::json!({"version": "launch-spec/v1", "seat": "p", "harness": "codex"}).to_string())?;
    std::fs::remove_file(dir.join("host.sock"))?;
    let r = run_up(opts).await?;
    assert!(r.first().is_some_and(|r| r.ok && r.action == "dry_run"), "{r:?}");
    Ok(())
}

// Claim: runtime-provider/v1 accepts a JSON response, refuses one above
// 256 KiB, maps a non-zero exit to `runtime_provider_failed` and a missing
// binary to `runtime_provider_unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_provider_bounds() -> TestResult {
    let home = tmp_home()?;
    let script = |name: &str, body: &str| -> Res<String> {
        let p = home.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n"))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
        Ok(p.display().to_string())
    };
    let ok = script("ok.sh", "printf '{\"schema\":\"runtime-provider/v1\",\"ok\":true}'")?;
    let big = script("big.sh", "head -c 300000 /dev/zero | tr '\\000' 'a'")?;
    let bad = script("bad.sh", "exit 4")?;
    let t = Duration::from_secs(10);
    let v = runtime_provider_call(&ok, &["drift".to_owned()], t).await?;
    assert_eq!(v["ok"], serde_json::json!(true));
    assert_eq!(runtime_provider_call(&big, &[], t).await.err().map(|e| e.code().to_owned()).as_deref(), Some("runtime_provider_invalid_response"));
    assert_eq!(runtime_provider_call(&bad, &[], t).await.err().map(|e| e.code().to_owned()).as_deref(), Some("runtime_provider_failed"));
    let missing = home.path().join("nope").display().to_string();
    assert_eq!(runtime_provider_call(&missing, &[], t).await.err().map(|e| e.code().to_owned()).as_deref(), Some("runtime_provider_unavailable"));
    Ok(())
}

/// Kills and reaps the spawned stand-in runner on every exit path.
struct Orphan(std::process::Child);

impl Drop for Orphan {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn rfc3339(at: std::time::SystemTime) -> Res<String> {
    let secs = i64::try_from(at.duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
    Ok(time::OffsetDateTime::from_unix_timestamp(secs)?.format(&time::format_description::well_known::Rfc3339)?)
}

/// Writes a dead-host session (no socket) whose state names `pid` as runner.
fn write_dead_session(home: &std::path::Path, execution: &str, pid: u32, started_at: &str) -> Res<std::path::PathBuf> {
    let dir = home.join("sessions").join(execution);
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let state = sanctuary_wire::State {
        version: 1,
        execution: execution.to_owned(),
        runner_pid: i64::from(pid),
        runner_started_at: started_at.to_owned(),
        ..Default::default()
    };
    let path = dir.join("state.json");
    std::fs::write(&path, serde_json::to_vec(&state)?)?;
    Ok(path)
}

async fn doctor_one(home: &std::path::Path, execution: &str) -> Res<sanctuary_wire::DoctorReport> {
    Ok(run_doctor(DoctorOptions {
        home_dir: home.to_path_buf(),
        execution: Some(execution.to_owned()),
        active_only: false,
        check_clis: false,
        timeout: Duration::from_secs(2),
        runtime_provider: None,
    })
    .await?)
}

/// `(runner_alive, host_dead_runner_alive findings, healthy)` for one session,
/// cross-checked against `list_sessions`.
async fn runner_verdict(home: &std::path::Path, execution: &str) -> Res<(bool, usize, bool)> {
    let report = doctor_one(home, execution).await?;
    let session = report.sessions.iter().find(|s| s.execution == execution).ok_or("missing session")?;
    assert!(!session.host_alive);
    let orphan_findings = report.findings.iter().filter(|f| f.code == "host_dead_runner_alive").count();
    let listed = list_sessions(home, false, Duration::from_secs(2)).await?;
    let summary = listed.iter().find(|s| s.execution == execution).ok_or("missing summary")?;
    assert_eq!(summary.runner_alive, session.runner_alive, "list and doctor disagree");
    Ok((session.runner_alive, orphan_findings, report.healthy))
}

fn spawn_orphan() -> Res<(Orphan, std::time::SystemTime)> {
    let before = std::time::SystemTime::now();
    let child = std::process::Command::new("sleep").arg("60").spawn()?;
    Ok((Orphan(child), before))
}

// Claim: a dead host whose recorded runner PID is a live process of this user
// with the recorded start instant (+/-2s) is reported as an orphaned runner
// by doctor and as runner_alive by list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_flags_real_orphan_with_matching_start() -> TestResult {
    let home = tmp_home()?;
    let (orphan, started) = spawn_orphan()?;
    write_dead_session(home.path(), "orphan", orphan.0.id(), &rfc3339(started)?)?;
    assert_eq!(runner_verdict(home.path(), "orphan").await?, (true, 1, false));
    Ok(())
}

// Claim: when the recorded runner PID now belongs to a process with a
// different start instant (PID wraparound, record one hour older), the
// runner is not alive, no orphan finding is raised and doctor stays healthy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_rejects_recycled_pid_with_mismatched_start() -> TestResult {
    let home = tmp_home()?;
    let (orphan, started) = spawn_orphan()?;
    let stale = started.checked_sub(Duration::from_secs(3600)).ok_or("clock underflow")?;
    write_dead_session(home.path(), "recycled", orphan.0.id(), &rfc3339(stale)?)?;
    assert_eq!(runner_verdict(home.path(), "recycled").await?, (false, 0, true));
    Ok(())
}

// Claim: legacy state without runner_started_at whose state.json was last
// written an hour before the live process started is treated as PID
// wraparound (not alive, no finding, healthy).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_rejects_recycled_pid_for_legacy_state_by_mtime() -> TestResult {
    let home = tmp_home()?;
    let (orphan, started) = spawn_orphan()?;
    let path = write_dead_session(home.path(), "legacy-recycled", orphan.0.id(), "")?;
    let old = started.checked_sub(Duration::from_secs(3600)).ok_or("clock underflow")?;
    std::fs::File::options().write(true).open(&path)?.set_modified(old)?;
    assert_eq!(runner_verdict(home.path(), "legacy-recycled").await?, (false, 0, true));
    Ok(())
}

// Claim: legacy state without runner_started_at written after the live
// process started still reports the real orphan (control for the mtime rule).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_flags_real_orphan_for_legacy_state() -> TestResult {
    let home = tmp_home()?;
    let (orphan, _) = spawn_orphan()?;
    write_dead_session(home.path(), "legacy-orphan", orphan.0.id(), "")?;
    assert_eq!(runner_verdict(home.path(), "legacy-orphan").await?, (true, 1, false));
    Ok(())
}

// Claim: a recorded runner PID whose process has exited and been reaped is
// never alive, with or without a recorded start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_reports_reaped_runner_dead() -> TestResult {
    let home = tmp_home()?;
    let (mut orphan, started) = spawn_orphan()?;
    let pid = orphan.0.id();
    orphan.0.kill()?;
    orphan.0.wait()?;
    write_dead_session(home.path(), "reaped", pid, &rfc3339(started)?)?;
    write_dead_session(home.path(), "reaped-legacy", pid, "")?;
    assert_eq!(runner_verdict(home.path(), "reaped").await?, (false, 0, true));
    assert_eq!(runner_verdict(home.path(), "reaped-legacy").await?, (false, 0, true));
    Ok(())
}

// Claim: a dead host whose recorded runner_pid is live but carries a corrupt
// non-empty runner_started_at fails closed in doctor with
// runner_identity_unverifiable (error, healthy=false) rather than certifying health.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doctor_fails_closed_on_corrupt_runner_started_at() -> TestResult {
    let home = tmp_home()?;
    let (orphan, _) = spawn_orphan()?;
    write_dead_session(home.path(), "corrupt-ts", orphan.0.id(), "not-a-timestamp")?;
    let report = doctor_one(home.path(), "corrupt-ts").await?;
    assert!(!report.healthy);
    assert!(
        report.findings.iter().any(|f| f.code == "runner_identity_unverifiable" && f.severity == "error"),
        "{:?}",
        report.findings
    );
    Ok(())
}
