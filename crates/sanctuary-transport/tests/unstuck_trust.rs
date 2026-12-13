//! Workspace-trust prompts are notify-only by default (HS-SUP-005): the
//! built-in rules never type an approval, the live host supervision tick fires
//! `intervention_needed` and reports `blocked`, and only an explicit same-id
//! operator rule in `unstuck.json` can opt back into sending keys.
//!
//! Anti-terminal-spoofing guard (HS-WAKE-009): input-injecting rules
//! (keys/text/continue, built-in or opt-in) fire only on a confirmed blocked
//! or quiescent screen — never on streaming output, raw text without a prompt
//! or modal chrome, a screen with an active generation indicator, or while
//! the child reports OSC 7501 `working`. Every config path is an explicit
//! temp file so no live operator config is read.

mod common;
use common::*;
use sanctuary_transport::HostConfig;
use sanctuary_transport::{
    UnstuckRule, add_unstuck_rule, builtin_unstuck_rules, load_unstuck_rules, test_unstuck_text,
};
use sanctuary_wire::{Osc7501Kind, Osc7501State, State, WakeHook, WireInputState, WireMode};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const NOTIFY: &str = "notify_supervisor";
const TRUST_GUIDANCE: &str = "requires explicit operator/supervisor approval";
const CLAUDE_TRUST_TEXT: &str = "No, exit\nYes, I trust this folder";
const GENERIC_TRUST_TEXTS: [&str; 3] = [
    "Do you trust the files in this folder?",
    "Yes, I trust this folder",
    "Trust this workspace",
];
const GENERIC_TRUST_MATCH: &str =
    "(?i)(do you trust the files in this folder|yes, i trust this folder|trust this workspace)";
const SAFETY_RULE: &str = "content-safety-session-poisoned";
const STREAM_ERROR: &str = "stream disconnected; Error ID: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

#[test]
fn unstuck_content_safety_takes_precedence_and_refuses_all_overrides() -> TestResult {
    let home = tmp_home()?;
    let path = home.path().join("unstuck.json");
    let rule = builtin_unstuck_rules().into_iter()
        .find(|rule| rule.id == SAFETY_RULE).ok_or("missing content-safety rule")?;
    assert_eq!((rule.harness.as_str(), rule.cooldown_ms, rule.max_retries), ("*", 30_000, 1));
    assert!(rule.notify_supervisor && rule.match_when_modal);
    // CONF-003 #7: bare "The prompt could not be submitted" banner MUST take
    // precedence over transient-stream-drop-retry even without a prefix glyph.
    let bare_banner = format!("{STREAM_ERROR}\nThe prompt could not be submitted.");
    let m = test_unstuck_text(Some(&path), "claude", &bare_banner)?.ok_or("no bare safety banner match")?;
    assert_eq!((m.rule_id.as_str(), m.action.as_str(), m.payload.as_str()), (SAFETY_RULE, NOTIFY, ""));
    for cue in [
        "The prompt could not be submitted", "Prohibited Use", "Content safety filter",
        "Prompt contains sensitive words", "Blocked by an automated safety filter",
        "Safety policy violation",
    ] {
        let text = format!("{STREAM_ERROR}\n{CLAUDE_TRUST_TEXT}\n✕ {cue}");
        let m = test_unstuck_text(Some(&path), "claude", &text)?.ok_or("no safety match")?;
        assert_eq!((m.rule_id.as_str(), m.action.as_str(), m.payload.as_str()), (SAFETY_RULE, NOTIFY, ""));
    }
    let m = test_unstuck_text(Some(&path), "claude", STREAM_ERROR)?.ok_or("no transient match")?;
    assert_eq!((m.rule_id.as_str(), m.action.as_str()), ("transient-stream-drop-retry", "continue"));
    for (action, payload) in [("continue", ""), ("keys", "y"), ("text", "continue"), (NOTIFY, " "), (NOTIFY, "")] {
        let bad = UnstuckRule { action: action.into(), payload: payload.into(), ..rule.clone() };
        let err = add_unstuck_rule(Some(&path), bad).err().ok_or("accepted protected override")?;
        assert_eq!(err.code(), "invalid_unstuck_action");
        assert!(!path.exists());
        std::fs::write(&path, serde_json::json!({"rules":[{
            "id":SAFETY_RULE, "harness":"*", "match":"test", "action":action, "payload":payload,
        }]}).to_string())?;
        let err = load_unstuck_rules(Some(&path)).err().ok_or("loaded protected override")?;
        assert_eq!(err.code(), "invalid_unstuck_action");
        let unrelated = UnstuckRule {
            id: "other-rule".into(),
            match_regex: "other cue".into(),
            ..rule.clone()
        };
        assert!(add_unstuck_rule(Some(&path), unrelated).is_err());
        std::fs::remove_file(&path)?;
    }
    add_unstuck_rule(Some(&path), UnstuckRule {
        id: "additional-notice".into(), harness: "fixture".into(),
        match_regex: "Additional policy cue".into(), ..rule
    })?;
    for (cue, expected) in [("Additional policy cue", "additional-notice"), ("Error: Safety policy violation", SAFETY_RULE)] {
        let m = test_unstuck_text(Some(&path), "fixture", cue)?
            .ok_or("missing configured safety rule")?;
        assert_eq!(m.rule_id, expected);
    }
    let m = test_unstuck_text(Some(&path), "other", &format!("{STREAM_ERROR}\nBlocked: Safety policy violation"))?
        .ok_or("missing built-in safety rule")?;
    assert_eq!(m.rule_id, SAFETY_RULE);
    let m = test_unstuck_text(Some(&path), "other", &format!("{STREAM_ERROR}\nAdditional policy cue"))?
        .ok_or("missing transient control")?;
    assert_eq!(m.rule_id, "transient-stream-drop-retry");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unstuck_content_safety_quarantines_and_notifies_without_retrying() -> TestResult {
    use sanctuary_wire::{RuntimeSnapshot, SEAT_RUNTIME_VERSION};
    let screen = format!("Safety Error: Safety policy violation\r\n{STREAM_ERROR}\r\n\u{276f} \r\n");
    for kind in ["recorded", "absent", "corrupt", "symlink", "quarantined"] {
        let child = spawn_child("fixture", &screen, "", None, Phase::Static, |cfg| {
            std::fs::create_dir_all(&cfg.state_dir)?;
            std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o700))?;
            let path = cfg.state_dir.join("runtime.json");
            match kind {
                "recorded" | "quarantined" => {
                    let mut rt = RuntimeSnapshot {
                        version: SEAT_RUNTIME_VERSION.into(),
                        seat: cfg.execution.clone(),
                        last_conversation_id: "conversation-1".into(),
                        profile_rev: "rev-1".into(),
                        ..RuntimeSnapshot::default()
                    };
                    if kind == "quarantined" {
                        rt.last_conversation_id.clear();
                        rt.quarantined_conversation_id = "conversation-1".into();
                        rt.quarantined_reason = "content_safety_poisoned".into();
                        rt.quarantined_at = "2026-01-01T00:00:00Z".into();
                    }
                    std::fs::write(&path, serde_json::to_vec(&rt)?)?;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                }
                "corrupt" => {
                    std::fs::write(&path, b"{invalid")?;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                }
                "symlink" => {
                    let target = cfg.state_dir.join("sentinel");
                    std::fs::write(&target, b"unchanged")?;
                    std::os::unix::fs::symlink(target, path)?;
                }
                _ => (),
            }
            Ok(())
        }).await?;
        let cfg = &child.host.cfg;
        let hook = wait_file_nonempty(&child.hook_log, Duration::from_secs(5)).await?;
        assert!(hook.starts_with("intervention_needed|"), "{hook}");
        assert!(hook.contains(&format!("haligward up {} --fresh --attach", cfg.execution)), "{hook}");
        assert!(!hook.contains("<seat>"), "{hook}");
        if matches!(kind, "corrupt" | "symlink") {
            assert!(hook.contains("runtime.json quarantine failed:") && !hook.contains("quarantined)"), "{hook}");
        } else {
            assert!(hook.contains(&format!("rule {SAFETY_RULE}")) && hook.contains("0 retries sent"), "{hook}");
        }
        let path = cfg.state_dir.join("runtime.json");
        match kind {
            "corrupt" => assert_eq!(std::fs::read(&path)?, b"{invalid"),
            "symlink" => {
                assert!(std::fs::symlink_metadata(&path)?.file_type().is_symlink());
                assert_eq!(std::fs::read(&path)?, b"unchanged");
            }
            _ => {
                let rt: RuntimeSnapshot = serde_json::from_slice(&std::fs::read(&path)?)?;
                rt.validate_for(&cfg.execution)?;
                assert!(rt.last_conversation_id.is_empty() && rt.is_quarantined());
                assert_eq!(rt.quarantined_reason, "content_safety_poisoned");
                assert!(!rt.quarantined_at.is_empty());
                if kind == "absent" {
                    assert!(rt.quarantined_conversation_id.is_empty());
                } else {
                    assert_eq!(rt.quarantined_conversation_id, "conversation-1");
                    assert_eq!(rt.profile_rev, "rev-1");
                }
                if kind == "quarantined" {
                    assert_eq!(rt.quarantined_at, "2026-01-01T00:00:00Z");
                } else {
                    assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
                }
            }
        }
        let state = status(cfg).await?.state;
        assert!(sanctuary_blocked(&state));
        assert_eq!(state.unstuck_events.len(), 1);
        let event = events_for(&state, SAFETY_RULE).next().ok_or("no safety event")?;
        assert_eq!((event.action.as_str(), event.payload.as_str()), (NOTIFY, ""));
        if kind == "corrupt" {
            std::fs::write(&path, serde_json::to_vec(&RuntimeSnapshot {
                seat: cfg.execution.clone(),
                version: SEAT_RUNTIME_VERSION.into(),
                last_conversation_id: "recovered".into(),
                ..RuntimeSnapshot::default()
            })?)?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let rt: RuntimeSnapshot = serde_json::from_slice(&std::fs::read(&path)?)?;
                if rt.is_quarantined() {
                    assert!(rt.last_conversation_id.is_empty());
                    assert_eq!(rt.quarantined_conversation_id, "recovered");
                    break;
                }
                assert!(Instant::now() < deadline, "quarantine did not retry within the notification cooldown");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(status(cfg).await?.state.unstuck_events.len(), 1);
        }
        assert_nothing_injected(&child, kind).await?;
        stop(child.host).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safety_quarantine_requires_a_quiet_error_and_skips_osc_done() -> TestResult {
    const BANNER: &str = "The prompt could not be submitted due to content safety filters";
    let prose = "A guide to Prohibited Use and the content safety filter\r\n\
        - The prompt could not be submitted due to content safety\r\n\
        match = \"Error: Prohibited Use\"\r\n\
        +Error: content safety filter\r\n\
        let message = \"The prompt could not be submitted\";";
    let done = format!("{OSC_DONE}{BANNER}\r\n❯ ");
    for (name, initial, phase) in [
        ("quoted", prose, Phase::Static),
        ("done", done.as_str(), Phase::Static),
        ("redrawing", BANNER, Phase::Redraw),
    ] {
        let control = format!("{OSC_IDLE}{BANNER}\r\n❯ ");
        let child = spawn_child("fixture", initial, &control, None, phase, |_| Ok(())).await?;
        ticks().await;
        assert_untouched(&child, name).await?;
        assert!(!child.host.cfg.seat_dir.join("runtime.json").exists(), "{name}");
        std::fs::write(&child.clear_flag, b"")?;
        wait_attempt(&child, SAFETY_RULE, 1, name).await?;
        let rt: sanctuary_wire::RuntimeSnapshot = serde_json::from_slice(
            &std::fs::read(child.host.cfg.seat_dir.join("runtime.json"))?,
        )?;
        assert!(rt.is_quarantined());
        stop(child.host).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_turn_revokes_quarantine_and_restores_resume() -> TestResult {
    use sanctuary_wire::{RuntimeSnapshot, SEAT_RUNTIME_VERSION};
    let screen = "✕ Prohibited Use\r\n❯ ";
    let recovery = format!("{OSC_WORKING}{OSC_DONE}Completed\r\n❯ ");
    let child = spawn_child("fixture", screen, &recovery, None, Phase::Static, |cfg| {
        std::fs::create_dir_all(&cfg.seat_dir)?;
        std::fs::set_permissions(&cfg.seat_dir, std::fs::Permissions::from_mode(0o700))?;
        let rt = RuntimeSnapshot {
            version: SEAT_RUNTIME_VERSION.into(), seat: cfg.execution.clone(),
            last_conversation_id: "saved".into(), ..RuntimeSnapshot::default()
        };
        std::fs::write(cfg.seat_dir.join("runtime.json"), serde_json::to_vec(&rt)?)?;
        std::fs::set_permissions(cfg.seat_dir.join("runtime.json"), std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }).await?;
    let path = child.host.cfg.seat_dir.join("runtime.json");
    wait_attempt(&child, SAFETY_RULE, 1, "quarantine").await?;
    let rt: RuntimeSnapshot = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert!(rt.last_conversation_id.is_empty());
    assert_eq!(rt.quarantined_conversation_id, "saved");
    std::fs::write(&child.clear_flag, b"")?;
    let event = format!("unstuck event=safety_quarantine_revoked execution={}", child.host.cfg.execution);
    let log = child.host.cfg.state_dir.join("host.log");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(&log).unwrap_or_default().contains(&event) {
        assert!(Instant::now() < deadline, "missing revocation in host.log");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rt: RuntimeSnapshot = serde_json::from_slice(&std::fs::read(path)?)?;
    assert!(!rt.is_quarantined());
    assert_eq!(rt.last_conversation_id, "saved");
    stop(child.host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn launcher_run_selects_the_aliased_harness_rule() -> TestResult {
    let rules = rules_json(vec![serde_json::json!({
        "id": "harness-notice", "harness": "agy", "match": "fixture ready", "action": NOTIFY,
    })]);
    let child = spawn_child("haligward", "fixture ready\r\n❯ ", "", Some(&rules), Phase::Static, |cfg| {
        let binary = cfg.cmd.as_deref().ok_or("missing command")?;
        cfg.cmd = Some(format!("'{binary}' --home 'fixture home' run \"antigravity\""));
        Ok(())
    }).await?;
    wait_attempt(&child, "harness-notice", 1, "launcher").await?;
    stop(child.host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_runner_safety_quarantines_the_seat_and_never_writes_input() -> TestResult {
    use sanctuary_wire::{RunnerPlan, RuntimeSnapshot, SEAT_RUNTIME_VERSION};
    let home = tmp_home()?;
    let mut config = cfg(home.path(), "headless")?;
    config.state_dir = home.path().join("state");
    config.unstuck_config = Some(home.path().join("unstuck.json"));
    std::fs::create_dir_all(&config.seat_dir)?;
    std::fs::set_permissions(&config.seat_dir, std::fs::Permissions::from_mode(0o700))?;
    let seat_runtime = config.seat_dir.join("runtime.json");
    let runtime = RuntimeSnapshot {
        seat: config.execution.clone(),
        version: SEAT_RUNTIME_VERSION.into(),
        last_conversation_id: "observed".into(),
        ..RuntimeSnapshot::default()
    };
    let initial = serde_json::to_vec(&runtime)?;
    std::fs::write(&seat_runtime, &initial)?;
    std::fs::set_permissions(&seat_runtime, std::fs::Permissions::from_mode(0o600))?;
    let trigger = home.path().join("trigger");
    let input = home.path().join("input");
    std::fs::write(&input, b"")?;
    config.plan = Some(RunnerPlan {
        binary: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            format!("printf '%s\n' '{STREAM_ERROR}' 'A note about Prohibited Use and the content safety filter' 'match = \"The prompt could not be submitted\"' '+Error: prohibited use' '```' 'Error: Prohibited Use' '```' '{{\"kind\":\"config\",\"error\":\"content safety filter\"}}'; while [ ! -f \"$1\" ]; do /bin/sleep 0.05; done; printf 'API Error: Safety policy '; /bin/sleep 0.3; printf 'violation'; exec /bin/cat > \"$2\""),
            "runner".into(),
            trigger.display().to_string(),
            input.display().to_string(),
        ].into(),
        cwd: home.path().display().to_string(),
        ..RunnerPlan::default()
    });
    let host = start(config).await?;
    let state_runtime = host.cfg.state_dir.join("runtime.json");
    std::fs::write(&state_runtime, b"unrelated")?;
    let hook_log = home.path().join("hook.log");
    let add = call(&host.cfg, "hook.add", |r| {
        r.hook = Some(WakeHook {
            id: "safety-supervisor".into(),
            events: vec!["intervention_needed".into()].into(),
            command: format!("printf '%s\n' \"$HALIGWARD_WAKE_EVENT|$HALIGWARD_WAKE_MESSAGE\" > '{}'", hook_log.display()),
            ..WakeHook::default()
        });
    }).await?;
    assert_eq!(add.code, "ok");
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(status(&host.cfg).await?.state.unstuck_events.is_empty());
    assert_eq!(std::fs::read(&seat_runtime)?, initial);
    std::fs::write(trigger, b"")?;
    let hook = wait_file_nonempty(&hook_log, Duration::from_secs(5)).await?;
    assert!(hook.starts_with("intervention_needed|") && hook.contains("quarantined"), "{hook}");
    assert!(hook.contains("haligward up headless --fresh --attach"), "{hook}");
    let updated: RuntimeSnapshot = serde_json::from_slice(&std::fs::read(&seat_runtime)?)?;
    assert!(updated.last_conversation_id.is_empty());
    assert_eq!(updated.quarantined_conversation_id, "observed");
    assert_eq!(std::fs::read(&state_runtime)?, b"unrelated");
    let state = status(&host.cfg).await?.state;
    assert_eq!(state.unstuck_events.len(), 1);
    let event = events_for(&state, SAFETY_RULE).next().ok_or("missing headless safety event")?;
    assert_eq!((event.action.as_str(), event.payload.as_str()), (NOTIFY, ""));
    assert!(std::fs::read(input)?.is_empty());
    stop(host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_runner_safety_is_observed_at_exit_between_ticks() -> TestResult {
    let home = tmp_home()?;
    let mut config = cfg(home.path(), "exit-safety")?;
    config.poll_interval = Duration::from_secs(60);
    config.unstuck_config = Some(home.path().join("unstuck.json"));
    let trigger = home.path().join("trigger");
    config.plan = Some(sanctuary_wire::RunnerPlan {
        binary: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            r#"while [ ! -f "$1" ]; do /bin/sleep 0.05; done; printf '%s' '{"error":"Safety policy violation"}'"#.into(),
            "runner".into(),
            trigger.display().to_string(),
        ].into(),
        cwd: home.path().display().to_string(),
        ..Default::default()
    });
    let host = start(config).await?;
    std::fs::write(trigger, b"")?;
    tokio::time::timeout(Duration::from_secs(5), host.handle).await???;
    let runtime: sanctuary_wire::RuntimeSnapshot = serde_json::from_slice(
        &std::fs::read(host.cfg.seat_dir.join("runtime.json"))?,
    )?;
    assert_eq!(runtime.quarantined_reason, "content_safety_poisoned");
    let state: State = serde_json::from_slice(&std::fs::read(host.cfg.state_dir.join("state.json"))?)?;
    let event = events_for(&state, SAFETY_RULE).next().ok_or("missing final safety event")?;
    assert_eq!((event.action.as_str(), event.payload.as_str()), (NOTIFY, ""));
    Ok(())
}

// ---------------------------------------------------------------------------
// Engine through the public API
// ---------------------------------------------------------------------------

// Claim (negative, security): through the public rule API, every
// workspace-trust modal resolves to its notify-only built-in with an empty
// payload and the supervisor flag, for Claude and non-Claude harnesses.
#[test]
fn trust_builtins_notify_only_via_public_api() -> TestResult {
    let home = tmp_home()?;
    let absent = home.path().join("unstuck.json");
    for id in ["claude-workspace-trust-confirm", "workspace-trust-confirm"] {
        let rules = builtin_unstuck_rules();
        let r = rules.iter().find(|r| r.id == id).ok_or("trust built-in missing")?;
        assert_eq!(r.action, NOTIFY, "{id}");
        assert!(r.payload.is_empty(), "{id} payload {:?}", r.payload);
        assert!(r.notify_supervisor && r.match_when_modal, "{id}");
        assert!(r.suggested_action.contains(TRUST_GUIDANCE), "{id}: {}", r.suggested_action);
    }
    let mut cases = vec![("claude", CLAUDE_TRUST_TEXT, "claude-workspace-trust-confirm")];
    for text in GENERIC_TRUST_TEXTS {
        for harness in ["claude", "codex", "agy"] {
            cases.push((harness, text, "workspace-trust-confirm"));
        }
    }
    for (harness, text, rule_id) in cases {
        let m = test_unstuck_text(Some(&absent), harness, text)?.ok_or("no trust match")?;
        assert_eq!(m.rule_id, rule_id, "{harness} {text:?}");
        assert_eq!(m.action, NOTIFY, "{harness} {text:?}");
        assert!(m.payload.is_empty(), "{harness} {text:?} payload {:?}", m.payload);
        assert!(m.notify_supervisor && !m.exhausted, "{harness} {text:?}");
    }
    assert!(!absent.exists(), "evaluation must not create the config");
    Ok(())
}

// Claim (positive): an operator rule persisted with the built-in's id through
// `add_unstuck_rule` replaces it (merged count unchanged) and is the only way
// the trust modal maps to a keys action.
#[test]
fn trust_explicit_opt_in_via_add_unstuck_rule() -> TestResult {
    let home = tmp_home()?;
    let path = home.path().join("unstuck.json");
    let builtin_count = builtin_unstuck_rules().len();
    add_unstuck_rule(Some(&path), opt_in_trust_rule())?;
    assert_eq!(load_unstuck_rules(Some(&path))?.len(), builtin_count);
    let m = test_unstuck_text(Some(&path), "agy", "Do you trust the files in this folder?")?
        .ok_or("no opt-in match")?;
    assert_eq!(
        (m.rule_id.as_str(), m.action.as_str(), m.payload.as_str()),
        ("workspace-trust-confirm", "keys", "y\n")
    );
    assert!(!m.notify_supervisor);
    // Neighbour: the Claude-specific built-in was not overridden and stays notify-only.
    let m = test_unstuck_text(Some(&path), "claude", CLAUDE_TRUST_TEXT)?.ok_or("no claude match")?;
    assert_eq!((m.rule_id.as_str(), m.action.as_str()), ("claude-workspace-trust-confirm", NOTIFY));
    assert!(m.payload.is_empty());
    Ok(())
}

// Claim (positive control): unrelated modal built-ins still auto-answer.
#[test]
fn codex_modal_builtins_unchanged_via_public_api() -> TestResult {
    let home = tmp_home()?;
    let absent = home.path().join("unstuck.json");
    for (rule_id, text) in [
        ("codex-stay-on-model", "switch to a faster model or stay on current model?"),
        ("codex-update-skip", "Update available\n1. Update now\n2. Skip"),
    ] {
        let m = test_unstuck_text(Some(&absent), "codex", text)?.ok_or(rule_id)?;
        assert_eq!((m.rule_id.as_str(), m.action.as_str(), m.payload.as_str()), (rule_id, "keys", "2\n"));
    }
    Ok(())
}

fn opt_in_trust_rule() -> UnstuckRule {
    UnstuckRule {
        id: "workspace-trust-confirm".to_owned(),
        harness: "*".to_owned(),
        match_regex: GENERIC_TRUST_MATCH.to_owned(),
        action: "keys".to_owned(),
        payload: "y\n".to_owned(),
        cooldown_ms: 2000,
        max_retries: 3,
        match_when_modal: true,
        ..UnstuckRule::default()
    }
}

// ---------------------------------------------------------------------------
// Live host supervision tick over a native PTY
// ---------------------------------------------------------------------------

/// A native-PTY child that switches its terminal to raw/no-echo, waits for a
/// go flag (so the WakeHook is registered first), draws `screen`, then records
/// every byte Sanctuary writes to its stdin in `input_log`.
struct ModalChild {
    host: Running,
    go_flag: PathBuf,
    /// Creating this file makes the child clear its screen and draw the
    /// `cleared` screen given to [`start_redrawable_child`].
    clear_flag: PathBuf,
    input_log: PathBuf,
    hook_log: PathBuf,
    _home: tempfile::TempDir,
}

/// `harness` becomes the executable's file name, which is how the host
/// selects harness-specific rules. `screen` uses `\r\n` (raw mode, no OPOST).
async fn start_modal_child(harness: &str, screen: &str, unstuck_json: Option<&str>) -> Res<ModalChild> {
    start_redrawable_child(harness, screen, "", unstuck_json).await
}

/// Like [`start_modal_child`]; additionally, once `clear_flag` exists, a
/// background loop erases the display (`ED 2` + `CUP`) and draws `cleared`
/// while stdin keeps being recorded. The loop exits on its own once the temp
/// home (and with it the go flag) is removed.
async fn start_redrawable_child(
    harness: &str,
    screen: &str,
    cleared: &str,
    unstuck_json: Option<&str>,
) -> Res<ModalChild> {
    spawn_child(
        harness,
        screen,
        cleared,
        unstuck_json,
        Phase::Static,
        |_| Ok(()),
    )
    .await
}

/// Like [`start_redrawable_child`], but until `clear_flag` exists the child
/// keeps streaming: every ~10 ms it prints a numbered line followed by
/// `chunk`, so consecutive supervision captures differ (raw streaming stdout).
async fn start_streaming_child(
    harness: &str,
    chunk: &str,
    cleared: &str,
    unstuck_json: Option<&str>,
) -> Res<ModalChild> {
    spawn_child(harness, chunk, cleared, unstuck_json, Phase::Stream, |_| Ok(())).await
}

/// Like [`start_redrawable_child`], but until `clear_flag` exists the child
/// erases the display and redraws the EXACT same `screen` every 150 ms, so
/// consecutive captures are identical while PTY output never stops.
async fn start_redrawing_child(
    harness: &str,
    screen: &str,
    cleared: &str,
    unstuck_json: Option<&str>,
) -> Res<ModalChild> {
    spawn_child(
        harness,
        screen,
        cleared,
        unstuck_json,
        Phase::Redraw,
        |_| Ok(()),
    )
    .await
}

/// What the child does with `screen` until `clear_flag` exists.
#[derive(Clone, Copy)]
enum Phase {
    /// Draw it once and idle.
    Static,
    /// Print a numbered line plus `screen` every ~10 ms.
    Stream,
    /// Erase the display and redraw the identical `screen` every 150 ms.
    Redraw,
}

async fn spawn_child(
    harness: &str,
    screen: &str,
    cleared: &str,
    unstuck_json: Option<&str>,
    phase: Phase,
    edit_cfg: impl FnOnce(&mut HostConfig) -> TestResult,
) -> Res<ModalChild> {
    let home = tmp_home()?;
    let dir = home.path();
    let bin = dir.join("bin");
    std::fs::create_dir(&bin)?;
    let go_flag = dir.join("go");
    let clear_flag = dir.join("clear");
    let input_log = dir.join("stdin.log");
    let hook_log = dir.join("hook.log");
    let screen_file = dir.join("screen.txt");
    let cleared_file = dir.join("cleared.txt");
    std::fs::write(&screen_file, screen)?;
    std::fs::write(&cleared_file, cleared)?;
    std::fs::write(&input_log, b"")?;
    let script = bin.join(harness);
    // Phase 1 either draws `screen` once and idles, or streams it repeatedly;
    // both end when `clear_flag` appears (or the temp home is removed).
    let phase1 = match phase {
        Phase::Stream => format!(
            "chunk=$(cat '{screen}'); i=0; while [ ! -f '{clear}' ] && [ -f '{go}' ]; do i=$((i+1)); printf 'streamed chunk %d\\r\\n%s\\r\\n' \"$i\" \"$chunk\"; sleep 0.01; done",
            screen = screen_file.display(),
            clear = clear_flag.display(),
            go = go_flag.display(),
        ),
        Phase::Static => format!(
            "cat '{screen}'; while [ ! -f '{clear}' ] && [ -f '{go}' ]; do sleep 0.05; done",
            screen = screen_file.display(),
            clear = clear_flag.display(),
            go = go_flag.display(),
        ),
        Phase::Redraw => format!(
            "while [ ! -f '{clear}' ] && [ -f '{go}' ]; do printf '\\033[2J\\033[H'; cat '{screen}'; sleep 0.15; done",
            screen = screen_file.display(),
            clear = clear_flag.display(),
            go = go_flag.display(),
        ),
    };
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nstty raw -echo 2>/dev/null\nwhile [ ! -f '{go}' ]; do sleep 0.05; done\n( {phase1}; [ -f '{clear}' ] || exit 0; printf '\\033[2J\\033[H'; cat '{cleared}' ) &\nexec cat > '{input}'\n",
            go = go_flag.display(),
            clear = clear_flag.display(),
            cleared = cleared_file.display(),
            input = input_log.display(),
        ),
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
    let config = dir.join("unstuck.json");
    if let Some(body) = unstuck_json {
        std::fs::write(&config, body)?;
        load_unstuck_rules(Some(&config))?;
    }

    let mut c = cfg(dir, &format!("trust-{harness}"))?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(script.display().to_string());
    c.unstuck_config = Some(config);
    edit_cfg(&mut c)?;
    let host = start(c).await?;

    let hook_cmd = format!(
        "printf '%s\\n' \"$HALIGWARD_WAKE_EVENT|$HALIGWARD_WAKE_MESSAGE\" >> '{}'",
        hook_log.display()
    );
    let add = call(&host.cfg, "hook.add", |r| {
        r.hook = Some(WakeHook {
            id: "trust-supervisor".to_owned(),
            events: vec!["intervention_needed".to_owned()].into(),
            command: hook_cmd,
            ..WakeHook::default()
        });
    })
    .await?;
    assert_eq!(add.code, "ok");
    std::fs::write(&go_flag, b"")?;
    Ok(ModalChild { host, go_flag, clear_flag, input_log, hook_log, _home: home })
}

async fn wait_file_nonempty(path: &Path, timeout: Duration) -> Res<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if !text.is_empty() {
            return Ok(text);
        }
        if Instant::now() > deadline {
            return Err(format!("{} stayed empty", path.display()).into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn events_for<'a>(s: &'a State, rule_id: &'a str) -> impl Iterator<Item = &'a sanctuary_wire::UnstuckEvent> {
    s.unstuck_events.iter().filter(move |e| e.rule_id == rule_id)
}

/// Negative security path shared by every trust modal: the built-in rule
/// matches on the live tick, the supervisor is woken with the rule detail and
/// guidance, the program status is `blocked`/`question`, and after a second
/// cooldown-separated attempt the child's stdin has still received zero bytes.
async fn assert_trust_modal_notify_only(harness: &str, screen: &str, rule_id: &str) -> TestResult {
    let child = start_modal_child(harness, screen, None).await?;
    let cfg = &child.host.cfg;
    assert!(child.go_flag.exists());

    // 1. Rule matched as notify-only with an empty payload.
    let st = wait_state(cfg, Duration::from_secs(10), |s| events_for(s, rule_id).next().is_some()).await?;
    for e in events_for(&st, rule_id) {
        assert_eq!(e.action, NOTIFY, "{harness}: {e:?}");
        assert!(e.payload.is_empty(), "{harness}: {e:?}");
    }
    assert!(
        st.unstuck_events.iter().all(|e| e.action == NOTIFY && e.payload.is_empty()),
        "{harness}: unexpected non-notify unstuck event {:?}",
        st.unstuck_events
    );

    // 3. intervention_needed WakeHook fired with the rule detail and guidance.
    let hook = wait_file_nonempty(&child.hook_log, Duration::from_secs(10)).await?;
    let first = hook.lines().next().unwrap_or_default();
    assert!(first.starts_with("intervention_needed|"), "{harness}: {hook:?}");
    assert!(first.contains(&format!("rule {rule_id} needs intervention")), "{harness}: {hook:?}");
    assert!(first.contains(TRUST_GUIDANCE), "{harness}: {hook:?}");

    // 4. Program status reports blocked on a question.
    let st = wait_state(cfg, Duration::from_secs(5), |s| s.program_status.is_some()).await?;
    let ps = st.program_status.as_ref().ok_or("program_status missing")?;
    assert_eq!(ps.state, Osc7501State::Blocked, "{harness}: {ps:?}");
    assert_eq!(ps.kind, Some(Osc7501Kind::Question), "{harness}: {ps:?}");
    assert_eq!(ps.app, "sanctuary", "{harness}: {ps:?}");
    assert!(ps.msg.contains(rule_id), "{harness}: {ps:?}");

    // 2. Let the 2 s cooldown elapse so a second live attempt runs, then prove
    // no keystroke ever reached the PTY.
    let st = wait_state(cfg, Duration::from_secs(10), |s| events_for(s, rule_id).any(|e| e.attempt >= 2)).await?;
    assert!(events_for(&st, rule_id).all(|e| e.action == NOTIFY && e.payload.is_empty()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let typed = std::fs::read(&child.input_log)?;
    assert!(typed.is_empty(), "{harness}: Sanctuary typed into the trust prompt: {typed:?}");
    stop(child.host).await?;
    Ok(())
}

const CLAUDE_TRUST_SCREEN: &str = "Quick safety check: is this a folder you created or one you trust?\r\n\r\n\u{276f} No, exit\r\n  Yes, I trust this folder\r\n\r\nEnter to confirm \u{b7} Esc to cancel\r\n";

// Claim (negative, security): the Claude trust modal (cursor on "No, exit") is
// never auto-approved by the live tick: zero bytes to the PTY, wake + blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_claude_trust_modal_is_notify_only() -> TestResult {
    assert_trust_modal_notify_only("claude", CLAUDE_TRUST_SCREEN, "claude-workspace-trust-confirm").await
}

// Claim (negative, security): each generic trust prompt, under a harness with
// no specific rule, is never auto-approved by the live tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_generic_trust_files_prompt_is_notify_only() -> TestResult {
    let screen = "Do you trust the files in this folder?\r\n\r\n\u{276f} 1. Yes, proceed\r\n  2. No, exit\r\n\r\nEnter to confirm\r\n";
    assert_trust_modal_notify_only("harness", screen, "workspace-trust-confirm").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_generic_trust_folder_option_is_notify_only() -> TestResult {
    let screen = "Workspace access\r\n\r\n\u{276f} 1. Yes, I trust this folder\r\n  2. No, exit\r\n\r\nEnter to confirm\r\n";
    assert_trust_modal_notify_only("harness", screen, "workspace-trust-confirm").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_generic_trust_workspace_prompt_is_notify_only() -> TestResult {
    let screen = "Trust this workspace?\r\n\r\n\u{276f} 1. Trust this workspace\r\n  2. Cancel\r\n\r\nEnter to select\r\n";
    assert_trust_modal_notify_only("harness", screen, "workspace-trust-confirm").await
}

/// Waits until the child's stdin log is non-empty and returns its bytes.
async fn typed_bytes(child: &ModalChild) -> Res<Vec<u8>> {
    Ok(wait_file_nonempty(&child.input_log, Duration::from_secs(10)).await?.into_bytes())
}

// Claim (positive): an explicit operator opt-in rule in `unstuck.json` with the
// built-in's id makes the live tick type exactly the configured answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_explicit_opt_in_trust_rule_sends_configured_keys() -> TestResult {
    let body = serde_json::json!({ "rules": [{
        "id": "workspace-trust-confirm",
        "harness": "*",
        "match": GENERIC_TRUST_MATCH,
        "action": "keys",
        "payload": "y\n",
        "cooldown_ms": 2000,
        "max_retries": 3,
        "match_when_modal": true,
    }]})
    .to_string();
    let screen = "Do you trust the files in this folder?\r\n\r\n\u{276f} 1. Yes, proceed\r\n  2. No, exit\r\n\r\nEnter to confirm\r\n";
    let child = start_modal_child("harness", screen, Some(&body)).await?;
    let typed = typed_bytes(&child).await?;
    assert!(typed.starts_with(b"y\r"), "opt-in keys not delivered: {typed:?}");
    let st = status(&child.host.cfg).await?.state;
    let e = events_for(&st, "workspace-trust-confirm").next().ok_or("no opt-in event")?;
    assert_eq!((e.action.as_str(), e.payload.as_str()), ("keys", "y\n"));
    stop(child.host).await?;
    Ok(())
}

// Claim (positive control): an unrelated modal built-in (`codex-update-skip`)
// still types "2" + Enter into the same harness. This also proves the stdin
// recorder used by the negative host tests does observe delivered keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_codex_update_modal_still_sends_keys() -> TestResult {
    let screen = "Update available\r\n\r\n1. Update now\r\n2. Skip\r\n\r\nEnter to confirm\r\n";
    let child = start_modal_child("codex", screen, None).await?;
    let typed = typed_bytes(&child).await?;
    assert!(typed.starts_with(b"2\r"), "codex-update-skip keys not delivered: {typed:?}");
    let st = status(&child.host.cfg).await?.state;
    let e = events_for(&st, "codex-update-skip").next().ok_or("no codex event")?;
    assert_eq!((e.action.as_str(), e.payload.as_str()), ("keys", "2\n"));
    stop(child.host).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Mixed pane: a stale keys-rule banner above a workspace-trust prompt
// ---------------------------------------------------------------------------

/// A codex update banner still visible above a workspace-trust prompt; the
/// built-in `codex-update-skip` keys rule (earlier in rule order) matches the
/// same modal window as the notify-only `workspace-trust-confirm`.
const MIXED_UPDATE_TRUST_SCREEN: &str = "Update available\r\n\r\n1. Update now\r\n2. Skip\r\n\r\nDo you trust the files in this folder?\r\n\r\n\u{276f} 1. Yes, proceed\r\n  2. No, exit\r\n\r\nEnter to confirm\r\n";
/// The screen after the prompt is answered: an empty input prompt.
const CLEARED_SCREEN: &str = "\u{276f} \r\n";

fn sanctuary_blocked(s: &State) -> bool {
    s.program_status
        .as_ref()
        .is_some_and(|p| p.state == Osc7501State::Blocked && p.app == "sanctuary")
}

fn assert_only_trust_events(s: &State, ctx: &str) {
    for e in s.unstuck_events.iter() {
        assert!(
            e.rule_id == "workspace-trust-confirm" && e.action == NOTIFY && e.payload.is_empty(),
            "{ctx}: competing or keystroke event {e:?}"
        );
    }
}

// Claim (negative, security, regression): on the live tick a codex update
// banner above a workspace-trust prompt never lets the competing
// `codex-update-skip` keys rule answer. Across the initial match, every 2 s
// cooldown and after exhaustion: zero bytes reach the PTY, the only unstuck
// events are the notify-only trust rule (3 attempts + 1 escalation), and
// Sanctuary's `blocked` status holds on every ~100 ms status sample.
// Positive control: once the prompt leaves the screen `blocked` clears, so the
// hold is tied to the visible prompt rather than being permanent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_mixed_pane_trust_precedence_keeps_blocked_and_types_nothing() -> TestResult {
    let child = start_redrawable_child("codex", MIXED_UPDATE_TRUST_SCREEN, CLEARED_SCREEN, None).await?;
    let cfg = &child.host.cfg;
    let rule = "workspace-trust-confirm";

    // Initial match.
    wait_state(cfg, Duration::from_secs(10), |s| {
        events_for(s, rule).next().is_some() && sanctuary_blocked(s)
    })
    .await?;

    // Cooldowns up to the exhaustion escalation (4th event): blocked on every sample.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut samples = 0;
    loop {
        let st = status(cfg).await?.state;
        assert_only_trust_events(&st, "cooldown");
        assert!(sanctuary_blocked(&st), "blocked dropped during cooldown: {:?}", st.program_status);
        samples += 1;
        if events_for(&st, rule).count() >= 4 {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!("exhaustion not reached: {:?}", st.unstuck_events).into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(samples >= 20, "too few cooldown samples ({samples}) to cover the 2 s cooldowns");

    // After exhaustion: more than one cooldown period of silence, still blocked.
    for _ in 0..25 {
        let st = status(cfg).await?.state;
        assert_only_trust_events(&st, "exhausted");
        assert_eq!(events_for(&st, rule).count(), 4, "{:?}", st.unstuck_events);
        assert!(sanctuary_blocked(&st), "blocked dropped after exhaustion: {:?}", st.program_status);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let typed = std::fs::read(&child.input_log)?;
    assert!(typed.is_empty(), "Sanctuary typed into the mixed trust pane: {typed:?}");

    // Positive control: the prompt leaves the screen -> blocked clears.
    std::fs::write(&child.clear_flag, b"")?;
    wait_state(cfg, Duration::from_secs(10), |s| s.program_status.is_none()).await?;
    let typed = std::fs::read(&child.input_log)?;
    assert!(typed.is_empty(), "Sanctuary typed after the prompt cleared: {typed:?}");
    stop(child.host).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// HS-WAKE-009: anti-terminal-spoofing guard on the live supervision tick
// ---------------------------------------------------------------------------

/// Spoofed modal chrome a model, a streamed file or a diff can print verbatim:
/// a workspace-trust question and a codex update banner, each with a modal
/// footer.
const SPOOF_CHUNK: &str = "Do you trust the files in this folder?\r\nEnter to confirm\r\nUpdate available\r\n1. Update now\r\n2. Skip\r\nEnter to confirm";
/// A genuine, quiescent codex update modal (positive controls).
const UPDATE_MODAL: &str =
    "Update available\r\n\r\n1. Update now\r\n2. Skip\r\n\r\nEnter to confirm\r\n";
/// A genuine, quiescent generic workspace-trust modal.
const TRUST_MODAL: &str = "Do you trust the files in this folder?\r\n\r\n\u{276f} 1. Yes, proceed\r\n  2. No, exit\r\n\r\nEnter to confirm\r\n";
const OSC_WORKING: &str = "\x1b]7501;state=working:app=codex:id=spoof\x1b\\";
const OSC_BLOCKED: &str = "\x1b]7501;state=blocked:kind=question:app=codex:id=spoof\x1b\\";

/// An explicit operator opt-in that types `y\n` into any trust prompt.
fn opt_in_rule_json() -> serde_json::Value {
    serde_json::json!({
        "id": "workspace-trust-confirm",
        "harness": "*",
        "match": GENERIC_TRUST_MATCH,
        "action": "keys",
        "payload": "y\n",
        "cooldown_ms": 2000,
        "max_retries": 3,
        "match_when_modal": true,
    })
}

/// A notify-only probe rule (unlimited retries, short cooldown) whose events
/// prove the live tick kept evaluating a window, with zero keystrokes.
fn sentinel_rule_json(pattern: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "spoof-sentinel",
        "harness": "*",
        "match": pattern,
        "action": NOTIFY,
        "payload": "",
        "cooldown_ms": 300,
        "max_retries": 0,
        "match_when_modal": true,
    })
}

fn rules_json(rules: Vec<serde_json::Value>) -> String {
    serde_json::json!({ "rules": rules }).to_string()
}

/// No byte reached the child's stdin and every recorded unstuck event is
/// notify-only with an empty payload.
async fn assert_nothing_injected(child: &ModalChild, ctx: &str) -> TestResult {
    let typed = std::fs::read(&child.input_log)?;
    assert!(typed.is_empty(), "{ctx}: Sanctuary injected {typed:?}");
    let st = status(&child.host.cfg).await?.state;
    for e in st.unstuck_events.iter() {
        assert!(
            e.action == NOTIFY && e.payload.is_empty(),
            "{ctx}: injecting unstuck event {e:?}"
        );
    }
    Ok(())
}

/// Waits until `rule` has fired at least `attempt` times. Returns early once
/// any injecting event is recorded, so the caller's `assert_nothing_injected`
/// reports that violation instead of a timeout.
async fn wait_attempt(child: &ModalChild, rule: &str, attempt: i64, ctx: &str) -> TestResult {
    wait_state(&child.host.cfg, Duration::from_secs(15), |s| {
        events_for(s, rule).any(|e| e.attempt >= attempt)
            || s.unstuck_events.iter().any(|e| e.action != NOTIFY)
    })
    .await
    .map_err(|e| format!("{ctx}: {rule} never reached attempt {attempt}: {e}"))?;
    Ok(())
}

/// Positive control: once the child redraws to a quiescent `cleared` screen,
/// the live tick does type, so the preceding silence came from the guard.
async fn assert_control_types(child: &ModalChild, prefix: &[u8], ctx: &str) -> TestResult {
    std::fs::write(&child.clear_flag, b"")?;
    let typed = typed_bytes(child).await?;
    assert!(
        typed.starts_with(prefix),
        "{ctx}: control expected {prefix:?}, got {typed:?}"
    );
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): a child streaming spoofed trust +
// update modal text (with modal footers) on every frame never receives a
// byte — neither from the built-in `codex-update-skip` keys rule nor from an
// explicit opt-in `y\n` trust rule — while the live tick keeps evaluating the
// changing pane (default rules: the notify-only trust rule escalates twice;
// opt-in rules: a notify-only sentinel fires 4 times). Positive control: once
// streaming stops on a quiescent update modal, the same tick types `2\r`.
// Limit: "streaming" means every ~10 ms; a stall with no output for the whole
// 750 ms quiet window would be a quiescent screen by definition.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_streaming_spoof_never_injects() -> TestResult {
    let opt_in = rules_json(vec![
        opt_in_rule_json(),
        sentinel_rule_json("streamed chunk [0-9]+"),
    ]);
    for (name, rules, probe, attempts) in [
        ("default", None, "workspace-trust-confirm", 2),
        ("opt-in", Some(opt_in.as_str()), "spoof-sentinel", 4),
    ] {
        let child = start_streaming_child("codex", SPOOF_CHUNK, UPDATE_MODAL, rules).await?;
        wait_attempt(&child, probe, attempts, name).await?;
        assert_nothing_injected(&child, name).await?;
        assert_control_types(&child, b"2\r", name).await?;
        stop(child.host).await?;
    }
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): raw file/PR text on a quiescent
// screen with no prompt marker and no modal chrome (`no_prompt_found`) never
// triggers keystroke injection, even for an explicit opt-in `y\n` trust rule
// or the built-in `codex-update-skip` banner rule, across many stable ticks
// (proved by a notify-only sentinel firing 4 times). With default rules the
// trust text still escalates `intervention_needed` with zero keystrokes.
// Positive controls: the same rules type `y\r` / `2\r` once a genuine,
// quiescent modal replaces the raw text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_raw_text_without_prompt_never_injects() -> TestResult {
    const RAW_TRUST: &str = "$ cat PR.md\r\n# Release notes\r\nDo you trust the files in this folder?\r\nUpdate available\r\n1. Update now\r\n2. Skip\r\n";
    const RAW_BANNER: &str =
        "$ cat PR.md\r\n# Release notes\r\nUpdate available\r\n1. Update now\r\n2. Skip\r\n";
    for raw in [RAW_TRUST, RAW_BANNER] {
        assert_eq!(
            sanctuary_transport::is_input_ready(raw),
            (false, "no_prompt_found"),
            "{raw:?}"
        );
    }
    let sentinel = sentinel_rule_json("Release notes");
    let opt_in = rules_json(vec![opt_in_rule_json(), sentinel.clone()]);
    let banner_only = rules_json(vec![sentinel]);
    for (name, raw, rules, control, prefix) in [
        (
            "opt-in trust",
            RAW_TRUST,
            opt_in.as_str(),
            TRUST_MODAL,
            b"y\r".as_slice(),
        ),
        (
            "builtin banner",
            RAW_BANNER,
            banner_only.as_str(),
            UPDATE_MODAL,
            b"2\r".as_slice(),
        ),
    ] {
        let child = start_redrawable_child("codex", raw, control, Some(rules)).await?;
        wait_attempt(&child, "spoof-sentinel", 4, name).await?;
        assert_nothing_injected(&child, name).await?;
        assert_control_types(&child, prefix, name).await?;
        stop(child.host).await?;
    }

    let child = start_redrawable_child("codex", RAW_TRUST, "", None).await?;
    wait_attempt(&child, "workspace-trust-confirm", 2, "default trust").await?;
    let mut hook = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        hook = std::fs::read_to_string(&child.hook_log).unwrap_or_default();
        if hook.contains("rule workspace-trust-confirm needs intervention") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        hook.contains("rule workspace-trust-confirm needs intervention"),
        "{hook:?}"
    );
    assert_nothing_injected(&child, "default trust").await?;
    stop(child.host).await?;
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): a static screen with an active
// generation indicator (`● Running (`, `Esc to interrupt`, a braille spinner)
// next to spoofed `Enter to confirm` trust/update modals classifies as
// `agent_generating`, so the live tick sends zero bytes and records no
// unstuck event, even with an explicit opt-in `y\n` rule. Positive control:
// the same modal text without the indicators gets typed into (`2\r`, the
// earlier-ordered `codex-update-skip`).
// Limit: the silent phase is a fixed ~1.5 s (about 15 ticks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_generation_indicator_beats_spoofed_modal() -> TestResult {
    let screen = format!(
        "\u{25cf} Running (git diff)\r\n{SPOOF_CHUNK}\r\n\u{280b} Working \u{b7} Esc to interrupt\r\n"
    );
    assert_eq!(
        sanctuary_transport::is_input_ready(&screen),
        (false, "agent_generating")
    );
    let control = format!("{SPOOF_CHUNK}\r\n");
    assert_eq!(
        sanctuary_transport::is_input_ready(&control),
        (false, "modal_menu")
    );
    let rules = rules_json(vec![opt_in_rule_json()]);
    let child = start_redrawable_child("codex", &screen, &control, Some(&rules)).await?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_nothing_injected(&child, "generating").await?;
    let st = status(&child.host.cfg).await?.state;
    assert!(st.unstuck_events.is_empty(), "{:?}", st.unstuck_events);
    assert_control_types(&child, b"2\r", "generating").await?;
    stop(child.host).await?;
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): while the child authoritatively
// reports OSC 7501 `working`, spoofed trust + update modal text with footers
// on a static screen never gets a byte, even with an explicit opt-in `y\n`
// rule (without OSC authority that screen is a quiescent `modal_menu`).
// Positive control: once the child reports `blocked` over a genuine update
// modal, the tick types `2\r` without waiting for quiescence.
// Limit: the silent phase is a fixed ~1.5 s (about 15 ticks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_osc_working_spoof_never_injects() -> TestResult {
    let screen = format!("{OSC_WORKING}{SPOOF_CHUNK}\r\n");
    let control = format!("{OSC_BLOCKED}{UPDATE_MODAL}");
    let rules = rules_json(vec![opt_in_rule_json()]);
    let child = start_redrawable_child("codex", &screen, &control, Some(&rules)).await?;
    wait_state(&child.host.cfg, Duration::from_secs(10), |s| {
        s.program_status
            .as_ref()
            .is_some_and(|p| p.state == Osc7501State::Working && p.app == "codex")
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_nothing_injected(&child, "osc working").await?;
    let st = status(&child.host.cfg).await?.state;
    assert!(st.unstuck_events.is_empty(), "{:?}", st.unstuck_events);
    assert_control_types(&child, b"2\r", "osc blocked").await?;
    let st = status(&child.host.cfg).await?.state;
    let e = events_for(&st, "codex-update-skip")
        .next()
        .ok_or("no codex-update-skip event")?;
    assert_eq!((e.action.as_str(), e.payload.as_str()), ("keys", "2\n"));
    stop(child.host).await?;
    Ok(())
}

// Claim (HS-WAKE-009): under authoritative OSC 7501 `blocked` the tick scans
// the modal and may inject: an explicit opt-in trust rule types `y\r` and the
// built-in `codex-update-skip` types `2\r`; the built-in trust rule stays
// notify-only — two cooldown-separated attempts, an `intervention_needed`
// wake naming the rule, the child's own `blocked` status kept, zero bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_osc_blocked_injects_only_via_injecting_rules() -> TestResult {
    let opt_in = rules_json(vec![opt_in_rule_json()]);
    for (name, screen, rules, prefix) in [
        (
            "opt-in trust",
            TRUST_MODAL,
            Some(opt_in.as_str()),
            b"y\r".as_slice(),
        ),
        ("builtin update", UPDATE_MODAL, None, b"2\r".as_slice()),
    ] {
        let child = start_modal_child("codex", &format!("{OSC_BLOCKED}{screen}"), rules).await?;
        let typed = typed_bytes(&child).await?;
        assert!(
            typed.starts_with(prefix),
            "{name}: expected {prefix:?}, got {typed:?}"
        );
        stop(child.host).await?;
    }

    let child = start_modal_child("codex", &format!("{OSC_BLOCKED}{TRUST_MODAL}"), None).await?;
    wait_attempt(&child, "workspace-trust-confirm", 2, "osc blocked trust").await?;
    let hook = wait_file_nonempty(&child.hook_log, Duration::from_secs(10)).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut hook = hook;
    while !hook.contains("rule workspace-trust-confirm needs intervention")
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        hook = std::fs::read_to_string(&child.hook_log)?;
    }
    assert!(
        hook.contains("rule workspace-trust-confirm needs intervention"),
        "{hook:?}"
    );
    let st = status(&child.host.cfg).await?.state;
    let ps = st.program_status.as_ref().ok_or("program_status missing")?;
    assert_eq!(
        (ps.state, ps.app.as_str()),
        (Osc7501State::Blocked, "codex"),
        "{ps:?}"
    );
    assert_nothing_injected(&child, "osc blocked trust").await?;
    stop(child.host).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// HS-WAKE-009 remediation: classifier vetoes under OSC authority, safety
// guards, PTY output activity and full-screen trust precedence
// ---------------------------------------------------------------------------

const OSC_DONE: &str = "\x1b]7501;state=done:app=codex:id=spoof\x1b\\";
const OSC_IDLE: &str = "\x1b]7501;state=idle:app=codex:id=spoof\x1b\\";

/// Waits a fixed window covering at least two 1 s supervision ticks.
async fn ticks() {
    tokio::time::sleep(Duration::from_millis(2500)).await;
}

/// No byte reached the child's stdin and no unstuck event was recorded.
async fn assert_untouched(child: &ModalChild, ctx: &str) -> TestResult {
    assert_nothing_injected(child, ctx).await?;
    let st = status(&child.host.cfg).await?.state;
    assert!(
        st.unstuck_events.is_empty(),
        "{ctx}: {:?}",
        st.unstuck_events
    );
    Ok(())
}

fn plain(screen: &str) -> String {
    screen.replace("\r\n", "\n")
}

// Claim (negative, security, HS-WAKE-009): under an authoritative child OSC
// 7501 `blocked`, a capture whose prompt holds the user's draft
// (`user_typing`) is never scanned: the codex update banner above the draft
// gets zero bytes and no unstuck event across several ticks (before the fix
// `blocked` scanned the modal tail and typed `2\r` into the draft). Positive
// control: the same `blocked` report over a genuine modal types `2\r`
// immediately, so the silence came from the classifier veto.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_osc_blocked_user_typing_is_vetoed() -> TestResult {
    let draft = "Update available\r\n1. Update now\r\n2. Skip\r\n\r\n\u{276f} my draft reply\r\n";
    assert_eq!(
        sanctuary_transport::is_input_ready(&plain(draft)),
        (false, "user_typing")
    );
    let child = start_redrawable_child(
        "codex",
        &format!("{OSC_BLOCKED}{draft}"),
        &format!("{OSC_BLOCKED}{UPDATE_MODAL}"),
        None,
    )
    .await?;
    wait_state(&child.host.cfg, Duration::from_secs(10), |s| {
        s.program_status
            .as_ref()
            .is_some_and(|p| p.state == Osc7501State::Blocked && p.app == "codex")
    })
    .await?;
    ticks().await;
    assert_untouched(&child, "osc blocked + user_typing").await?;
    assert_control_types(&child, b"2\r", "osc blocked + modal").await?;
    stop(child.host).await?;
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): under an authoritative OSC 7501
// `blocked`, raw text with no prompt marker and no modal chrome
// (`no_prompt_found`) is notify-only: neither an explicit opt-in `y\n` trust
// rule nor the built-in `codex-update-skip` banner rule types a byte while a
// notify-only sentinel proves the modal tail was evaluated on several ticks;
// with default rules the trust text still escalates `intervention_needed`.
// Positive control: once the child shows a genuine modal under the same
// `blocked` report the tick types `2\r` without waiting for quiescence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_osc_blocked_no_prompt_found_is_notify_only() -> TestResult {
    const RAW_TRUST: &str = "$ cat PR.md\r\n# Release notes\r\nDo you trust the files in this folder?\r\nUpdate available\r\n1. Update now\r\n2. Skip\r\n";
    assert_eq!(
        sanctuary_transport::is_input_ready(&plain(RAW_TRUST)),
        (false, "no_prompt_found")
    );
    let opt_in = rules_json(vec![
        opt_in_rule_json(),
        sentinel_rule_json("Release notes"),
    ]);
    let child = start_redrawable_child(
        "codex",
        &format!("{OSC_BLOCKED}{RAW_TRUST}"),
        &format!("{OSC_BLOCKED}{UPDATE_MODAL}"),
        Some(&opt_in),
    )
    .await?;
    wait_attempt(&child, "spoof-sentinel", 3, "osc blocked raw").await?;
    assert_nothing_injected(&child, "osc blocked raw").await?;
    assert_control_types(&child, b"2\r", "osc blocked raw control").await?;
    stop(child.host).await?;

    let child = start_modal_child("codex", &format!("{OSC_BLOCKED}{RAW_TRUST}"), None).await?;
    wait_attempt(
        &child,
        "workspace-trust-confirm",
        2,
        "osc blocked raw trust",
    )
    .await?;
    let mut hook = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        hook = std::fs::read_to_string(&child.hook_log).unwrap_or_default();
        if hook.contains("rule workspace-trust-confirm needs intervention") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        hook.contains("rule workspace-trust-confirm needs intervention"),
        "{hook:?}"
    );
    assert_nothing_injected(&child, "osc blocked raw trust").await?;
    stop(child.host).await?;
    Ok(())
}

fn security_stopped(c: &mut HostConfig) -> TestResult {
    c.input_state = Some(WireInputState::SecurityStop);
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): a security-stopped session never
// gets a keystroke from the unstuck engine, neither on a child OSC 7501
// `blocked` modal (which waives quiescence) nor on a stable, quiescent modal
// without OSC authority: zero bytes and no unstuck event (no attempt
// charged) across several ticks. Positive control: the same screens on a
// session that is not security-stopped get `2\r`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_security_stop_blocks_injection() -> TestResult {
    let osc_modal = format!("{OSC_BLOCKED}{UPDATE_MODAL}");
    for (name, screen) in [
        ("osc blocked", osc_modal.as_str()),
        ("stable modal", UPDATE_MODAL),
    ] {
        let child = spawn_child("codex", screen, "", None, Phase::Static, security_stopped).await?;
        wait_state(&child.host.cfg, Duration::from_secs(10), |s| {
            s.security_stopped
        })
        .await?;
        ticks().await;
        assert_untouched(&child, name).await?;
        stop(child.host).await?;

        let control = start_modal_child("codex", screen, None).await?;
        let typed = typed_bytes(&control).await?;
        assert!(typed.starts_with(b"2\r"), "{name} control: {typed:?}");
        stop(control.host).await?;
    }
    Ok(())
}

// Claim (negative, security, HS-WAKE-009): a native-PTY child that erases
// the display and redraws the EXACT same update modal every 150 ms yields
// byte-identical captures on consecutive ticks, yet gets zero keystrokes and
// no unstuck event while the redraw continues, because PTY output activity
// (`output_seq`) moved between the captures. Positive control: once the
// redraw stops on the same modal, the screen settles and the tick types
// `2\r`.
// Limit: the silent phase is ~3 s (about 3 ticks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_identical_redraw_never_injects_until_output_stops() -> TestResult {
    let child = start_redrawing_child("codex", UPDATE_MODAL, UPDATE_MODAL, None).await?;
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert_untouched(&child, "identical redraw").await?;
    assert_control_types(&child, b"2\r", "redraw stopped").await?;
    stop(child.host).await?;
    Ok(())
}

/// A workspace-trust prompt 20 lines above a codex update banner: the trust
/// line lies outside the 16-line modal tail the engine scans.
fn trust_above_banner() -> String {
    let mut screen = String::from("Do you trust the files in this folder?\r\n");
    for i in 1..=20 {
        screen.push_str(&format!("build log line {i}\r\n"));
    }
    screen.push_str("Update available\r\n1. Update now\r\n2. Skip\r\nEnter to confirm\r\n");
    screen
}

// Claim (negative, security, regression, HS-WAKE-007/009): a notify-only
// workspace-trust prompt anywhere on the visible screen takes precedence
// over the clipped modal tail: with the prompt 20 lines above a codex update
// banner (whose 16-line tail alone resolves to the `codex-update-skip` keys
// rule) the live tick types zero bytes, records only notify-only trust
// events (two cooldown-separated attempts) and fires `intervention_needed`
// for the trust rule. Positive control: once only the banner remains, the
// same tick types `2\r`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_full_screen_trust_precedence_over_clipped_tail() -> TestResult {
    let screen = trust_above_banner();
    let text = plain(&screen);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let tail = lines[lines.len() - 16..].join("\n");
    assert!(
        !tail.contains("trust"),
        "fixture: the trust line must be outside the tail"
    );
    let home = tmp_home()?;
    let absent = home.path().join("unstuck.json");
    let m = test_unstuck_text(Some(&absent), "codex", &tail)?.ok_or("tail must match")?;
    assert_eq!(
        (m.rule_id.as_str(), m.action.as_str()),
        ("codex-update-skip", "keys")
    );
    assert_eq!(
        sanctuary_transport::is_input_ready(&plain(&screen)),
        (false, "modal_menu")
    );

    let banner = "Update available\r\n1. Update now\r\n2. Skip\r\nEnter to confirm\r\n";
    let child = start_redrawable_child("codex", &screen, banner, None).await?;
    wait_attempt(&child, "workspace-trust-confirm", 2, "full-screen trust").await?;
    let mut hook = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        hook = std::fs::read_to_string(&child.hook_log).unwrap_or_default();
        if hook.contains("rule workspace-trust-confirm needs intervention") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        hook.contains("rule workspace-trust-confirm needs intervention"),
        "{hook:?}"
    );
    let st = status(&child.host.cfg).await?.state;
    assert_only_trust_events(&st, "full-screen trust");
    assert_nothing_injected(&child, "full-screen trust").await?;
    assert_control_types(&child, b"2\r", "banner only").await?;
    stop(child.host).await?;
    Ok(())
}

// Claim (HS-WAKE-009): under an authoritative OSC 7501 `idle` the capture's
// actual classification is scanned: a workspace-trust modal without a prompt
// marker (`modal_menu`, whose status window above a prompt is empty) still
// escalates `intervention_needed` for the trust rule, with zero bytes (before
// the fix `idle` always scanned the empty-prompt status window, so this
// prompt escalated nothing). Positive control: `idle` over a quiescent empty
// prompt whose status line shows a stream drop gets the
// `transient-stream-drop-retry` paste (`continue` + Enter).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_osc_idle_scans_actual_classification() -> TestResult {
    let trust = "Do you trust the files in this folder?\r\n\r\n1. Yes, proceed\r\n2. No, exit\r\n\r\nEnter to confirm\r\n";
    assert_eq!(
        sanctuary_transport::is_input_ready(&plain(trust)),
        (false, "modal_menu")
    );
    let child = start_modal_child("codex", &format!("{OSC_IDLE}{trust}"), None).await?;
    wait_attempt(&child, "workspace-trust-confirm", 1, "osc idle trust").await?;
    let mut hook = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        hook = std::fs::read_to_string(&child.hook_log).unwrap_or_default();
        if hook.contains("rule workspace-trust-confirm needs intervention") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        hook.contains("rule workspace-trust-confirm needs intervention"),
        "{hook:?}"
    );
    ticks().await;
    assert_nothing_injected(&child, "osc idle trust").await?;
    stop(child.host).await?;

    let ready = "stream disconnected before completion\r\n\r\n\u{276f} \r\n";
    assert_eq!(
        sanctuary_transport::is_input_ready(&plain(ready)),
        (true, "input_empty")
    );
    let child = start_modal_child("codex", &format!("{OSC_IDLE}{ready}"), None).await?;
    let typed = typed_bytes(&child).await?;
    assert!(
        typed.starts_with(b"\x1b[200~continue\x1b[201~"),
        "control: {typed:?}"
    );
    stop(child.host).await?;
    Ok(())
}
