//! Workspace-trust prompts are notify-only by default (HS-SUP-005): the
//! built-in rules never type an approval, the live host supervision tick fires
//! `intervention_needed` and reports `blocked`, and only an explicit same-id
//! operator rule in `unstuck.json` can opt back into sending keys. Every config
//! path is an explicit temp file so no live operator config is read.

mod common;
use common::*;
use sanctuary_transport::{
    UnstuckRule, add_unstuck_rule, builtin_unstuck_rules, load_unstuck_rules, test_unstuck_text,
};
use sanctuary_wire::{Osc7501Kind, Osc7501State, State, WakeHook, WireMode};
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
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nstty raw -echo 2>/dev/null\nwhile [ ! -f '{go}' ]; do sleep 0.05; done\ncat '{screen}'\n( while [ ! -f '{clear}' ] && [ -f '{go}' ]; do sleep 0.05; done; [ -f '{clear}' ] || exit 0; printf '\\033[2J\\033[H'; cat '{cleared}' ) &\nexec cat > '{input}'\n",
            go = go_flag.display(),
            clear = clear_flag.display(),
            screen = screen_file.display(),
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
