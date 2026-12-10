//! End-to-end tests for ADR-004 (`DIR-078`): startup `haligward attachment resolve`,
//! `attachment-ingress/v1` JSONL bridge supervision, idempotency across headless &
//! interactive/Tier-1 `wait`, crash backoff, `status`/`doctor`/`host.log`, and process-group reap.

mod common;
use common::*;
use sanctuary_transport::{DoctorOptions, WaitResult, run_doctor};
use sanctuary_wire::{WireMode, WireRecordState};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

fn write_exec_script(dir: &Path, name: &str, body: &str) -> Res<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, body)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

fn write_launch_spec(seat_dir: &Path, seat: &str) -> Res<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(parent) = seat_dir.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(seat_dir)?;
    std::fs::set_permissions(seat_dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(
        seat_dir.join("launch.json"),
        serde_json::json!({
            "version": "1",
            "seat": seat,
            "harness": "codex",
            "attachments": [{ "slot": "comms" }]
        })
        .to_string(),
    )?;
    Ok(())
}

fn pid_alive(pid: i32) -> bool {
    pid > 1
        && matches!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_resolve_persists_attachments_and_supervises_headless_ingress() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "ing-headless")?;
    write_launch_spec(&c.seat_dir, "ing-headless")?;

    let ack_log = home.path().join("acks.jsonl");
    let grandchild_pid_file = home.path().join("grandchild.pid");
    let env_dump = home.path().join("bridge-env.txt");
    let bridge = write_exec_script(
        home.path(),
        "mock-bridge.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, subprocess, sys

# Spawn a background child in the same process group to prove stop reaps the whole PGID.
gc = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with open({gc_file:?}, "w") as f:
    f.write(str(gc.pid))

with open({env_file:?}, "w") as f:
    for k in sorted(os.environ.keys()):
        f.write(f"{{k}}={{os.environ[k]}}\n")

sys.stderr.write("bridge ready with secret-sock-val\n")
sys.stderr.flush()

def emit(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()

def recv_ack():
    raw = sys.stdin.readline()
    if raw:
        with open({ack_file:?}, "a") as f:
            f.write(raw)
    return raw

# 1. Valid event with non-scalar id ($ and !) -> must succeed and ack with exact id.
emit(json.dumps({{"protocol":"attachment-ingress/v1","id":"$evt!1","prompt":"hello from ingress","reference":"comms:mock","urgent":False}}))
recv_ack()

# 2. Malformed line -> logged, does NOT crash bridge or host.
emit("not-json-at-all")

# 3. Duplicate id ($evt!1) -> idempotent ok:true, zero duplicate record.
emit(json.dumps({{"protocol":"attachment-ingress/v1","id":"$evt!1","prompt":"hello from ingress","reference":"comms:mock","urgent":False}}))
recv_ack()

# 4. Conflicting payload for same id ($evt!1) -> ok:false request_conflict.
emit(json.dumps({{"protocol":"attachment-ingress/v1","id":"$evt!1","prompt":"different body","reference":"comms:mock","urgent":False}}))
recv_ack()

# 5. Second distinct event.
emit(json.dumps({{"protocol":"attachment-ingress/v1","id":"evt-2","prompt":"second message","reference":"comms:mock","urgent":True}}))
recv_ack()

# Stay alive until stdin closes (host stop).
for _ in sys.stdin:
    pass
"#,
            gc_file = grandchild_pid_file.display().to_string(),
            env_file = env_dump.display().to_string(),
            ack_file = ack_log.display().to_string(),
        ),
    )?;

    let fake_hw = write_exec_script(
        home.path(),
        "fake-haligward.sh",
        &format!(
            r#"#!/bin/sh
cat <<'JSON'
{{
  "protocol": "haligward-attachments-resolved/v1",
  "seat": "ing-headless",
  "startup_attachments": {{
    "ts": "2026-12-06T20:00:00Z",
    "seat": "ing-headless",
    "overall_status": "ok",
    "attachments": [
      {{
        "slot": "comms",
        "provider": "mock-bus",
        "required": false,
        "status": "ok",
        "env_keys": ["BRIDGE_SOCK"],
        "warnings": [],
        "error": null,
        "duration_ms": 3
      }}
    ]
  }},
  "ingress": [
    {{
      "slot": "comms",
      "provider": "mock-bus",
      "executable": "{bridge}",
      "args": [],
      "env": {{ "BRIDGE_SOCK": "secret-sock-val" }}
    }}
  ]
}}
JSON
"#,
            bridge = bridge.display()
        ),
    )?;

    c.haligward_bin = Some(fake_hw.display().to_string());
    let host = start(c).await?;

    // Wait for both distinct ingress events to be delivered and applied.
    let st = wait_state(&host.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 2 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;

    // 1. startup_attachments persisted immediately on boot in state.json AND live status.
    assert_eq!(
        st.startup_attachments
            .as_ref()
            .map(|sa| sa.overall_status.as_str()),
        Some("ok")
    );
    let stored: sanctuary_wire::State =
        serde_json::from_slice(&std::fs::read(host.cfg.state_dir.join("state.json"))?)?;
    assert_eq!(
        stored
            .startup_attachments
            .as_ref()
            .map(|sa| sa.overall_status.as_str()),
        Some("ok")
    );

    // 2. Live status and doctor report running ingress bridge.
    assert_eq!(st.ingress.len(), 1);
    let ing = &st.ingress[0];
    assert_eq!(ing.slot, "comms");
    assert_eq!(ing.provider, "mock-bus");
    assert_eq!(ing.state, "running");
    assert!(ing.pid > 1);
    assert_eq!(ing.restarts, 0);
    assert!(!ing.last_event_at.is_empty());
    let bridge_pid = i32::try_from(ing.pid)?;

    let doc = run_doctor(DoctorOptions {
        home_dir: home.path().to_path_buf(),
        execution: Some("ing-headless".into()),
        active_only: false,
        check_clis: false,
        timeout: Duration::from_secs(2),
        runtime_provider: None,
    })
    .await?;
    assert_eq!(doc.sessions.len(), 1);
    assert_eq!(doc.sessions[0].ingress.len(), 1);
    assert_eq!(doc.sessions[0].ingress[0].state, "running");

    // 3. Bridge received exact acks (including idempotent replay and conflict rejection).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let acks: Vec<serde_json::Value> = loop {
        let raw = std::fs::read_to_string(&ack_log).unwrap_or_default();
        let parsed: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if parsed.len() >= 4 {
            break parsed;
        }
        assert!(tokio::time::Instant::now() < deadline, "acks incomplete: {raw}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(acks[0], serde_json::json!({"id": "$evt!1", "ok": true}));
    assert_eq!(acks[1], serde_json::json!({"id": "$evt!1", "ok": true}));
    assert_eq!(acks[2]["id"], "$evt!1");
    assert_eq!(acks[2]["ok"], false);
    assert_eq!(acks[2]["error"], "request_conflict");
    assert_eq!(acks[3], serde_json::json!({"id": "evt-2", "ok": true}));

    // 4. Bridge env restricted strictly to base + slot env; stderr redacted env value in host.log.
    let dumped_env = std::fs::read_to_string(&env_dump)?;
    assert!(dumped_env.contains("BRIDGE_SOCK=secret-sock-val"));
    assert!(!dumped_env.contains("HALIGWARD_SESSION_SELF_TOKEN"));
    let gc_pid: i32 = std::fs::read_to_string(&grandchild_pid_file)?.trim().parse()?;
    assert!(pid_alive(bridge_pid));
    assert!(pid_alive(gc_pid));

    // 5. stop reaps bridge PID AND grandchild in its process group cleanly (0 orphans).
    stop(host).await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!pid_alive(bridge_pid), "bridge PID {bridge_pid} survived stop");
    assert!(!pid_alive(gc_pid), "grandchild PID {gc_pid} survived stop");

    let host_log = std::fs::read_to_string(home.path().join("sessions/ing-headless/host.log"))?;
    assert!(host_log.contains("attachment_resolve event=ok execution=ing-headless"), "{host_log}");
    assert!(host_log.contains("ingress event=started slot=comms"), "{host_log}");
    assert!(host_log.contains("ingress event=invalid_line slot=comms"), "{host_log}");
    assert!(host_log.contains("ingress event=stopped slot=comms"), "{host_log}");
    assert!(host_log.contains("<redacted>"), "env value should be redacted in stderr log: {host_log}");
    assert!(!host_log.contains("secret-sock-val"), "raw env value leaked into host.log: {host_log}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingress_delivers_to_interactive_tier1_wait_and_deduplicates_after_ack() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "ing-wait")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some("while IFS= read -r _; do :; done".to_owned());
    write_launch_spec(&c.seat_dir, "ing-wait")?;

    let trigger = home.path().join("go.flag");
    let trigger2 = home.path().join("go2.flag");
    let ack_log = home.path().join("wait-acks.jsonl");
    let bridge = write_exec_script(
        home.path(),
        "wait-bridge.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys, time

while not os.path.exists({trigger:?}):
    time.sleep(0.02)

def send(eid, prompt):
    sys.stdout.write(json.dumps({{"protocol":"attachment-ingress/v1","id":eid,"prompt":prompt,"reference":"comms:mock","urgent":True}}) + "\n")
    sys.stdout.flush()
    ack = sys.stdin.readline()
    with open({ack_file:?}, "a") as f:
        f.write(ack)

send("wait-id-1", "first interactive alert")
while not os.path.exists({trigger2:?}):
    time.sleep(0.02)
# Replay identical id AFTER wait subscriber already ACKed & drained pending_interactive.
send("wait-id-1", "first interactive alert")
send("wait-id-2", "second interactive alert")
for _ in sys.stdin:
    pass
"#,
            trigger = trigger.display().to_string(),
            trigger2 = trigger2.display().to_string(),
            ack_file = ack_log.display().to_string(),
        ),
    )?;
    let fake_hw = write_exec_script(
        home.path(),
        "fake-hw-wait.sh",
        &format!(
            r#"#!/bin/sh
printf '{{"protocol":"haligward-attachments-resolved/v1","seat":"ing-wait","ingress":[{{"slot":"comms","provider":"mock","executable":"%s","args":[],"env":{{}}}}]}}\n' "{}"
"#,
            bridge.display()
        ),
    )?;
    c.haligward_bin = Some(fake_hw.display().to_string());
    let host = start(c).await?;

    let c1 = client(&host.cfg);
    let wait_task = tokio::spawn(async move { c1.wait("ing-wait", Duration::from_secs(5)).await });
    wait_state(&host.cfg, Duration::from_secs(5), |s| s.wait_subscribers == 1).await?;
    std::fs::write(&trigger, b"go")?;

    let WaitResult::Delivered { delivery: d1, .. } = wait_task.await?? else {
        return Err("expected first wait delivery".into());
    };
    assert_eq!(d1.items.len(), 1);
    assert_eq!(d1.items[0].id, "ingress:comms:mock/wait-id-1");
    assert_eq!(d1.items[0].source, "ingress:comms:mock");
    assert!(d1.items[0].urgent);

    // Now trigger the replay + second alert deterministically AFTER d1 was ACKed.
    std::fs::write(&trigger2, b"go2")?;

    // Second wait must receive wait-id-2, NEVER a duplicate of wait-id-1.
    let WaitResult::Delivered { delivery: d2, .. } =
        client(&host.cfg).wait("ing-wait", Duration::from_secs(5)).await?
    else {
        return Err("expected second wait delivery".into());
    };
    assert_eq!(d2.items.len(), 1);
    assert_eq!(d2.items[0].id, "ingress:comms:mock/wait-id-2");
    assert_eq!(d2.items[0].source, "ingress:comms:mock");

    let acks: Vec<serde_json::Value> = std::fs::read_to_string(&ack_log)?
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert_eq!(acks.len(), 3);
    assert!(acks.iter().all(|a| a["ok"] == true));

    stop(host).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingress_crash_respawns_with_backoff_and_surfaces_in_doctor() -> TestResult {
    let home = tmp_home()?;
    let mut c = cfg(home.path(), "ing-crash")?;
    write_launch_spec(&c.seat_dir, "ing-crash")?;

    let marker = home.path().join("crashed-once");
    let bridge = write_exec_script(
        home.path(),
        "crash-bridge.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys

if not os.path.exists({marker:?}):
    with open({marker:?}, "w") as f:
        f.write("1")
    sys.exit(17)

sys.stdout.write(json.dumps({{"protocol":"attachment-ingress/v1","id":"after-respawn","prompt":"recovered cleanly","reference":"comms:mock","urgent":False}}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
for _ in sys.stdin:
    pass
"#,
            marker = marker.display().to_string(),
        ),
    )?;
    let fake_hw = write_exec_script(
        home.path(),
        "fake-hw-crash.sh",
        &format!(
            r#"#!/bin/sh
printf '{{"protocol":"haligward-attachments-resolved/v1","seat":"ing-crash","ingress":[{{"slot":"comms","provider":"mock","executable":"%s","args":[],"env":{{}}}}]}}\n' "{}"
"#,
            bridge.display()
        ),
    )?;
    c.haligward_bin = Some(fake_hw.display().to_string());
    let host = start(c).await?;

    // Wait past the 1s initial backoff for respawn + event delivery.
    let st = wait_state(&host.cfg, Duration::from_secs(6), |s| {
        s.ingress
            .iter()
            .any(|i| i.slot == "comms" && i.state == "running" && i.restarts >= 1)
            && s.records.iter().any(|r| {
                r.notice.id == "ingress:comms:mock/after-respawn"
                    && r.notice.reference == "ingress:comms:mock"
                    && r.state == WireRecordState::Applied
            })
    })
    .await?;
    let pid = i32::try_from(st.ingress[0].pid)?;
    assert!(pid_alive(pid));

    stop(host).await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!pid_alive(pid));

    let log = std::fs::read_to_string(home.path().join("sessions/ing-crash/host.log"))?;
    assert!(log.contains("ingress event=exited slot=comms"), "{log}");
    assert!(log.contains("backoff_ms=1000"), "{log}");
    assert!(log.contains("restarts=1"), "{log}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolve_fail_open_on_unavailable_haligward_and_fail_closed_on_required() -> TestResult {
    let home = tmp_home()?;

    // 1. Fail-open when haligward binary is missing.
    let mut c_open = cfg(home.path(), "ing-open")?;
    write_launch_spec(&c_open.seat_dir, "ing-open")?;
    c_open.haligward_bin = Some(home.path().join("nonexistent-haligward").display().to_string());
    let open_host = start(c_open).await?;
    assert_eq!(status(&open_host.cfg).await?.code, "ok");
    let open_log = std::fs::read_to_string(open_host.cfg.state_dir.join("host.log"))?;
    assert!(open_log.contains("attachment_resolve event=skipped execution=ing-open"), "{open_log}");
    stop(open_host).await?;

    // 2. Fail-closed when required: true attachment is unavailable.
    let mut c_req = cfg(home.path(), "ing-req")?;
    write_launch_spec(&c_req.seat_dir, "ing-req")?;
    let fake_req = write_exec_script(
        home.path(),
        "fake-hw-req.sh",
        r#"#!/bin/sh
cat <<'JSON'
{
  "protocol": "haligward-attachments-resolved/v1",
  "seat": "ing-req",
  "startup_attachments": {
    "ts": "2026-12-06T20:00:00Z",
    "seat": "ing-req",
    "overall_status": "unavailable",
    "attachments": [
      {
        "slot": "comms",
        "provider": "mock",
        "required": true,
        "status": "unavailable",
        "env_keys": [],
        "warnings": [],
        "error": { "code": "socket_missing", "message": "daemon offline" },
        "duration_ms": 2
      }
    ]
  },
  "ingress": []
}
JSON
exit 4
"#,
    )?;
    c_req.haligward_bin = Some(fake_req.display().to_string());
    let err = sanctuary_transport::run_host(c_req.clone())
        .await
        .err()
        .ok_or("expected required_attachment_unavailable failure")?;
    assert_eq!(err.code(), "required_attachment_unavailable");
    let persisted: sanctuary_wire::State =
        serde_json::from_slice(&std::fs::read(c_req.state_dir.join("state.json"))?)?;
    assert_eq!(
        persisted
            .startup_attachments
            .as_ref()
            .map(|sa| sa.overall_status.as_str()),
        Some("unavailable")
    );
    Ok(())
}

// Regression test (DIR-082): when sanctuary lives at `<op>/.haligward/sanctuary`,
// `resolve_seat_attachments` MUST pass global `--home <op>` (2 parents up,
// NEVER `<op>/.haligward`) BEFORE `attachment resolve` and subcommand
// `--home <op>/.haligward/sanctuary` AFTER `--seat <execution>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolve_passes_operator_home_and_subcommand_sanctuary_home() -> TestResult {
    use std::os::unix::fs::DirBuilderExt;
    let tmp = tmp_home()?;
    let op_home = tmp.path().join("op");
    let hw_dir = op_home.join(".haligward");
    let sanctuary_home = hw_dir.join("sanctuary");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&sanctuary_home)?;

    let mut c = cfg(&sanctuary_home, "ing-home")?;
    write_launch_spec(&c.seat_dir, "ing-home")?;

    let argv_file = tmp.path().join("argv.json");
    let checking_hw = write_exec_script(
        tmp.path(),
        "check-haligward.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys

argv = sys.argv[1:]
with open({argv_file:?}, "w") as f:
    json.dump(argv, f)

# Enforce real haligward CLI contract: global --home before `attachment` must
# be operator user home (never ending in .haligward/.archon), ambient
# HALIGWARD_HOME must not override `<op>/.haligward/sanctuary`, and subcommand
# `attachment resolve` must receive `--home <sanctuary_home>`.
assert "HALIGWARD_HOME" not in os.environ, f"HALIGWARD_HOME leaked: {{os.environ.get('HALIGWARD_HOME')}}"
cmd_idx = argv.index("attachment")
global_args = argv[:cmd_idx]
sub_args = argv[cmd_idx:]
if "--home" in global_args:
    gh = global_args[global_args.index("--home") + 1]
    if os.path.basename(gh) in (".haligward", ".archon"):
        sys.stderr.write(f"evidence_unavailable: bad global --home {{gh}}\n")
        sys.exit(3)
assert "--home" in sub_args, f"missing subcommand --home: {{sub_args}}"
sh = sub_args[sub_args.index("--home") + 1]
assert sh == {sanctuary_home:?}, f"wrong subcommand --home: {{sh}}"

print(json.dumps({{
    "protocol": "haligward-attachments-resolved/v1",
    "seat": "ing-home",
    "startup_attachments": {{
        "ts": "2026-12-06T22:00:00Z",
        "seat": "ing-home",
        "overall_status": "ok",
        "attachments": [{{
            "slot": "comms",
            "provider": "mock",
            "required": False,
            "status": "ok",
            "env_keys": [],
            "warnings": [],
            "error": None,
            "duration_ms": 1
        }}]
    }},
    "ingress": []
}}))
"#,
            argv_file = argv_file.display().to_string(),
            sanctuary_home = sanctuary_home.display().to_string(),
        ),
    )?;

    c.haligward_bin = Some(checking_hw.display().to_string());
    let host = start(c).await?;
    let st = status(&host.cfg).await?.state;
    assert_eq!(
        st.startup_attachments
            .as_ref()
            .map(|sa| sa.overall_status.as_str()),
        Some("ok")
    );
    let recorded: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&argv_file)?)?;
    assert_eq!(
        recorded,
        vec![
            "--home".to_owned(),
            op_home.display().to_string(),
            "attachment".to_owned(),
            "resolve".to_owned(),
            "--seat".to_owned(),
            "ing-home".to_owned(),
            "--home".to_owned(),
            sanctuary_home.display().to_string(),
            "--json".to_owned(),
        ]
    );
    stop(host).await?;
    Ok(())
}

// Regression test (DIR-086): two concurrent supervised ingress streams
// (`comms:mock-a` and `alerts:mock-b`) verify:
// (a) anti-spoofing: `alerts:mock-b` sending `reference: "comms:mock-a"` lands
//     with authoritative `reference = "ingress:alerts:mock-b/comms:mock-a"`
//     (headless) and `source = "ingress:alerts:mock-b"` (interactive);
// (b) cross-stream same `id` ("evt-1") delivers cleanly from BOTH streams
//     without `request_conflict`;
// (c) same-stream duplicate `id` stays idempotent and conflicting payload is
//     refused with `request_conflict`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_stream_ingress_prevents_spoofing_and_isolates_ids() -> TestResult {
    let home = tmp_home()?;
    let ack_a = home.path().join("ack-a.jsonl");
    let ack_b = home.path().join("ack-b.jsonl");

    let bridge_a = write_exec_script(
        home.path(),
        "bridge-a.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, sys

def send(eid, prompt, ref):
    sys.stdout.write(json.dumps({{"protocol":"attachment-ingress/v1","id":eid,"prompt":prompt,"reference":ref,"urgent":False}}) + "\n")
    sys.stdout.flush()
    ack = sys.stdin.readline()
    with open({ack_a:?}, "a") as f:
        f.write(ack)

# Same id "evt-1" as stream B, redundant prefix "comms:mock-a/room-7".
send("evt-1", "from stream A", "comms:mock-a/room-7")
# Same-stream identical replay -> idempotent ok:true.
send("evt-1", "from stream A", "comms:mock-a/room-7")
# Same-stream conflicting payload -> request_conflict.
send("evt-1", "tampered stream A", "comms:mock-a/room-7")
for _ in sys.stdin:
    pass
"#,
            ack_a = ack_a.display().to_string(),
        ),
    )?;

    let bridge_b = write_exec_script(
        home.path(),
        "bridge-b.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, sys

def send(eid, prompt, ref):
    sys.stdout.write(json.dumps({{"protocol":"attachment-ingress/v1","id":eid,"prompt":prompt,"reference":ref,"urgent":True}}) + "\n")
    sys.stdout.flush()
    ack = sys.stdin.readline()
    with open({ack_b:?}, "a") as f:
        f.write(ack)

# Same id "evt-1" as stream A, attempting to spoof reference "comms:mock-a"!
send("evt-1", "from stream B spoof attempt", "comms:mock-a")
# Empty reference -> canonical "ingress:alerts:mock-b".
send("evt-2", "from stream B empty ref", "")
for _ in sys.stdin:
    pass
"#,
            ack_b = ack_b.display().to_string(),
        ),
    )?;

    // 1. Headless mode: verify authoritative Notice.reference & scoped Notice.id.
    let mut c_head = cfg(home.path(), "ing-multi-head")?;
    write_launch_spec(&c_head.seat_dir, "ing-multi-head")?;
    let fake_hw_head = write_exec_script(
        home.path(),
        "fake-hw-multi-head.sh",
        &format!(
            r#"#!/bin/sh
cat <<'JSON'
{{
  "protocol": "haligward-attachments-resolved/v1",
  "seat": "ing-multi-head",
  "ingress": [
    {{"slot":"comms","provider":"mock-a","executable":"{a}","args":[],"env":{{}}}},
    {{"slot":"alerts","provider":"mock-b","executable":"{b}","args":[],"env":{{}}}}
  ]
}}
JSON
"#,
            a = bridge_a.display(),
            b = bridge_b.display(),
        ),
    )?;
    c_head.haligward_bin = Some(fake_hw_head.display().to_string());
    let host_head = start(c_head).await?;

    let st = wait_state(&host_head.cfg, Duration::from_secs(10), |s| {
        s.records.len() == 3 && s.records.iter().all(|r| r.state == WireRecordState::Applied)
    })
    .await?;
    let refs: Vec<(&str, &str)> = st
        .records
        .iter()
        .map(|r| (r.notice.id.as_str(), r.notice.reference.as_str()))
        .collect();
    assert!(
        refs.contains(&("ingress:comms:mock-a/evt-1", "ingress:comms:mock-a/room-7")),
        "missing stream A record: {refs:?}"
    );
    assert!(
        refs.contains(&("ingress:alerts:mock-b/evt-1", "ingress:alerts:mock-b/comms:mock-a")),
        "missing anti-spoofed stream B record: {refs:?}"
    );
    assert!(
        refs.contains(&("ingress:alerts:mock-b/evt-2", "ingress:alerts:mock-b")),
        "missing empty-ref stream B record: {refs:?}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let acks_a: Vec<serde_json::Value> = loop {
        let raw = std::fs::read_to_string(&ack_a).unwrap_or_default();
        let parsed: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if parsed.len() >= 3 {
            break parsed;
        }
        assert!(tokio::time::Instant::now() < deadline, "acks_a incomplete: {raw}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(acks_a[0], serde_json::json!({"id": "evt-1", "ok": true}));
    assert_eq!(acks_a[1], serde_json::json!({"id": "evt-1", "ok": true}));
    assert_eq!(acks_a[2]["id"], "evt-1");
    assert_eq!(acks_a[2]["ok"], false);
    assert_eq!(acks_a[2]["error"], "request_conflict");

    let acks_b: Vec<serde_json::Value> = loop {
        let raw = std::fs::read_to_string(&ack_b).unwrap_or_default();
        let parsed: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if parsed.len() >= 2 {
            break parsed;
        }
        assert!(tokio::time::Instant::now() < deadline, "acks_b incomplete: {raw}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(acks_b[0], serde_json::json!({"id": "evt-1", "ok": true}));
    assert_eq!(acks_b[1], serde_json::json!({"id": "evt-2", "ok": true}));
    stop(host_head).await?;

    // 2. Interactive wait_only mode: verify `InteractiveQueueItem.source` carries
    //    host-stamped `ingress:<slot>:<provider>` and both streams deliver cleanly.
    let _ = std::fs::remove_file(&ack_a);
    let _ = std::fs::remove_file(&ack_b);
    let mut c_int = cfg(home.path(), "ing-multi-int")?;
    c_int.mode = WireMode::Interactive;
    c_int.interactive_delivery = sanctuary_wire::WireInteractiveDelivery::WaitOnly;
    c_int.cmd = Some("while IFS= read -r _; do :; done".to_owned());
    write_launch_spec(&c_int.seat_dir, "ing-multi-int")?;
    let fake_hw_int = write_exec_script(
        home.path(),
        "fake-hw-multi-int.sh",
        &format!(
            r#"#!/bin/sh
cat <<'JSON'
{{
  "protocol": "haligward-attachments-resolved/v1",
  "seat": "ing-multi-int",
  "ingress": [
    {{"slot":"comms","provider":"mock-a","executable":"{a}","args":[],"env":{{}}}},
    {{"slot":"alerts","provider":"mock-b","executable":"{b}","args":[],"env":{{}}}}
  ]
}}
JSON
"#,
            a = bridge_a.display(),
            b = bridge_b.display(),
        ),
    )?;
    c_int.haligward_bin = Some(fake_hw_int.display().to_string());
    let host_int = start(c_int).await?;
    wait_state(&host_int.cfg, Duration::from_secs(10), |s| {
        s.pending_interactive.len() == 3
    })
    .await?;
    let WaitResult::Delivered { delivery, .. } =
        client(&host_int.cfg).wait("ing-multi-int", Duration::from_secs(5)).await?
    else {
        return Err("expected interactive delivery".into());
    };
    let sources: Vec<(&str, &str)> = delivery
        .items
        .iter()
        .map(|i| (i.id.as_str(), i.source.as_str()))
        .collect();
    assert!(
        sources.contains(&("ingress:comms:mock-a/evt-1", "ingress:comms:mock-a")),
        "missing stream A interactive item: {sources:?}"
    );
    assert!(
        sources.contains(&("ingress:alerts:mock-b/evt-1", "ingress:alerts:mock-b")),
        "missing stream B spoof-attempt interactive item: {sources:?}"
    );
    assert!(
        sources.contains(&("ingress:alerts:mock-b/evt-2", "ingress:alerts:mock-b")),
        "missing stream B second interactive item: {sources:?}"
    );
    stop(host_int).await?;
    Ok(())
}
