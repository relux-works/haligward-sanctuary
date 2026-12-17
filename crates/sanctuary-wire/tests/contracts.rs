use sanctuary_core::types;
use sanctuary_wire::*;
use serde::{Serialize, de::DeserializeOwned};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn round_trip<T: Serialize + DeserializeOwned>(json: &str) -> TestResult {
    let value: T = serde_json::from_str(json)?;
    assert_eq!(to_go_json(&value)?, json);
    Ok(())
}

#[test]
fn constants_and_closed_enums() -> TestResult {
    assert_eq!(
        (MAX_FRAME_BYTES, MAX_NOTICE_PAYLOAD, MAX_RECORDS),
        (65_536, 32_768, 32)
    );
    assert_eq!(
        (
            MAX_SOCKET_PATH_BYTES,
            MAX_CONCURRENT_RPC,
            MAX_WAIT_SUBSCRIBERS
        ),
        (100, 32, 16)
    );
    assert_eq!(
        (RUNNER_PROTOCOL_VERSION, RUNNER_WRITE_RECEIPT_VERSION),
        (4, 1)
    );
    assert_eq!(
        (
            RUNNER_MAX_OUTPUT,
            RUNNER_MAX_WRITE,
            MAX_RUNTIME_PROVIDER_RESPONSE
        ),
        (69_633, 32_768, 262_144)
    );
    assert_eq!(ControlOp::ALL.len(), 31);
    let expected = [
        "status",
        "observe",
        "enqueue",
        "hold",
        "release",
        "stop",
        "goal.set",
        "goal.clear",
        "goal.status",
        "goal.advance",
        "switch_mode",
        "wait",
        "drain",
        "attach",
        "hook.add",
        "hook.list",
        "hook.remove",
        "hook.clear",
        "reminder.add",
        "reminder.list",
        "reminder.remove",
        "reminder.clear",
        "model.set",
        "model.revert",
        "model.status",
        "freeze",
        "unfreeze",
        "consumer.acquire",
        "consumer.reconcile",
        "consumer.complete",
        "consumer.release",
    ];
    for (op, expected) in ControlOp::ALL.iter().zip(expected) {
        assert_eq!(op.as_str(), expected);
        assert_eq!(expected.parse::<ControlOp>()?, *op);
        assert_eq!(
            serde_json::from_str::<ControlOp>(&format!("\"{expected}\""))?,
            *op
        );
    }
    assert!(serde_json::from_str::<ControlOp>("\"debug\"").is_err());
    assert!(serde_json::from_str::<WireInputState>("\"security_stop\"").is_err());
    assert_eq!(
        to_go_json(&WireInputState::SecurityStop)?,
        "\"security-stop\""
    );
    assert_eq!(
        to_go_json(&WireInteractiveDelivery::Auto)?,
        "\"auto\""
    );
    assert_eq!(
        to_go_json(&WireInteractiveDelivery::WaitOnly)?,
        "\"wait_only\""
    );
    assert_eq!("wait_only".parse::<WireInteractiveDelivery>()?, WireInteractiveDelivery::WaitOnly);
    assert!(serde_json::from_str::<WireInteractiveDelivery>("\"pty_only\"").is_err());
    assert_eq!(WireScrollMode::default(), WireScrollMode::Passthrough);
    assert_eq!(to_go_json(&WireScrollMode::default())?, "\"passthrough\"");
    assert_eq!("native".parse::<WireScrollMode>()?, WireScrollMode::Native);
    round_trip::<WireScrollMode>("\"native\"")?;
    assert_eq!(
        "supervisor_required".parse::<WakeEvent>()?,
        WakeEvent::InterventionNeeded
    );
    assert_eq!(WakeEvent::ALL.len(), 7);
    for event in WakeEvent::ALL {
        assert_eq!(WakeEvent::try_from(event.core_mask())?, *event);
    }
    assert_eq!(
        WakeEvent::try_from(types::WAKE_ALL_MASK)?,
        WakeEvent::Wildcard
    );
    for value in WireFence::ALL {
        assert_eq!(WireFence::from(types::Fence::from(*value)), *value);
    }
    for value in WireInputState::ALL {
        assert_eq!(
            WireInputState::from(types::InputState::from(*value)),
            *value
        );
    }
    for value in WireRecordState::ALL {
        assert_eq!(
            WireRecordState::from(types::RecordState::from(*value)),
            *value
        );
    }
    for value in WireAccessMode::ALL {
        assert_eq!(
            WireAccessMode::from(types::AccessMode::from(*value)),
            *value
        );
    }
    for value in WireGoalState::ALL {
        assert_eq!(WireGoalState::from(types::GoalState::from(*value)), *value);
    }
    Ok(())
}

#[test]
fn core_error_refusal_codes_exhaustive_literals() {
    use types::CoreError;

    // Keep the match exhaustive so new variants require a literal and a test case.
    macro_rules! check_codes {
        ($($error:path => $code:literal),+ $(,)?) => {{
            let cases: [CoreError; 21] = [$($error),+];
            for error in cases {
                let expected = match error { $($error => $code),+ };
                assert_eq!(RefusalCode::from(error).as_code(), expected, "{error:?}");
            }
        }};
    }
    check_codes! {
        CoreError::SequenceExhausted => "sequence_exhausted",
        CoreError::QueueCapacityExceeded => "queue_capacity_exceeded",
        CoreError::SecurityStopped => "security_stopped",
        CoreError::SessionStopped => "session_stopped",
        CoreError::SessionFrozen => "session_frozen",
        CoreError::ReconciliationRequired => "reconciliation_required",
        CoreError::FenceHeld => "fence_held",
        CoreError::InputIneligible => "input_ineligible",
        CoreError::LockedAccessImmutable => "locked_access_immutable",
        CoreError::AccessExceedsGlobalCeiling => "access_exceeds_global_ceiling",
        CoreError::InvalidGoalSpec => "invalid_goal_objective",
        CoreError::GoalNotActive => "goal_not_active",
        CoreError::GoalPredicateUnmet => "goal_predicate_unmet",
        CoreError::NotQuiescent => "not_quiescent",
        CoreError::AlreadyFrozen => "already_frozen",
        CoreError::NotFrozen => "not_frozen",
        CoreError::InvalidReminderSchedule => "invalid_reminder_schedule",
        CoreError::TimestampOverflow => "timestamp_overflow",
        CoreError::InvalidCompaction => "state_corrupt",
        CoreError::RunnerUnhealthy => "runner_unavailable",
        CoreError::RecordNotQueued => "record_not_queued",
    }
}

#[test]
fn notice_validation_utf8_and_byte_bounds() -> TestResult {
    let mut notice = Notice {
        id: "A._:/@+-9".into(),
        prompt: "🦀".repeat(8192),
        ..Notice::default()
    };
    validate_notice(&notice)?;
    notice.reference = "x".into();
    assert_eq!(validate_notice(&notice), Err(NoticeError::InvalidNotice));
    notice.prompt = "\0".into();
    assert!(validate_notice(&notice).is_err());
    notice.prompt.clear();
    notice.reference.clear();
    assert!(validate_notice(&notice).is_err());
    notice.prompt = "\n\t<>&".into();
    for id in ["", "has space", "x\n", "😈", "$(id)"] {
        notice.id = id.into();
        assert!(validate_notice(&notice).is_err());
    }
    notice.id = "x".repeat(129);
    assert!(validate_notice(&notice).is_err());
    assert!(serde_json::from_slice::<Notice>(b"{\"id\":\"a\",\"prompt\":\"\xff\"}").is_err());
    assert!(serde_json::from_str::<Notice>(r#"{"id":"a","prompt":"\ud800"}"#).is_err());
    Ok(())
}

#[test]
fn go_zero_structs_nil_slices_and_base64() -> TestResult {
    round_trip::<Request>(
        r#"{"op":"status","execution":"","epoch":0,"notice":{"id":"","reference":""}}"#,
    )?;
    round_trip::<RunnerPlan>(r#"{"binary":"/bin/cat","args":null,"cwd":"/tmp","env":[]}"#)?;
    round_trip::<AttachFrame>(r#"{"kind":"input","data":"AP9hCg=="}"#)?;
    round_trip::<WireAction>(r#"{"sequence":1,"key":"k","input_id":"","data":null,"digest":""}"#)?;
    let bytes: GoBytes = serde_json::from_str(r#""YQ==\r\n""#)?;
    assert_eq!(&*bytes, b"a");
    assert!(serde_json::from_str::<GoBytes>(r#""%%%""#).is_err());
    assert_eq!(
        &*serde_json::from_str::<GoBytes>("[0,255,3]")?,
        &[0, 255, 3]
    );
    assert!(serde_json::from_str::<GoBytes>("[256]").is_err());
    round_trip::<DriverView>(
        r#"{"InputID":"i","Activity":"security-stop","NativeSession":"s","CurrentTurn":"t"}"#,
    )?;
    round_trip::<DriverAttention>(
        r#"{"Kind":"authority-required","Key":"k","Class":"c","OwnerOnly":true}"#,
    )?;
    round_trip::<DriverUsage>(
        r#"{"InputTokens":1,"OutputTokens":2,"CacheReadTokens":3,"NativeSession":"s","NativeTurn":"t"}"#,
    )?;
    Ok(())
}

#[test]
fn strict_inbound_including_nested_objects() -> TestResult {
    assert!(serde_json::from_str::<Request>("{}").is_err());
    for json in [
        r#"{"op":"status","surprise":1}"#,
        r#"{"op":"enqueue","notice":{"id":"n","prompt":"p","surprise":1}}"#,
        r#"{"op":"goal.set","goal":{"steps":[{"objective":"o","surprise":1}]}}"#,
        r#"{"op":"hook.add","hook":{"surprise":1}}"#,
        r#"{"op":"reminder.add","reminder":{"surprise":1}}"#,
        r#"{"op":"model.set","model_ctrl":{"surprise":1}}"#,
    ] {
        assert!(serde_json::from_str::<Request>(json).is_err(), "{json}");
    }
    let request: Request =
        serde_json::from_str(r#"{"op":"enqueue","notice":{"id":"n","prompt":"p"}}"#)?;
    assert_eq!(request.notice.prompt, "p");
    assert!(serde_json::from_str::<WaitAck>(r#"{"delivery_id":"d","extra":1}"#).is_err());
    assert!(serde_json::from_str::<AttachFrame>(r#"{"kind":"input","extra":1}"#).is_err());
    assert!(
        serde_json::from_str::<LaunchSpec>(r#"{"version":"launch-spec/v1","extra":1}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RuntimeSnapshot>(r#"{"version":"seat-runtime/v1","extra":1}"#)
            .is_err()
    );
    let response: Response = serde_json::from_str(r#"{"code":"future","future_field":42}"#)?;
    assert_eq!(response.code, "future");
    let state = serde_json::to_value(State::default())?;
    let mut future = state.clone();
    future["future_field"] = true.into();
    future["selection"]["future_field"] = true.into();
    assert_eq!(
        serde_json::to_value(serde_json::from_value::<State>(future)?)?,
        state
    );
    Ok(())
}

#[test]
fn goal_timestamps_include_go_zero_time() -> TestResult {
    let omitted: GoalStatus = serde_json::from_str(r#"{"state":"inactive"}"#)?;
    assert_eq!(omitted.idle_since, GO_ZERO_TIME);
    assert_eq!(omitted.last_nudge_at, GO_ZERO_TIME);
    let zero: GoalStatus = serde_json::from_str(
        r#"{"state":"inactive","idle_since":"0001-01-01T00:00:00Z","last_nudge_at":"0001-01-01T00:00:00Z"}"#,
    )?;
    assert_eq!(zero, omitted);
    assert!(to_go_json(&GoalStatus::default())?.contains(GO_ZERO_TIME));
    let timestamp = "2026-12-04T10:11:12.123456789+03:00";
    let goal = GoalStatus {
        idle_since: timestamp.into(),
        ..omitted
    };
    assert_eq!(
        serde_json::from_str::<GoalStatus>(&to_go_json(&goal)?)?,
        goal
    );
    Ok(())
}

#[test]
fn html_escape_preserves_literal_backslash_u() -> TestResult {
    assert_eq!(
        to_go_json(&"<>&\u{2028}\u{2029}\\u003c")?,
        r#""\u003c\u003e\u0026\u2028\u2029\\u003c""#
    );
    Ok(())
}

#[test]
fn raw_checkpoints_preserve_number_lexemes_and_field_order() -> TestResult {
    let raw = GoRawJson::new("{ \"z\": 1e+03, \"a\": -0, \"text\": \"<>&\\n x\\\" y\" }".into())?;
    assert_eq!(raw.get(), r#"{"z":1e+03,"a":-0,"text":"<>&\n x\" y"}"#);
    assert_eq!(
        to_go_json(&raw)?,
        r#"{"z":1e+03,"a":-0,"text":"\u003c\u003e\u0026\n x\" y"}"#
    );
    assert!(GoRawJson::new("{bad}".into()).is_err());
    Ok(())
}

#[test]
fn free_form_wake_events_and_request_strings() -> TestResult {
    for (raw, expected) in [
        ("*", WakeEvent::Wildcard),
        (" Goal_Step ", WakeEvent::GoalStep),
        (" SuPeRvIsOr_ReQuIrEd ", WakeEvent::InterventionNeeded),
    ] {
        assert_eq!(WakeEvent::parse(raw), Some(expected));
    }
    assert_eq!(WakeEvent::parse("future"), None);
    let json =
        r#"{"id":"h","events":["*","GoAl_StEp","supervisor_required","future"],"fired_count":0}"#;
    let hook: WakeHook = serde_json::from_str(json)?;
    assert_eq!(serde_json::to_string(&hook)?, json);
    let reminder: Reminder = serde_json::from_str(r#"{"trigger_event":"SuPeRvIsOr_ReQuIrEd"}"#)?;
    assert_eq!(reminder.trigger_event, "SuPeRvIsOr_ReQuIrEd");
    let request: Request = serde_json::from_str(
        r#"{"op":"future","mode":"future","interactive_backend":"future","notice":null}"#,
    )?;
    assert_eq!(request.parsed_op(), None);
    assert_eq!(request.parsed_mode(), None);
    assert_eq!(request.parsed_interactive_backend(), None);
    assert_eq!(request.notice, Notice::default());
    Ok(())
}

const LAUNCH_13: &str = r#"{"version":"launch-spec/v1","seat":"s","environment":"e","harness":"fixture","model":"m","effort":"low","permissions":"p","cwd":"/tmp","workspaces":["/tmp/a"],"resume":"r","supervisor":"sup","backend":"native","tags":["tag"]}"#;

// Claim: a LaunchSpec without mode/extra_args keeps the exact 13-field Go
// JSON (byte-identical round trip), and the two new optional fields are
// appended in Go declaration order only when non-empty.
#[test]
fn launch_spec_keeps_13_field_shape() -> TestResult {
    round_trip::<LaunchSpec>(LAUNCH_13)?;
    let mut spec: LaunchSpec = serde_json::from_str(LAUNCH_13)?;
    spec.extra_args = GoSlice::from(Vec::new());
    assert_eq!(to_go_json(&spec)?, LAUNCH_13);
    spec.mode = "headless".into();
    spec.extra_args = GoSlice::from(vec!["--x".to_owned()]);
    let full = to_go_json(&spec)?;
    assert!(full.ends_with(r#""tags":["tag"],"mode":"headless","extra_args":["--x"]}"#), "{full}");
    round_trip::<LaunchSpec>(&full)?;
    assert!(serde_json::from_str::<LaunchSpec>(r#"{"version":"launch-spec/v1","cmd":"rm -rf /"}"#).is_err());
    let wait_only = launch(serde_json::json!({"interactive_delivery": " WAIT_ONLY "}))?.validate()?;
    assert_eq!(wait_only.interactive_delivery, "wait_only");
    assert!(to_go_json(&wait_only)?.contains(r#""interactive_delivery":"wait_only""#));
    assert!(launch(serde_json::json!({"interactive_delivery": "auto"})).and_then(|s| Ok(s.validate()?)).is_ok());
    assert!(launch(serde_json::json!({"interactive_delivery": "direct"}))?.validate().is_err());
    assert!(launch(serde_json::json!({"interactive_delivery": "auto\n"}))?.validate().is_err());
    assert!(
        launch(serde_json::json!({"mode": "headless", "interactive_delivery": "wait_only"}))?
            .validate()
            .is_err()
    );
    Ok(())
}

fn launch(json: serde_json::Value) -> Result<LaunchSpec, Box<dyn std::error::Error>> {
    let mut base = serde_json::json!({"version": "launch-spec/v1", "seat": "cto", "harness": "claude"});
    if let (Some(b), Some(o)) = (base.as_object_mut(), json.as_object()) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    Ok(serde_json::from_value(base)?)
}

// Claim: validate() accepts a maximal valid spec (positive control) and
// normalizes aliases/case, while each single-field violation of the closed
// launch-spec/v1 contract is refused with a field-specific message.
#[test]
fn launch_spec_validation_table() -> TestResult {
    let ok = launch(serde_json::json!({
        "environment": "lead.v2", "model": "m-1", "effort": "xhigh", "permissions": "YOLO",
        "cwd": "/w d", "workspaces": [" /a "], "resume": "Continue", "supervisor": "boss",
        "backend": "Tmux", "tags": ["x", " x "], "mode": "Interactive",
        "extra_args": ["--flag", "-x", "$(touch m)", "it's"]
    }))?
    .validate()?;
    assert_eq!(
        (ok.harness.as_str(), ok.permissions.as_str(), ok.backend.as_str(), ok.mode.as_str()),
        ("claude_code", "yolo", "tmux", "interactive")
    );
    assert_eq!(ok.tags.as_slice(), ["x"]);
    assert_eq!(ok.workspaces.as_slice(), ["/a"]);
    assert_eq!(ok.extra_args.as_slice(), ["--flag", "-x", "$(touch m)", "it's"]);
    for (alias, canonical) in [("codex", "codex_cli"), ("agy", "antigravity"), ("kimi", "kimi_code"), ("fixture", "fixture")] {
        assert_eq!(launch(serde_json::json!({"harness": alias}))?.validate()?.harness, canonical);
    }
    let headless = launch(serde_json::json!({"mode": "HEADLESS"}))?.validate()?;
    assert_eq!(headless.effective_mode(), LAUNCH_MODE_HEADLESS);

    for (patch, needle) in [
        (serde_json::json!({"version": "1"}), "version"),
        (serde_json::json!({"version": ""}), "version"),
        (serde_json::json!({"version": " launch-spec/v1"}), "version"),
        (serde_json::json!({"version": "launch-spec/v1 "}), "version"),
        (serde_json::json!({"version": "LAUNCH-SPEC/V1"}), "version"),
        (serde_json::json!({"seat": "../x"}), "seat"),
        (serde_json::json!({"seat": "a..b"}), "seat"),
        (serde_json::json!({"seat": "-a"}), "seat"),
        (serde_json::json!({"seat": "a/b"}), "seat"),
        (serde_json::json!({"seat": "a".repeat(65)}), "seat"),
        (serde_json::json!({"harness": ""}), "harness"),
        (serde_json::json!({"harness": "Claude"}), "harness"),
        (serde_json::json!({"harness": "-x"}), "harness"),
        (serde_json::json!({"harness": "a/b"}), "harness"),
        (serde_json::json!({"harness": "a b"}), "harness"),
        (serde_json::json!({"harness": "a\tb"}), "harness"),
        (serde_json::json!({"environment": "../e"}), "environment"),
        (serde_json::json!({"model": "-m"}), "model"),
        (serde_json::json!({"model": "m\n"}), "model"),
        (serde_json::json!({"effort": "--high"}), "effort"),
        (serde_json::json!({"effort": "h\u{7f}"}), "effort"),
        (serde_json::json!({"resume": "-r"}), "resume"),
        (serde_json::json!({"permissions": "root"}), "permissions"),
        (serde_json::json!({"mode": "batch"}), "mode"),
        (serde_json::json!({"backend": "screen"}), "backend"),
        (serde_json::json!({"mode": "headless", "backend": "native"}), "backend"),
        (serde_json::json!({"supervisor": "a..b"}), "supervisor"),
        (serde_json::json!({"cwd": "relative/dir"}), "cwd"),
        (serde_json::json!({"cwd": "/a\nb"}), "cwd"),
        (serde_json::json!({"workspaces": ["rel"]}), "workspace"),
        (serde_json::json!({"workspaces": ["/a\u{1b}"]}), "workspaces"),
        (serde_json::json!({"tags": ["t\r"]}), "tags"),
        (serde_json::json!({"extra_args": ["ok", "x\u{0}"]}), "extra_args"),
    ] {
        let err = launch(patch.clone())?.validate().err().ok_or(format!("accepted {patch}"))?;
        assert!(err.0.contains(needle), "{patch} -> {err}");
    }
    Ok(())
}

// Claim: resume_args maps "" (unquarantined) to no flags, "new" to
// ["--resume", "new"], last/continue to the recorded valid conversation
// (else --continue), and anything else to --resume <v>; an unsafe recorded ID
// is ignored rather than forwarded.
#[test]
fn resume_args_resolution() {
    let spec = |resume: &str| LaunchSpec { resume: resume.into(), ..LaunchSpec::default() };
    let rt = |id: &str| RuntimeSnapshot {
        version: SEAT_RUNTIME_VERSION.into(),
        seat: "s".into(),
        last_conversation_id: id.into(),
        ..RuntimeSnapshot::default()
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(resume_args(&spec(""), Some(&rt("c1"))), none);
    assert_eq!(resume_args(&spec("NEW"), Some(&rt("c1"))), ["--resume", "new"]);
    assert_eq!(resume_args(&spec("new"), None), ["--resume", "new"]);
    for r in ["last", "LAST", "continue", "Continue"] {
        assert_eq!(resume_args(&spec(r), Some(&rt(" c1 "))), ["--resume", "c1"]);
        assert_eq!(resume_args(&spec(r), None), ["--continue"]);
        for bad in ["", "-c1", "c\n1", "   "] {
            assert_eq!(resume_args(&spec(r), Some(&rt(bad))), ["--continue"], "{bad:?}");
        }
    }
    assert_eq!(resume_args(&spec("conv-9"), Some(&rt("c1"))), ["--resume", "conv-9"]);
    assert!(rt("x").is_valid_for("s"));
    assert!(!rt("x").is_valid_for("other"));
    assert!(!RuntimeSnapshot { version: "1".into(), seat: "s".into(), ..RuntimeSnapshot::default() }.is_valid_for("s"));
}

// Claim: launch.json and runtime.json decoding is strict: a duplicate key, a
// key that differs only in case and `null` for a string field are refused
// (Go `launchspec.DecodeSpec`/`DecodeRuntime` parity), while the same
// document without the defect decodes (positive control).
#[test]
fn launch_and_runtime_decoding_is_strict() {
    let ok = r#"{"version":"launch-spec/v1","seat":"s","harness":"codex"}"#;
    assert!(serde_json::from_str::<LaunchSpec>(ok).is_ok());
    for bad in [
        r#"{"version":"launch-spec/v1","seat":"s","seat":"t","harness":"codex"}"#,
        r#"{"version":"launch-spec/v1","Seat":"s","harness":"codex"}"#,
        r#"{"version":"launch-spec/v1","seat":null,"harness":"codex"}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":[null]}"#,
    ] {
        assert!(serde_json::from_str::<LaunchSpec>(bad).is_err(), "{bad}");
    }
    let rt_ok = r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c"}"#;
    assert!(serde_json::from_str::<RuntimeSnapshot>(rt_ok).is_ok());
    for bad in [
        r#"{"version":"seat-runtime/v1","seat":"s","seat":"t"}"#,
        r#"{"version":"seat-runtime/v1","SEAT":"s"}"#,
        r#"{"version":"seat-runtime/v1","seat":"s","last_conversation_id":null}"#,
    ] {
        assert!(serde_json::from_str::<RuntimeSnapshot>(bad).is_err(), "{bad}");
    }
}

/// One field mutation applied to a valid snapshot.
type RuntimePatch = dyn Fn(&mut RuntimeSnapshot);

// Claim: RuntimeSnapshot::validate_for accepts a current, seat-owned snapshot
// (positive control) and refuses a padded or foreign version, a foreign seat,
// control characters in any string field and an option-like conversation ID.
#[test]
fn runtime_snapshot_validate_for_is_strict() {
    let rt = |patch: &dyn Fn(&mut RuntimeSnapshot)| {
        let mut rt = RuntimeSnapshot {
            version: SEAT_RUNTIME_VERSION.into(),
            seat: "s".into(),
            last_conversation_id: "conv-1".into(),
            profile_rev: "r1".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            ..RuntimeSnapshot::default()
        };
        patch(&mut rt);
        rt
    };
    assert_eq!(rt(&|_| {}).validate_for("s"), Ok(()));
    assert_eq!(rt(&|r| r.last_conversation_id.clear()).validate_for("s"), Ok(()));
    let cases: [(&str, &RuntimePatch); 13] = [
        ("version", &|r| r.version = " seat-runtime/v1".into()),
        ("version", &|r| r.version = "seat-runtime/v2".into()),
        ("seat", &|r| r.seat = "other".into()),
        ("seat", &|r| r.seat = "s\n".into()),
        ("last_conversation_id", &|r| r.last_conversation_id = "-x".into()),
        ("last_conversation_id", &|r| r.last_conversation_id = "  --resume".into()),
        ("last_conversation_id", &|r| r.last_conversation_id = "c\u{1b}1".into()),
        ("profile_rev", &|r| r.profile_rev = "r\n".into()),
        ("started_at", &|r| r.started_at = "t\u{7f}".into()),
        ("quarantined_conversation_id", &|r| r.quarantined_conversation_id = "  --bad".into()),
        ("quarantined_conversation_id", &|r| r.quarantined_conversation_id = "id\u{7f}".into()),
        ("quarantined_reason", &|r| r.quarantined_reason = "reason\n".into()),
        ("quarantined_at", &|r| r.quarantined_at = "time\t".into()),
    ];
    for (needle, patch) in cases {
        let snapshot = rt(patch);
        let err = snapshot.validate_for("s").err();
        assert!(err.as_ref().is_some_and(|e| e.0.contains(needle)), "{snapshot:?} -> {err:?}");
        assert!(!snapshot.is_valid_for("s"));
    }
}

#[test]
fn quarantined_runtime_suppresses_only_poisoned_resume() -> TestResult {
    let mut rt: RuntimeSnapshot = serde_json::from_str(
        r#"{"version":"seat-runtime/v1","seat":"s","quarantined_conversation_id":" conv-1 ","quarantined_reason":"content_safety_poisoned","quarantined_at":"2026-01-01T00:00:00Z"}"#,
    )?;
    rt.validate_for("s")?;
    assert!(rt.is_quarantined());
    let spec = |resume: &str| LaunchSpec { resume: resume.into(), ..LaunchSpec::default() };
    for resume in ["", "new", "last", "continue", "conv-1"] {
        assert_eq!(resume_args(&spec(resume), Some(&rt)), ["--resume", "new"], "{resume:?}");
    }
    assert_eq!(resume_args(&spec("conv-2"), Some(&rt)), ["--resume", "conv-2"]);
    rt.last_conversation_id = "conv-1  ".into();
    for resume in ["last", "continue", "conv-1", "conv-2"] {
        assert_eq!(resume_args(&spec(resume), Some(&rt)), ["--resume", "new"], "{resume:?}");
    }
    rt.last_conversation_id = "conv-2".into();
    for resume in ["last", "continue", "conv-2"] {
        assert_eq!(resume_args(&spec(resume), Some(&rt)), ["--resume", "conv-2"]);
    }
    rt.last_conversation_id.clear();
    rt.quarantined_conversation_id.clear();
    assert_eq!(resume_args(&spec("continue"), Some(&rt)), ["--resume", "new"]);
    rt.last_conversation_id = "conv-2".into();
    assert_eq!(resume_args(&spec("last"), Some(&rt)), ["--resume", "conv-2"]);
    rt.last_conversation_id.clear();
    rt.quarantined_reason = "   ".into();
    assert!(!rt.is_quarantined());
    assert_eq!(resume_args(&spec("last"), Some(&rt)), ["--continue"]);
    assert!(resume_args(&spec(""), Some(&rt)).is_empty());
    Ok(())
}

#[test]
fn launch_attachment_contract_is_bounded_and_strict() -> TestResult {
    use serde_json::json;
    let spec = |attachments| {
        serde_json::from_value::<LaunchSpec>(json!({
            "version": "launch-spec/v1", "seat": "s", "harness": "codex",
            "attachments": attachments,
        }))
    };
    let attachments = json!([
        {"slot":"comms", "required":true, "params":{"region":"local"}},
        {"slot":"board"},
    ]);
    let valid = spec(attachments.clone())?.validate()?;
    assert_eq!(serde_json::to_value(valid)?["attachments"], attachments);
    for bad in [
        json!([{"required": true}]),
        json!([{"slot":"metrics","unknown":"value"}]),
        json!([{"slot":"metrics","params":{"region":5}}]),
    ] {
        assert!(spec(bad).is_err());
    }
    for bad in [
        json!([{"slot":" comms"}]),
        json!([{"slot":"Comms"}]),
        json!([{"slot":"1comms"}]),
        json!([{"slot":"comms"}, {"slot":"comms"}]),
        json!([{"slot":"metrics","params":{"bad key":"value"}}]),
        json!([{"slot":"metrics","params":{"key":"abc\u{7f}"}}]),
        json!([{"slot":"metrics","params":{"key":"é".repeat(257)}}]),
        json!([{"slot":"a".repeat(33)}]),
        json!((0..17).map(|i| json!({"slot": format!("slot-{i}")})).collect::<Vec<_>>()),
        json!([{"slot":"metrics","params": (0..17)
            .map(|i| (format!("key-{i}"), "value"))
            .collect::<std::collections::BTreeMap<_, _>>() }]),
    ] {
        assert!(spec(bad)?.validate().is_err());
    }
    assert!(serde_json::to_value(spec(json!([]))?)?.get("attachments").is_none());
    assert!(spec(json!(null))?.attachments.is_empty());
    for raw in [
        r#"["metrics", false, {}]"#,
        r#"{"Slot":"metrics"}"#,
        r#"{"slot":null}"#,
        r#"{"slot":"metrics","slot":"board"}"#,
        r#"{"slot":"metrics","required":false,"required":true}"#,
        r#"{"slot":"metrics","params":{},"params":{}}"#,
        r#"{"slot":"metrics","params":{"region":"one","regio\u006e":"two"}}"#,
        r#"{"slot":"metrics","params":null}"#,
        r#"{"slot":"metrics","required":null}"#,
    ] {
        assert!(serde_json::from_str::<SeatAttachment>(raw).is_err(), "{raw}");
        assert!(serde_json::from_str::<LaunchSpec>(&format!(r#"{{"attachments":[{raw}]}}"#)).is_err());
    }
    Ok(())
}

#[test]
fn startup_attachment_validation_and_banner() -> TestResult {
    use serde_json::json;
    let raw = json!({
        "overall_status": "ok",
        "attachments": [
            {"slot":"metrics", "status":"ok"},
            {"slot":"comms", "status":"unavailable", "provider":"fixture\u{1b}[31m",
                "env_keys":["SLOT_TOKEN"], "warnings":[
                    {"code":"auth", "message":"Access\nexpired", "hint":"Refresh credentials\u{7f}"}
                ]
            },
        ],
    });
    let mut summary: StartupAttachments = serde_json::from_value(raw.clone())?;
    assert!(validate_startup_attachments(&summary).is_err());
    let banner = format_degraded_attachments_banner("s\u{1b}", &summary).ok_or("no banner")?;
    assert!(banner.starts_with("[WARN] DEGRADED attachments on seat `s` (overall=ok):"));
    assert!(banner.contains("comms") && !banner.contains("metrics"));
    assert!(banner.contains("auth: Accessexpired") && banner.contains("Refresh credentials"));
    assert!(!banner.chars().any(|c| c.is_control() && c != '\n'));
    sanitize_startup_attachments(&mut summary);
    validate_startup_attachments(&summary)?;
    let state = State { startup_attachments: Some(summary.clone()), ..State::default() };
    let decoded: State = serde_json::from_str(&to_go_json(&state)?)?;
    assert_eq!(decoded.startup_attachments, Some(summary));
    for (key, value) in [
        ("slot", json!("slot\n")),
        ("status", json!("unknown")),
        ("env_keys", json!([""])),
        ("env_keys", json!(["KEY=value"])),
        ("env_keys", json!(["KEY\t"])),
        ("env_keys", json!(["A".repeat(129)])),
        ("env_keys", json!(vec!["KEY"; 17])),
        ("warnings", json!(vec![json!({"message":"warning"}); 9])),
        ("warnings", json!([{"message":"x".repeat(513)}])),
    ] {
        let mut bad = raw.clone();
        bad["attachments"][1]["provider"] = json!("fixture");
        bad["attachments"][1]["warnings"] = json!([]);
        bad["attachments"][1][key] = value;
        let summary = serde_json::from_value(bad)?;
        assert!(validate_startup_attachments(&summary).is_err(), "{key}");
    }
    let mut ok: StartupAttachments = serde_json::from_value(json!({
        "overall_status":"ok", "attachments":[{"slot":"comms","status":"ok"}],
    }))?;
    assert!(!is_degraded_attachments(&ok));
    assert_eq!(format_degraded_attachments_banner("s", &ok), None);
    ok.overall_status = "failed".into();
    assert!(validate_startup_attachments(&ok).is_err());
    Ok(())
}

#[test]
fn startup_attachment_fields_and_json_size_boundaries() -> TestResult {
    use serde_json::json;
    let blank: StartupAttachments = serde_json::from_value(json!({"overall_status":"ok"}))?;
    assert_eq!(serde_json::to_value(&blank)?, json!({"overall_status":"ok"}));
    let mut raw = json!({
        "ts": "é".repeat(32),
        "overall_status": "degraded",
        "attachments": [{
            "slot": "metrics", "status": "degraded", "required": true, "duration_ms": 12,
            "provider": "p".repeat(64),
            "error": {"code": "c".repeat(64), "message": "m".repeat(256), "hint": "h".repeat(256)}
        }],
    });
    let summary = serde_json::from_value(raw.clone())?;
    validate_startup_attachments(&summary)?;
    assert_eq!(serde_json::to_value(&summary)?, raw);
    for (path, value) in [
        ("/ts", json!("é".repeat(33))),
        ("/ts", json!("time\n")),
        ("/attachments/0/provider", json!("p".repeat(65))),
        ("/attachments/0/error/code", json!("c".repeat(65))),
        ("/attachments/0/error/message", json!("m".repeat(257))),
        ("/attachments/0/error/hint", json!("h".repeat(257))),
    ] {
        let mut bad = raw.clone();
        *bad.pointer_mut(path).ok_or("missing field")? = value;
        assert!(validate_startup_attachments(&serde_json::from_value(bad)?).is_err(), "{path}");
    }
    raw["attachments"] = json!([{"slot":"metrics","status":"ok","required":false,"duration_ms":0}]);
    assert_eq!(serde_json::to_value(serde_json::from_value::<StartupAttachments>(raw)?)?["attachments"],
        json!([{"slot":"metrics","status":"ok"}]));

    let warning = AttachmentDiagnostic { code: "c".repeat(64), message: "m".repeat(256), hint: "h".into() };
    let slot = StartupAttachmentResult {
        slot: "metrics".into(),
        status: "degraded".into(),
        warnings: vec![warning; 8].into(),
        ..StartupAttachmentResult::default()
    };
    let mut report = StartupAttachments {
        overall_status: "degraded".into(),
        attachments: vec![slot; 4].into(),
        ..StartupAttachments::default()
    };
    let mut remaining = MAX_STARTUP_ATTACHMENTS_BYTES - to_go_json(&report)?.len();
    for warning in report.attachments.make_mut().iter_mut().flat_map(|slot| slot.warnings.make_mut()) {
        let increase = remaining.min(254);
        warning.hint.push_str(&"h".repeat(increase));
        remaining -= increase;
    }
    assert_eq!(to_go_json(&report)?.len(), MAX_STARTUP_ATTACHMENTS_BYTES);
    validate_startup_attachments(&report)?;
    let hint = &mut report.attachments.make_mut()[0].warnings.make_mut()[0].hint;
    hint.push('h');
    assert!(validate_startup_attachments(&report).is_err());
    let hint = &mut report.attachments.make_mut()[0].warnings.make_mut()[0].hint;
    hint.pop();
    hint.replace_range(..1, "<");
    assert!(validate_startup_attachments(&report).is_err());
    Ok(())
}

#[test]
fn attachment_ingress_v1_and_resolved_attachments_contracts() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    let raw = json!({
        "protocol": ATTACHMENTS_RESOLVED_PROTOCOL,
        "seat": "seat-a",
        "startup_attachments": {
            "ts": "2026-12-06T20:00:00Z",
            "seat": "seat-a",
            "overall_status": "ok",
            "attachments": [{"slot": "comms", "provider": "bus", "status": "ok"}]
        },
        "ingress": [{
            "slot": "comms",
            "provider": "bus",
            "executable": "/usr/local/bin/mock-bus",
            "args": ["attach-watch"],
            "env": {"BUS_SOCK": "/tmp/a.sock"}
        }]
    });
    let resolved: ResolvedAttachments = serde_json::from_value(raw.clone())?;
    validate_resolved_attachments(&resolved, "seat-a")?;
    assert!(validate_resolved_attachments(&resolved, "seat-b").is_err());

    // Unknown field fails closed.
    let mut unknown = raw.clone();
    unknown["extra"] = json!(true);
    assert!(serde_json::from_value::<ResolvedAttachments>(unknown).is_err());

    // Forbidden env keys and non-absolute executable fail closed.
    for bad_key in ["PATH", "HOME", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "HALIGWARD_BIN", "API_TOKEN"] {
        let mut bad = raw.clone();
        bad["ingress"][0]["env"] = json!({ bad_key: "x" });
        let parsed: ResolvedAttachments = serde_json::from_value(bad)?;
        assert!(validate_resolved_attachments(&parsed, "seat-a").is_err(), "{bad_key}");
    }
    let mut rel_exec = raw.clone();
    rel_exec["ingress"][0]["executable"] = json!("relative-bin");
    assert!(validate_resolved_attachments(&serde_json::from_value(rel_exec)?, "seat-a").is_err());

    // IngressEvent positive + negative boundaries.
    let ev: IngressEvent = serde_json::from_value(json!({
        "protocol": ATTACHMENT_INGRESS_PROTOCOL,
        "id": "$evt!1",
        "prompt": "hello",
        "reference": "comms:bus",
        "urgent": true
    }))?;
    validate_ingress_event(&ev)?;
    assert!(serde_json::from_value::<IngressEvent>(json!({
        "protocol": ATTACHMENT_INGRESS_PROTOCOL, "id": "a", "prompt": "b", "extra": 1
    })).is_err());
    for bad in [
        IngressEvent { protocol: "wrong".into(), ..ev.clone() },
        IngressEvent { id: "   ".into(), ..ev.clone() },
        IngressEvent { id: "a".repeat(MAX_INGRESS_ID_BYTES + 1), ..ev.clone() },
        IngressEvent { prompt: "   ".into(), ..ev.clone() },
        IngressEvent { prompt: "a".repeat(MAX_INGRESS_PROMPT_BYTES + 1), ..ev.clone() },
        IngressEvent { prompt: "bad\0nul".into(), ..ev.clone() },
        IngressEvent { reference: "r".repeat(MAX_INGRESS_REFERENCE_BYTES + 1), ..ev.clone() },
    ] {
        assert!(validate_ingress_event(&bad).is_err(), "{bad:?}");
    }

    // Empty State.ingress is omitted from JSON to keep legacy wire shape intact.
    let empty_state = to_go_json(&State::default())?;
    assert!(!empty_state.contains("\"ingress\""));
    let ack_ok = to_go_json(&IngressAck { id: "x".into(), ok: true, error: String::new() })?;
    assert_eq!(ack_ok, r#"{"id":"x","ok":true}"#);
    Ok(())
}

#[test]
fn keyed_notice_coalesce_key_strict_wire_and_omission_parity() -> TestResult {
    // Valid CoalesceKey grammar `1..=128` ASCII `[A-Za-z0-9._:-]+`.
    for good in ["cam:bench-01", "a", "A.b_c:1-2", &"k".repeat(128)] {
        assert_eq!(CoalesceKey::parse(good).map(|k| k.as_str().to_owned()), Ok(good.to_owned()));
    }
    for bad in ["", "has space", "a/b", "a@b", "a+b", "cam\n1", "🦀", &"k".repeat(129)] {
        assert_eq!(CoalesceKey::parse(bad), Err("invalid_coalesce_key"), "{bad:?}");
    }

    // `strict::notice` accepts additive keyed/verbatim fields and rejects unknown fields.
    let valid_req: Request = serde_json::from_str(
        r#"{"op":"enqueue","execution":"seat-1","epoch":1,"notice":{"id":"","reference":"","prompt":"hi","coalesce_key":"cam:1","coalesced_count":0,"preserve_prompt":true}}"#,
    )?;
    assert_eq!(valid_req.notice.coalesce_key, "cam:1");
    assert!(valid_req.notice.preserve_prompt);
    assert!(
        serde_json::from_str::<Request>(
            r#"{"op":"enqueue","notice":{"id":"","prompt":"hi","coalesce_key":"cam:1","extra_field":1}}"#,
        )
        .is_err()
    );

    // `Request` opt-in fields (`wait_max_items`, `consumer_id`, etc.) and `WaitAck.{item_id, item_rev}`.
    let wait_req: Request = serde_json::from_str(
        r#"{"op":"wait","execution":"seat-1","epoch":2,"wait_max_items":1,"consumer_id":"el-1"}"#,
    )?;
    assert_eq!(wait_req.wait_max_items, Some(1));
    assert_eq!(wait_req.consumer_id, "el-1");
    let ack: WaitAck = serde_json::from_str(
        r#"{"delivery_id":"wd-1","item_id":"ck-1","item_rev":9}"#,
    )?;
    assert_eq!((ack.delivery_id.as_str(), ack.item_id.as_str(), ack.item_rev), ("wd-1", "ck-1", 9));
    assert!(serde_json::from_str::<WaitAck>(r#"{"delivery_id":"wd-1","extra":1}"#).is_err());

    // Omission parity: unkeyed Notice, Record, InteractiveQueueItem, State, Request, WaitAck
    // omit ALL new additive fields so legacy wire & Go snapshots stay byte-exact!
    let unkeyed_notice = to_go_json(&Notice {
        id: "n-1".into(),
        prompt: "hi".into(),
        ..Notice::default()
    })?;
    assert!(!unkeyed_notice.contains("coalesce_key"));
    assert!(!unkeyed_notice.contains("coalesced_count"));
    assert!(!unkeyed_notice.contains("preserve_prompt"));
    let empty_state = to_go_json(&State::default())?;
    assert!(!empty_state.contains("session_id"));
    assert!(!empty_state.contains("coalesced_total"));
    assert!(!empty_state.contains("exclusive_consumer"));
    let legacy_ack = to_go_json(&WaitAck {
        delivery_id: "wd-1".into(),
        ..WaitAck::default()
    })?;
    assert_eq!(legacy_ack, r#"{"delivery_id":"wd-1"}"#);
    Ok(())
}

#[test]
fn goal_status_active_objective_tracks_active_step_and_fallbacks() {
    let steps = GoSlice::from(vec![
        GoalStep {
            id: "step-1".into(),
            objective: "STEP_ONE".into(),
            ..Default::default()
        },
        GoalStep {
            id: "step-2".into(),
            objective: "STEP_TWO".into(),
            ..Default::default()
        },
        GoalStep {
            id: "step-3".into(),
            objective: "STEP_THREE".into(),
            ..Default::default()
        },
    ]);
    let mut g = GoalStatus {
        spec: GoalSpec {
            objective: "SPEC_FALLBACK".into(),
            ..Default::default()
        },
        steps,
        current_index: 0,
        state: WireGoalState::Active,
        ..Default::default()
    };
    assert_eq!(g.active_objective(), "STEP_ONE");
    g.current_index = 1;
    assert_eq!(g.active_objective(), "STEP_TWO");
    g.current_index = 2;
    assert_eq!(g.active_objective(), "STEP_THREE");
    g.state = WireGoalState::Satisfied;
    g.completed = true;
    g.current_index = 5;
    assert_eq!(g.active_objective(), "STEP_THREE");
    g.completed = false;
    g.state = WireGoalState::Active;
    g.current_index = -1;
    assert_eq!(g.active_objective(), "SPEC_FALLBACK");
    g.steps = GoSlice::default();
    g.current_index = 0;
    assert_eq!(g.active_objective(), "SPEC_FALLBACK");
}
