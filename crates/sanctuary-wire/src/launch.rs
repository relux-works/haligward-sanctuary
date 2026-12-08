//! Strict `launch-spec/v1` validation and `seat-runtime/v1` resume resolution
//! (Go `internal/launchspec` parity, `HS-WIRE-007`).
//!
//! A LaunchSpec never carries a raw shell string: every field is a closed
//! value forwarded as one argv element, so validation rejects anything that
//! could be mistaken for an option (leading `-`) or corrupt a terminal or log
//! line (ASCII control characters).

use crate::{GoSlice, LaunchSpec, RuntimeSnapshot};
use std::collections::BTreeSet;

pub const LAUNCH_SPEC_VERSION: &str = "launch-spec/v1";
pub const SEAT_RUNTIME_VERSION: &str = "seat-runtime/v1";
pub const LAUNCH_MODE_INTERACTIVE: &str = "interactive";
pub const LAUNCH_MODE_HEADLESS: &str = "headless";

/// A LaunchSpec that violates the closed `launch-spec/v1` contract.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LaunchSpecError(pub String);

fn invalid(message: impl Into<String>) -> LaunchSpecError {
    LaunchSpecError(message.into())
}

/// Maps short CLI aliases to canonical harness IDs; other values are trimmed
/// and returned unchanged (case-sensitive).
pub fn canonical_harness_id(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "claude" => "claude_code",
        "codex" => "codex_cli",
        "agy" => "antigravity",
        "kimi" => "kimi_code",
        other => other,
    }
    .to_owned()
}

/// True when `value` contains an ASCII control byte (`< 0x20` or `0x7f`).
pub fn has_ascii_control(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` without any `..` sequence.
pub fn valid_seat_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.contains("..")
}

/// Canonical harness system ID: `^[a-z0-9][a-z0-9_-]{0,63}$` (lowercase, no
/// leading `-`, no slash, space or control character).
pub fn valid_harness_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Opaque argv value (model, effort, resume, conversation ID): no control
/// character and no leading `-` so it can never be parsed as an option.
pub fn valid_option_value(value: &str) -> bool {
    !has_ascii_control(value) && !value.starts_with('-')
}

/// Raw abstract slot and parameter name: `^[a-z][a-z0-9_-]{0,31}$`.
pub(crate) fn valid_attachment_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
        })
}

fn trimmed_list(values: &GoSlice<String>, dedupe: bool) -> GoSlice<String> {
    if values.0.is_none() {
        return GoSlice::default();
    }
    let mut out: Vec<String> = Vec::new();
    for value in values.iter() {
        let value = value.trim();
        if value.is_empty() || dedupe && out.iter().any(|v| v == value) {
            continue;
        }
        out.push(value.to_owned());
    }
    GoSlice::from(out)
}

impl LaunchSpec {
    /// Whitespace-trimmed, alias-canonicalized and lowercased copy (Go
    /// `Normalize`). `extra_args` is preserved verbatim.
    pub fn normalized(&self) -> LaunchSpec {
        LaunchSpec {
            version: self.version.trim().to_owned(),
            seat: self.seat.trim().to_owned(),
            environment: self.environment.trim().to_owned(),
            harness: canonical_harness_id(&self.harness),
            model: self.model.trim().to_owned(),
            effort: self.effort.trim().to_owned(),
            permissions: self.permissions.trim().to_ascii_lowercase(),
            cwd: self.cwd.trim().to_owned(),
            workspaces: trimmed_list(&self.workspaces, false),
            resume: self.resume.trim().to_owned(),
            supervisor: self.supervisor.trim().to_owned(),
            backend: self.backend.trim().to_ascii_lowercase(),
            tags: trimmed_list(&self.tags, true),
            mode: self.mode.trim().to_ascii_lowercase(),
            extra_args: self.extra_args.clone(),
            attachments: self.attachments.clone(),
            interactive_delivery: self.interactive_delivery.trim().to_ascii_lowercase(),
        }
    }

    /// `interactive` unless the spec selects `headless`.
    pub fn effective_mode(&self) -> &'static str {
        if self.mode.trim().eq_ignore_ascii_case(LAUNCH_MODE_HEADLESS) {
            LAUNCH_MODE_HEADLESS
        } else {
            LAUNCH_MODE_INTERACTIVE
        }
    }

    /// Validates the closed contract and returns the normalized spec.
    pub fn validate(&self) -> Result<LaunchSpec, LaunchSpecError> {
        // Control characters are refused on the raw values: trimming must not
        // silently launder a trailing newline into an accepted value.
        let raw_scalars = [
            ("version", &self.version),
            ("seat", &self.seat),
            ("environment", &self.environment),
            ("harness", &self.harness),
            ("model", &self.model),
            ("effort", &self.effort),
            ("permissions", &self.permissions),
            ("cwd", &self.cwd),
            ("resume", &self.resume),
            ("supervisor", &self.supervisor),
            ("backend", &self.backend),
            ("mode", &self.mode),
            ("interactive_delivery", &self.interactive_delivery),
        ];
        for (name, value) in raw_scalars {
            if has_ascii_control(value) {
                return Err(invalid(format!(
                    "control characters are forbidden in {name}"
                )));
            }
        }
        for (name, list) in [
            ("workspaces", &self.workspaces),
            ("tags", &self.tags),
            ("extra_args", &self.extra_args),
        ] {
            if list.iter().any(|v| has_ascii_control(v)) {
                return Err(invalid(format!(
                    "control characters are forbidden in {name}"
                )));
            }
        }
        // The version is a closed identifier compared on the raw value: a
        // space-padded version is a different (unsupported) schema.
        if self.version != LAUNCH_SPEC_VERSION {
            return Err(invalid(format!(
                "unsupported version {:?} (want {LAUNCH_SPEC_VERSION:?})",
                self.version
            )));
        }
        let n = self.normalized();
        if !valid_seat_name(&n.seat) {
            return Err(invalid(format!("invalid seat {:?}", n.seat)));
        }
        if n.harness.is_empty() {
            return Err(invalid("harness is required"));
        }
        if !valid_harness_id(&n.harness) {
            return Err(invalid(format!("invalid harness {:?}", n.harness)));
        }
        if !n.environment.is_empty() && !valid_seat_name(&n.environment) {
            return Err(invalid(format!("invalid environment {:?}", n.environment)));
        }
        for (name, value) in [
            ("model", &n.model),
            ("effort", &n.effort),
            ("resume", &n.resume),
        ] {
            if !value.is_empty() && !valid_option_value(value) {
                return Err(invalid(format!("invalid {name} {value:?}")));
            }
        }
        if !matches!(n.permissions.as_str(), "" | "native" | "yolo") {
            return Err(invalid(format!(
                "invalid permissions {:?} (want native or yolo)",
                n.permissions
            )));
        }
        if !matches!(
            n.mode.as_str(),
            "" | LAUNCH_MODE_INTERACTIVE | LAUNCH_MODE_HEADLESS
        ) {
            return Err(invalid(format!(
                "invalid mode {:?} (want interactive or headless)",
                n.mode
            )));
        }
        if !matches!(n.backend.as_str(), "" | "native" | "tmux") {
            return Err(invalid(format!(
                "invalid backend {:?} (want native or tmux)",
                n.backend
            )));
        }
        if n.mode == LAUNCH_MODE_HEADLESS && !n.backend.is_empty() {
            return Err(invalid(
                "backend applies only to interactive seats (mode is headless)",
            ));
        }
        if !matches!(n.interactive_delivery.as_str(), "" | "auto" | "wait_only") {
            return Err(invalid(format!(
                "invalid interactive_delivery {:?} (want auto or wait_only)",
                n.interactive_delivery
            )));
        }
        if n.mode == LAUNCH_MODE_HEADLESS && !n.interactive_delivery.is_empty() {
            return Err(invalid(
                "interactive_delivery applies only to interactive seats (mode is headless)",
            ));
        }
        if !n.supervisor.is_empty() && !valid_seat_name(&n.supervisor) {
            return Err(invalid(format!("invalid supervisor {:?}", n.supervisor)));
        }
        if !n.cwd.is_empty() && !n.cwd.starts_with('/') {
            return Err(invalid(format!(
                "cwd must be an absolute path: {:?}",
                n.cwd
            )));
        }
        if let Some(ws) = n.workspaces.iter().find(|w| !w.starts_with('/')) {
            return Err(invalid(format!(
                "workspace must be an absolute path: {ws:?}"
            )));
        }
        if self.attachments.len() > 16 {
            return Err(invalid("at most 16 attachments are allowed"));
        }
        let mut slots = BTreeSet::new();
        for attachment in self.attachments.iter() {
            if !valid_attachment_name(&attachment.slot) {
                return Err(invalid("invalid attachment slot"));
            }
            if !slots.insert(&attachment.slot) {
                return Err(invalid("duplicate attachment slot"));
            }
            if attachment.params.len() > 16 {
                return Err(invalid("at most 16 parameters are allowed per attachment"));
            }
            for (key, value) in &attachment.params {
                if !valid_attachment_name(key) {
                    return Err(invalid("invalid attachment parameter name"));
                }
                if value.len() > 512 || has_ascii_control(value) {
                    return Err(invalid("invalid attachment parameter value"));
                }
            }
        }
        Ok(n)
    }
}

impl RuntimeSnapshot {
    pub fn is_quarantined(&self) -> bool {
        !self.quarantined_conversation_id.trim().is_empty()
            || !self.quarantined_reason.trim().is_empty()
    }

    /// A snapshot is honoured only when it carries the current schema version
    /// and belongs to `seat`.
    pub fn is_valid_for(&self, seat: &str) -> bool {
        self.validate_for(seat).is_ok()
    }

    /// Strict `seat-runtime/v1` check for a snapshot read from `seat`'s
    /// directory: the raw version is exactly [`SEAT_RUNTIME_VERSION`], the
    /// seat matches, no string field carries an ASCII control character and
    /// `last_conversation_id` can never be read as an option (leading `-`,
    /// also after trimming).
    pub fn validate_for(&self, seat: &str) -> Result<(), LaunchSpecError> {
        if self.version != SEAT_RUNTIME_VERSION {
            return Err(invalid(format!(
                "unsupported runtime version {:?} (want {SEAT_RUNTIME_VERSION:?})",
                self.version
            )));
        }
        for (name, value) in [
            ("seat", &self.seat),
            ("last_conversation_id", &self.last_conversation_id),
            ("profile_rev", &self.profile_rev),
            ("started_at", &self.started_at),
            ("quarantined_conversation_id", &self.quarantined_conversation_id),
            ("quarantined_reason", &self.quarantined_reason),
            ("quarantined_at", &self.quarantined_at),
        ] {
            if has_ascii_control(value) {
                return Err(invalid(format!(
                    "control characters are forbidden in runtime {name}"
                )));
            }
        }
        if self.seat != seat {
            return Err(invalid(format!(
                "runtime seat {:?} does not match {seat:?}",
                self.seat
            )));
        }
        for (name, id) in [
            ("last_conversation_id", &self.last_conversation_id),
            ("quarantined_conversation_id", &self.quarantined_conversation_id),
        ] {
            if id.trim_start().starts_with('-') {
                return Err(invalid(format!("invalid runtime {name} {id:?}")));
            }
        }
        Ok(())
    }
}

/// Resume flags for `haligward run`:
/// - `""` without quarantine omits resume flags (backward-compatible)
/// - `"new"` (case-insensitive) emits `["--resume", "new"]` so `haligward run
///   --seat <seat>` never falls back to a saved `resume` field in `launch.json`
/// - `"last"` / `"continue"` resolves to `["--resume", id]` for a valid
///   unquarantined `last_conversation_id`, `["--resume", "new"]` when
///   quarantined, or `["--continue"]` otherwise
/// - explicit `<id>` resolves to `["--resume", "new"]` when quarantined (either
///   `last_conversation_id == quarantined_conversation_id` or
///   `quarantined_conversation_id == <id>`), else `["--resume", <id>]`
///
/// `runtime` must already be checked with [`RuntimeSnapshot::is_valid_for`].
pub fn resume_args(spec: &LaunchSpec, runtime: Option<&RuntimeSnapshot>) -> Vec<String> {
    let fresh = || vec!["--resume".to_owned(), "new".to_owned()];
    let resume = spec.resume.trim();
    if resume.eq_ignore_ascii_case("new") {
        return fresh();
    }
    if resume.is_empty() {
        return if runtime.is_some_and(RuntimeSnapshot::is_quarantined) {
            fresh()
        } else {
            Vec::new()
        };
    }
    if runtime.is_some_and(|rt| {
        !rt.quarantined_conversation_id.trim().is_empty()
            && rt.last_conversation_id.trim() == rt.quarantined_conversation_id.trim()
    }) {
        return fresh();
    }
    if resume.eq_ignore_ascii_case("last") || resume.eq_ignore_ascii_case("continue") {
        let recorded = runtime
            .map(|rt| rt.last_conversation_id.as_str())
            .filter(|id| !has_ascii_control(id))
            .map(str::trim)
            .filter(|id| !id.is_empty() && valid_option_value(id));
        return match recorded {
            Some(id) => vec!["--resume".to_owned(), id.to_owned()],
            None if runtime.is_some_and(RuntimeSnapshot::is_quarantined) => fresh(),
            None => vec!["--continue".to_owned()],
        };
    }
    if runtime.is_some_and(|rt| {
        !rt.quarantined_conversation_id.trim().is_empty()
            && rt.quarantined_conversation_id.trim() == resume
    }) {
        return fresh();
    }
    vec!["--resume".to_owned(), resume.to_owned()]
}
