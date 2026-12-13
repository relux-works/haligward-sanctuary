use crate::{
    AttachmentDiagnostic, IngressEvent, ResolvedAttachments, ResolvedIngressEntry,
    StartupAttachmentResult, StartupAttachments, launch::valid_attachment_name,
};
use std::{collections::HashSet, fmt::Write};

pub const MAX_STARTUP_ATTACHMENTS_BYTES: usize = 16_384;
pub const ATTACHMENTS_RESOLVED_PROTOCOL: &str = "haligward-attachments-resolved/v1";
pub const ATTACHMENT_INGRESS_PROTOCOL: &str = "attachment-ingress/v1";
pub const MAX_INGRESS_LINE_BYTES: usize = 64 * 1024;
pub const MAX_INGRESS_ID_BYTES: usize = 128;
pub const MAX_INGRESS_REFERENCE_BYTES: usize = 128;
pub const MAX_INGRESS_PROMPT_BYTES: usize = 48 * 1024;
pub const MAX_INGRESS_SLOTS: usize = 16;
pub const MAX_INGRESS_ARGS: usize = 16;
pub const MAX_INGRESS_ARG_BYTES: usize = 1024;
pub const MAX_INGRESS_ENV_ENTRIES: usize = 16;
pub const MAX_INGRESS_ENV_VALUE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_startup_attachments")]
pub struct StartupAttachmentsError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentIngressError {
    #[error("invalid_resolved_attachments")]
    InvalidResolvedAttachments,
    #[error("invalid_ingress_event")]
    InvalidIngressEvent,
}

fn valid_status(status: &str) -> bool {
    matches!(status, "ok" | "degraded" | "unavailable")
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    value.len() <= max_bytes && !value.chars().any(char::is_control)
}

impl StartupAttachmentResult {
    pub fn diagnostics(&self) -> impl Iterator<Item = &AttachmentDiagnostic> {
        self.error.iter().chain(self.warnings.iter())
    }
}

pub fn validate_startup_attachments(
    sa: &StartupAttachments,
) -> Result<(), StartupAttachmentsError> {
    if !valid_text(&sa.ts, 64)
        || !valid_text(&sa.seat, 64)
        || !valid_status(&sa.overall_status)
        || sa.attachments.len() > 16
    {
        return Err(StartupAttachmentsError);
    }
    for attachment in sa.attachments.iter() {
        if !valid_attachment_name(&attachment.slot)
            || !valid_text(&attachment.provider, 64)
            || !valid_status(&attachment.status)
            || attachment.env_keys.len() > 16
            || attachment
                .env_keys
                .iter()
                .any(|k| k.is_empty() || k.contains('=') || !valid_text(k, 128))
            || attachment.warnings.len() > 8
            || attachment.diagnostics().any(|d| {
                !valid_text(&d.code, 64)
                    || !valid_text(&d.message, 256)
                    || !valid_text(&d.hint, 256)
            })
        {
            return Err(StartupAttachmentsError);
        }
    }
    if crate::to_go_json(sa).is_ok_and(|raw| raw.len() <= MAX_STARTUP_ATTACHMENTS_BYTES) {
        Ok(())
    } else {
        Err(StartupAttachmentsError)
    }
}

/// Cleans display text before storage. Validation checks the remaining lengths
/// and keeps structured identifiers, statuses and environment key names strict.
pub fn sanitize_startup_attachments(sa: &mut StartupAttachments) {
    for attachment in sa.attachments.0.iter_mut().flatten() {
        attachment.provider.retain(|c| !c.is_control());
        for diagnostic in attachment
            .error
            .iter_mut()
            .chain(attachment.warnings.0.iter_mut().flatten())
        {
            diagnostic.code.retain(|c| !c.is_control());
            diagnostic.message.retain(|c| !c.is_control());
            diagnostic.hint.retain(|c| !c.is_control());
        }
    }
}

pub fn is_degraded_attachments(sa: &StartupAttachments) -> bool {
    sa.overall_status != "ok" || sa.attachments.iter().any(|a| a.status != "ok")
}

fn display_text(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

pub fn format_degraded_attachments_banner(seat: &str, sa: &StartupAttachments) -> Option<String> {
    if !is_degraded_attachments(sa) {
        return None;
    }
    let mut banner = format!(
        "[WARN] DEGRADED attachments on seat `{}` (overall={}):",
        display_text(seat),
        display_text(&sa.overall_status)
    );
    for attachment in sa.attachments.iter().filter(|a| a.status != "ok") {
        let _ = write!(
            banner,
            "\n  - {}: {}",
            display_text(&attachment.slot),
            display_text(&attachment.status)
        );
        if !attachment.provider.is_empty() {
            let _ = write!(banner, " (provider={})", display_text(&attachment.provider));
        }
        for diagnostic in attachment.diagnostics() {
            if !diagnostic.code.is_empty() || !diagnostic.message.is_empty() {
                let _ = write!(banner, "\n    ");
                if !diagnostic.code.is_empty() {
                    let _ = write!(banner, "{}", display_text(&diagnostic.code));
                    if !diagnostic.message.is_empty() {
                        let _ = write!(banner, ": ");
                    }
                }
                let _ = write!(banner, "{}", display_text(&diagnostic.message));
            }
            if !diagnostic.hint.is_empty() {
                let _ = write!(banner, "\n    Hint: {}", display_text(&diagnostic.hint));
            }
        }
    }
    Some(banner)
}

/// Defense-in-depth env denylist on Sanctuary's ingress spawn boundary:
/// host-approved slot env bindings must never overwrite loader, home,
/// Sanctuary control, or secret-bearing variables.
pub fn is_forbidden_ingress_env_name(name: &str) -> bool {
    const FORBIDDEN_EXACT: [&str; 14] = [
        "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "SHELL", "EDITOR", "VISUAL", "PAGER",
        "BROWSER", "TERMINFO", "TERM", "IFS",
    ];
    const FORBIDDEN_PREFIXES: [&str; 12] = [
        "LD_", "DYLD_", "LC_", "HALIGWARD_", "ARCHON_", "CURATOR_", "CLAUDE_", "CODEX_", "OPENAI_",
        "ANTHROPIC_", "KIMI_", "GOOGLE_",
    ];
    const FORBIDDEN_SUFFIXES: [&str; 10] = [
        "_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIAL", "_CREDENTIALS",
        "_PRIVATE_KEY", "_BASE_URL", "_ASKPASS",
    ];
    let upper = name.to_ascii_uppercase();
    FORBIDDEN_EXACT.contains(&upper.as_str())
        || FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p))
        || FORBIDDEN_SUFFIXES.iter().any(|s| upper.ends_with(s))
}

fn valid_env_key(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && !is_forbidden_ingress_env_name(name)
}

pub fn validate_resolved_ingress_entry(
    entry: &ResolvedIngressEntry,
) -> Result<(), AttachmentIngressError> {
    if !valid_attachment_name(&entry.slot)
        || entry.provider.trim().is_empty()
        || !valid_text(&entry.provider, 64)
        || !entry.executable.starts_with('/')
        || !valid_text(&entry.executable, 1024)
        || entry.args.len() > MAX_INGRESS_ARGS
        || entry
            .args
            .iter()
            .any(|arg| !valid_text(arg, MAX_INGRESS_ARG_BYTES))
        || entry.env.len() > MAX_INGRESS_ENV_ENTRIES
        || entry.env.iter().any(|(k, v)| {
            !valid_env_key(k) || v.len() > MAX_INGRESS_ENV_VALUE_BYTES || v.contains('\0')
        })
    {
        return Err(AttachmentIngressError::InvalidResolvedAttachments);
    }
    Ok(())
}

pub fn validate_resolved_attachments(
    resolved: &ResolvedAttachments,
    expected_seat: &str,
) -> Result<(), AttachmentIngressError> {
    if resolved.protocol != ATTACHMENTS_RESOLVED_PROTOCOL
        || (!resolved.seat.is_empty() && resolved.seat != expected_seat)
        || resolved.ingress.len() > MAX_INGRESS_SLOTS
    {
        return Err(AttachmentIngressError::InvalidResolvedAttachments);
    }
    if let Some(sa) = &resolved.startup_attachments {
        validate_startup_attachments(sa)
            .map_err(|_| AttachmentIngressError::InvalidResolvedAttachments)?;
        if !sa.seat.is_empty() && sa.seat != expected_seat {
            return Err(AttachmentIngressError::InvalidResolvedAttachments);
        }
    }
    let mut slots = HashSet::new();
    for entry in &resolved.ingress {
        validate_resolved_ingress_entry(entry)?;
        if !slots.insert(entry.slot.as_str()) {
            return Err(AttachmentIngressError::InvalidResolvedAttachments);
        }
    }
    Ok(())
}

pub fn validate_ingress_event(event: &IngressEvent) -> Result<(), AttachmentIngressError> {
    if event.protocol != ATTACHMENT_INGRESS_PROTOCOL
        || event.id.trim().is_empty()
        || !valid_text(&event.id, MAX_INGRESS_ID_BYTES)
        || event.prompt.trim().is_empty()
        || event.prompt.len() > MAX_INGRESS_PROMPT_BYTES
        || event.prompt.contains('\0')
        || !valid_text(&event.reference, MAX_INGRESS_REFERENCE_BYTES)
    {
        return Err(AttachmentIngressError::InvalidIngressEvent);
    }
    Ok(())
}

#[test]
fn ingress_rejects_current_legacy_and_loader_prefixes() {
    for prefix in ["ARCHON_", "CURATOR_", "HALIGWARD_", "LD_", "DYLD_"] {
        assert!(is_forbidden_ingress_env_name(&format!("{prefix}EXAMPLE")), "{prefix}");
    }
    assert!(!is_forbidden_ingress_env_name("EXAMPLE"));
}
