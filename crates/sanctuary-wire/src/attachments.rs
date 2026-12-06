use crate::{
    AttachmentDiagnostic, StartupAttachmentResult, StartupAttachments,
    launch::valid_attachment_name,
};
use std::fmt::Write;

pub const MAX_STARTUP_ATTACHMENTS_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_startup_attachments")]
pub struct StartupAttachmentsError;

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
