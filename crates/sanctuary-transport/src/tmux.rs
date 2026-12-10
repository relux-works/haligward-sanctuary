//! `tmux` interactive backend (`SPEC-006`). Fails closed with an explicit
//! `tmux_unavailable` refusal when the binary is missing (never a silent no-op).

use crate::{
    TransportError,
    pty::{PasteOutcome, sanitize_pty_paste_text},
    util::coded,
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

const TMUX_TIMEOUT: Duration = Duration::from_secs(5);
static TMUX_BUFFER_NONCE: AtomicU64 = AtomicU64::new(1);

/// Resolves `tmux` on `PATH`.
pub(crate) fn tmux_binary() -> Result<std::path::PathBuf, TransportError> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("tmux");
        if let Ok(info) = std::fs::metadata(&candidate) {
            use std::os::unix::fs::PermissionsExt;
            if info.is_file() && info.permissions().mode() & 0o111 != 0 {
                return Ok(candidate);
            }
        }
    }
    Err(TransportError::coded(
        "tmux_unavailable",
        "tmux binary not found on PATH",
    ))
}

/// Derives a unique, collision-free, fixed-width tmux buffer name per paste
/// from the SHA-256 digest of `(pid, monotonic_nonce, timestamp, identity)` so
/// concurrent executions or hooks sharing an ID can never overwrite each
/// other's paste buffer in tmux's server-global buffer namespace.
pub(crate) fn sanitize_buffer_id(id: &str) -> String {
    let nonce = TMUX_BUFFER_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.update(crate::util::now_nanos().to_le_bytes());
    hasher.update(b"\0");
    hasher.update(id.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn require_resolved_pane_id(target: &str) -> Result<&str, TransportError> {
    if target.starts_with('%') && target.len() > 1 && target[1..].bytes().all(|b| b.is_ascii_digit()) {
        Ok(target)
    } else {
        Err(coded("tmux_pane_unavailable"))
    }
}

async fn run(args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, TransportError> {
    let bin = tmux_binary()?;
    let mut command = tokio::process::Command::new(bin);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|e| TransportError::coded("tmux_unavailable", e.to_string()))?;
    let output = tokio::time::timeout(TMUX_TIMEOUT, async {
        if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(data).await?;
            drop(pipe);
        }
        child.wait_with_output().await
    })
    .await
    .map_err(|_| coded("tmux_timeout"))??;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(TransportError::coded("tmux_command_failed", detail));
    }
    Ok(output.stdout)
}

#[derive(Clone, Debug)]
pub(crate) struct TmuxBackend {
    pub session: String,
}

impl TmuxBackend {
    pub(crate) async fn start(&self, workdir: &Path, command: &[String]) -> Result<(), TransportError> {
        if self.session.is_empty() {
            return Err(coded("invalid_tmux_session"));
        }
        let mut args: Vec<&str> = vec!["new-session", "-d", "-s", &self.session];
        let dir = workdir.to_string_lossy();
        if !workdir.as_os_str().is_empty() {
            args.extend(["-c", &dir]);
        }
        args.extend(command.iter().map(String::as_str));
        run(&args, None).await.map(|_| ())
    }

    pub(crate) async fn stop(&self) -> Result<(), TransportError> {
        run(&["kill-session", "-t", &self.session], None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn is_alive(&self) -> bool {
        run(&["has-session", "-t", &self.session], None)
            .await
            .is_ok()
    }

    /// Returns `true` when at least one local/direct tmux client is attached to
    /// this session (in which case Sanctuary cannot observe direct user edits
    /// and must hold automatic Tier-2 submission).
    pub(crate) async fn has_attached_client(&self) -> Result<bool, TransportError> {
        let out = run(
            &["list-clients", "-t", &self.session, "-F", "#{client_pid}"],
            None,
        )
        .await?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .any(|line| !line.trim().is_empty()))
    }

    pub(crate) async fn active_pane_id(&self) -> Result<String, TransportError> {
        let out = run(
            &["display-message", "-p", "-t", &self.session, "#{pane_id}"],
            None,
        )
        .await?;
        let pane = String::from_utf8_lossy(&out).trim().to_owned();
        require_resolved_pane_id(&pane)?;
        Ok(pane)
    }

    pub(crate) async fn capture_pane(&self, target: &str) -> Result<String, TransportError> {
        let out = run(&["capture-pane", "-p", "-t", target], None).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub(crate) async fn process_pid(&self) -> Option<i64> {
        let out = run(
            &["list-panes", "-t", &self.session, "-F", "#{pane_pid}"],
            None,
        )
        .await
        .ok()?;
        String::from_utf8_lossy(&out)
            .lines()
            .find_map(|l| l.trim().parse::<i64>().ok())
    }

    /// Phase 1 of Tier-2 tmux delivery: loads and pastes the bracketed buffer
    /// into the pinned resolved `target` pane (`%<id>`), returning the settle
    /// delay before Enter or [`PasteOutcome::EmptySanitizedPayload`].
    pub(crate) async fn paste_text(
        &self,
        target: &str,
        buffer_id: &str,
        text: &str,
    ) -> Result<PasteOutcome, TransportError> {
        let target = require_resolved_pane_id(target)?;
        let sanitized = sanitize_pty_paste_text(text);
        let trimmed = sanitized.trim_end_matches('\n');
        if trimmed.is_empty() {
            return Ok(PasteOutcome::EmptySanitizedPayload);
        }
        let name = format!("sanctuary-{}", sanitize_buffer_id(buffer_id));
        run(&["load-buffer", "-b", &name, "-"], Some(trimmed.as_bytes())).await?;
        if let Err(e) = run(
            &["paste-buffer", "-d", "-p", "-b", &name, "-t", target],
            None,
        )
        .await
        {
            let _ = run(&["delete-buffer", "-b", &name], None).await;
            if e.code() == "tmux_timeout" {
                return Err(coded("pty_write_uncertain"));
            }
            return Err(e);
        }
        let settle = (150 + trimmed.len() as u64 / 40).min(450);
        Ok(PasteOutcome::Pasted {
            settle: Duration::from_millis(settle),
        })
    }

    /// Phase 2 of Tier-2 tmux delivery: sends the submitting Enter key to the
    /// pinned resolved `target` pane (`%<id>`).
    pub(crate) async fn submit_enter(&self, target: &str) -> Result<(), TransportError> {
        let target = require_resolved_pane_id(target)?;
        run(&["send-keys", "-t", target, "Enter"], None)
            .await
            .map(|_| ())
            .map_err(|e| {
                if e.code() == "tmux_timeout" {
                    coded("pty_write_uncertain")
                } else {
                    e
                }
            })
    }

    /// Atomic WakeHook delivery to a resolved tmux pane: fails closed if
    /// `active_pane_id()` cannot resolve a `%<id>` target, skips Enter when
    /// sanitization leaves no safe text, and allocates a unique buffer name.
    pub(crate) async fn paste(&self, buffer_id: &str, text: &str) -> Result<(), TransportError> {
        let target = self.active_pane_id().await?;
        let PasteOutcome::Pasted { settle } = self.paste_text(&target, buffer_id, text).await?
        else {
            return Ok(());
        };
        if !settle.is_zero() {
            tokio::time::sleep(settle).await;
        }
        if self.active_pane_id().await.ok().as_deref() != Some(target.as_str()) {
            return Err(coded("tmux_pane_unavailable"));
        }
        self.submit_enter(&target).await
    }

    /// Sends translated keys strictly to an already-resolved immutable tmux
    /// `target_pane` (`%<id>`), never falling back to the mutable session name.
    pub(crate) async fn send_keys(
        &self,
        target_pane: &str,
        payload: &str,
    ) -> Result<(), TransportError> {
        let target = require_resolved_pane_id(target_pane)?;
        let submit = payload.ends_with('\n');
        let body = payload.trim_end_matches('\n');
        let mut rest = body;
        let mut literal = String::new();
        let flush = |literal: &mut String| {
            let text = std::mem::take(literal);
            async move {
                if text.is_empty() {
                    Ok(())
                } else {
                    run(&["send-keys", "-t", target, "-l", &text], None)
                        .await
                        .map(|_| ())
                }
            }
        };
        while !rest.is_empty() {
            if rest.starts_with('<')
                && let Some(end) = rest.find('>') {
                    let key = match rest[1..end].to_ascii_lowercase().as_str() {
                        "down" => Some("Down"),
                        "up" => Some("Up"),
                        "left" => Some("Left"),
                        "right" => Some("Right"),
                        "enter" | "cr" => Some("Enter"),
                        "esc" | "escape" => Some("Escape"),
                        "tab" => Some("Tab"),
                        "c-c" | "ctrl-c" => Some("C-c"),
                        "c-u" | "ctrl-u" => Some("C-u"),
                        "c-d" | "ctrl-d" => Some("C-d"),
                        _ => None,
                    };
                    if let Some(key) = key {
                        flush(&mut literal).await?;
                        run(&["send-keys", "-t", target, key], None).await?;
                        rest = &rest[end + 1..];
                        continue;
                    }
                }
            let mut chars = rest.chars();
            if let Some(ch) = chars.next() {
                literal.push(ch);
            }
            rest = chars.as_str();
        }
        flush(&mut literal).await?;
        if submit {
            run(&["send-keys", "-t", target, "Enter"], None).await?;
        }
        Ok(())
    }
}

/// Foreground `tmux attach -t <session>` with inherited stdio.
pub(crate) fn attach(session: &str) -> Result<(), TransportError> {
    if session.trim().is_empty() {
        return Err(coded("invalid_tmux_session"));
    }
    let bin = tmux_binary()?;
    let status = std::process::Command::new(bin)
        .args(["attach", "-t", session])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::coded(
            "attach_failed",
            format!("tmux attach exited with {status}"),
        ))
    }
}
