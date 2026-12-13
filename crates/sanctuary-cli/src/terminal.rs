//! Incremental terminal filters and safe raw-terminal lifetime management.
use crate::{CliError, Result};
use nix::sys::termios::{self, SetArg, Termios};
use sanctuary_transport::ControlClient;
use sanctuary_wire::{AttachFrame, WireScrollMode};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::{
    io::{IsTerminal, Read, Write},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    time::{Duration, Instant},
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EscapeState {
    #[default]
    Ground,
    Start,
    Inter,
    Csi,
    Osc,
    String,
    StringEsc {
        osc: bool,
    },
}

#[derive(Default, Debug)]
struct EscapeScanner {
    state: EscapeState,
    csi: Vec<u8>,
}
impl EscapeScanner {
    // Recognize CSI only outside OSC/DCS/APC/PM/SOS strings. The payload of a
    // terminal title must never be interpreted as a DEC mode change.
    fn feed(&mut self, b: u8) -> Option<Vec<u8>> {
        use EscapeState::*;

        self.state = match (self.state, b) {
            (_, 0x18 | 0x1a) => Ground,
            (Osc | StringEsc { osc: true }, 0x07) | (StringEsc { .. }, b'\\') => Ground,
            (Osc | String, 0x1b) => StringEsc {
                osc: self.state == Osc,
            },
            (StringEsc { osc }, 0x1b) => StringEsc { osc },
            (StringEsc { osc: true }, _) => Osc,
            (StringEsc { osc: false }, _) => String,
            (Osc | String, _) => self.state,
            (_, 0x1b) => Start,
            (Start, b'[') => {
                self.csi = b"\x1b[".to_vec();
                Csi
            }
            (Start, b']') => Osc,
            (Start, b'P' | b'_' | b'^' | b'X') => String,
            (Start | Inter, 0x20..=0x2f) => Inter,
            (Csi, _) => {
                let fits = self.csi.len() < 1024;
                if fits {
                    self.csi.push(b);
                }
                if (0x40..=0x7e).contains(&b) {
                    self.state = Ground;
                    if fits {
                        return Some(std::mem::take(&mut self.csi));
                    }
                    Ground
                } else {
                    Csi
                }
            }
            (_, 0x00..=0x1f | 0x7f) => self.state,
            _ => Ground,
        };
        None
    }
}
fn private_modes(csi: &[u8]) -> Option<(&[u8], u8)> {
    let last = *csi.last()?;
    if csi.starts_with(b"\x1b[?") && matches!(last, b'h' | b'l') {
        let raw = &csi[3..csi.len() - 1];
        if raw.iter().all(|b| b.is_ascii_digit() || *b == b';') {
            return Some((raw, last));
        }
    }
    None
}
fn mode_number(raw: &[u8]) -> Option<u32> {
    std::str::from_utf8(raw).ok()?.parse().ok()
}

pub struct ScrollModeFilter {
    mode: WireScrollMode,
    scanner: EscapeScanner,
    pending: Vec<u8>,
}
impl ScrollModeFilter {
    pub fn new(mode: WireScrollMode) -> Self {
        Self {
            mode,
            scanner: EscapeScanner::default(),
            pending: Vec::new(),
        }
    }
    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        if self.mode == WireScrollMode::Passthrough {
            return input.to_vec();
        }
        let mut out = Vec::new();
        for &b in input {
            let previous = self.scanner.state;
            let csi = self.scanner.feed(b);
            if previous == EscapeState::Ground && b == 0x1b || !self.pending.is_empty() {
                self.pending.push(b);
            } else {
                out.push(b);
            }
            if let Some(csi) = csi {
                if let Some((raw, last)) = private_modes(&csi) {
                    let kept: Vec<_> = raw
                        .split(|b| *b == b';')
                        .filter(|part| {
                            !matches!(
                                mode_number(part),
                                Some(
                                    47 | 1047
                                        | 1049
                                        | 1000
                                        | 1002
                                        | 1003
                                        | 1005
                                        | 1006
                                        | 1007
                                        | 1015
                                        | 1016
                                )
                            )
                        })
                        .collect();
                    if !kept.is_empty() {
                        out.extend_from_slice(b"\x1b[?");
                        for (i, part) in kept.iter().enumerate() {
                            if i > 0 {
                                out.push(b';');
                            }
                            out.extend_from_slice(part);
                        }
                        out.push(last);
                    }
                    self.pending.clear();
                } else {
                    out.append(&mut self.pending);
                }
            } else if !matches!(self.scanner.state, EscapeState::Start | EscapeState::Csi)
                || self.pending.len() > 1024
            {
                out.append(&mut self.pending);
            }
        }
        out
    }
    pub fn flush(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
    pub fn is_at_ground(&self) -> bool {
        self.scanner.state == EscapeState::Ground && self.pending.is_empty()
    }
}

#[derive(Debug)]
pub struct DetachFilter {
    chord: Option<(u8, u8)>,
    pending: bool,
}
impl DetachFilter {
    pub fn new(spec: &str) -> Result<Self> {
        let spec = spec.trim().to_ascii_lowercase();
        if spec == "none" || spec == "off" {
            return Ok(Self {
                chord: None,
                pending: false,
            });
        }
        let spec = if spec.is_empty() { "ctrl-] d" } else { &spec };
        let parts = spec.split_whitespace().collect::<Vec<_>>();
        let ctrl = |s: &str| -> Option<u8> {
            let b = s.strip_prefix("ctrl-")?.as_bytes();
            if b.len() == 1 && (b[0].is_ascii_lowercase() || b"[\\]^_".contains(&b[0])) {
                Some(b[0] & 0x1f)
            } else {
                None
            }
        };
        let bad = || CliError::args("invalid_detach_key");
        if parts.is_empty() || parts.len() > 2 {
            return Err(bad());
        }
        let prefix = ctrl(parts[0]).ok_or_else(bad)?;
        let suffix = parts.get(1).copied().unwrap_or("d");
        let suffix = ctrl(suffix)
            .or_else(|| {
                if suffix.len() == 1 && (0x21..=0x7e).contains(&suffix.as_bytes()[0]) {
                    Some(suffix.as_bytes()[0])
                } else {
                    None
                }
            })
            .ok_or_else(bad)?;
        Ok(Self {
            chord: Some((prefix, suffix)),
            pending: false,
        })
    }
    pub fn filter(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let Some((prefix, suffix)) = self.chord else {
            return (input.to_vec(), false);
        };
        let mut out = Vec::new();
        for &b in input {
            if self.pending {
                self.pending = false;
                if b == prefix {
                    out.push(prefix);
                } else if b == suffix {
                    return (out, true);
                } else {
                    out.extend_from_slice(&[prefix, b]);
                }
            } else if b == prefix {
                self.pending = true;
            } else {
                out.push(b);
            }
        }
        (out, false)
    }
    pub fn flush(&mut self) -> Vec<u8> {
        if self.pending {
            self.pending = false;
            self.chord.map(|c| vec![c.0]).unwrap_or_default()
        } else {
            Vec::new()
        }
    }
}

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
const PASTE_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const PASTE_MAX_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PASTE_BYTES: usize = 256 * 1024;
/// Maximum raw input payload sent per `AttachFrame`: 32 KiB base64-encodes to
/// ~43.7 KiB (< 64 KiB `MAX_FRAME_BYTES`), so every normal bracketed paste is
/// forwarded as one single atomic `AttachFrame` while oversized pastes chunk
/// safely without overflowing the wire frame ceiling.
const MAX_ATTACH_INPUT_FRAME_BYTES: usize = 32 * 1024;
fn attach_input_frames(data: &[u8]) -> impl Iterator<Item = AttachFrame> + '_ {
    data.chunks(MAX_ATTACH_INPUT_FRAME_BYTES).map(|chunk| AttachFrame {
        kind: "input".into(),
        data: chunk.to_vec().into(),
        ..Default::default()
    })
}

const MAX_SHADOW_LINE_BYTES: usize = 8 * 1024;
const ESC_FLUSH_DELAY: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum GuardState {
    #[default]
    Ground,
    MatchingPasteStart,
    SkippingCsi,
    InPaste,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GuardFilterOutput {
    pub forward: Vec<u8>,
    pub warnings: Vec<String>,
}

/// Interactive `attach` pre-submit `input_guard` (`DIR-074`):
/// - Intercepts bracketed pastes (`\x1b[200~...\x1b[201~`) before forwarding
///   to the harness (`block` drops + soft warning; `warn` warns + forwards).
/// - Maintains a shadow line buffer with zero keystroke mutation; resets
///   cleanly on nav/CSI/ctrl keys; when `double_enter_hold = true`, holds the
///   first matching Enter with a 1-line warning and lets the second Enter
///   within the hold window (default 5s) pass through unmodified.
pub(crate) struct AttachInputGuard {
    engine: sanctuary_transport::InputGuardEngine,
    harness: String,
    state: GuardState,
    esc_buf: Vec<u8>,
    esc_since: Option<Instant>,
    paste_buf: Vec<u8>,
    paste_started: Option<Instant>,
    paste_last_byte: Option<Instant>,
    shadow: Vec<u8>,
    held: Option<(String, Instant)>,
}

impl AttachInputGuard {
    pub(crate) fn try_new(
        config_path: Option<&std::path::Path>,
        harness: impl Into<String>,
    ) -> Result<Self> {
        let engine = sanctuary_transport::InputGuardEngine::try_new(config_path)?;
        Ok(Self {
            engine,
            harness: harness.into(),
            state: GuardState::Ground,
            esc_buf: Vec::new(),
            esc_since: None,
            paste_buf: Vec::new(),
            paste_started: None,
            paste_last_byte: None,
            shadow: Vec::new(),
            held: None,
        })
    }

    pub(crate) fn set_harness(&mut self, harness: impl Into<String>) {
        self.harness = harness.into();
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if self.state == GuardState::InPaste {
            let idle = self.paste_last_byte? + PASTE_IDLE_TIMEOUT;
            let max = self.paste_started? + PASTE_MAX_TIMEOUT;
            return Some(idle.min(max));
        }
        self.esc_since.map(|since| since + ESC_FLUSH_DELAY)
    }

    #[cfg(test)]
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<u8> {
        self.tick_guarded(now).forward
    }

    pub(crate) fn tick_guarded(&mut self, now: Instant) -> GuardFilterOutput {
        if self
            .next_deadline()
            .is_some_and(|deadline| now >= deadline)
        {
            self.flush_pending_guarded(false)
        } else {
            GuardFilterOutput::default()
        }
    }

    fn flush_pending_guarded(&mut self, trailing_ctrl_c: bool) -> GuardFilterOutput {
        let mut out = GuardFilterOutput::default();
        if self.state == GuardState::InPaste {
            let body = std::mem::take(&mut self.paste_buf);
            self.finish_paste();
            self.reset_line();
            let text = String::from_utf8_lossy(&body);
            match self.engine.evaluate(&self.harness, &text) {
                Some(m) if m.action == sanctuary_transport::INPUT_GUARD_ACTION_BLOCK => {
                    out.warnings.push(format!(
                        "[haligward-sanctuary] input_guard blocked paste ({}): {}",
                        m.rule_id, m.message
                    ));
                    if trailing_ctrl_c {
                        out.forward.push(0x03);
                    }
                    return out;
                }
                matched => {
                    if let Some(m) = matched {
                        out.warnings.push(format!(
                            "[haligward-sanctuary] input_guard warning on paste ({}): {}",
                            m.rule_id, m.message
                        ));
                    }
                    out.forward.extend_from_slice(PASTE_START);
                    out.forward.extend_from_slice(&body);
                    if trailing_ctrl_c {
                        out.forward.push(0x03);
                    }
                    return out;
                }
            }
        }
        self.esc_since = None;
        if self.state == GuardState::MatchingPasteStart && !self.esc_buf.is_empty() {
            self.state = GuardState::Ground;
            self.shadow.clear();
            self.held = None;
            out.forward = std::mem::take(&mut self.esc_buf);
        }
        out
    }

    #[cfg(test)]
    fn flush_pending(&mut self) -> Vec<u8> {
        self.flush_pending_guarded(false).forward
    }

    fn finish_paste(&mut self) {
        self.paste_started = None;
        self.paste_last_byte = None;
        self.state = GuardState::Ground;
    }

    fn reset_line(&mut self) {
        self.shadow.clear();
        self.held = None;
    }

    fn pop_utf8_char(&mut self) {
        while let Some(b) = self.shadow.pop() {
            if (b & 0xc0) != 0x80 {
                break;
            }
        }
    }

    pub(crate) fn filter(&mut self, input: &[u8], now: Instant) -> GuardFilterOutput {
        let mut out = GuardFilterOutput::default();
        if self.state == GuardState::InPaste {
            // Input and the timer can become ready in the same select turn.
            let flushed = self.tick_guarded(now);
            out.forward.extend(flushed.forward);
            out.warnings.extend(flushed.warnings);
        }
        for &b in input {
            match self.state {
                GuardState::InPaste => {
                    self.paste_last_byte = Some(now);
                    if b == 0x03 {
                        let flushed = self.flush_pending_guarded(true);
                        out.forward.extend(flushed.forward);
                        out.warnings.extend(flushed.warnings);
                        continue;
                    }
                    self.paste_buf.push(b);
                    if self.paste_buf.ends_with(PASTE_END) {
                        let body_len = self.paste_buf.len().saturating_sub(PASTE_END.len());
                        let body = self.paste_buf[..body_len].to_vec();
                        self.paste_buf.clear();
                        self.finish_paste();
                        let text = String::from_utf8_lossy(&body);
                        match self.engine.evaluate(&self.harness, &text) {
                            Some(m) if m.action == sanctuary_transport::INPUT_GUARD_ACTION_BLOCK => {
                                self.reset_line();
                                out.warnings.push(format!(
                                    "[haligward-sanctuary] input_guard blocked paste ({}): {}",
                                    m.rule_id, m.message
                                ));
                            }
                            matched => {
                                if let Some(m) = matched {
                                    out.warnings.push(format!(
                                        "[haligward-sanctuary] input_guard warning on paste ({}): {}",
                                        m.rule_id, m.message
                                    ));
                                }
                                out.forward.extend_from_slice(PASTE_START);
                                out.forward.extend_from_slice(&body);
                                out.forward.extend_from_slice(PASTE_END);
                                self.held = None;
                                if !body.contains(&b'\r')
                                    && !body.contains(&b'\n')
                                    && self.shadow.len() + body.len() <= MAX_SHADOW_LINE_BYTES
                                {
                                    self.shadow.extend_from_slice(&body);
                                } else {
                                    self.shadow.clear();
                                }
                            }
                        }
                    } else if self.paste_buf.len() >= MAX_PASTE_BYTES {
                        let flushed = self.flush_pending_guarded(false);
                        out.forward.extend(flushed.forward);
                        out.warnings.extend(flushed.warnings);
                    }
                }
                GuardState::MatchingPasteStart => {
                    self.esc_buf.push(b);
                    if PASTE_START.starts_with(&self.esc_buf) {
                        if self.esc_buf == PASTE_START {
                            self.esc_buf.clear();
                            self.esc_since = None;
                            self.paste_buf.clear();
                            self.paste_started = Some(now);
                            self.paste_last_byte = Some(now);
                            self.state = GuardState::InPaste;
                        }
                    } else {
                        let is_incomplete_csi = self.esc_buf.starts_with(b"\x1b[")
                            && !(0x40..=0x7e).contains(&b)
                            && !matches!(b, 0x18 | 0x1a | 0x1b);
                        out.forward.append(&mut self.esc_buf);
                        self.esc_since = None;
                        self.reset_line();
                        self.state = if is_incomplete_csi {
                            GuardState::SkippingCsi
                        } else {
                            GuardState::Ground
                        };
                    }
                }
                GuardState::SkippingCsi => {
                    out.forward.push(b);
                    self.reset_line();
                    if (0x40..=0x7e).contains(&b) || matches!(b, 0x18 | 0x1a | 0x1b) {
                        self.state = GuardState::Ground;
                    }
                }
                GuardState::Ground => {
                    if b == 0x1b {
                        self.esc_buf.clear();
                        self.esc_buf.push(b);
                        self.esc_since = Some(now);
                        self.state = GuardState::MatchingPasteStart;
                    } else if matches!(b, b'\r' | b'\n') {
                        let line = String::from_utf8_lossy(&self.shadow).into_owned();
                        let (hold_enabled, hold_window) = self.engine.double_enter_hold();
                        if hold_enabled
                            && !line.trim().is_empty()
                            && let Some(m) = self.engine.evaluate(&self.harness, &line)
                        {
                            let confirmed = self.held.as_ref().is_some_and(|(prev, at)| {
                                *prev == line && now.saturating_duration_since(*at) <= hold_window
                            });
                            if confirmed {
                                self.reset_line();
                                out.forward.push(b);
                            } else {
                                self.held = Some((line, now));
                                let secs = hold_window.as_secs().max(1);
                                out.warnings.push(format!(
                                    "[haligward-sanctuary] input_guard hold ({}): {} — press Enter again within {secs}s to submit, or edit/Ctrl-C to cancel.",
                                    m.rule_id, m.message
                                ));
                            }
                        } else {
                            self.reset_line();
                            out.forward.push(b);
                        }
                    } else if matches!(b, 0x7f | 0x08) {
                        out.forward.push(b);
                        self.pop_utf8_char();
                        self.held = None;
                    } else if b < 0x20 {
                        out.forward.push(b);
                        self.reset_line();
                    } else {
                        out.forward.push(b);
                        self.held = None;
                        if self.shadow.len() < MAX_SHADOW_LINE_BYTES {
                            self.shadow.push(b);
                        }
                    }
                }
            }
        }
        out
    }
}

/// Time is supplied by the caller, making frame/hold deadlines deterministic
/// in tests. A timer flush is required even when the remote sends no more data.
#[derive(Default)]
pub struct OutputCoalescer {
    scanner: EscapeScanner,
    pending: Vec<u8>,
    in_sync: bool,
    since: Option<Instant>,
    last_flush: Option<Instant>,
    attach_burst: bool,
    attach_quiet_deadline: Option<Instant>,
    wrap_sync_burst: bool,
    batch_chunks: usize,
    batch_saw_sync: bool,
    batch_started_at_ground: bool,
    utf8_remaining: u8,
}

const ATTACH_BATCH_BYTES: usize = 256 * 1024;
const FRAME_WINDOW: Duration = Duration::from_millis(16);
const ATTACH_HOLD_MAX: Duration = Duration::from_millis(32);
const SYNC_BEGIN: &[u8] = b"\x1b[?2026h";
const SYNC_END: &[u8] = b"\x1b[?2026l";

impl OutputCoalescer {
    pub fn for_attach(wrap_sync_burst: bool) -> Self {
        Self {
            attach_burst: true,
            wrap_sync_burst,
            ..Self::default()
        }
    }

    pub fn push(&mut self, input: &[u8], now: Instant) -> Vec<u8> {
        self.push_batch(input, 1, now)
    }

    fn push_batch(&mut self, input: &[u8], chunks: usize, now: Instant) -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        if self.pending.is_empty() {
            self.batch_started_at_ground = self.is_at_ground();
        }
        self.since.get_or_insert(now);
        self.pending.extend_from_slice(input);
        self.batch_chunks += chunks;
        self.batch_saw_sync |= self.in_sync;
        let mut sync_closed = false;
        for &b in input {
            if self.wrap_sync_burst {
                self.utf8_remaining = match b {
                    0x80..=0xbf => self.utf8_remaining.saturating_sub(1),
                    0xc2..=0xdf => 1,
                    0xe0..=0xef => 2,
                    0xf0..=0xf4 => 3,
                    _ => 0,
                };
            }
            if let Some(csi) = self.scanner.feed(b)
                && let Some((params, last)) = private_modes(&csi)
                && params
                    .split(|b| *b == b';')
                    .any(|p| mode_number(p) == Some(2026))
            {
                self.batch_saw_sync = true;
                self.in_sync = last == b'h';
                sync_closed |= !self.in_sync;
            }
        }
        if self.attach_burst {
            self.attach_quiet_deadline = Some(now + FRAME_WINDOW);
        }
        let cap = if self.attach_burst || self.in_sync {
            ATTACH_BATCH_BYTES
        } else {
            64 * 1024
        };
        let leading = self.is_at_ground()
            && if self.attach_burst {
                sync_closed
            } else {
                self.last_flush
                    .is_none_or(|last| now.saturating_duration_since(last) >= FRAME_WINDOW)
            };
        if leading || self.pending.len() >= cap {
            self.flush(now)
        } else {
            self.tick(now)
        }
    }
    pub fn tick(&mut self, now: Instant) -> Vec<u8> {
        if self.next_deadline().is_some_and(|deadline| now >= deadline) {
            self.flush(now)
        } else {
            Vec::new()
        }
    }
    pub fn next_deadline(&self) -> Option<Instant> {
        let since = self.since?;
        if self.attach_burst {
            let max = since + ATTACH_HOLD_MAX;
            return Some(if self.in_sync {
                max
            } else {
                self.attach_quiet_deadline.unwrap_or(max).min(max)
            });
        }
        Some(
            since
                + if self.in_sync {
                    Duration::from_millis(48)
                } else {
                    FRAME_WINDOW
                },
        )
    }
    pub fn flush(&mut self, now: Instant) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let wrap = self.wrap_sync_burst
            && self.batch_started_at_ground
            && self.is_at_ground()
            && self.pending.len() >= 64
            && (self.attach_burst || self.batch_chunks > 1)
            && !self.batch_saw_sync;
        self.since = None;
        self.last_flush = (!std::mem::take(&mut self.attach_burst)).then_some(now);
        self.attach_quiet_deadline = None;
        self.batch_chunks = 0;
        self.batch_saw_sync = false;
        let data = std::mem::take(&mut self.pending);
        if wrap {
            [SYNC_BEGIN, &data, SYNC_END].concat()
        } else {
            data
        }
    }
    pub fn is_at_ground(&self) -> bool {
        self.scanner.state == EscapeState::Ground && !self.in_sync && self.utf8_remaining == 0
    }

    fn can_emit_status(&self) -> bool {
        self.is_at_ground() && (!self.attach_burst || self.pending.is_empty())
    }
}

struct RawMode {
    fd: OwnedFd,
    saved: Termios,
}
impl RawMode {
    fn enter(fd: OwnedFd) -> Result<Self> {
        let saved = termios::tcgetattr(&fd).map_err(|e| CliError::runtime(e.to_string()))?;
        let mut raw = saved.clone();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&fd, SetArg::TCSANOW, &raw)
            .map_err(|e| CliError::runtime(e.to_string()))?;
        Ok(Self { fd, saved })
    }
}
impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(&self.fd, SetArg::TCSANOW, &self.saved);
    }
}
struct RawTerminal {
    raw: Option<RawMode>,
    passthrough: bool,
}
impl RawTerminal {
    fn enter(passthrough: bool) -> Result<Self> {
        let raw = if std::io::stdin().is_terminal() {
            Some(RawMode::enter(
                std::io::stdin().as_fd().try_clone_to_owned()?,
            )?)
        } else {
            None
        };
        Ok(Self { raw, passthrough })
    }
}
const RAW_TERMINAL_RESTORE: &[u8] = b"\x1b[?2004l\x1b[?2026l\x1b[r\x1b[?25h";

impl Drop for RawTerminal {
    fn drop(&mut self) {
        if self.raw.is_some() && std::io::stdout().is_terminal() {
            let _ = output(RAW_TERMINAL_RESTORE);
            if self.passthrough {
                let _ = output(b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1007l\x1b[?1015l\x1b[?1016l\x1b[?1049l");
            }
        }
        // raw's Drop restores the exact saved attributes, also on error paths.
    }
}
fn size() -> (u16, u16) {
    rustix::termios::tcgetwinsize(std::io::stdin())
        .ok()
        .filter(|s| s.ws_row > 0 && s.ws_col > 0)
        .or_else(|| {
            rustix::termios::tcgetwinsize(std::io::stdout())
                .ok()
                .filter(|s| s.ws_row > 0 && s.ws_col > 0)
        })
        .map(|s| (s.ws_row, s.ws_col))
        .unwrap_or((24, 80))
}
fn output(bytes: &[u8]) -> Result<()> {
    if !bytes.is_empty() {
        let mut out = std::io::stdout().lock();
        out.write_all(bytes)?;
        out.flush()?;
    }
    Ok(())
}
type InputChunk = std::io::Result<Vec<u8>>;

const INPUT_POLL_TIMEOUT_MS: u16 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollAction {
    Wait,
    Read { hangup: bool },
    InvalidFd,
    PollError,
}

fn classify_poll_revents(revents: nix::poll::PollFlags) -> PollAction {
    use nix::poll::PollFlags;
    if revents.contains(PollFlags::POLLNVAL) {
        return PollAction::InvalidFd;
    }
    // Drain readable bytes first even if POLLHUP/POLLERR is also set (e.g.
    // Linux PTY slave closing with buffered bytes), then treat POLLHUP as
    // clean hangup even when paired with POLLERR on Linux PTY hangup.
    if revents.contains(PollFlags::POLLIN) {
        return PollAction::Read {
            hangup: revents.contains(PollFlags::POLLHUP),
        };
    }
    if revents.contains(PollFlags::POLLHUP) {
        return PollAction::Read { hangup: true };
    }
    if revents.contains(PollFlags::POLLERR) {
        return PollAction::PollError;
    }
    PollAction::Wait
}

/// Owns the attach input file descriptor and guarantees restoration of
/// original `O_NONBLOCK` flags on EVERY exit path (including setup errors
/// before worker thread spawn) when sharing an open file description with stdin.
struct NonBlockingFile {
    file: std::fs::File,
    restore_flags: Option<nix::fcntl::OFlag>,
}

impl NonBlockingFile {
    fn from_private(file: std::fs::File) -> Self {
        Self {
            file,
            restore_flags: None,
        }
    }

    fn from_shared(file: std::fs::File) -> Result<Self> {
        let saved = set_nonblocking_with_saved(&file)?;
        Ok(Self {
            file,
            restore_flags: Some(saved),
        })
    }

    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }

    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&self.file).read(buf)
    }
}

impl Drop for NonBlockingFile {
    fn drop(&mut self) {
        if let Some(flags) = self.restore_flags {
            let _ = nix::fcntl::fcntl(
                self.file.as_raw_fd(),
                nix::fcntl::FcntlArg::F_SETFL(flags),
            );
        }
    }
}

fn set_fd_cloexec_nonblock(fd: std::os::fd::BorrowedFd<'_>) -> Result<()> {
    let raw = fd.as_raw_fd();
    let fd_flags = nix::fcntl::FdFlag::from_bits_truncate(
        nix::fcntl::fcntl(raw, nix::fcntl::FcntlArg::F_GETFD)
            .map_err(|e| CliError::runtime(e.to_string()))?,
    );
    nix::fcntl::fcntl(
        raw,
        nix::fcntl::FcntlArg::F_SETFD(fd_flags | nix::fcntl::FdFlag::FD_CLOEXEC),
    )
    .map_err(|e| CliError::runtime(e.to_string()))?;
    let fl = nix::fcntl::OFlag::from_bits_truncate(
        nix::fcntl::fcntl(raw, nix::fcntl::FcntlArg::F_GETFL)
            .map_err(|e| CliError::runtime(e.to_string()))?,
    );
    nix::fcntl::fcntl(
        raw,
        nix::fcntl::FcntlArg::F_SETFL(fl | nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(|e| CliError::runtime(e.to_string()))?;
    Ok(())
}

fn open_tty_slave_nonblocking(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (nix::fcntl::OFlag::O_NONBLOCK
                | nix::fcntl::OFlag::O_NOCTTY
                | nix::fcntl::OFlag::O_CLOEXEC)
                .bits(),
        )
        .open(path)
}

fn set_nonblocking_with_saved(file: &std::fs::File) -> Result<nix::fcntl::OFlag> {
    let flags = nix::fcntl::OFlag::from_bits_truncate(
        nix::fcntl::fcntl(file.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
            .map_err(|e| CliError::runtime(e.to_string()))?,
    );
    nix::fcntl::fcntl(
        file.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFL(flags | nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(|e| CliError::runtime(e.to_string()))?;
    Ok(flags)
}

fn try_open_private_tty_device(
    fd: std::os::fd::BorrowedFd<'_>,
    expected_rdev: Option<u64>,
) -> Option<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    if !fd.is_terminal() {
        return None;
    }
    let path = nix::unistd::ttyname(fd).ok()?;
    // On macOS/XNU, `/dev/tty` returns POLLNVAL from poll(2) (BUG-004). Never
    // open `/dev/tty` even if stdin itself was opened via `/dev/tty`.
    if path == std::path::Path::new("/dev/tty") {
        return None;
    }
    let file = open_tty_slave_nonblocking(&path).ok()?;
    if let Some(want_rdev) = expected_rdev
        && file.metadata().ok().map(|m| m.rdev()) != Some(want_rdev)
    {
        return None;
    }
    Some(file)
}

/// Opens an independent non-blocking handle for attach input.
///
/// For TTY stdin, opens the real PTY slave device (`ttyname`, e.g.
/// `/dev/ttys003` on macOS) rather than `"/dev/tty"` (whose `poll(2)` returns
/// `POLLNVAL` on macOS/XNU) and verifies device identity (`st_rdev`) so
/// `stdin`'s shared open file description is NEVER mutated with `O_NONBLOCK`.
/// If `stdin` itself was opened via `/dev/tty`, falls back to `stdout`'s real
/// PTY slave path before failing closed (`input_tty_open_failed`).
fn open_input_source_from(
    stdin: std::os::fd::BorrowedFd<'_>,
    stdout: Option<std::os::fd::BorrowedFd<'_>>,
) -> Result<NonBlockingFile> {
    if stdin.is_terminal() {
        let stdin_rdev = nix::sys::stat::fstat(stdin.as_raw_fd())
            .ok()
            .and_then(|st| u64::try_from(st.st_rdev).ok());
        if let Some(file) = try_open_private_tty_device(stdin, stdin_rdev) {
            return Ok(NonBlockingFile::from_private(file));
        }
        if let Some(out) = stdout
            && let Some(file) = try_open_private_tty_device(out, None)
        {
            return Ok(NonBlockingFile::from_private(file));
        }
        return Err(CliError::runtime("input_tty_open_failed"));
    }
    let owned = stdin.try_clone_to_owned()?;
    NonBlockingFile::from_shared(std::fs::File::from(owned))
}

fn open_input_source() -> Result<NonBlockingFile> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    open_input_source_from(stdin.as_fd(), Some(stdout.as_fd()))
}

fn send_chunk(
    tx: &tokio::sync::mpsc::Sender<InputChunk>,
    signal: &AtomicBool,
    mut next: InputChunk,
) -> bool {
    loop {
        if signal.load(Ordering::Relaxed) {
            return false;
        }
        match tx.try_send(next) {
            Ok(()) => return true,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return false,
            Err(tokio::sync::mpsc::error::TrySendError::Full(value)) => {
                next = value;
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

struct InputReader {
    stop: Arc<AtomicBool>,
    wake_w: Option<OwnedFd>,
    #[cfg_attr(not(test), allow(dead_code))]
    poll_ticks: Arc<AtomicU64>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl InputReader {
    fn start() -> Result<(tokio::sync::mpsc::Receiver<InputChunk>, Self)> {
        let source = open_input_source()?;
        Self::start_with_source(source, INPUT_POLL_TIMEOUT_MS)
    }

    fn start_with_source(
        source: NonBlockingFile,
        poll_timeout_ms: u16,
    ) -> Result<(tokio::sync::mpsc::Receiver<InputChunk>, Self)> {
        let (wake_r, wake_w) =
            nix::unistd::pipe().map_err(|e| CliError::runtime(e.to_string()))?;
        set_fd_cloexec_nonblock(wake_r.as_fd())?;
        set_fd_cloexec_nonblock(wake_w.as_fd())?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let poll_ticks = Arc::new(AtomicU64::new(0));
        let ticks = poll_ticks.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let worker = std::thread::Builder::new()
            .name("sanctuary-attach-input".to_owned())
            .spawn(move || {
                let mut buffer = [0u8; 8192];
                while !signal.load(Ordering::Relaxed) {
                    let mut polls = [
                        nix::poll::PollFd::new(source.as_fd(), nix::poll::PollFlags::POLLIN),
                        nix::poll::PollFd::new(wake_r.as_fd(), nix::poll::PollFlags::POLLIN),
                    ];
                    ticks.fetch_add(1, Ordering::Relaxed);
                    match nix::poll::poll(&mut polls, poll_timeout_ms) {
                        Ok(0) => continue,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(error) => {
                            let _ = send_chunk(&tx, &signal, Err(std::io::Error::from(error)));
                            break;
                        }
                        Ok(_) => {}
                    }
                    if signal.load(Ordering::Relaxed)
                        || polls[1].revents().is_some_and(|r| !r.is_empty())
                    {
                        break;
                    }
                    let Some(revents) = polls[0].revents() else {
                        let _ = send_chunk(
                            &tx,
                            &signal,
                            Err(std::io::Error::other("input_poll_unknown_revents")),
                        );
                        break;
                    };
                    let hangup = match classify_poll_revents(revents) {
                        PollAction::Wait => continue,
                        PollAction::InvalidFd => {
                            // On macOS/XNU, poll(2) returns POLLNVAL for BOTH
                            // `/dev/tty` (WouldBlock -> must fail closed, never
                            // spin) and `/dev/null` (immediate EOF `Ok(0)`).
                            match source.read(&mut buffer) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let _ = send_chunk(&tx, &signal, Ok(buffer[..n].to_vec()));
                                }
                                Err(_) => {}
                            }
                            let _ = send_chunk(
                                &tx,
                                &signal,
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "input_poll_pollnval",
                                )),
                            );
                            break;
                        }
                        PollAction::PollError => {
                            let _ = send_chunk(
                                &tx,
                                &signal,
                                Err(std::io::Error::other("input_poll_error")),
                            );
                            break;
                        }
                        PollAction::Read { hangup } => hangup,
                    };
                    let next = match source.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => Ok(buffer[..n].to_vec()),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if hangup {
                                break;
                            }
                            continue;
                        }
                        Err(error)
                            if hangup
                                && error.raw_os_error() == Some(nix::errno::Errno::EIO as i32) =>
                        {
                            // Linux returns EIO from read(2) on a hung-up PTY slave.
                            break;
                        }
                        Err(error) => Err(error),
                    };
                    let failed = next.is_err();
                    if !send_chunk(&tx, &signal, next) || failed || tx.is_closed() {
                        break;
                    }
                }
                // `source` drops here, restoring shared stdin flags if any.
                drop(source);
            })
            .map_err(|e| CliError::runtime(e.to_string()))?;
        Ok((
            rx,
            Self {
                stop,
                wake_w: Some(wake_w),
                poll_ticks,
                worker: Some(worker),
            },
        ))
    }

    #[cfg(test)]
    fn poll_ticks(&self) -> u64 {
        self.poll_ticks.load(Ordering::Relaxed)
    }
}
impl Drop for InputReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(wake) = self.wake_w.take() {
            let _ = nix::unistd::write(&wake, &[1u8]);
            drop(wake);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Osc7501Mode {
    #[default]
    Auto,
    On,
    Off,
}

impl std::str::FromStr for Osc7501Mode {
    type Err = ();
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            _ => Err(()),
        }
    }
}

pub(crate) fn is_apple_terminal_or_dumb(term_program: Option<&str>, term: Option<&str>) -> bool {
    term_program.is_some_and(|v| v.eq_ignore_ascii_case("Apple_Terminal"))
        || term.is_some_and(|v| v.eq_ignore_ascii_case("dumb"))
}

impl Osc7501Mode {
    pub const fn is_enabled(self, stdout_is_tty: bool) -> bool {
        match self {
            Self::Auto => stdout_is_tty,
            Self::On => true,
            Self::Off => false,
        }
    }

    pub fn is_enabled_for(
        self,
        stdout_is_tty: bool,
        term_program: Option<&str>,
        term: Option<&str>,
    ) -> bool {
        match self {
            Self::Auto => stdout_is_tty && !is_apple_terminal_or_dumb(term_program, term),
            Self::On | Self::Off => self.is_enabled(stdout_is_tty),
        }
    }
}

/// Deduplicating outbound `OSC 7501` status badge emitter with RAII
/// `state=clear` cleanup on detach, exit, error, or unwind (`SPEC-012`).
pub struct Osc7501Emitter {
    enabled: bool,
    cleared: bool,
    last_emitted: Option<String>,
}

impl Osc7501Emitter {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            cleared: false,
            last_emitted: None,
        }
    }

    pub fn for_stdout(mode: Osc7501Mode) -> Self {
        let term_program = std::env::var("TERM_PROGRAM").ok();
        let term = std::env::var("TERM").ok();
        Self::new(mode.is_enabled_for(
            std::io::stdout().is_terminal(),
            term_program.as_deref(),
            term.as_deref(),
        ))
    }

    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Computes the next deduplicated `OSC 7501` escape sequence for `state`,
    /// returning `None` when disabled or identical to the last emitted frame.
    pub fn next_for_state(&mut self, state: &sanctuary_wire::State) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let status = sanctuary_wire::osc7501::map_state_to_osc7501(state);
        let seq = sanctuary_wire::osc7501::encode(&status)?;
        if self.last_emitted.as_deref() == Some(seq.as_str()) {
            return None;
        }
        self.last_emitted = Some(seq.clone());
        Some(seq)
    }

    pub fn emit_state(&mut self, state: &sanctuary_wire::State) -> Result<()> {
        if let Some(seq) = self.next_for_state(state) {
            self.cleared = false;
            output(seq.as_bytes())?;
        }
        Ok(())
    }

    /// Emits `ESC ] 7501 ; state=clear ESC \` once if enabled (idempotent).
    pub fn clear_now(&mut self) {
        if self.enabled && !self.cleared {
            self.cleared = true;
            self.last_emitted = None;
            let _ = output(sanctuary_wire::osc7501::CLEAR_SEQUENCE.as_bytes());
        }
    }
}

impl Drop for Osc7501Emitter {
    fn drop(&mut self) {
        self.clear_now();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttachExitReason {
    Detached,
    RemoteExit,
    RemoteDetach,
    RemoteEof,
    Signal(&'static str),
}

pub(crate) fn format_attach_disconnect(
    execution: &str,
    outcome: &Result<AttachExitReason>,
) -> String {
    match outcome {
        Ok(AttachExitReason::Detached) => {
            format!("[haligward-sanctuary] Detached from {execution} (session still running).")
        }
        Ok(AttachExitReason::RemoteExit) => format!(
            "[haligward-sanctuary] Attach disconnected from {execution}: session exited or host shut down (exit)."
        ),
        Ok(AttachExitReason::RemoteDetach) => format!(
            "[haligward-sanctuary] Attach disconnected from {execution}: host detached session (detach)."
        ),
        Ok(AttachExitReason::RemoteEof) => format!(
            "[haligward-sanctuary] Attach disconnected from {execution}: host closed attach stream (eof)."
        ),
        Ok(AttachExitReason::Signal(sig)) => format!(
            "[haligward-sanctuary] Attach disconnected from {execution}: terminated by {sig}."
        ),
        Err(err) => {
            format!("[haligward-sanctuary] Attach disconnected from {execution}: {err}")
        }
    }
}

fn attach_harness(state: &sanctuary_wire::State) -> String {
    let vendor = state.selection.vendor.trim();
    if !vendor.is_empty() && !vendor.eq_ignore_ascii_case("default") {
        vendor.to_owned()
    } else if !state.adapter.trim().is_empty() {
        state.adapter.trim().to_owned()
    } else {
        "*".to_owned()
    }
}

pub async fn attach(
    client: &ControlClient,
    execution: &str,
    mode: WireScrollMode,
    chord: &str,
    osc_mode: Osc7501Mode,
    unstuck_config: Option<&std::path::Path>,
) -> Result<()> {
    let mut detach = DetachFilter::new(chord)?;
    let mut input_guard = AttachInputGuard::try_new(unstuck_config, "")?;
    let (rows, cols) = size();
    let mut last_size = (rows, cols);
    let (response, stream) = client.attach_stream(execution, rows, cols).await?;
    if response.code != "ok" {
        return Err(CliError::runtime(response.code));
    }
    input_guard.set_harness(attach_harness(&response.state));
    let mut winch = signal(SignalKind::window_change())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    eprintln!("[haligward-sanctuary] Attached to {execution} (backend=native, detach={chord})");
    let raw = RawTerminal::enter(mode == WireScrollMode::Passthrough)?;
    let stdout_is_tty = std::io::stdout().is_terminal();
    let mut osc = Osc7501Emitter::for_stdout(osc_mode);
    osc.emit_state(&response.state)?;
    // Poll a private file handle in a cancellable reader thread. Tokio's
    // current AsyncFd registration requires unsafe, and tokio::io::stdin
    // cannot cancel its blocking read on remote EOF.
    let (mut input, _reader) = InputReader::start()?;
    let (mut stream, mut reader) = stream.into_split();
    let (frames_tx, mut frames) = tokio::sync::mpsc::channel(256);
    let reader_task = tokio::spawn(async move {
        loop {
            let frame = reader.recv_frame().await;
            let done = !matches!(&frame, Ok(Some(_)));
            if frames_tx.send(frame).await.is_err() || done {
                break;
            }
        }
    });
    let mut osc_strip = sanctuary_wire::Osc7501StripFilter::new();
    let mut scroll = ScrollModeFilter::new(mode);
    let term_program = std::env::var("TERM_PROGRAM").ok();
    let terminal_type = std::env::var("TERM").ok();
    let mut coalescer = OutputCoalescer::for_attach(
        stdout_is_tty
            && !is_apple_terminal_or_dumb(term_program.as_deref(), terminal_type.as_deref()),
    );
    let mut pending_frame = None;
    let mut status_task: Option<tokio::task::JoinHandle<Option<sanctuary_wire::State>>> = None;
    let mut pending_osc_state: Option<sanctuary_wire::State> = None;
    const OSC_POLL_INTERVAL: Duration = Duration::from_secs(1);
    const OSC_REFRESH_DELAY: Duration = Duration::from_millis(100);
    let mut refresh_at = Instant::now() + OSC_POLL_INTERVAL;
    let spawn_status_refresh = |client: &ControlClient| {
        let c = client.clone();
        tokio::spawn(async move {
            let req = sanctuary_wire::Request {
                op: "status".to_owned(),
                ..Default::default()
            };
            match c.request(&req).await {
                Ok(resp) if resp.code == "ok" => Some(resp.state),
                _ => None,
            }
        })
    };
    let outcome: Result<AttachExitReason> = async {
        loop {
            let flush_deadline = coalescer.next_deadline();
            let flush_sleep = async {
                match flush_deadline {
                    Some(deadline) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                        deadline
                    }
                    None => std::future::pending().await,
                }
            };
            let can_refresh = osc.enabled() && status_task.is_none();
            let osc_tick = async {
                if can_refresh {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(refresh_at)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let status_done = async {
                match status_task.as_mut() {
                    Some(handle) => handle.await.ok().flatten(),
                    None => std::future::pending().await,
                }
            };
            let guard_deadline = input_guard.next_deadline();
            let guard_sleep = async {
                match guard_deadline {
                    Some(deadline) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                        deadline
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                frame = async {
                    match pending_frame.take() {
                        Some(frame) => Some(frame),
                        None => frames.recv().await,
                    }
                } => match frame.transpose()?.flatten() {
                    None => break Ok(AttachExitReason::RemoteEof),
                    Some(frame) => match frame.kind.as_str() {
                        "exit" => break Ok(AttachExitReason::RemoteExit),
                        "detach" => break Ok(AttachExitReason::RemoteDetach),
                        "output" => {
                            let mut data = frame.data.0.unwrap_or_default();
                            let mut chunks = 1;
                            while data.len() < ATTACH_BATCH_BYTES {
                                match frames.try_recv() {
                                    Ok(Ok(Some(next))) if next.kind == "output"
                                        && next.data.len() <= ATTACH_BATCH_BYTES - data.len() =>
                                    {
                                        chunks += usize::from(!next.data.is_empty());
                                        data.extend_from_slice(&next.data);
                                    }
                                    Ok(next) => {
                                        pending_frame = Some(next);
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            // Sanctuary is the child's terminal: ALWAYS strip child
                            // OSC 7501 frames in all modes (`auto`, `on`, `off`) so
                            // non-TTY/off never leak escapes, scrollback replay never
                            // triggers duplicate capability replies, and child badges
                            // never overwrite `app=sanctuary`.
                            let (filtered, stripped) = osc_strip.filter(&data);
                            if stripped > 0 && osc.enabled() {
                                // The host can forward output before applying its OSC report.
                                refresh_at = refresh_at.min(Instant::now() + OSC_REFRESH_DELAY);
                            }
                            if !filtered.is_empty() {
                                output(&coalescer.push_batch(&scroll.filter(&filtered), chunks, Instant::now()))?;
                            }
                            if osc_strip.is_at_ground()
                                && scroll.is_at_ground()
                                && coalescer.can_emit_status()
                                && let Some(st) = pending_osc_state.take()
                            {
                                output(&coalescer.flush(Instant::now()))?;
                                osc.emit_state(&st)?;
                            }
                        }
                        _ => return Err(CliError::runtime("invalid_attach_frame")),
                    }
                },
                bytes = input.recv() => {
                    let (data, done) = match bytes {
                        None => (detach.flush(), true),
                        Some(Err(error)) => return Err(error.into()),
                        Some(Ok(bytes)) => detach.filter(&bytes),
                    };
                    let mut guarded = input_guard.filter(&data, Instant::now());
                    if done {
                        let tail = input_guard.flush_pending_guarded(false);
                        guarded.forward.extend(tail.forward);
                        guarded.warnings.extend(tail.warnings);
                    }
                    for warning in &guarded.warnings {
                        let _ = std::io::stderr().write_all(format!("\r\n{warning}\r\n").as_bytes());
                        let _ = std::io::stderr().flush();
                    }
                    for frame in attach_input_frames(&guarded.forward) {
                        stream.send_frame(&frame).await?;
                    }
                    if done {
                        let _ = stream.send_frame(&AttachFrame { kind: "detach".into(), ..Default::default() }).await;
                        // Briefly wait for the host's detach ACK so a subsequent immediate
                        // re-attach never races with server-side AttachGuard teardown.
                        let _ = tokio::time::timeout(Duration::from_millis(100), async {
                            while let Some(Ok(Some(f))) = frames.recv().await {
                                if f.kind == "detach" || f.kind == "exit" {
                                    break;
                                }
                            }
                        })
                        .await;
                        break Ok(AttachExitReason::Detached);
                    }
                },
                deadline = guard_sleep => {
                    let flushed = input_guard.tick_guarded(Instant::now().max(deadline));
                    for warning in &flushed.warnings {
                        let _ = std::io::stderr().write_all(format!("\r\n{warning}\r\n").as_bytes());
                        let _ = std::io::stderr().flush();
                    }
                    for frame in attach_input_frames(&flushed.forward) {
                        stream.send_frame(&frame).await?;
                    }
                },
                _ = winch.recv() => {
                    let next = size();
                    if next != last_size {
                        let (rows, cols) = next;
                        stream.send_frame(&AttachFrame { kind: "resize".into(), rows, cols, ..Default::default() }).await?;
                        last_size = next;
                    }
                },
                _ = term.recv() => break Ok(AttachExitReason::Signal("SIGTERM")),
                _ = hup.recv() => break Ok(AttachExitReason::Signal("SIGHUP")),
                _ = interrupt.recv() => break Ok(AttachExitReason::Signal("SIGINT")),
                deadline = flush_sleep => {
                    output(&coalescer.tick(Instant::now().max(deadline)))?;
                    if osc_strip.is_at_ground()
                        && scroll.is_at_ground()
                        && coalescer.can_emit_status()
                        && let Some(st) = pending_osc_state.take()
                    {
                        osc.emit_state(&st)?;
                    }
                },
                () = osc_tick => {
                    refresh_at = Instant::now() + OSC_POLL_INTERVAL;
                    status_task = Some(spawn_status_refresh(client));
                },
                refreshed = status_done => {
                    status_task = None;
                    if let Some(st) = refreshed {
                        if osc_strip.is_at_ground()
                            && scroll.is_at_ground()
                            && coalescer.can_emit_status()
                        {
                            output(&coalescer.flush(Instant::now()))?;
                            osc.emit_state(&st)?;
                        } else {
                            // Defer badge emission until child CSI/OSC/DCS/DEC 2026
                            // finishes so we never splice OSC 7501 mid-sequence.
                            pending_osc_state = Some(st);
                        }
                    }
                },
            }
        }
    }.await;
    reader_task.abort();
    if let Some(handle) = status_task.take() {
        handle.abort();
    }
    // Preserve pending output on every exit path, then always clear OSC 7501
    // before restoring raw terminal state (`Drop` also guarantees clear).
    let tail = osc_strip.flush();
    if !tail.is_empty() {
        let _ = output(&coalescer.push(&scroll.filter(&tail), Instant::now()));
    }
    let _ = output(&coalescer.push(&scroll.flush(), Instant::now()));
    let _ = output(&coalescer.flush(Instant::now()));
    // If child output ended mid-escape/DCS/DEC-2026, cancel the unterminated
    // sequence with CAN (0x18) so the outer terminal cannot swallow state=clear.
    if (stdout_is_tty || osc.enabled()) && (!coalescer.is_at_ground() || !scroll.is_at_ground()) {
        let _ = output(b"\x18");
    }
    osc.clear_now();
    // Restore cooked terminal mode BEFORE printing disconnect diagnostics so
    // stderr starts cleanly at column 0 without raw-mode staircase rendering.
    drop(raw);
    eprintln!("{}", format_attach_disconnect(execution, &outcome));
    outcome.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_mode_restores_new_pty_on_error() -> Result<()> {
        let pty = nix::pty::openpty(None, None).map_err(|e| CliError::runtime(e.to_string()))?;
        let before =
            termios::tcgetattr(&pty.slave).map_err(|e| CliError::runtime(e.to_string()))?;
        let error: Result<()> = (|| {
            let _guard = RawMode::enter(pty.slave.try_clone()?)?;
            let during =
                termios::tcgetattr(&pty.slave).map_err(|e| CliError::runtime(e.to_string()))?;
            assert!(!during.local_flags.contains(termios::LocalFlags::ICANON));
            assert!(!during.local_flags.contains(termios::LocalFlags::ECHO));
            Err(CliError::runtime("simulated_remote_eof"))
        })();
        assert!(error.is_err());
        let after = termios::tcgetattr(&pty.slave).map_err(|e| CliError::runtime(e.to_string()))?;
        assert_eq!(after.input_flags, before.input_flags);
        assert_eq!(after.output_flags, before.output_flags);
        assert_eq!(after.control_flags, before.control_flags);
        assert_eq!(after.control_chars, before.control_chars);
        assert_eq!(termios::cfgetispeed(&after), termios::cfgetispeed(&before));
        assert_eq!(termios::cfgetospeed(&after), termios::cfgetospeed(&before));
        // Darwin sets PENDIN when ICANON is restored, even for an empty PTY.
        // It is pending-input kernel state, not a failure to restore settings.
        assert_eq!(
            after.local_flags - termios::LocalFlags::PENDIN,
            before.local_flags - termios::LocalFlags::PENDIN
        );
        Ok(())
    }

    fn process_cpu_time() -> Result<Duration> {
        let usage = nix::sys::resource::getrusage(nix::sys::resource::UsageWho::RUSAGE_SELF)
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let to_dur = |tv: nix::sys::time::TimeVal| -> Duration {
            let secs = u64::try_from(tv.tv_sec().max(0)).unwrap_or(0);
            let micros = u32::try_from(tv.tv_usec().max(0)).unwrap_or(0);
            Duration::new(secs, micros.saturating_mul(1_000))
        };
        Ok(to_dur(usage.user_time()) + to_dur(usage.system_time()))
    }

    // Regression test for BUG-004 (P0-B): exercises the production
    // `open_input_source_from` path on a real PTY slave, asserting:
    //  1. The original slave fd's O_NONBLOCK flag is NEVER mutated (private
    //     open file description).
    //  2. Idle `poll(2)` genuinely blocks ~50ms per tick (`3..=15` ticks over
    //     300ms, zero POLLNVAL busy-spin) with low CPU.
    //  3. Live input arrives promptly, Drop wakes instantly via self-pipe
    //     (`< 50ms` against a 500ms poll timeout), and PTY master hangup exits
    //     cleanly without spinning.
    #[tokio::test]
    async fn input_reader_real_pty_idle_blocks_without_busy_spin() -> Result<()> {
        let pty = nix::pty::openpty(None, None).map_err(|e| CliError::runtime(e.to_string()))?;
        let orig_flags = nix::fcntl::OFlag::from_bits_truncate(
            nix::fcntl::fcntl(pty.slave.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
                .map_err(|e| CliError::runtime(e.to_string()))?,
        );
        let source = open_input_source_from(pty.slave.as_fd(), None)?;
        let after_flags = nix::fcntl::OFlag::from_bits_truncate(
            nix::fcntl::fcntl(pty.slave.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
                .map_err(|e| CliError::runtime(e.to_string()))?,
        );
        assert_eq!(
            orig_flags, after_flags,
            "open_input_source_from must not mutate the original TTY fd flags"
        );
        let (mut rx, reader) = InputReader::start_with_source(source, 50)?;

        let cpu_before = process_cpu_time()?;
        let wall_before = Instant::now();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let wall_elapsed = wall_before.elapsed();
        let cpu_delta = process_cpu_time()?.saturating_sub(cpu_before);
        let ticks = reader.poll_ticks();

        // At 50ms per tick over ~300ms, poll(2) should execute ~6-7 times
        // (never thousands of times as in the macOS /dev/tty POLLNVAL spin).
        assert!(
            (3..=15).contains(&ticks),
            "expected ~6 poll ticks over {:?}, got {ticks} (possible busy-spin or stall)",
            wall_elapsed
        );
        assert!(
            cpu_delta < Duration::from_millis(120),
            "idle InputReader burned {:?} CPU in {:?} wall time ({ticks} ticks)",
            cpu_delta,
            wall_elapsed
        );

        // Live input arrives promptly without waiting for a full timeout.
        let mut master = std::fs::File::from(pty.master);
        master.write_all(b"ping-pty\n")?;
        master.flush()?;
        let received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .map_err(|_| CliError::runtime("timed_out_waiting_for_pty_input"))?
            .ok_or_else(|| CliError::runtime("input_channel_closed_early"))??;
        assert_eq!(received, b"ping-pty\n");
        drop(reader);

        // Self-pipe wakeup check with a 500ms poll timeout: Drop must wake in
        // < 50ms (>10x faster than the timeout), proving the wake pipe works.
        let pty_wake =
            nix::pty::openpty(None, None).map_err(|e| CliError::runtime(e.to_string()))?;
        let source_wake = open_input_source_from(pty_wake.slave.as_fd(), None)?;
        let (_rx_wake, reader_wake) = InputReader::start_with_source(source_wake, 500)?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let drop_start = Instant::now();
        drop(reader_wake);
        assert!(
            drop_start.elapsed() < Duration::from_millis(60),
            "InputReader::drop took {:?} against 500ms timeout; wake pipe did not interrupt poll",
            drop_start.elapsed()
        );

        // Hangup check: closing the PTY master must terminate a fresh reader
        // cleanly without spinning on POLLHUP.
        let pty2 = nix::pty::openpty(None, None).map_err(|e| CliError::runtime(e.to_string()))?;
        let source2 = open_input_source_from(pty2.slave.as_fd(), None)?;
        let (mut rx2, reader2) = InputReader::start_with_source(source2, 50)?;
        drop(pty2.master);
        drop(pty2.slave);
        let hup_res = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
            .await
            .map_err(|_| CliError::runtime("timed_out_waiting_for_pty_hup"))?;
        assert!(
            hup_res.is_none(),
            "expected clean EOF on PTY hangup, got {hup_res:?}"
        );
        assert!(
            reader2.poll_ticks() <= 20,
            "POLLHUP spun {} ticks",
            reader2.poll_ticks()
        );
        Ok(())
    }

    // Negative control for BUG-004: POLLNVAL/POLLERR must never be treated as
    // readable. On macOS with a controlling /dev/tty, also verify opening
    // /dev/tty directly terminates immediately on POLLNVAL instead of spinning.
    #[tokio::test]
    async fn input_reader_pollnval_classification_and_negative_control() -> Result<()> {
        use nix::poll::PollFlags;
        assert_eq!(
            classify_poll_revents(PollFlags::POLLNVAL),
            PollAction::InvalidFd
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLIN | PollFlags::POLLNVAL),
            PollAction::InvalidFd
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLERR),
            PollAction::PollError
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLIN),
            PollAction::Read { hangup: false }
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLHUP),
            PollAction::Read { hangup: true }
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLIN | PollFlags::POLLHUP),
            PollAction::Read { hangup: true }
        );
        assert_eq!(
            classify_poll_revents(PollFlags::POLLHUP | PollFlags::POLLERR),
            PollAction::Read { hangup: true }
        );
        assert_eq!(classify_poll_revents(PollFlags::empty()), PollAction::Wait);

        #[cfg(target_os = "macos")]
        if let Ok(dev_tty) = open_tty_slave_nonblocking(std::path::Path::new("/dev/tty")) {
            let (mut rx, reader) =
                InputReader::start_with_source(NonBlockingFile::from_private(dev_tty), 50)?;
            let first = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .map_err(|_| CliError::runtime("dev_tty_negative_control_timed_out"))?;
            match first {
                Some(Err(err)) => assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput),
                other => {
                    return Err(CliError::runtime(format!(
                        "expected InvalidInput on macOS /dev/tty POLLNVAL, got {other:?}"
                    )));
                }
            }
            assert!(
                reader.poll_ticks() <= 2,
                "/dev/tty negative control spun {} ticks",
                reader.poll_ticks()
            );
        }
        Ok(())
    }

    // Regression test: NonBlockingFile restores shared fd flags on Drop
    // (including early-error paths), OutputCoalescer::next_deadline schedules
    // exact flush deadlines with zero idle wakeups, and InputReader::drop
    // terminates promptly even when the consumer stops draining a full channel.
    #[test]
    fn nonblocking_file_restores_flags_and_coalescer_deadline_is_exact() -> Result<()> {
        let (r, _w) = nix::unistd::pipe().map_err(|e| CliError::runtime(e.to_string()))?;
        let r_clone = r.try_clone()?;
        let before = nix::fcntl::OFlag::from_bits_truncate(
            nix::fcntl::fcntl(r.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
                .map_err(|e| CliError::runtime(e.to_string()))?,
        );
        assert!(!before.contains(nix::fcntl::OFlag::O_NONBLOCK));
        {
            let _guard = NonBlockingFile::from_shared(std::fs::File::from(r_clone))?;
            let during = nix::fcntl::OFlag::from_bits_truncate(
                nix::fcntl::fcntl(r.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
                    .map_err(|e| CliError::runtime(e.to_string()))?,
            );
            assert!(during.contains(nix::fcntl::OFlag::O_NONBLOCK));
        }
        let after = nix::fcntl::OFlag::from_bits_truncate(
            nix::fcntl::fcntl(r.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)
                .map_err(|e| CliError::runtime(e.to_string()))?,
        );
        assert!(!after.contains(nix::fcntl::OFlag::O_NONBLOCK));

        let mut c = OutputCoalescer::default();
        assert!(c.next_deadline().is_none());
        let t0 = Instant::now();
        // Leading write flushes immediately -> still idle (None).
        assert_eq!(c.push(b"a", t0), b"a");
        assert!(c.next_deadline().is_none());
        // Immediate second write is coalesced with a 16ms deadline.
        assert!(c.push(b"b", t0 + Duration::from_millis(1)).is_empty());
        let d = c.next_deadline().ok_or_else(|| CliError::runtime("missing_deadline"))?;
        assert_eq!(d, t0 + Duration::from_millis(17));
        assert_eq!(c.tick(d), b"b");
        assert!(c.next_deadline().is_none());

        // Full-channel InputReader drop must not deadlock even when the 16-slot
        // channel is genuinely saturated (>16 reads of 8192 bytes each).
        let (pr, pw) = nix::unistd::pipe().map_err(|e| CliError::runtime(e.to_string()))?;
        set_fd_cloexec_nonblock(pw.as_fd())?;
        let (_rx, reader) = InputReader::start_with_source(
            NonBlockingFile::from_shared(std::fs::File::from(pr))?,
            500,
        )?;
        let mut pw_file = std::fs::File::from(pw);
        let chunk = vec![b'x'; 8192];
        for _ in 0..24 {
            match pw_file.write(&chunk) {
                Ok(0) => break,
                Ok(_) => std::thread::sleep(Duration::from_millis(2)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let start = Instant::now();
        drop(reader);
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "full-channel InputReader drop stalled: {:?}",
            start.elapsed()
        );
        Ok(())
    }

    #[test]
    fn osc7501_mode_and_emitter_deduplication_work() {
        assert!(Osc7501Mode::Auto.is_enabled(true));
        assert!(!Osc7501Mode::Auto.is_enabled(false));
        assert!(Osc7501Mode::On.is_enabled(false));
        assert!(Osc7501Mode::On.is_enabled(true));
        assert!(!Osc7501Mode::Off.is_enabled(true));
        assert!(!Osc7501Mode::Off.is_enabled(false));
        assert_eq!("auto".parse::<Osc7501Mode>(), Ok(Osc7501Mode::Auto));
        assert_eq!("on".parse::<Osc7501Mode>(), Ok(Osc7501Mode::On));
        assert_eq!("off".parse::<Osc7501Mode>(), Ok(Osc7501Mode::Off));
        assert!("bogus".parse::<Osc7501Mode>().is_err());

        let mut st = sanctuary_wire::State {
            execution: "demo-exec".to_owned(),
            input_state: Some(sanctuary_wire::WireInputState::Busy),
            ..Default::default()
        };
        let mut disabled = Osc7501Emitter::new(false);
        assert!(disabled.next_for_state(&st).is_none());

        let mut enabled = Osc7501Emitter::new(true);
        let first = enabled.next_for_state(&st);
        assert_eq!(
            first.as_deref(),
            Some("\x1b]7501;state=working:app=sanctuary:id=demo-exec\x1b\\")
        );
        // Consecutive identical state deduplicates to None.
        assert!(enabled.next_for_state(&st).is_none());
        // State transition emits new sequence.
        st.input_state = Some(sanctuary_wire::WireInputState::Idle);
        let second = enabled.next_for_state(&st);
        assert_eq!(
            second.as_deref(),
            Some("\x1b]7501;state=idle:app=sanctuary:id=demo-exec\x1b\\")
        );
        assert!(enabled.next_for_state(&st).is_none());
        // Avoid writing CLEAR_SEQUENCE to unit-test stdout during Drop.
        enabled.cleared = true;

        // OutputCoalescer ground tracking: mid-CSI and mid-DEC-2026 are NOT at
        // ground; once closed, ground returns to true.
        let mut c = OutputCoalescer::default();
        let t0 = Instant::now();
        assert!(c.is_at_ground());
        let _ = c.push(b"\x1b[38;2;", t0);
        assert!(!c.is_at_ground(), "incomplete CSI must not report ground");
        let _ = c.push(b"255m", t0 + Duration::from_millis(1));
        assert!(c.is_at_ground(), "completed CSI must restore ground");
        let _ = c.push(b"\x1b[?2026hhello", t0 + Duration::from_millis(2));
        assert!(!c.is_at_ground(), "active DEC 2026 sync must not report ground");
        let _ = c.push(b"\x1b[?2026l", t0 + Duration::from_millis(3));
        assert!(c.is_at_ground(), "ended DEC 2026 sync must restore ground");
    }

    #[test]
    fn format_attach_disconnect_explains_every_exit_reason() {
        assert!(
            format_attach_disconnect("seat-a", &Ok(AttachExitReason::Detached))
                .contains("Detached from seat-a")
        );
        assert!(
            format_attach_disconnect("seat-a", &Ok(AttachExitReason::RemoteEof))
                .contains("(eof)")
        );
        assert!(
            format_attach_disconnect("seat-a", &Ok(AttachExitReason::RemoteExit))
                .contains("(exit)")
        );
        assert!(
            format_attach_disconnect("seat-a", &Ok(AttachExitReason::RemoteDetach))
                .contains("(detach)")
        );
        assert!(
            format_attach_disconnect("seat-a", &Ok(AttachExitReason::Signal("SIGTERM")))
                .contains("SIGTERM")
        );
        assert!(
            format_attach_disconnect("seat-a", &Err(CliError::runtime("broken_pipe")))
                .contains("broken_pipe")
        );
    }

    #[test]
    fn unterminated_paste_flushes_after_idle_or_max_duration() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent.toml");
        let mut guard = AttachInputGuard::try_new(Some(&absent), "shell")?;
        let start = Instant::now();
        let paste = b"\x1b[200~hello";
        assert!(guard.filter(paste, start).forward.is_empty());
        let idle = start + PASTE_IDLE_TIMEOUT;
        assert_eq!(guard.next_deadline(), Some(idle));
        assert!(guard.tick(idle - Duration::from_millis(1)).is_empty());
        assert_eq!(guard.tick(idle), paste);
        assert_eq!(guard.filter(b"x", idle).forward, b"x");

        assert!(guard.filter(PASTE_START, idle).forward.is_empty());
        for sec in 1..5 {
            let now = idle + Duration::from_secs(sec);
            assert!(guard.tick(now).is_empty());
            assert!(guard.filter(b"a", now).forward.is_empty());
        }
        let end = idle + PASTE_MAX_TIMEOUT;
        assert_eq!(guard.next_deadline(), Some(end));
        assert_eq!(guard.tick(end), b"\x1b[200~aaaa");
        assert_eq!(guard.next_deadline(), None);
        assert_eq!(guard.filter(b"y", end).forward, b"y");
        Ok(())
    }

    #[test]
    fn timed_out_large_paste_fits_input_frames() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent.toml");
        let mut guard = AttachInputGuard::try_new(Some(&absent), "shell")?;
        let now = Instant::now();
        let mut paste = PASTE_START.to_vec();
        paste.resize(2 * MAX_ATTACH_INPUT_FRAME_BYTES + 1, b'x');
        assert!(guard.filter(&paste, now).forward.is_empty());
        let flushed = guard.tick(now + PASTE_IDLE_TIMEOUT);
        let mut received = Vec::new();
        for frame in attach_input_frames(&flushed) {
            assert!(sanctuary_wire::to_go_json(&frame)?.len() < sanctuary_wire::MAX_FRAME_BYTES);
            received.extend_from_slice(&frame.data);
        }
        assert_eq!(received, paste);
        Ok(())
    }

    #[test]
    fn ctrl_c_and_detach_flush_pending_paste_immediately() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent.toml");
        let mut guard = AttachInputGuard::try_new(Some(&absent), "shell")?;
        let now = Instant::now();
        let paste = b"\x1b[200~hello";
        assert!(guard.filter(paste, now).forward.is_empty());
        assert_eq!(guard.filter(b"\x03x", now).forward, b"\x1b[200~hello\x03x");
        assert_eq!(guard.next_deadline(), None);
        assert!(guard.filter(paste, now).forward.is_empty());
        assert_eq!(guard.flush_pending(), paste);
        assert!(guard.flush_pending().is_empty());
        assert_eq!(guard.next_deadline(), None);
        Ok(())
    }

    #[test]
    fn timed_out_or_ctrl_c_paste_still_enforces_input_guard_block() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = dir.path().join("unstuck.toml");
        std::fs::write(
            &cfg,
            r#"
[input_guard]
enabled = true
[[input_guard.rules]]
id = "block-secret"
harness = "*"
match = "FORBIDDEN_SECRET"
action = "block"
message = "blocked secret"
"#,
        )?;
        let mut guard = AttachInputGuard::try_new(Some(&cfg), "shell")?;
        let now = Instant::now();
        assert!(guard.filter(b"\x1b[200~FORBIDDEN_SECRET", now).forward.is_empty());
        let timed = guard.tick_guarded(now + PASTE_IDLE_TIMEOUT);
        assert!(timed.forward.is_empty(), "blocked paste must not leak on timeout");
        assert_eq!(timed.warnings.len(), 1);
        assert!(guard.filter(b"\x1b[200~FORBIDDEN_SECRET", now).forward.is_empty());
        let ctrl_c = guard.filter(b"\x03", now);
        assert_eq!(ctrl_c.forward, b"\x03", "Ctrl-C must still break out while dropping blocked paste");
        assert_eq!(ctrl_c.warnings.len(), 1);
        Ok(())
    }

    #[test]
    fn attach_input_guard_blocks_or_warns_bracketed_pastes_and_holds_double_enter() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = dir.path().join("unstuck.toml");
        std::fs::write(
            &cfg,
            r#"
[input_guard]
enabled = true
double_enter_hold = true
hold_window_ms = 5000

[[input_guard.rules]]
id = "block-toxic"
harness = "*"
match = "(?i)toxic-phrase"
action = "block"
message = "Rephrase before submitting."

[[input_guard.rules]]
id = "warn-caution"
harness = "*"
match = "(?i)caution-phrase"
action = "warn"
message = "Verify wording."
"#,
        )?;
        let mut guard = AttachInputGuard::try_new(Some(&cfg), "codex")?;
        let t0 = Instant::now();

        // 1. Blocked bracketed paste split byte-by-byte is dropped completely.
        let blocked_paste = b"\x1b[200~please check toxic-phrase here\x1b[201~";
        let mut forwarded = Vec::new();
        let mut warnings = Vec::new();
        for &byte in blocked_paste {
            let out = guard.filter(&[byte], t0);
            forwarded.extend(out.forward);
            warnings.extend(out.warnings);
        }
        assert!(forwarded.is_empty(), "blocked paste must not forward: {forwarded:?}");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("block-toxic"));
        assert!(warnings[0].contains("Rephrase before submitting."));

        // 2. Warn bracketed paste emits warning and forwards exact unmodified bytes.
        let warn_paste = b"\x1b[200~check caution-phrase now\x1b[201~";
        let out = guard.filter(warn_paste, t0);
        assert_eq!(out.forward, warn_paste);
        assert_eq!(out.warnings.len(), 1);
        assert!(out.warnings[0].contains("warn-caution"));

        // 3. Clean bracketed paste passes unmodified with no warnings.
        let clean_paste = b"\x1b[200~safe prompt text\x1b[201~";
        let out = guard.filter(clean_paste, t0);
        assert_eq!(out.forward, clean_paste);
        assert!(out.warnings.is_empty());

        // 4. Interactive shadow line: zero keystroke mutation, first Enter holds CR,
        //    second Enter within 5s passes CR through.
        let _ = guard.filter(b"\x03", t0); // Ctrl-C resets shadow
        let typed = guard.filter(b"run toxic-phrase", t0);
        assert_eq!(typed.forward, b"run toxic-phrase");
        assert!(typed.warnings.is_empty());

        let first_enter = guard.filter(b"\r", t0 + Duration::from_millis(10));
        assert!(first_enter.forward.is_empty(), "first Enter must be held");
        assert_eq!(first_enter.warnings.len(), 1);
        assert!(first_enter.warnings[0].contains("input_guard hold (block-toxic)"));

        let second_enter = guard.filter(b"\r", t0 + Duration::from_secs(4));
        assert_eq!(second_enter.forward, b"\r", "second Enter within 5s must pass through");
        assert!(second_enter.warnings.is_empty());

        // 5. Expired (>5s) second Enter re-holds CR; Ctrl-C / CSI nav resets cleanly.
        let _ = guard.filter(b"run toxic-phrase", t0 + Duration::from_secs(10));
        assert!(guard.filter(b"\r", t0 + Duration::from_secs(10)).forward.is_empty());
        let expired = guard.filter(b"\r", t0 + Duration::from_secs(16));
        assert!(expired.forward.is_empty(), "Enter after 5s window must re-hold");

        // CSI navigation (\x1b[1;5D) resets shadow + hold with zero keystroke mutation.
        let nav = guard.filter(b"\x1b[1;5D", t0 + Duration::from_secs(17));
        assert_eq!(nav.forward, b"\x1b[1;5D");
        let after_nav = guard.filter(b"\r", t0 + Duration::from_secs(17));
        assert_eq!(after_nav.forward, b"\r", "nav key must clear shadow line and hold");

        // Lone Esc flushes unmodified after ESC_FLUSH_DELAY (20ms) and resets shadow.
        let _ = guard.filter(b"run toxic-phrase", t0 + Duration::from_secs(18));
        let esc = guard.filter(b"\x1b", t0 + Duration::from_secs(18));
        assert!(esc.forward.is_empty());
        let flushed = guard.tick(t0 + Duration::from_secs(18) + ESC_FLUSH_DELAY);
        assert_eq!(flushed, b"\x1b");
        assert_eq!(
            guard.filter(b"\r", t0 + Duration::from_secs(19)).forward,
            b"\r"
        );
        Ok(())
    }

    #[test]
    fn bracketed_paste_preserved_in_scroll_filter_restored_on_detach_and_forwarded_atomically()
    -> Result<()> {
        // 1. ScrollModeFilter preserves ?2004h/l standalone and inside combined
        //    private-mode CSIs in both native and passthrough modes.
        let mut native = ScrollModeFilter::new(WireScrollMode::Native);
        assert_eq!(
            native.filter(b"\x1b[?1049;2004hhello\x1b[?1000;2004l"),
            b"\x1b[?2004hhello\x1b[?2004l"
        );
        let mut passthrough = ScrollModeFilter::new(WireScrollMode::Passthrough);
        assert_eq!(
            passthrough.filter(b"\x1b[?1049;2004hhello\x1b[?2004l"),
            b"\x1b[?1049;2004hhello\x1b[?2004l"
        );

        // 2. RawTerminal::drop restore sequence always disables bracketed paste (?2004l).
        assert!(
            RAW_TERMINAL_RESTORE
                .windows(b"\x1b[?2004l".len())
                .any(|w| w == b"\x1b[?2004l"),
            "RawTerminal restore missing DECSET 2004l: {RAW_TERMINAL_RESTORE:?}"
        );

        // 3. AttachInputGuard buffers split bracketed paste chunks and emits
        //    the entire paste atomically in one single forward chunk (fits in 1 AttachFrame).
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent.toml");
        let mut guard = AttachInputGuard::try_new(Some(&absent), "agy")?;
        let t0 = Instant::now();
        let part1 = b"\x1b[200~line one\n";
        let part2 = b"line two\nline three";
        let part3 = b"\x1b[201~";
        assert!(guard.filter(part1, t0).forward.is_empty());
        assert!(guard.filter(part2, t0).forward.is_empty());
        let final_out = guard.filter(part3, t0);
        let expected = b"\x1b[200~line one\nline two\nline three\x1b[201~";
        assert_eq!(final_out.forward, expected);
        assert_eq!(final_out.forward.chunks(MAX_ATTACH_INPUT_FRAME_BYTES).count(), 1);
        Ok(())
    }

    #[test]
    fn attach_input_guard_fails_closed_on_malformed_or_oversized_config() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent.toml");
        assert!(AttachInputGuard::try_new(Some(&absent), "agy").is_ok());

        let corrupt = dir.path().join("corrupt.toml");
        std::fs::write(&corrupt, "[[input_guard.rules]\nbroken = [")?;
        let err = AttachInputGuard::try_new(Some(&corrupt), "agy")
            .err()
            .ok_or_else(|| CliError::runtime("corrupt config must fail closed"))?;
        assert!(err.to_string().contains("invalid_unstuck_config"), "got: {err}");

        let oversized = dir.path().join("oversized.toml");
        std::fs::write(&oversized, "a".repeat(300 * 1024))?;
        let err2 = AttachInputGuard::try_new(Some(&oversized), "agy")
            .err()
            .ok_or_else(|| CliError::runtime("oversized config must fail closed"))?;
        assert!(err2.to_string().contains("invalid_unstuck_config"), "got: {err2}");
        Ok(())
    }

    #[test]
    fn attach_terminal_compatibility_controls_auto_osc_and_sync_wrapping() {
        let output = [b'x'; 64];
        let now = Instant::now();
        for (term_program, term, restricted) in [
            (Some("Apple_Terminal"), Some("xterm-256color"), true),
            (Some("apple_terminal"), None, true),
            (None, Some("dumb"), true),
            (Some("iTerm.app"), Some("DUMB"), true),
            (Some("iTerm.app"), Some("xterm-256color"), false),
            (Some("ghostty"), None, false),
            (None, None, false),
        ] {
            assert_eq!(is_apple_terminal_or_dumb(term_program, term), restricted);
            assert_eq!(
                Osc7501Mode::Auto.is_enabled_for(true, term_program, term),
                !restricted
            );
            assert!(!Osc7501Mode::Auto.is_enabled_for(false, term_program, term));
            assert!(Osc7501Mode::On.is_enabled_for(false, term_program, term));
            assert!(!Osc7501Mode::Off.is_enabled_for(true, term_program, term));

            let mut coalescer =
                OutputCoalescer::for_attach(!is_apple_terminal_or_dumb(term_program, term));
            assert!(coalescer.push(&output, now).is_empty());
            let expected = if restricted {
                output.to_vec()
            } else {
                [SYNC_BEGIN, output.as_slice(), SYNC_END].concat()
            };
            assert_eq!(coalescer.flush(now), expected);
        }
    }
}
