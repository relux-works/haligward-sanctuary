//! Native PTY multiplexer backend (`SPEC-006`): controlling-TTY PTY spawn
//! (`setsid` + `TIOCSCTTY` + `FD_CLOEXEC` via `pty-process`), bounded
//! scrollback, VT screen capture, live attach broadcast, `TIOCSWINSZ` +
//! foreground/descendant `SIGWINCH` resize, Tier-2 atomic bracketed paste, and
//! a clean `stop()` that terminates the full PTY process tree.

use crate::{TransportError, util::coded, vt::Screen};
use nix::{
    sys::signal::{Signal, kill, killpg},
    unistd::Pid,
};
use sanctuary_wire::{Osc7501Event, Osc7501StreamParser, osc7501};
use std::{
    collections::{BTreeSet, VecDeque},
    io::{Read, Write},
    ops::Range,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::sync::{Notify, broadcast, watch};

pub(crate) const MIN_SCROLLBACK_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SCROLLBACK_BYTES: usize = 16 * 1024 * 1024;
/// Bounded per-session inbound OSC 7501 event queue (drop oldest under flood).
const MAX_OSC_EVENTS: usize = 32;
/// Upper bounds on client-supplied PTY dimensions so an untrusted attach frame
/// (e.g. `65535x65535`) cannot trigger unbounded VT `Screen` allocation.
pub(crate) const MAX_PTY_ROWS: u16 = 500;
pub(crate) const MAX_PTY_COLS: u16 = 1000;

pub(crate) fn scrollback_bytes(lines: i64) -> usize {
    let lines = usize::try_from(lines.max(0)).unwrap_or(usize::MAX);
    lines
        .saturating_mul(256)
        .clamp(MIN_SCROLLBACK_BYTES, MAX_SCROLLBACK_BYTES)
}

/// Start specification for an interactive workload.
#[derive(Clone, Debug, Default)]
pub(crate) struct StartSpec {
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
    pub workdir: PathBuf,
    pub rows: u16,
    pub cols: u16,
    pub scrollback_lines: i64,
}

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

impl EscapeState {
    fn next(self, b: u8) -> Self {
        use EscapeState::*;

        match (self, b) {
            (_, 0x18 | 0x1a) => Ground, // CAN or SUB aborts the sequence.
            (Osc | StringEsc { osc: true }, 0x07) | (StringEsc { .. }, b'\\') => Ground,
            (Osc | String, 0x1b) => StringEsc { osc: self == Osc },
            (StringEsc { osc }, 0x1b) => StringEsc { osc },
            (StringEsc { osc: true }, _) => Osc,
            (StringEsc { osc: false }, _) => String,
            (Osc | String, _) => self,
            (_, 0x1b) => Start,
            (Ground, _) | (_, 0x00..=0x1f | 0x7f) => self,
            (Start, b'[') => Csi,
            (Start, b']') => Osc,
            (Start, b'P' | b'X' | b'^' | b'_') => String,
            (Start | Inter, 0x20..=0x2f) => Inter,
            (Csi, 0x20..=0x3f) => Csi,
            _ => Ground,
        }
    }
}

#[derive(Default)]
struct Ring {
    data: VecDeque<u8>,
    cap: usize,
    // Scanner state at the boundary between discarded and retained bytes.
    state: EscapeState,
    last_dropped: u8,
    dropped: bool,
    bracketed_paste: BracketedPasteTracker,
}

impl Ring {
    fn push(&mut self, bytes: &[u8]) {
        self.bracketed_paste.feed(bytes);
        let overflow = (self.data.len() + bytes.len()).saturating_sub(self.cap);
        let drain = overflow.min(self.data.len());
        let (discarded, retained) = bytes.split_at(overflow - drain);
        for b in self.data.drain(..drain).chain(discarded.iter().copied()) {
            self.state = self.state.next(b);
            self.last_dropped = b;
            self.dropped = true;
        }
        self.data.extend(retained);
    }

    fn bracketed_paste(&self) -> bool {
        self.bracketed_paste.is_active()
    }

    fn snapshot(&self) -> Vec<u8> {
        if !self.dropped {
            return self.data.iter().copied().collect();
        }
        let mut state = self.state;
        let mut start = if state == EscapeState::Ground {
            0
        } else {
            self.data.len()
        };
        if !(self.last_dropped == b'\n' && state == EscapeState::Ground) {
            for (i, &b) in self.data.iter().enumerate() {
                state = state.next(b);
                if b == b'\n' && state == EscapeState::Ground {
                    start = i + 1;
                    break;
                }
            }
        }
        self.data
            .range(start..)
            .copied()
            .skip_while(|b| (b & 0xc0) == 0x80)
            .collect()
    }
}

const RESET_MARGINS: &[u8] = b"\x1b[r";
const REPLAY_RESET: &[u8] = b"\x1b[0m\x1b(B\x1b[?7h\x1b[r";
const SYNC_BEGIN: &[u8] = b"\x1b[?2026h";
const SYNC_END: &[u8] = b"\x1b[?2026l";
const ERASE_SAVED_LINES: &[u8] = b"\x1b[3J";
pub(crate) const BRACKETED_PASTE_ENABLE: &[u8] = b"\x1b[?2004h";

/// Stateful VT byte scanner tracking live DECSET 2004 (bracketed paste) state
/// across arbitrary chunk boundaries, ignoring OSC/DCS/APC/PM/SOS strings,
/// handling standalone (`\x1b[?2004h`/`l`) and combined private-mode CSIs
/// (e.g. `\x1b[?25;2004h`, `\x1b[?1004;2004l`), and resetting on RIS (`\x1bc`).
#[derive(Clone, Debug, Default)]
pub(crate) struct BracketedPasteTracker {
    state: EscapeState,
    csi: Vec<u8>,
    active: bool,
}

impl BracketedPasteTracker {
    pub(crate) fn with_initial(active: bool) -> Self {
        Self {
            active,
            ..Self::default()
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    pub(crate) fn is_at_ground(&self) -> bool {
        self.state == EscapeState::Ground
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let prev = self.state;
            self.state = self.state.next(b);
            match (prev, self.state, b) {
                (EscapeState::Start, EscapeState::Ground, b'c') => {
                    self.active = false;
                    self.csi.clear();
                }
                (EscapeState::Start, EscapeState::Csi, b'[') => {
                    self.csi.clear();
                    self.csi.extend_from_slice(b"\x1b[");
                }
                (EscapeState::Csi, EscapeState::Csi, byte) => {
                    if (0x20..=0x3f).contains(&byte) && self.csi.len() < 1024 {
                        self.csi.push(byte);
                    }
                }
                (EscapeState::Csi, EscapeState::Ground, final_b) => {
                    if (0x40..=0x7e).contains(&final_b) && self.csi.len() < 1024 {
                        self.csi.push(final_b);
                        if let Some(enabled) = parse_decset_2004(&self.csi) {
                            self.active = enabled;
                        }
                    }
                    self.csi.clear();
                }
                (_, EscapeState::Csi, _) => {}
                _ => {
                    if !self.csi.is_empty() {
                        self.csi.clear();
                    }
                }
            }
        }
    }
}

fn parse_decset_2004(csi: &[u8]) -> Option<bool> {
    let &last = csi.last()?;
    if !csi.starts_with(b"\x1b[?") || !matches!(last, b'h' | b'l') {
        return None;
    }
    let params = &csi[3..csi.len() - 1];
    if params.is_empty() || !params.iter().all(|b| b.is_ascii_digit() || *b == b';') {
        return None;
    }
    let has_2004 = params.split(|&b| b == b';').any(|part| {
        std::str::from_utf8(part)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            == Some(2004)
    });
    has_2004.then_some(last == b'h')
}

/// Ensures the attach replay leaves the outer terminal in DECSET 2004
/// bracketed paste mode whenever `live_bracketed_paste` is true and the
/// replayed/post-resize output does not already end with `?2004h` active.
pub(crate) fn ensure_replay_bracketed_paste(
    replay: &mut Vec<u8>,
    post_resize: &[u8],
    tail: &[u8],
    live_bracketed_paste: bool,
) {
    if !live_bracketed_paste {
        return;
    }
    let mut sent = BracketedPasteTracker::default();
    sent.feed(replay);
    let replay_at_ground = sent.is_at_ground();
    sent.feed(post_resize);
    sent.feed(tail);
    if sent.is_active() {
        return;
    }
    if replay_at_ground {
        replay.extend_from_slice(BRACKETED_PASTE_ENABLE);
    } else {
        let insert_at = if replay.starts_with(SYNC_BEGIN) {
            SYNC_BEGIN.len()
        } else {
            0
        };
        replay.splice(
            insert_at..insert_at,
            BRACKETED_PASTE_ENABLE.iter().copied(),
        );
    }
}

fn replay_controls(raw: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let mut state = EscapeState::Ground;
    let mut start = 0;
    raw.iter().enumerate().filter_map(move |(i, &b)| {
        let previous = state;
        state = state.next(b);
        if b == 0x1b && state == EscapeState::Start {
            start = i;
        }
        (state == EscapeState::Ground
            && matches!(
                previous,
                EscapeState::Start | EscapeState::Inter | EscapeState::Csi
            ))
        .then_some(start..i + 1)
    })
}

fn is_full_screen_clear(sequence: &[u8]) -> bool {
    matches!(sequence, b"\x1b[2J" | b"\x1bc")
}

pub(crate) fn contains_full_screen_clear(raw: &[u8]) -> bool {
    replay_controls(raw).any(|span| is_full_screen_clear(&raw[span]))
}

pub(crate) fn normalize_attach_replay(raw: &[u8]) -> Vec<u8> {
    let mut cluster_start = 0;
    let mut cluster_end = 0;
    let mut last_clear = None;
    for span in replay_controls(raw) {
        let sequence = &raw[span.clone()];
        if span.start != cluster_end {
            cluster_start = span.start;
        }
        if is_full_screen_clear(sequence) {
            last_clear = Some(cluster_start);
        }
        if matches!(
            sequence,
            SYNC_BEGIN
                | b"\x1b[H"
                | b"\x1b[1;1H"
                | b"\x1b[0m"
                | b"\x1b(B"
                | b"\x1b[?7h"
                | RESET_MARGINS
                | b"\x1b[?25l"
                | ERASE_SAVED_LINES
                | b"\x1b[2J"
        ) {
            cluster_end = span.end;
        }
    }

    let kept = &raw[last_clear.unwrap_or_default()..];
    let mut replay = Vec::with_capacity(kept.len() + REPLAY_RESET.len() + SYNC_END.len());
    let mut copied = 0;
    let mut in_sync = false;
    for span in replay_controls(kept) {
        match &kept[span.clone()] {
            ERASE_SAVED_LINES => {
                replay.extend_from_slice(&kept[copied..span.start]);
                copied = span.end;
            }
            SYNC_BEGIN => in_sync = true,
            SYNC_END => in_sync = false,
            _ => {}
        }
    }
    replay.extend_from_slice(&kept[copied..]);
    if last_clear.is_some() {
        let reset_at = if replay.starts_with(SYNC_BEGIN) {
            SYNC_BEGIN.len()
        } else {
            0
        };
        if !replay[reset_at..].starts_with(REPLAY_RESET) {
            replay.splice(reset_at..reset_at, REPLAY_RESET.iter().copied());
        }
    }
    if in_sync {
        replay.extend_from_slice(SYNC_END);
    }
    replay
}

/// Opens a controlling-TTY PTY master/slave pair with `FD_CLOEXEC` set on both
/// descriptors (`SPEC-006` §5). `pty-process` sets `FD_CLOEXEC` on the master
/// and opens the slave via `OpenOptions` (which sets `O_CLOEXEC` on Unix).
pub(crate) fn open_pty_cloexec(
    rows: u16,
    cols: u16,
) -> Result<(pty_process::blocking::Pty, pty_process::blocking::Pts), TransportError> {
    let pty_err =
        |e: pty_process::Error| TransportError::coded("native_start_failed", e.to_string());
    let (pty, pts) = pty_process::blocking::open().map_err(pty_err)?;
    pty.resize(pty_process::Size::new(rows, cols))
        .map_err(pty_err)?;
    Ok((pty, pts))
}

#[derive(Default, Clone)]
struct SignalTargets {
    pgids: BTreeSet<i32>,
    pids: BTreeSet<i32>,
}

impl SignalTargets {
    fn is_empty(&self) -> bool {
        self.pgids.is_empty() && self.pids.is_empty()
    }

    /// Sends `signal` only to targets that still belong to `root_sid` (or are
    /// live when `trust_root` is true), preventing signals from hitting a
    /// recycled numeric PGID/PID after leader exit.
    fn send_verified(&self, signal: Signal, root_sid: i32, trust_root: bool) {
        let self_pid = i32::try_from(std::process::id()).unwrap_or(0);
        let self_pgid = nix::unistd::getpgrp().as_raw();
        let expected_sid = Pid::from_raw(root_sid);
        for &pgid in &self.pgids {
            if pgid <= 1 || pgid == self_pgid {
                continue;
            }
            if !trust_root && nix::unistd::getsid(Some(Pid::from_raw(pgid))) != Ok(expected_sid) {
                continue;
            }
            let _ = killpg(Pid::from_raw(pgid), signal);
        }
        for &pid in &self.pids {
            if pid <= 1 || pid == self_pid {
                continue;
            }
            if !trust_root && nix::unistd::getsid(Some(Pid::from_raw(pid))) != Ok(expected_sid) {
                continue;
            }
            let _ = kill(Pid::from_raw(pid), signal);
        }
    }
}

use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, poll},
};
use std::{
    io::{self, ErrorKind},
    os::fd::{AsFd, AsRawFd},
    sync::atomic::{AtomicU64, AtomicUsize},
    time::Instant,
};

const PTY_INPUT_CAPACITY: usize = 256;
const PTY_WRITE_STALL_WARN: Duration = Duration::from_secs(2);
const PTY_STALL_LOG_INTERVAL: Duration = Duration::from_secs(5);
type StallCallback = Arc<dyn Fn(Duration, usize) + Send + Sync>;

#[derive(Default)]
struct WriteStall {
    since: Option<Instant>,
    last_warning: Option<Instant>,
}

fn pty_ready(file: &std::fs::File, flags: PollFlags) -> io::Result<bool> {
    let mut fd = [PollFd::new(file.as_fd(), flags)];
    match poll(&mut fd, 250u16) {
        Ok(n) => Ok(n != 0), // Read/write observes any pending hangup or error.
        Err(nix::errno::Errno::EINTR) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

enum PtyInput {
    Bytes {
        data: Vec<u8>,
        expected_epoch: Option<u64>,
        done: Option<tokio::sync::oneshot::Sender<Result<(), TransportError>>>,
    },
    QueryReply,
}

struct SessionScreen {
    screen: Screen,
    size: (u16, u16),
    seq: u64,
}

pub(crate) struct NativeSession {
    pid: i64,
    alive: AtomicBool,
    query_reply_pending: Arc<AtomicBool>,
    input: Mutex<Option<mpsc::SyncSender<PtyInput>>>,
    input_epoch: Arc<AtomicU64>,
    /// Serializes revocation (`bump_input_epoch`) against the final
    /// nonblocking `write()` syscall of guarded automatic writes so revocation
    /// can never race between the epoch check and `write()`.
    write_gate: Arc<Mutex<()>>,
    queued: Arc<AtomicUsize>,
    stall: Mutex<WriteStall>,
    on_stall: Option<StallCallback>,
    resize_fd: OwnedFd,
    scrollback: Mutex<Ring>,
    screen: Mutex<SessionScreen>,
    output: broadcast::Sender<Vec<u8>>,
    exited_tx: watch::Sender<bool>,
    reader_done_tx: watch::Sender<bool>,
    osc_events: Mutex<VecDeque<Osc7501Event>>,
    osc_notify: Arc<Notify>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl NativeSession {
    #[cfg(test)]
    pub(crate) fn start(spec: &StartSpec) -> Result<Arc<Self>, TransportError> {
        Self::start_with_stall_callback(spec, None)
    }

    pub(crate) fn start_with_stall_callback(
        spec: &StartSpec,
        on_stall: Option<StallCallback>,
    ) -> Result<Arc<Self>, TransportError> {
        let program = spec
            .command
            .first()
            .ok_or_else(|| coded("invalid_interactive_command"))?;
        let rows = if spec.rows == 0 {
            40
        } else {
            spec.rows.min(MAX_PTY_ROWS)
        };
        let cols = if spec.cols == 0 {
            120
        } else {
            spec.cols.min(MAX_PTY_COLS)
        };
        let (pty, pts) = open_pty_cloexec(rows, cols)?;
        let io_err = |e: std::io::Error| TransportError::coded("native_start_failed", e.to_string());
        let pty_err =
            |e: pty_process::Error| TransportError::coded("native_start_failed", e.to_string());
        let mut std_cmd = std::process::Command::new(program);
        std_cmd
            .args(&spec.command[1..])
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        if !spec.workdir.as_os_str().is_empty() {
            std_cmd.current_dir(&spec.workdir);
        }
        let command = pty_process::blocking::Command::from(std_cmd);
        let master = std::fs::File::from(OwnedFd::from(pty));
        // dup shares the open file description, including O_NONBLOCK.
        let fd = master.as_raw_fd();
        let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|err| io_err(err.into()))?;
        let flags = OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK;
        fcntl(fd, FcntlArg::F_SETFL(flags)).map_err(|err| io_err(err.into()))?;
        let mut reader = master.try_clone().map_err(io_err)?;
        let mut writer = master.try_clone().map_err(io_err)?;
        let resize_fd = OwnedFd::from(master);
        let mut child = command.spawn(pts).map_err(pty_err)?;
        let pid = i64::from(child.id());
        let (output, _) = broadcast::channel(1024);
        let (exited_tx, _) = watch::channel(false);
        let (reader_done_tx, _) = watch::channel(false);
        let (input_tx, input_rx) = mpsc::sync_channel::<PtyInput>(PTY_INPUT_CAPACITY);
        let query_reply_pending = Arc::new(AtomicBool::new(false));
        let input_epoch = Arc::new(AtomicU64::new(0));
        let write_gate = Arc::new(Mutex::new(()));
        let queued = Arc::new(AtomicUsize::new(0));
        let session = Arc::new(Self {
            pid,
            alive: AtomicBool::new(true),
            query_reply_pending: query_reply_pending.clone(),
            input: Mutex::new(Some(input_tx)),
            input_epoch: input_epoch.clone(),
            write_gate: write_gate.clone(),
            queued: queued.clone(),
            stall: Mutex::default(),
            on_stall,
            resize_fd,
            scrollback: Mutex::new(Ring {
                cap: scrollback_bytes(spec.scrollback_lines),
                ..Ring::default()
            }),
            screen: Mutex::new(SessionScreen {
                screen: Screen::new(rows, cols),
                size: (rows, cols),
                seq: 0,
            }),
            output,
            exited_tx,
            reader_done_tx,
            osc_events: Mutex::new(VecDeque::new()),
            osc_notify: Arc::new(Notify::new()),
        });
        let reader_session = Arc::downgrade(&session);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut osc_parser = Osc7501StreamParser::new();
            let mut parsed = Vec::new();
            loop {
                let read = match pty_ready(&reader, PollFlags::POLLIN) {
                    Ok(true) => reader.read(&mut buf),
                    Ok(false) if reader_session.strong_count() == 0 => break,
                    Ok(false) => continue,
                    Err(err) => Err(err),
                };
                match read {
                    Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                        continue;
                    }
                    Ok(0) | Err(_) => {
                        if let Some(session) = reader_session.upgrade() {
                            let _ = session.reader_done_tx.send_replace(true);
                            session.osc_notify.notify_one();
                        }
                        break;
                    }
                    Ok(n) => {
                        let Some(session) = reader_session.upgrade() else {
                            break;
                        };
                        let chunk = buf[..n].to_vec();
                        // Update screen and sequence atomically under `screen` so
                        // `capture_screen_with_seq()` never observes a bumped
                        // sequence paired with stale screen contents.
                        {
                            let mut screen = lock(&session.screen);
                            screen.screen.feed(&chunk);
                            screen.seq = screen.seq.wrapping_add(1);
                        }
                        {
                            let mut sb = lock(&session.scrollback);
                            sb.push(&chunk);
                            let _ = session.output.send(chunk.clone());
                        }
                        osc_parser.feed(&chunk, &mut parsed);
                        if !parsed.is_empty() {
                            let mut reply_query = false;
                            let mut had_report = false;
                            {
                                let mut q = lock(&session.osc_events);
                                for ev in parsed.drain(..) {
                                    if matches!(ev, Osc7501Event::Query) {
                                        reply_query = true;
                                        continue;
                                    }
                                    if q.len() >= MAX_OSC_EVENTS {
                                        q.pop_front();
                                    }
                                    q.push_back(ev);
                                    had_report = true;
                                }
                            }
                            if reply_query {
                                session.enqueue_query_reply();
                            }
                            if had_report {
                                session.osc_notify.notify_one();
                            }
                        }
                    }
                }
            }
        });
        let writer_session = Arc::downgrade(&session);
        std::thread::spawn(move || {
            'writer: while let Ok(item) = input_rx.recv() {
                queued.fetch_sub(1, Ordering::AcqRel);
                let (data_buf, expected_epoch, mut done, is_query_reply) = match item {
                    PtyInput::Bytes {
                        data,
                        expected_epoch,
                        done,
                    } => (data, expected_epoch, done, false),
                    PtyInput::QueryReply => (
                        osc7501::CAPABILITY_REPLY.as_bytes().to_vec(),
                        None,
                        None,
                        true,
                    ),
                };
                let mut bytes: &[u8] = &data_buf;
                let mut wrote = 0usize;
                let mut failed_code: Option<&'static str> = None;
                let mut cancelled = false;
                while !bytes.is_empty() {
                    let Some(session) = writer_session.upgrade() else {
                        failed_code = Some(if wrote > 0 {
                            "pty_write_uncertain"
                        } else {
                            "native_session_closed"
                        });
                        break;
                    };
                    if !session.is_alive() {
                        failed_code = Some(if wrote > 0 {
                            "pty_write_uncertain"
                        } else {
                            "native_session_closed"
                        });
                        break;
                    }
                    if wrote == 0
                        && let Some(exp) = expected_epoch
                        && session.input_epoch.load(Ordering::Acquire) != exp
                    {
                        cancelled = true;
                        break;
                    }
                    let since = Instant::now();
                    match pty_ready(&writer, PollFlags::POLLOUT) {
                        Ok(true) => {
                            let write_res = if wrote == 0 && expected_epoch.is_some() {
                                let _gate = lock(&session.write_gate);
                                if expected_epoch
                                    .is_some_and(|exp| session.input_epoch.load(Ordering::Acquire) != exp)
                                {
                                    cancelled = true;
                                    break;
                                }
                                writer.write(bytes)
                            } else {
                                writer.write(bytes)
                            };
                            match write_res {
                                Ok(0) => {
                                    failed_code = Some(if wrote > 0 {
                                        "pty_write_uncertain"
                                    } else {
                                        "native_session_closed"
                                    });
                                    break;
                                }
                                Ok(n) => {
                                    wrote += n;
                                    bytes = &bytes[n..];
                                    lock(&session.stall).since = None;
                                    continue;
                                }
                                Err(err)
                                    if matches!(
                                        err.kind(),
                                        ErrorKind::WouldBlock | ErrorKind::Interrupted
                                    ) => {}
                                Err(_) => {
                                    failed_code = Some(if wrote > 0 {
                                        "pty_write_uncertain"
                                    } else {
                                        "native_session_closed"
                                    });
                                    break;
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(_) => {
                            failed_code = Some(if wrote > 0 {
                                "pty_write_uncertain"
                            } else {
                                "native_session_closed"
                            });
                            break;
                        }
                    }
                    session.report_write_stall(since, false);
                }
                if cancelled {
                    if let Some(tx) = done.take() {
                        let _ = tx.send(Err(coded("pty_write_cancelled")));
                    }
                    continue 'writer;
                }
                if let Some(code) = failed_code {
                    if let Some(tx) = done.take() {
                        let _ = tx.send(Err(coded(code)));
                    }
                    break 'writer;
                }
                if let Some(tx) = done.take() {
                    let _ = tx.send(Ok(()));
                }
                if is_query_reply {
                    query_reply_pending.store(false, Ordering::Release);
                }
            }
            if let Some(session) = writer_session.upgrade() {
                lock(&session.input).take();
                queued.store(0, Ordering::Release);
            }
            query_reply_pending.store(false, Ordering::Release);
        });
        let waiter_session = Arc::downgrade(&session);
        std::thread::spawn(move || {
            let _ = child.wait();
            if let Some(session) = waiter_session.upgrade() {
                // Mark dead immediately after reaping so subsequent resize/stop
                // calls never signal a recycled PID during the 50ms output drain.
                session.alive.store(false, Ordering::Release);
                lock(&session.input).take();
                // Give the reader a moment to drain the final output burst.
                std::thread::sleep(Duration::from_millis(50));
                // `send_replace` persists the exit even when zero receivers exist.
                let _ = session.exited_tx.send_replace(true);
            }
        });
        Ok(session)
    }

    pub(crate) fn pid(&self) -> i64 {
        self.pid
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !*self.exited_tx.borrow()
    }

    pub(crate) fn exited(&self) -> watch::Receiver<bool> {
        self.exited_tx.subscribe()
    }

    pub(crate) fn reader_done(&self) -> watch::Receiver<bool> {
        self.reader_done_tx.subscribe()
    }

    pub(crate) fn osc_notify(&self) -> Arc<Notify> {
        self.osc_notify.clone()
    }

    pub(crate) fn drain_osc_events(&self) -> Vec<Osc7501Event> {
        let mut q = lock(&self.osc_events);
        q.drain(..).collect()
    }

    /// Bounded single-slot capability query reply admission: at most ONE
    /// `QueryReply` can be in flight at any time so a child flooding
    /// `ESC ] 7501 ; ? ESC \` without reading stdin can never grow memory
    /// unboundedly.
    fn enqueue_query_reply(&self) {
        if self.query_reply_pending.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.try_input(PtyInput::QueryReply).is_err() {
            self.query_reply_pending.store(false, Ordering::Release);
        }
    }

    /// Atomically captures scrollback replay, live DECSET 2004 bracketed paste
    /// state, and subscribes to subsequent live output so post-attach resize
    /// redraws and mode changes are neither dropped nor duplicated.
    pub(crate) fn attach_snapshot(&self) -> (Vec<u8>, bool, broadcast::Receiver<Vec<u8>>) {
        let sb = lock(&self.scrollback);
        (sb.snapshot(), sb.bracketed_paste(), self.output.subscribe())
    }

    pub(crate) fn replay(&self) -> Vec<u8> {
        lock(&self.scrollback).snapshot()
    }

    #[cfg(test)]
    pub(crate) fn capture_screen(&self) -> String {
        lock(&self.screen).screen.text()
    }

    /// Atomically captures the current virtual screen text paired with the
    /// exact PTY output sequence that produced it.
    pub(crate) fn capture_screen_with_seq(&self) -> (String, u64) {
        let screen = lock(&self.screen);
        (screen.screen.text(), screen.seq)
    }

    pub(crate) fn current_input_epoch(&self) -> u64 {
        self.input_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn bump_input_epoch(&self) -> u64 {
        let _gate = lock(&self.write_gate);
        self.input_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    pub(crate) fn current_screen_seq(&self) -> u64 {
        lock(&self.screen).seq
    }

    pub(crate) fn write_input(&self, data: &[u8]) -> Result<(), TransportError> {
        if data.is_empty() {
            return Ok(());
        }
        self.bump_input_epoch();
        self.try_input(PtyInput::Bytes {
            data: data.to_vec(),
            expected_epoch: None,
            done: None,
        })
    }

    /// Writes `data` to the PTY master fd and awaits writer-thread completion
    /// confirmation up to `timeout`. When `expected_epoch` is set, the writer
    /// cancels unissued bytes cleanly (`pty_write_cancelled`) if `input_epoch`
    /// moved before the first byte was written; partial or timed-out writes
    /// return `pty_write_uncertain` so callers suppress blind replay.
    pub(crate) async fn write_input_confirmed(
        &self,
        data: &[u8],
        expected_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        if data.is_empty() {
            return Ok(());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.try_input(PtyInput::Bytes {
            data: data.to_vec(),
            expected_epoch,
            done: Some(tx),
        })?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) | Err(_) => {
                // Invalidate any queued but unissued bytes before returning uncertain.
                self.bump_input_epoch();
                Err(coded("pty_write_uncertain"))
            }
        }
    }

    fn try_input(&self, item: PtyInput) -> Result<(), TransportError> {
        let input = lock(&self.input);
        let tx = input
            .as_ref()
            .filter(|_| self.is_alive())
            .ok_or_else(|| coded("native_session_closed"))?;
        // Increment before publication so the consumer cannot decrement zero.
        self.queued.fetch_add(1, Ordering::AcqRel);
        if let Err(err) = tx.try_send(item) {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            drop(input);
            if matches!(err, mpsc::TrySendError::Full(_)) {
                self.report_write_stall(Instant::now(), true);
                return Err(coded("pty_write_stalled"));
            }
            return Err(coded("native_session_closed"));
        }
        Ok(())
    }

    fn report_write_stall(&self, since: Instant, full: bool) {
        let Some(callback) = &self.on_stall else { return };
        let now = Instant::now();
        let mut stall = lock(&self.stall);
        let elapsed = now.duration_since(*stall.since.get_or_insert(since));
        if (!full && elapsed < PTY_WRITE_STALL_WARN)
            || stall.last_warning.is_some_and(|last| now.duration_since(last) < PTY_STALL_LOG_INTERVAL)
        {
            return;
        }
        stall.last_warning = Some(now);
        drop(stall);
        callback(elapsed, self.queued.load(Ordering::Acquire).min(PTY_INPUT_CAPACITY));
    }

    /// Resizes the PTY and signals process groups outside the foreground group.
    /// The kernel signals the foreground group when the size changes.
    pub(crate) fn resize(&self, rows: u16, cols: u16) -> Result<bool, TransportError> {
        if rows == 0 || cols == 0 || rows > MAX_PTY_ROWS || cols > MAX_PTY_COLS {
            return Err(coded("invalid_window_size"));
        }
        let fg_pgid = {
            // Hold `screen` across `tcsetwinsize` + `screen.resize` so the
            // reader thread cannot parse the immediate kernel-triggered
            // SIGWINCH redraw under the stale dimensions.
            let mut screen = lock(&self.screen);
            if screen.size == (rows, cols) {
                return Ok(false);
            }
            let fg_pgid = rustix::termios::tcgetpgrp(&self.resize_fd)
                .ok()
                .map(|p| p.as_raw_nonzero().get());
            let size = rustix::termios::Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            rustix::termios::tcsetwinsize(&self.resize_fd, size)
                .map_err(|e| TransportError::coded("resize_failed", e.to_string()))?;
            screen.screen.resize(rows, cols);
            screen.size = (rows, cols);
            fg_pgid
        };
        self.signal_tree_excluding(Signal::SIGWINCH, fg_pgid);
        Ok(true)
    }

    fn signal_tree_excluding(&self, signal: Signal, excluded_pgid: Option<i32>) {
        // An unknown foreground group cannot be safely sent a second signal.
        let Some(pgid) = excluded_pgid else {
            return;
        };
        let Ok(root_sid) = i32::try_from(self.pid) else {
            return;
        };
        if root_sid <= 1 {
            return;
        }
        let alive = self.is_alive();
        let mut targets = match collect_targets_from_parts(self.pid, alive, None) {
            Ok(targets) => targets,
            Err(_) => {
                // The root PGID is known while the session leader is alive.
                let mut fallback = SignalTargets::default();
                if alive {
                    fallback.pgids.insert(root_sid);
                }
                fallback
            }
        };
        targets.pgids.remove(&pgid);
        targets.pids.retain(|&pid| {
            nix::unistd::getpgid(Some(Pid::from_raw(pid))).is_ok_and(|group| group.as_raw() != pgid)
        });
        targets.send_verified(signal, root_sid, alive);
    }

    /// Phase 1 of Tier-2 bracketed paste: enforces a terminal-safe text policy
    /// (stripping ESC/CSI/OSC/C0/C1 controls and embedded paste delimiters)
    /// before writing the bracketed payload and awaiting writer confirmation.
    /// Returns [`PasteOutcome::EmptySanitizedPayload`] if sanitization leaves
    /// no terminal-safe text (callers MUST NOT send bare Enter or drop the item).
    pub(crate) async fn paste_text(
        &self,
        text: &str,
        expected_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<PasteOutcome, TransportError> {
        let sanitized = sanitize_pty_paste_text(text);
        let trimmed = sanitized.trim_end_matches('\n');
        if trimmed.is_empty() {
            return Ok(PasteOutcome::EmptySanitizedPayload);
        }
        let mut data = b"\x1b[200~".to_vec();
        data.extend_from_slice(trimmed.as_bytes());
        data.extend_from_slice(b"\x1b[201~");
        self.write_input_confirmed(&data, expected_epoch, timeout)
            .await?;
        let settle = (150 + trimmed.len() as u64 / 40).min(450);
        Ok(PasteOutcome::Pasted {
            settle: Duration::from_millis(settle),
        })
    }

    /// Phase 2 of Tier-2 paste: submits the carriage return with writer
    /// completion confirmation.
    pub(crate) async fn submit_enter(
        &self,
        expected_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        self.write_input_confirmed(b"\r", expected_epoch, timeout)
            .await
    }

    /// Sends keystroke tokens with writer-thread completion confirmation
    /// (used by `ClaimKind::Preempt` so the claim is held until `<Esc>` is
    /// actually written or cancelled under `write_gate`).
    pub(crate) async fn send_keys_confirmed(
        &self,
        payload: &str,
        expected_epoch: u64,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let data = translate_keys(payload);
        if data.is_empty() {
            return Ok(());
        }
        self.write_input_confirmed(&data, Some(expected_epoch), timeout)
            .await
    }

    pub(crate) fn send_keys_guarded(
        &self,
        payload: &str,
        expected_epoch: u64,
    ) -> Result<(), TransportError> {
        let data = translate_keys(payload);
        if data.is_empty() {
            return Ok(());
        }
        self.try_input(PtyInput::Bytes {
            data,
            expected_epoch: Some(expected_epoch),
            done: None,
        })
    }

    /// Terminates the full PTY process tree and any surviving session members
    /// (`getsid(pid) == self.pid`), including separate-PGID descendants that
    /// outlived an already-exited wrapper, without blocking Tokio workers or
    /// signaling recycled PIDs/PGIDs.
    pub(crate) async fn stop(&self, grace: Duration) -> Result<(), TransportError> {
        let mut exited = self.exited();
        let Ok(root_sid) = i32::try_from(self.pid) else {
            lock(&self.input).take();
            return Ok(());
        };
        if root_sid <= 1 {
            lock(&self.input).take();
            return Ok(());
        }
        let scan = |pid: i64, alive: bool, fg: Option<rustix::termios::Pid>| async move {
            tokio::task::spawn_blocking(move || collect_targets_from_parts(pid, alive, fg))
                .await
                .map_err(|e| TransportError::coded("native_stop_failed", e.to_string()))?
                .map_err(|e| TransportError::coded("native_stop_failed", e))
        };

        let alive_before = self.is_alive();
        let fg_before = alive_before
            .then(|| rustix::termios::tcgetpgrp(&self.resize_fd).ok())
            .flatten();
        let initial = scan(self.pid, alive_before, fg_before).await?;
        if *exited.borrow() && initial.is_empty() {
            lock(&self.input).take();
            return Ok(());
        }

        initial.send_verified(Signal::SIGHUP, root_sid, alive_before);
        initial.send_verified(Signal::SIGTERM, root_sid, alive_before);

        let deadline = tokio::time::Instant::now() + grace;
        if !*exited.borrow() {
            let _ = tokio::time::timeout_at(deadline, exited.wait_for(|e| *e)).await;
        }
        let mut remaining = loop {
            let alive_now = self.is_alive();
            let fg_now = alive_now
                .then(|| rustix::termios::tcgetpgrp(&self.resize_fd).ok())
                .flatten();
            let live = scan(self.pid, alive_now, fg_now).await?;
            if live.is_empty() || tokio::time::Instant::now() >= deadline {
                break live;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        if !*exited.borrow() || !remaining.is_empty() {
            let alive_now = self.is_alive();
            // Send SIGKILL to verified live session/descendant targets (plus
            // any initial targets that STILL verify getsid == root_sid).
            remaining.send_verified(Signal::SIGKILL, root_sid, alive_now);
            initial.send_verified(Signal::SIGKILL, root_sid, false);
            let kill_deadline = tokio::time::Instant::now() + grace;
            if !*exited.borrow()
                && tokio::time::timeout_at(kill_deadline, exited.wait_for(|e| *e))
                    .await
                    .is_err()
            {
                return Err(coded("native_stop_failed"));
            }
            loop {
                let live = scan(self.pid, self.is_alive(), None).await?;
                if live.is_empty() {
                    break;
                }
                if tokio::time::Instant::now() >= kill_deadline {
                    remaining = live;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if !remaining.is_empty() && !scan(self.pid, self.is_alive(), None).await?.is_empty() {
                return Err(coded("native_stop_failed"));
            }
        }
        lock(&self.input).take();
        Ok(())
    }
}

fn collect_targets_from_parts(
    root_pid: i64,
    alive: bool,
    fg: Option<rustix::termios::Pid>,
) -> Result<SignalTargets, String> {
    let mut targets = SignalTargets::default();
    if root_pid <= 1 {
        return Ok(targets);
    }
    let self_pid = i32::try_from(std::process::id()).unwrap_or(0);
    let self_pgid = nix::unistd::getpgrp().as_raw();
    if alive {
        if let Some(fg) = fg {
            let raw = fg.as_raw_nonzero().get();
            if raw > 1 && raw != self_pgid {
                targets.pgids.insert(raw);
            }
        }
        if let Ok(raw) = i32::try_from(root_pid)
            && raw > 1
            && raw != self_pgid
        {
            targets.pgids.insert(raw);
        }
    }
    // Always scan session members (getsid == root_pid) so surviving children
    // are still found after the session leader exits; include ppid tree while
    // the leader is alive so children that called setsid() are also caught.
    for (dpid, dpgid) in crate::util::session_members_sync(root_pid, alive)? {
        if let Ok(raw_pgid) = i32::try_from(dpgid)
            && raw_pgid > 1
            && raw_pgid != self_pgid
            && (alive
                || nix::unistd::getsid(Some(Pid::from_raw(raw_pgid))).ok()
                    == i32::try_from(root_pid).ok().map(Pid::from_raw))
        {
            targets.pgids.insert(raw_pgid);
        } else if let Ok(raw_pid) = i32::try_from(dpid)
            && raw_pid > 1
            && raw_pid != self_pid
        {
            targets.pids.insert(raw_pid);
        }
    }
    Ok(targets)
}

/// Explicit outcome of Phase 1 terminal-safe PTY/tmux paste.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PasteOutcome {
    Pasted { settle: Duration },
    EmptySanitizedPayload,
}

/// Enforces a terminal-safe text policy at the Tier-2 PTY paste boundary:
/// strips raw ESC (`0x1b`), CSI/OSC/DCS escape sequences (including embedded
/// bracketed-paste end delimiters `\x1b[201~`), and C0/C1/DEL control chars so
/// untrusted notice bytes can never break out of bracketed paste or inject
/// terminal control actions before the Enter guard runs. Operates strictly on
/// UTF-8 character boundaries so valid multibyte UTF-8 text (e.g. Cyrillic or
/// emoji immediately after ESC) can never panic. Original queued notices remain
/// untouched for structured Tier-1 `wait`/`drain` delivery.
pub(crate) fn sanitize_pty_paste_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            i += 1;
            if i < bytes.len() {
                match bytes[i] {
                    b'[' => {
                        // CSI: ESC [ <params 0x20..=0x3f>* <final 0x40..=0x7e>
                        i += 1;
                        while i < bytes.len() && (0x20..=0x3f).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
                            i += 1;
                        }
                    }
                    b']' | b'P' | b'_' | b'^' | b'X' => {
                        // OSC/DCS/APC/PM/SOS terminated by BEL or ST (ESC \).
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    b if (0x20..=0x7e).contains(&b) => {
                        // Standard 2-byte ASCII escape sequence (e.g. ESC 7, ESC =, ESC c).
                        // Never consume a non-ASCII UTF-8 lead byte (>= 0x80).
                        i += 1;
                    }
                    _ => {}
                }
            }
            while i < bytes.len() && !text.is_char_boundary(i) {
                i += 1;
            }
            continue;
        }
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
        if ch == '\t' {
            out.push(' ');
        } else if ch == '\n' {
            out.push('\n');
        } else if ch.is_control() {
            // Drop C0 (0x00..=0x1f), DEL (0x7f), and C1 (U+0080..=U+009F).
        } else {
            out.push(ch);
        }
    }
    out
}

/// Translates control-key tokens (`<Down>`, `<Esc>`, `<C-c>`, ...) into bytes;
/// a trailing newline submits with a carriage return.
pub(crate) fn translate_keys(payload: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        if rest.starts_with('<')
            && let Some(end) = rest.find('>') {
                let token = rest[1..end].to_ascii_lowercase();
                let bytes: Option<&[u8]> = match token.as_str() {
                    "down" => Some(b"\x1b[B"),
                    "up" => Some(b"\x1b[A"),
                    "left" => Some(b"\x1b[D"),
                    "right" => Some(b"\x1b[C"),
                    "enter" | "cr" => Some(b"\r"),
                    "esc" | "escape" => Some(b"\x1b"),
                    "tab" => Some(b"\t"),
                    "c-c" | "ctrl-c" => Some(b"\x03"),
                    "c-u" | "ctrl-u" => Some(b"\x15"),
                    "c-d" | "ctrl-d" => Some(b"\x04"),
                    _ => None,
                };
                if let Some(bytes) = bytes {
                    out.extend_from_slice(bytes);
                    rest = &rest[end + 1..];
                    continue;
                }
            }
        let mut chars = rest.chars();
        if let Some(ch) = chars.next() {
            if ch == '\n' {
                out.push(b'\r');
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
        rest = chars.as_str();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{
        fcntl::{FcntlArg, FdFlag, fcntl},
        pty::{Winsize, openpty},
    };
    use std::{os::fd::AsRawFd, process::Stdio};

    #[test]
    fn ring_overflow_resumes_after_ground_newline() {
        let mut ring = Ring {
            cap: 12,
            ..Ring::default()
        };
        ring.push(b"prefix\x1b[31");
        ring.push(b"\nmold\n");
        ring.push(b"kept\n");
        assert_eq!(ring.snapshot(), b"kept\n");

        // A large push discards both the old ring and part of the new input.
        ring.push(b"\x1bPdiscard\n\x1b[2J\nnot-yet\x1b\\\nnext\n");
        assert_eq!(ring.snapshot(), b"next\n");
    }

    #[test]
    fn ring_overflow_without_newlines_starts_at_a_safe_boundary() {
        let mut ring = Ring {
            cap: 6,
            ..Ring::default()
        };
        ring.push("あtail".as_bytes());
        assert_eq!(ring.snapshot(), b"tail");

        ring.push(b"\x1b[31mtail");
        assert!(ring.snapshot().is_empty());
        ring.push(b"\x1b]title has no terminator");
        assert!(ring.snapshot().is_empty());
    }

    #[test]
    fn replay_keeps_the_latest_clear_cluster_and_closes_sync() {
        let raw = b"obsolete\x1b[2Jold\x1b[?2026h\x1b[?25l\x1b[3J\x1b[1;1H\x1b[2J\x1b[Hlatest";
        assert!(contains_full_screen_clear(raw));
        assert_eq!(
            normalize_attach_replay(raw),
            b"\x1b[?2026h\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[?25l\x1b[1;1H\x1b[2J\x1b[Hlatest\x1b[?2026l"
        );
        let already_reset = b"\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[2Jlatest";
        assert_eq!(normalize_attach_replay(already_reset), already_reset);
        let reset_in_sync = b"\x1b[?2026h\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[2Jlatest\x1b[?2026l";
        assert_eq!(normalize_attach_replay(reset_in_sync), reset_in_sync);
        assert_eq!(
            normalize_attach_replay(b"old\x1bcnew"),
            b"\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1bcnew"
        );
    }

    #[test]
    fn replay_strips_scrollback_erase_and_preserves_visible_output() {
        assert_eq!(
            normalize_attach_replay(b"\x1b[44m\x1b(0\x1b[?7l\x1b[2Jhello\x1b[3Jworld"),
            b"\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[2Jhelloworld"
        );
        assert_eq!(
            normalize_attach_replay(b"\x1b[2Jhello\x1b[3Jworld"),
            b"\x1b[0m\x1b(B\x1b[?7h\x1b[r\x1b[2Jhelloworld"
        );
        assert_eq!(normalize_attach_replay(b"\x1b[3Jworld"), b"world");
        let raw = b"one\r\ntwo\r\n\x1b[3Jworld";
        assert!(!contains_full_screen_clear(raw));
        assert_eq!(normalize_attach_replay(raw), b"one\r\ntwo\r\nworld");
    }

    #[test]
    fn replay_preserves_plain_scrollback_and_ignores_control_string_payloads() {
        let raw = b"one\r\ntwo\x1b[J\x1b[K\r\n\x1b]title\x1b[3J\x1b[?2026h\x07\x1bP\x07\x1bc\x1b[2J\x1b\\\x1b_\x1b[3J\x1b\\\x1b^\x1b[2J\x1b\\\x1bX\x1bc\x1b\\";
        assert!(!contains_full_screen_clear(raw));
        assert_eq!(normalize_attach_replay(raw), raw);
        let raw = b"line\x1b[?2026h\r\n\x1b]title\x1b[?2026l\x07";
        assert_eq!(
            normalize_attach_replay(raw),
            [raw.as_slice(), SYNC_END].concat()
        );
        let raw = b"\x1b[2J\x1b]title\x1b[3J\x07latest";
        assert_eq!(normalize_attach_replay(raw), [REPLAY_RESET, raw].concat());
    }

    /// Lists every fd >= 3 that is a terminal, as seen by a `/bin/sh` child,
    /// and verifies controlling-TTY access (`/dev/tty`, `TTY`, `TPGID`).
    const SCAN: &str = "[ -t 0 ] && echo STDIN-IS-TTY; \
        : </dev/tty && echo HAS-CTTY; \
        ps -o tty=,tpgid= -p $$ | awk '{print \"PS:\" $1 \":\" $2}'; \
        for f in /dev/fd/*; do n=${f##*/}; \
        if [ \"$n\" -ge 3 ] 2>/dev/null && [ -t \"$n\" ]; then echo TTYFD:$n; fi; done; \
        echo FDSCAN-DONE";

    fn winsize() -> Winsize {
        Winsize {
            ws_row: 24,
            ws_col: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    #[tokio::test]
    async fn nonblocking_pty_round_trip_after_idle() -> Result<(), Box<dyn std::error::Error>> {
        let spec = StartSpec {
            command: vec![
                "/bin/sh".into(), "-c".into(),
                "IFS= read -r line; printf 'received-%s' \"$line\"".into(),
            ],
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let flags = fcntl(session.resize_fd.as_raw_fd(), FcntlArg::F_GETFL)?;
        assert!(OFlag::from_bits_retain(flags).contains(OFlag::O_NONBLOCK));
        tokio::time::sleep(Duration::from_millis(300)).await;
        session.write_input(b"round-trip\n")?;
        let mut drained = session.reader_done();
        tokio::time::timeout(Duration::from_secs(3), drained.wait_for(|done| *done)).await??;
        assert!(String::from_utf8_lossy(&session.replay()).contains("received-round-trip"));
        Ok(())
    }

    #[tokio::test]
    async fn blocked_pty_reports_stall_and_bounds_input_until_stop() -> Result<(), Box<dyn std::error::Error>> {
        let spec = StartSpec {
            command: vec![
                "/bin/sh".into(), "-c".into(),
                "/bin/stty raw -echo; echo READY; exec /bin/sleep 15".into(),
            ],
            ..StartSpec::default()
        };
        let (events, mut warnings) = tokio::sync::mpsc::unbounded_channel();
        let notify: StallCallback = Arc::new(move |elapsed, queued| {
            let _ = events.send((elapsed, queued));
        });
        let session = NativeSession::start_with_stall_callback(&spec, Some(notify))?;
        let result = async {
            tokio::time::timeout(Duration::from_secs(3), async {
                while !String::from_utf8_lossy(&session.replay()).contains("READY") {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await?;
            session.write_input(&vec![b'x'; 1024 * 1024])?;
            let deadline = PTY_WRITE_STALL_WARN + Duration::from_secs(3);
            let (elapsed, queued) = tokio::time::timeout(deadline, warnings.recv())
                .await?
                .ok_or("stall callback closed")?;
            assert!(elapsed >= PTY_WRITE_STALL_WARN);
            assert_eq!(queued, 0); // The sole item is in flight.
            for _ in 0..PTY_INPUT_CAPACITY {
                session.write_input(b"q")?;
            }
            for _ in 0..8 {
                let err = session.write_input(b"q").err().ok_or("accepted input beyond capacity")?;
                assert_eq!(err.code(), "pty_write_stalled");
            }
            assert_eq!(session.queued.load(Ordering::Acquire), PTY_INPUT_CAPACITY);
            assert!(warnings.try_recv().is_err(), "queue-full reports must also be rate-limited");
            Ok::<(), Box<dyn std::error::Error>>(())
        }.await;
        tokio::time::timeout(Duration::from_secs(3), session.stop(Duration::from_millis(300))).await??;
        assert!(!session.is_alive());
        result
    }

    // Claim: both descriptors returned by `open_pty_cloexec` carry
    // FD_CLOEXEC, and a NativeSession workload gets a real controlling
    // terminal (setsid + TIOCSCTTY, non-`??` TTY, TPGID > 0) with zero
    // inherited terminal fds >= 3. Negative control: raw `openpty` (no CLOEXEC)
    // does report leaked terminal fds, so the detector can fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_child_inherits_no_pty_fds() -> Result<(), Box<dyn std::error::Error>> {
        let (pty, pts) = open_pty_cloexec(24, 200)?;
        for fd in [pty.as_raw_fd(), pts.as_raw_fd()] {
            let flags = FdFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFD)?);
            assert!(flags.contains(FdFlag::FD_CLOEXEC), "fd {fd} lacks FD_CLOEXEC");
        }
        drop(pts);
        drop(pty);

        let spec = StartSpec {
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), SCAN.to_owned()],
            rows: 24,
            cols: 200,
            scrollback_lines: 1000,
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let mut exited = session.exited();
        tokio::time::timeout(Duration::from_secs(10), exited.wait_for(|e| *e)).await??;
        let out = String::from_utf8_lossy(&session.replay()).into_owned();
        assert!(out.contains("FDSCAN-DONE"), "scan incomplete: {out:?}");
        assert!(out.contains("STDIN-IS-TTY"), "scan cannot see the slave: {out:?}");
        assert!(out.contains("HAS-CTTY"), "child lacks controlling /dev/tty: {out:?}");
        let ps_line = out
            .lines()
            .find_map(|line| line.trim().strip_prefix("PS:"))
            .ok_or("missing PS line")?;
        let mut parts = ps_line.split(':');
        let tty = parts.next().unwrap_or("");
        let tpgid: i64 = parts.next().unwrap_or("0").trim().parse().unwrap_or(0);
        assert!(
            !tty.is_empty() && tty != "??" && tty != "?",
            "child lacks controlling TTY name: {ps_line:?} in {out:?}"
        );
        assert!(tpgid > 0, "child TPGID must be > 0, got {tpgid} in {out:?}");
        assert!(!out.contains("TTYFD:"), "PTY fds leaked into the child: {out:?}");

        let raw = openpty(Some(&winsize()), None)?;
        let control = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(SCAN)
            .stdin(Stdio::null())
            .output()?;
        drop(raw);
        let text = String::from_utf8_lossy(&control.stdout);
        assert!(text.contains("FDSCAN-DONE"));
        assert!(text.contains("TTYFD:"), "control spawn should inherit raw openpty fds: {text:?}");
        Ok(())
    }

    // Regression test for BUG-003 (P0-A): a wrapper child spawns a nested TUI
    // child in a SEPARATE process group (child_pgid != wrapper_pgid, matching
    // `haligward run` -> `agy`). The nested child must inherit a real
    // controlling terminal, receive SIGWINCH and read updated TIOCGWINSZ on
    // both initial resize (45x201) and live resize (60x220), and be cleanly
    // terminated by `stop()`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_nested_separate_pgid_child_receives_sigwinch_and_winsize()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
import fcntl, os, signal, struct, subprocess, sys, termios, time

def winsize():
    buf = fcntl.ioctl(0, termios.TIOCGWINSZ, b'\x00' * 8)
    r, c, _, _ = struct.unpack('HHHH', buf)
    return r, c

pid = os.fork()
if pid == 0:
    os.setpgrp()
    # Verify /dev/tty controlling terminal is openable in the nested child.
    fd = os.open('/dev/tty', os.O_RDONLY)
    os.close(fd)
    def on_winch(_sig, _frame):
        r, c = winsize()
        sys.stdout.write(f'WINCH:{r}x{c}\n')
        sys.stdout.flush()
    signal.signal(signal.SIGWINCH, on_winch)
    r, c = winsize()
    ps = subprocess.check_output(
        ['ps', '-o', 'tty=,tpgid=', '-p', str(os.getpid())], text=True
    ).strip().split()
    tty = ps[0] if len(ps) > 0 else '??'
    tpgid = ps[1] if len(ps) > 1 else '0'
    sys.stdout.write(
        f'NESTED:{os.getpid()}:{os.getpgrp()}:{os.getppid()}:{tty}:{tpgid}:{r}x{c}\n'
    )
    sys.stdout.flush()
    while True:
        time.sleep(10)
else:
    os.waitpid(pid, 0)
"#;
        let spec = StartSpec {
            command: vec!["python3".to_owned(), "-u".to_owned(), "-c".to_owned(), script.to_owned()],
            env: std::env::vars().collect(),
            rows: 40,
            cols: 120,
            scrollback_lines: 1000,
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let (initial, _, mut rx) = session.attach_snapshot();
        let mut collected = String::from_utf8_lossy(&initial).into_owned();

        async fn wait_for(
            needle: &str,
            buf: &mut String,
            rx: &mut broadcast::Receiver<Vec<u8>>,
        ) -> Result<(), String> {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !buf.contains(needle) {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(format!("timed out waiting for {needle:?}; output={buf:?}"));
                }
                match tokio::time::timeout(rem, rx.recv()).await {
                    Ok(Ok(chunk)) => buf.push_str(&String::from_utf8_lossy(&chunk)),
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => {}
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        return Err(format!(
                            "channel closed waiting for {needle:?}; output={buf:?}"
                        ));
                    }
                    Err(_) => {
                        return Err(format!("timed out waiting for {needle:?}; output={buf:?}"));
                    }
                }
            }
            Ok(())
        }

        wait_for("40x120", &mut collected, &mut rx).await?;
        let nested_line = collected
            .lines()
            .find_map(|l| l.trim().strip_prefix("NESTED:"))
            .ok_or_else(|| format!("missing NESTED line: {collected:?}"))?
            .to_owned();
        let fields: Vec<&str> = nested_line.split(':').collect();
        assert_eq!(fields.len(), 6, "bad NESTED line: {nested_line:?}");
        let nested_pid: i64 = fields[0].parse()?;
        let nested_pgid: i64 = fields[1].parse()?;
        let wrapper_pid: i64 = fields[2].parse()?;
        let tty = fields[3];
        let tpgid: i64 = fields[4].parse()?;
        assert_eq!(wrapper_pid, session.pid());
        assert_ne!(
            nested_pgid, wrapper_pid,
            "nested child must be in a separate PGID"
        );
        assert!(
            !tty.is_empty() && tty != "??" && tty != "?",
            "nested child lacks controlling TTY: {nested_line:?}"
        );
        assert!(tpgid > 0, "nested child TPGID must be > 0: {nested_line:?}");

        // Initial attach-style resize: 40x120 -> 45x201.
        session.resize(45, 201)?;
        wait_for("WINCH:45x201", &mut collected, &mut rx).await?;

        // Live resize: 45x201 -> 60x220.
        session.resize(60, 220)?;
        wait_for("WINCH:60x220", &mut collected, &mut rx).await?;

        // Clean stop must terminate BOTH wrapper and separate-PGID nested child.
        session.stop(Duration::from_secs(2)).await?;
        let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while crate::util::pid_alive(nested_pid)
            && tokio::time::Instant::now() < stop_deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !crate::util::pid_alive(nested_pid),
            "nested separate-PGID child {nested_pid} survived stop()"
        );
        Ok(())
    }

    // Regression test: `stop()` must still SIGKILL a resistant separate-PGID
    // descendant that ignores SIGHUP+SIGTERM even if the wrapper exits
    // immediately on SIGTERM (reparenting the descendant before escalation).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_stop_kills_resistant_separate_pgid_child_after_wrapper_exits()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
import os, signal, sys, time
pid = os.fork()
if pid == 0:
    os.setpgrp()
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    sys.stdout.write(f'RESISTANT:{os.getpid()}:{os.getpgrp()}\n')
    sys.stdout.flush()
    while True:
        time.sleep(10)
else:
    # Wrapper dies immediately on SIGTERM, reparenting the resistant child.
    os.waitpid(pid, 0)
"#;
        let spec = StartSpec {
            command: vec![
                "python3".to_owned(),
                "-u".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
            ],
            env: std::env::vars().collect(),
            rows: 24,
            cols: 80,
            scrollback_lines: 1000,
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let (initial, _, mut rx) = session.attach_snapshot();
        let mut out = String::from_utf8_lossy(&initial).into_owned();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !out.contains("RESISTANT:") {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for RESISTANT: {out:?}");
            if let Ok(Ok(chunk)) = tokio::time::timeout(rem, rx.recv()).await {
                out.push_str(&String::from_utf8_lossy(&chunk));
            }
        }
        let line = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("RESISTANT:"))
            .ok_or("missing RESISTANT line")?;
        let resistant_pid: i64 = line.split(':').next().unwrap_or("0").parse()?;
        assert!(resistant_pid > 1);

        session.stop(Duration::from_millis(300)).await?;
        assert!(
            !crate::util::pid_alive(resistant_pid),
            "resistant separate-PGID child {resistant_pid} survived stop() after wrapper exit"
        );
        Ok(())
    }

    // Regression test: oversized client resize frames (e.g. 65535x65535) must
    // fail closed with `invalid_window_size` before allocating a multi-GiB VT.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_resize_rejects_oversized_dimensions() -> Result<(), Box<dyn std::error::Error>> {
        let spec = StartSpec {
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), "sleep 5".to_owned()],
            rows: 24,
            cols: 80,
            scrollback_lines: 1000,
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let err = session.resize(u16::MAX, u16::MAX).err().ok_or("expected error")?;
        assert_eq!(err.code(), "invalid_window_size");
        let err_zero = session.resize(0, 80).err().ok_or("expected error")?;
        assert_eq!(err_zero.code(), "invalid_window_size");
        session.stop(Duration::from_secs(2)).await?;
        Ok(())
    }

    // Regression test: when the PTY session leader wrapper exits ON ITS OWN
    // leaving a separate-PGID child behind (`job &; exit`), `stop()` must NOT
    // return early on `exited == true` — it must still find and terminate the
    // surviving session member via `getsid(pid) == root_pid`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pty_stop_kills_orphan_after_wrapper_exits_on_its_own()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
import os, signal, sys, time
pid = os.fork()
if pid == 0:
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.setpgrp()
    sys.stdout.write(f'ORPHAN:{os.getpid()}:{os.getpgrp()}:{os.getsid(0)}\n')
    sys.stdout.flush()
    while True:
        time.sleep(10)
else:
    time.sleep(0.15)
    os._exit(0)
"#;
        let spec = StartSpec {
            command: vec![
                "python3".to_owned(),
                "-u".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
            ],
            env: std::env::vars().collect(),
            rows: 24,
            cols: 80,
            scrollback_lines: 1000,
            ..StartSpec::default()
        };
        let session = NativeSession::start(&spec)?;
        let (initial, _, mut rx) = session.attach_snapshot();
        let mut out = String::from_utf8_lossy(&initial).into_owned();
        let mut exited = session.exited();
        tokio::time::timeout(Duration::from_secs(10), exited.wait_for(|e| *e)).await??;
        while !out.contains("ORPHAN:") {
            match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                Ok(Ok(chunk)) => out.push_str(&String::from_utf8_lossy(&chunk)),
                _ => break,
            }
        }
        let line = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("ORPHAN:"))
            .ok_or_else(|| format!("missing ORPHAN line: {out:?}"))?;
        let orphan_pid: i64 = line.split(':').next().unwrap_or("0").parse()?;
        assert!(orphan_pid > 1);
        assert!(
            crate::util::pid_alive(orphan_pid),
            "orphan should still be alive after wrapper exited on its own"
        );

        session.stop(Duration::from_millis(300)).await?;
        assert!(
            !crate::util::pid_alive(orphan_pid),
            "orphan separate-PGID child {orphan_pid} survived stop() after wrapper self-exit"
        );
        Ok(())
    }

    #[test]
    fn bracketed_paste_tracker_handles_combined_split_osc_and_ris() {
        let mut tracker = BracketedPasteTracker::default();
        assert!(!tracker.is_active());

        // Standalone enable/disable split byte-by-byte across chunk boundaries.
        for &b in b"\x1b[?2004h" {
            tracker.feed(&[b]);
        }
        assert!(tracker.is_active());
        for &b in b"\x1b[?2004l" {
            tracker.feed(&[b]);
        }
        assert!(!tracker.is_active());

        // Combined private-mode CSIs split across chunks.
        tracker.feed(b"\x1b[?25;20");
        assert!(!tracker.is_active());
        tracker.feed(b"04h");
        assert!(tracker.is_active());
        tracker.feed(b"\x1b[?1004;2004");
        assert!(tracker.is_active());
        tracker.feed(b"l");
        assert!(!tracker.is_active());

        // Spoofed DECSET inside OSC/DCS strings and non-matching CSIs are ignored.
        tracker.feed(b"\x1b]0;title \x1b[?2004h\x07\x1bP\x1b[?2004h\x1b\\\x1b[2004h\x1b[?20040h\x1b[?2004$p");
        assert!(!tracker.is_active());

        // RIS (\x1bc) resets active DECSET 2004.
        tracker.feed(b"\x1b[?2004;1004h");
        assert!(tracker.is_active());
        tracker.feed(b"\x1bc");
        assert!(!tracker.is_active());

        // Ring retains live DECSET 2004 even after boot bytes overflow scrollback.
        let mut ring = Ring {
            cap: 32,
            ..Ring::default()
        };
        ring.push(b"\x1b[?25;2004h");
        ring.push(&[b'a'; 128]);
        assert!(ring.bracketed_paste());

        // Replay normalization strips boot ?2004h before \x1b[2J -> restored once.
        let raw = b"\x1b[?2004hboot\x1b[2J\x1b[Hprompt";
        let mut replay = normalize_attach_replay(raw);
        assert!(!replay.windows(BRACKETED_PASTE_ENABLE.len()).any(|w| w == BRACKETED_PASTE_ENABLE));
        ensure_replay_bracketed_paste(&mut replay, b"", b"", true);
        assert!(replay.ends_with(BRACKETED_PASTE_ENABLE));

        // No duplicate when replay already ends with ?2004h active.
        let before_len = replay.len();
        ensure_replay_bracketed_paste(&mut replay, b"", b"", true);
        assert_eq!(replay.len(), before_len);

        // Not emitted when child disabled ?2004l.
        let mut disabled = normalize_attach_replay(b"\x1b[?2004hboot\x1b[2J\x1b[?2004lprompt");
        ensure_replay_bracketed_paste(&mut disabled, b"", b"", false);
        assert!(!disabled.windows(BRACKETED_PASTE_ENABLE.len()).any(|w| w == BRACKETED_PASTE_ENABLE));
    }
}
