//! `host.sock` / TLS 1.3 control server (`HS-RSHELL-004`): peer ACL, 32-slot
//! RPC semaphore (released before streaming `wait`/`attach`), closed 26-op
//! dispatch, Tier-1 two-phase `wait`, native PTY `attach`, and `run_host`.

use crate::{
    HostConfig, TransportError,
    host::{DeliveryClaimToken, Host, Interactive, WaitClaim},
    ipc::{self, AuthenticatedIo, BoxIo, ListenAcl},
    pty::{
        BracketedPasteTracker, contains_full_screen_clear, ensure_replay_bracketed_paste,
        normalize_attach_replay,
    },
    util::coded,
};
use sanctuary_wire::{
    AttachFrame, ControlOp, GoBytes, GoSlice, MAX_CONCURRENT_RPC, MAX_FRAME_BYTES, Request,
    Response, State, WaitAck, WireAccessMode,
};
use std::{
    collections::VecDeque,
    os::unix::fs::DirBuilderExt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, BufReader, ReadHalf},
    net::{TcpListener, UnixListener},
    sync::{
        Notify, OwnedSemaphorePermit, Semaphore, broadcast, broadcast::error::RecvError, mpsc,
        watch,
    },
    time::{Instant, sleep_until},
};

/// Tracks active streaming `wait` and `drain` connections independently of the
/// bounded RPC semaphore so orderly daemon shutdown waits for every stream to
/// settle its in-flight ACK or flush its terminal `"shutdown"` frame before the
/// process closes storage and exits.
#[derive(Default)]
pub(super) struct StreamTracker {
    active: AtomicUsize,
    idle: Notify,
}

struct StreamGuard {
    tracker: Arc<StreamTracker>,
}

impl StreamTracker {
    fn enter(self: &Arc<Self>) -> StreamGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        StreamGuard {
            tracker: Arc::clone(self),
        }
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.idle.notify_waiters();
        }
    }
}

const ATTACH_CHUNK: usize = 32 * 1024;
const ATTACH_QUEUE_FRAMES: usize = 64;
const ATTACH_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
const ATTACH_WRITE_TIMEOUT_DEFAULT: Duration = Duration::from_secs(30);
const RESIZE_SETTLE_MAX: Duration = Duration::from_millis(80);
const RESIZE_SETTLE_QUIET: Duration = Duration::from_millis(15);
const RESIZE_SETTLE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

fn io_timeout(host: &Host) -> Duration {
    if host.cfg.io_timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        host.cfg.io_timeout
    }
}

fn attach_write_timeout(host: &Host) -> Duration {
    if host.cfg.attach_write_timeout.is_zero() {
        io_timeout(host).max(ATTACH_WRITE_TIMEOUT_DEFAULT)
    } else {
        host.cfg.attach_write_timeout
    }
}

pub(crate) fn error_code(e: &TransportError) -> String {
    match e {
        TransportError::Coded { code, message } if message.starts_with(&format!("{code}:")) => {
            message.clone()
        }
        other => other.code().to_owned(),
    }
}

fn response(code: impl Into<String>, state: State) -> Response {
    Response {
        code: code.into(),
        state,
        ..Response::default()
    }
}

/// Trims `resp.runner.data` so an `observe` `Response` is guaranteed to encode
/// within `MAX_FRAME_BYTES` (avoiding `frame_too_large` -> socket EOF ->
/// `host_response_unknown`).
///
/// - Native interactive replay (`keep_tail == true`): retains the newest UTF-8-
///   aligned tail of `session.replay()`.
/// - Headless `output_log` (`keep_tail == false`): retains the longest prefix
///   from `start_offset`, setting `offset = start_offset + taken` and
///   `at_tail = false` so callers can stream incrementally.
pub(crate) fn bound_observe_response(
    mut resp: Response,
    keep_tail: bool,
    start_offset: i64,
) -> Response {
    resp = bound_response(resp);
    if ipc::encode(&resp).is_ok() {
        return resp;
    }
    let Some(runner) = resp.runner.as_mut() else {
        return resp;
    };
    let raw = std::mem::take(&mut runner.data).0.unwrap_or_default();
    if raw.is_empty() {
        return resp;
    }
    if !keep_tail {
        runner.at_tail = false;
    }
    let base_len = match ipc::encode(&resp) {
        Ok(frame) => frame.len(),
        Err(_) => {
            resp.state = crate::host::compact_wait_offer_state(
                &resp.state,
                usize::try_from(resp.state.wait_subscribers).unwrap_or(0),
                resp.state.background_work,
            );
            match ipc::encode(&resp) {
                Ok(frame) => frame.len(),
                Err(_) => return resp,
            }
        }
    };
    // Leave small margin for `offset` digit changes and base64 padding.
    let avail_b64 = MAX_FRAME_BYTES.saturating_sub(base_len.saturating_add(32));
    let mut cap = (avail_b64 / 4).saturating_mul(3).min(raw.len());
    loop {
        let slice = if keep_tail {
            let mut from = raw.len().saturating_sub(cap);
            while from < raw.len() && (raw[from] & 0xc0) == 0x80 {
                from += 1;
            }
            &raw[from..]
        } else {
            &raw[..cap]
        };
        if let Some(r) = resp.runner.as_mut() {
            r.data = GoBytes::from(slice.to_vec());
            if !keep_tail {
                r.offset = start_offset.saturating_add(i64::try_from(slice.len()).unwrap_or(0));
                r.at_tail = slice.len() == raw.len();
            }
        }
        if ipc::encode(&resp).is_ok() || cap == 0 {
            return resp;
        }
        cap = cap.saturating_sub(256);
    }
}

fn bound_response(mut resp: Response) -> Response {
    if ipc::encode(&resp).is_ok() {
        return resp;
    }
    if resp.state.program_status.is_some() {
        resp.state.program_status = None;
        if ipc::encode(&resp).is_ok() {
            return resp;
        }
    }
    if !resp.state.ingress.is_empty() {
        resp.state.ingress = GoSlice::default();
    }
    resp
}

async fn send<W: AsyncWrite + Unpin, T: serde::Serialize>(
    w: &mut W,
    value: &T,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, ipc::write_frame(w, value)).await,
        Ok(Ok(()))
    )
}

async fn send_raw<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8], timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, async {
            w.write_all(frame).await?;
            w.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

async fn send_bounded_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: Response,
    timeout: Duration,
) -> bool {
    let resp = bound_response(resp);
    send(w, &resp, timeout).await
}

async fn send_attach<W: AsyncWrite + Unpin, T: serde::Serialize>(
    w: &mut W,
    value: &T,
    timeout: Duration,
) -> Result<(), &'static str> {
    match tokio::time::timeout(timeout, ipc::write_frame(w, value)).await {
        Ok(Ok(())) => Ok(()),
        Err(_) => Err("send_timeout"),
        Ok(Err(_)) => Err("eof"),
    }
}

fn resolve_consumer_auth(
    req: &Request,
    peer: ipc::VerifiedPeer,
) -> Result<Option<crate::host::ConsumerAuth>, &'static str> {
    if req.consumer_id.is_empty() {
        return Ok(None);
    }
    if !sanctuary_wire::is_scalar(&req.consumer_id) {
        return Err("invalid_request");
    }
    let Some(peer_pid) = peer.same_uid_pid() else {
        return Err("peer_refused");
    };
    Ok(Some(crate::host::ConsumerAuth {
        consumer_id: req.consumer_id.clone(),
        peer_pid,
        expected_session_id: req.expected_session_id.clone(),
    }))
}

/// Closed 31-op dispatch for non-streaming requests.
pub(crate) async fn execute(
    host: &Arc<Host>,
    req: &Request,
    peer: ipc::VerifiedPeer,
) -> Response {
    let state = host.snapshot();
    let Some(op) = req.parsed_op() else {
        return response("unsupported_operation", state);
    };
    let read_only = matches!(
        op,
        ControlOp::Status
            | ControlOp::Observe
            | ControlOp::GoalStatus
            | ControlOp::HookList
            | ControlOp::ReminderList
            | ControlOp::ModelStatus
    );
    let consumer_op = matches!(
        op,
        ControlOp::ConsumerAcquire
            | ControlOp::ConsumerReconcile
            | ControlOp::ConsumerComplete
            | ControlOp::ConsumerRelease
    );
    if consumer_op {
        if host.is_shutting_down() {
            return response("host_unavailable", state);
        }
        let Some(peer_pid) = peer.same_uid_pid() else {
            return response("peer_refused", state);
        };
        let code = match op {
            ControlOp::ConsumerAcquire => match host.op_consumer_acquire(req, peer_pid).await {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerReconcile => match host.op_consumer_reconcile(req, peer_pid) {
                Ok(true) => "acked".to_owned(),
                Ok(false) => "unacked".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerComplete => match host.op_consumer_complete(req, peer_pid) {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerRelease => match host.op_consumer_release(req, peer_pid) {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            _ => "unsupported_operation".to_owned(),
        };
        return response(code, host.snapshot());
    }
    if !read_only && (req.execution != state.execution || req.epoch != state.epoch) {
        return response("stale_session", state);
    }
    if !read_only && host.is_shutting_down() {
        return response("host_unavailable", state);
    }
    let mut runner = None;
    let mut observe_bounds = None;
    let mut interrupted = Vec::new();
    let result: Result<(), TransportError> = match op {
        ControlOp::Status => {
            host.refresh_startup_attachments();
            Ok(())
        }
        ControlOp::GoalStatus
        | ControlOp::HookList
        | ControlOp::ReminderList
        | ControlOp::ModelStatus => Ok(()),
        ControlOp::Observe => {
            let (obs, is_native, start) = host.op_observe(req.offset);
            runner = Some(obs);
            observe_bounds = Some((is_native, start));
            Ok(())
        }
        ControlOp::Enqueue => host.op_enqueue(req).await.map(|p| interrupted = p),
        ControlOp::Hold => host.op_fence(false).await,
        ControlOp::Release => host.op_fence(true).await,
        ControlOp::Stop => match host.op_stop().await {
            Ok(r) => {
                let stopped = r.code == "stopped";
                runner = Some(r);
                if stopped {
                    Ok(())
                } else {
                    Err(coded("stop_unknown"))
                }
            }
            Err(_) => Err(coded("stop_unknown")),
        },
        ControlOp::GoalSet => host.op_goal_set(req),
        ControlOp::GoalClear => host.op_goal_clear(req),
        ControlOp::GoalAdvance => host.op_goal_advance(req).await,
        ControlOp::SwitchMode => host.op_switch_mode(req).await,
        ControlOp::HookAdd => host.op_hook_add(req),
        ControlOp::HookRemove => host.op_hook_remove(&req.hook_id),
        ControlOp::HookClear => host.op_hook_clear(),
        ControlOp::ReminderAdd => host.op_reminder_add(req),
        ControlOp::ReminderRemove => host.op_reminder_remove(&req.reminder_id),
        ControlOp::ReminderClear => host.op_reminder_clear(),
        ControlOp::ModelSet => host.op_model_set(req.model_ctrl.as_ref()),
        ControlOp::ModelRevert => host.op_model_revert(),
        ControlOp::Freeze => host.op_freeze(&req.reason).await,
        ControlOp::Unfreeze => host.op_unfreeze().await,
        ControlOp::Wait
        | ControlOp::Drain
        | ControlOp::Attach
        | ControlOp::ConsumerAcquire
        | ControlOp::ConsumerReconcile
        | ControlOp::ConsumerComplete
        | ControlOp::ConsumerRelease => Err(coded("unsupported_operation")),
    };
    let code = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) => error_code(&e),
    };
    let resp = Response {
        code,
        state: host.snapshot(),
        runner,
        wait_delivery: None,
        interrupted_pids: if interrupted.is_empty() {
            GoSlice::default()
        } else {
            GoSlice::from(interrupted)
        },
        tls_host_public_key: if matches!(op, ControlOp::Status) {
            host.tls_host_public_key()
        } else {
            None
        },
    };
    if let Some((is_native, start)) = observe_bounds {
        bound_observe_response(resp, is_native, start)
    } else {
        resp
    }
}

/// One control connection (UDS after peer ACL, or authenticated TLS).
pub(super) async fn handle(
    host: Arc<Host>,
    io: AuthenticatedIo,
    permit: OwnedSemaphorePermit,
    wait_streams: Arc<StreamTracker>,
) {
    let timeout = io_timeout(&host);
    let (stream, peer) = io.into_parts();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let frame = match tokio::time::timeout(timeout, ipc::read_frame(&mut reader)).await {
        Ok(Ok(Some(frame))) => frame,
        Ok(Err(e)) => {
            send(&mut w, &response(error_code(&e), State::default()), timeout).await;
            return;
        }
        _ => return,
    };
    let req: Request = match ipc::decode_request(&frame) {
        Ok(req) => req,
        Err(_) => {
            send(&mut w, &response("invalid_frame", State::default()), timeout).await;
            return;
        }
    };
    match req.parsed_op() {
        Some(ControlOp::Wait) => {
            let _stream_guard = wait_streams.enter();
            drop(permit);
            serve_wait(host, reader, w, req, peer).await;
        }
        Some(ControlOp::Drain) => {
            let _stream_guard = wait_streams.enter();
            drop(permit);
            serve_drain(host, reader, w, req, peer).await;
        }
        Some(ControlOp::Attach) => {
            drop(permit);
            serve_attach(host, reader, w, req).await;
        }
        _ => {
            let resp = execute(&host, &req, peer).await;
            send_bounded_response(&mut w, resp, timeout).await;
            drop(permit);
        }
    }
}

struct WaiterGuard {
    host: Arc<Host>,
    id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.host.unregister_waiter(self.id);
    }
}

struct ClaimTokenGuard {
    host: Arc<Host>,
    token: Option<DeliveryClaimToken>,
}

impl ClaimTokenGuard {
    fn new(host: Arc<Host>, token: DeliveryClaimToken) -> Self {
        Self {
            host,
            token: Some(token),
        }
    }

    fn ack_ex(
        mut self,
        delivery_id: &str,
        items: &[sanctuary_wire::InteractiveQueueItem],
        expected_epoch: u64,
        ack_item: Option<(&str, u64)>,
        consumer: Option<&crate::host::ConsumerAuth>,
    ) -> Result<(), TransportError> {
        let token = self.token.take().ok_or_else(|| coded("claim_not_owned"))?;
        self.host
            .ack_wait_ex(token, delivery_id, items, expected_epoch, ack_item, consumer)
    }
}

impl Drop for ClaimTokenGuard {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.host.release_claim(token);
        }
    }
}

fn spawn_frame_reader(
    mut reader: BufReader<ReadHalf<BoxIo>>,
) -> (mpsc::Receiver<Vec<u8>>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        while let Ok(Some(frame)) = ipc::read_frame(&mut reader).await {
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    (rx, task)
}

fn spawn_attach_frame_reader(
    mut reader: BufReader<ReadHalf<BoxIo>>,
) -> (
    mpsc::Receiver<Result<Vec<u8>, &'static str>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        loop {
            match ipc::read_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = tx.send(Err("decode_err")).await;
                    break;
                }
            }
        }
    });
    (rx, task)
}

/// Nonblocking two-phase `drain`: immediately claims one bounded batch if
/// queued, requires `WaitAck` before removing claimed items, and returns
/// `"empty"` immediately when nothing is claimable.
async fn serve_drain<W: AsyncWrite + Unpin>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
    peer: ipc::VerifiedPeer,
) {
    let timeout = io_timeout(&host);
    let compact = host.compact_control_snapshot();
    if !req.execution.is_empty() && req.execution != compact.execution {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if req.epoch > 0 && req.epoch != compact.epoch {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if host.is_shutting_down() || host.is_poisoned() {
        send_bounded_response(&mut w, response("host_unavailable", compact), timeout).await;
        return;
    }
    let consumer = match resolve_consumer_auth(&req, peer) {
        Ok(c) => c,
        Err(code) => {
            send_bounded_response(&mut w, response(code, compact), timeout).await;
            return;
        }
    };
    let offer = match host.claim_for_drain_with_options(
        req.wait_max_items,
        req.epoch,
        consumer.as_ref(),
    ) {
        Ok(Some(offer)) => offer,
        Ok(None) => {
            send_bounded_response(
                &mut w,
                response("empty", host.compact_control_snapshot()),
                timeout,
            )
            .await;
            return;
        }
        Err(code) => {
            send_bounded_response(
                &mut w,
                response(code, host.compact_control_snapshot()),
                timeout,
            )
            .await;
            return;
        }
    };
    let claim_guard = ClaimTokenGuard::new(host.clone(), offer.token);
    let (mut frames, reader_task) = spawn_frame_reader(reader);
    // Bound offer write + ACK receipt under ONE shared `io_timeout` deadline so
    // an active drain always settles strictly within shutdown's wait budget.
    let drain_deadline = tokio::time::Instant::now() + timeout;
    let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !send_raw(&mut w, &offer.frame, remaining).await {
        reader_task.abort();
        return;
    }
    if let Ok(Some(frame)) = tokio::time::timeout_at(drain_deadline, frames.recv()).await
        && let Ok(ack) = ipc::decode::<WaitAck>(&frame)
        && ack.delivery_id == offer.delivery.delivery_id
    {
        let ack_item = (!ack.item_id.is_empty() || ack.item_rev > 0)
            .then_some((ack.item_id.as_str(), ack.item_rev));
        let code = match claim_guard.ack_ex(
            &offer.delivery.delivery_id,
            &offer.delivery.items,
            req.epoch,
            ack_item,
            consumer.as_ref(),
        ) {
            Ok(()) => "acked".to_owned(),
            Err(e) => error_code(&e),
        };
        send_bounded_response(&mut w, response(code, host.snapshot()), timeout).await;
    }
    reader_task.abort();
}

/// Tier-1 `wait`: deliver the queued interactive items, then require a
/// matching `WaitAck` before removing them. Unacked items are retained.
///
/// When `req.wait_stream` is `true`, emits an immediate `"armed"` frame after
/// waiter registration (before inspecting backlog) and stays registered across
/// ACKs to stream subsequent bounded batches until timeout, EOF, or shutdown.
async fn serve_wait<W: AsyncWrite + Unpin>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
    peer: ipc::VerifiedPeer,
) {
    let timeout = io_timeout(&host);
    let compact = host.compact_control_snapshot();
    if !req.execution.is_empty() && req.execution != compact.execution {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if req.epoch > 0 && req.epoch != compact.epoch {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    let consumer = match resolve_consumer_auth(&req, peer) {
        Ok(c) => c,
        Err(code) => {
            send_bounded_response(&mut w, response(code, compact), timeout).await;
            return;
        }
    };
    if req.wait_max_items == Some(0) || (consumer.is_some() && req.wait_max_items != Some(1)) {
        send_bounded_response(&mut w, response("invalid_request", compact), timeout).await;
        return;
    }
    let (id, notify) = match host.register_waiter_ex(req.epoch, consumer.as_ref()) {
        Ok(v) => v,
        Err(e) => {
            send_bounded_response(
                &mut w,
                response(error_code(&e), host.compact_control_snapshot()),
                timeout,
            )
            .await;
            return;
        }
    };
    let _guard = WaiterGuard {
        host: host.clone(),
        id,
    };
    if req.wait_stream
        && !send_bounded_response(
            &mut w,
            response("armed", host.compact_control_snapshot()),
            timeout,
        )
        .await
    {
        return;
    }
    let (mut frames, reader_task) = spawn_frame_reader(reader);
    let deadline = (req.wait_timeout_ms > 0).then(|| {
        let ms = u64::try_from(req.wait_timeout_ms).unwrap_or(0);
        tokio::time::Instant::now() + Duration::from_millis(ms).min(MAX_WAIT)
    });
    let mut shutdown = host.shutdown_rx();
    let mut bypass_burst = false;
    let mut final_flush_used = false;
    let timeout_state = |h: &Host| {
        if req.wait_stream {
            h.compact_control_snapshot()
        } else {
            h.snapshot()
        }
    };
    loop {
        if *shutdown.borrow() {
            if req.wait_stream {
                send_bounded_response(
                    &mut w,
                    response("shutdown", host.compact_control_snapshot()),
                    timeout,
                )
                .await;
            }
            break;
        }
        let expired = deadline.is_some_and(|d| tokio::time::Instant::now() >= d);
        if expired {
            if final_flush_used {
                send_bounded_response(&mut w, response("timeout", timeout_state(&host)), timeout)
                    .await;
                break;
            }
            // Unified expiry path: regardless of which `select!` branch woke
            // first, attempt the final eligible coalesced claim exactly once
            // before sending the terminal `"timeout"` frame.
            final_flush_used = true;
            bypass_burst = true;
        }
        let claim = host.claim_for_wait_with_options(
            bypass_burst,
            req.wait_max_items,
            req.epoch,
            consumer.as_ref(),
        );
        let was_final_flush = bypass_burst;
        bypass_burst = false;
        let burst_until = match claim {
            WaitClaim::Offer(offer) => {
                let claim_guard = ClaimTokenGuard::new(host.clone(), offer.token);
                let ack_timeout = deadline.map_or(timeout, |d| {
                    d.saturating_duration_since(tokio::time::Instant::now())
                        .max(Duration::from_millis(250))
                        .min(timeout)
                });
                if !send_raw(&mut w, &offer.frame, ack_timeout).await {
                    break;
                }
                let acked = match tokio::time::timeout(ack_timeout, frames.recv()).await {
                    Ok(Some(frame)) => match ipc::decode::<WaitAck>(&frame) {
                        Ok(ack) if ack.delivery_id == offer.delivery.delivery_id => {
                            let ack_item = (!ack.item_id.is_empty() || ack.item_rev > 0)
                                .then_some((ack.item_id.as_str(), ack.item_rev));
                            let code = match claim_guard.ack_ex(
                                &offer.delivery.delivery_id,
                                &offer.delivery.items,
                                req.epoch,
                                ack_item,
                                consumer.as_ref(),
                            ) {
                                Ok(()) => "acked".to_owned(),
                                Err(e) => error_code(&e),
                            };
                            let ok = code == "acked";
                            send_bounded_response(&mut w, response(code, host.snapshot()), timeout)
                                .await
                                && ok
                        }
                        _ => false,
                    },
                    _ => false,
                };
                if !req.wait_stream || !acked {
                    break;
                }
                if was_final_flush {
                    send_bounded_response(
                        &mut w,
                        response("timeout", timeout_state(&host)),
                        timeout,
                    )
                    .await;
                    break;
                }
                continue;
            }
            WaitClaim::CoalescingUntil(until) => Some(tokio::time::Instant::from_std(until)),
            WaitClaim::Exhausted => {
                send_bounded_response(
                    &mut w,
                    response("sequence_exhausted", host.compact_control_snapshot()),
                    timeout,
                )
                .await;
                break;
            }
            WaitClaim::Refused(code) => {
                send_bounded_response(
                    &mut w,
                    response(code, host.compact_control_snapshot()),
                    timeout,
                )
                .await;
                break;
            }
            WaitClaim::None => {
                if was_final_flush {
                    send_bounded_response(
                        &mut w,
                        response("timeout", timeout_state(&host)),
                        timeout,
                    )
                    .await;
                    break;
                }
                None
            }
        };
        let caller_sleep = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        let burst_sleep = async {
            match burst_until {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = notify.notified() => {}
            () = burst_sleep => {}
            frame = frames.recv() => {
                if frame.is_none() {
                    break;
                }
            }
            () = caller_sleep => {}
            () = crate::util::until_true(&mut shutdown) => {
                if req.wait_stream {
                    send_bounded_response(
                        &mut w,
                        response("shutdown", host.compact_control_snapshot()),
                        timeout,
                    )
                    .await;
                }
                break;
            }
        }
    }
    reader_task.abort();
}

struct AttachGuard {
    host: Arc<Host>,
}

impl Drop for AttachGuard {
    fn drop(&mut self) {
        self.host.lock().attach_active = false;
    }
}

fn frame(kind: &str, data: Vec<u8>) -> AttachFrame {
    AttachFrame {
        kind: kind.to_owned(),
        data: if data.is_empty() {
            GoBytes::default()
        } else {
            GoBytes::from(data)
        },
        ..AttachFrame::default()
    }
}

async fn settle_resize_output(
    output: &mut broadcast::Receiver<Vec<u8>>,
    exited: &mut watch::Receiver<bool>,
    shutdown: &mut watch::Receiver<bool>,
) -> (Vec<u8>, Vec<u8>) {
    let mut post_resize = Vec::new();
    let deadline = Instant::now() + RESIZE_SETTLE_MAX;
    let mut next_deadline = deadline;
    loop {
        tokio::select! {
            biased;
            () = sleep_until(next_deadline) => break,
            out = output.recv() => match out {
                Ok(mut data) => {
                    let remaining = RESIZE_SETTLE_BYTES - post_resize.len();
                    if data.len() >= remaining {
                        let tail = data.split_off(remaining);
                        post_resize.extend(data);
                        return (post_resize, tail);
                    }
                    post_resize.extend(data);
                    next_deadline = deadline.min(Instant::now() + RESIZE_SETTLE_QUIET);
                }
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            },
            () = crate::util::until_true(exited) => break,
            () = crate::util::until_true(shutdown) => break,
        }
    }
    (post_resize, Vec::new())
}

/// Native PTY `attach`: replay, live output, input/resize/detach, exit.
async fn serve_attach<W: AsyncWrite + Unpin + Send + 'static>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
) {
    let timeout = io_timeout(&host);
    let write_timeout = attach_write_timeout(&host);
    let state = host.snapshot();
    let execution = state.execution.clone();
    if !req.execution.is_empty() && req.execution != state.execution {
        send(&mut w, &response("stale_session", state), timeout).await;
        return;
    }
    let feats = state.features.clone().unwrap_or_default();
    if state.access_mode == Some(WireAccessMode::Locked) || !feats.external_attach {
        send(&mut w, &response("access_locked", state), timeout).await;
        return;
    }
    let Some(Interactive::Native(session)) = host.interactive() else {
        send(&mut w, &response("attach_unsupported", state), timeout).await;
        return;
    };
    let busy = {
        let mut inner = host.lock();
        let busy = inner.attach_active;
        inner.attach_active = true;
        busy
    };
    if busy {
        send(&mut w, &response("attach_in_use", host.snapshot()), timeout).await;
        return;
    }
    let guard = AttachGuard { host: host.clone() };
    // Atomically snapshot replay, DECSET 2004 state, and subscribe BEFORE
    // resizing so the child's SIGWINCH redraw is captured in `output` without
    // any drop or duplication.
    let (replay, bracketed_paste_at_snapshot, mut output) = session.attach_snapshot();
    let resized = if req.attach_rows > 0 && req.attach_cols > 0 {
        let s = session.clone();
        let (rows, cols) = (req.attach_rows, req.attach_cols);
        match tokio::task::spawn_blocking(move || s.resize(rows, cols)).await {
            Ok(Ok(resized)) => resized,
            Ok(Err(e)) => {
                send(&mut w, &response(error_code(&e), host.snapshot()), timeout).await;
                return;
            }
            Err(_) => {
                send(&mut w, &response("resize_failed", host.snapshot()), timeout).await;
                return;
            }
        }
    } else {
        false
    };
    if let Err(reason) = send_attach(&mut w, &response("ok", host.snapshot()), write_timeout).await {
        drop(guard);
        host.append_host_log(&format!(
            "attach event=disconnected execution={execution} reason={reason}"
        ));
        return;
    }
    host.append_host_log(&format!(
        "attach event=attached execution={execution} rows={} cols={} resized={resized}",
        req.attach_rows, req.attach_cols
    ));
    let mut exited = session.exited();
    let mut shutdown = host.shutdown_rx();
    let (mut replay, post_resize, tail, live_bracketed_paste) = if resized {
        let (post_resize, tail) =
            settle_resize_output(&mut output, &mut exited, &mut shutdown).await;
        let mut live = BracketedPasteTracker::with_initial(bracketed_paste_at_snapshot);
        live.feed(&post_resize);
        live.feed(&tail);
        let live_bp = live.is_active();
        if contains_full_screen_clear(&post_resize) {
            (normalize_attach_replay(&post_resize), Vec::new(), tail, live_bp)
        } else {
            (normalize_attach_replay(&replay), post_resize, tail, live_bp)
        }
    } else {
        (
            normalize_attach_replay(&replay),
            Vec::new(),
            Vec::new(),
            bracketed_paste_at_snapshot,
        )
    };
    ensure_replay_bracketed_paste(&mut replay, &post_resize, &tail, live_bracketed_paste);
    let (out_tx, mut out_rx) = mpsc::channel::<AttachFrame>(ATTACH_QUEUE_FRAMES);
    let mut writer_task = tokio::spawn(async move {
        for data in [replay, post_resize, tail] {
            for chunk in data.chunks(ATTACH_CHUNK) {
                send_attach(&mut w, &frame("output", chunk.to_vec()), write_timeout).await?;
            }
        }
        while let Some(frame) = out_rx.recv().await {
            send_attach(&mut w, &frame, write_timeout).await?;
        }
        Ok::<(), &'static str>(())
    });
    let mut pending_out = VecDeque::with_capacity(ATTACH_QUEUE_FRAMES);
    let (mut frames, reader_task) = spawn_attach_frame_reader(reader);
    // Coalesce live resize bursts so at most ONE blocking resize/scan runs at
    // a time while `output.recv()` keeps pumping concurrently with zero stalls.
    let mut resize_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut pending_resize: Option<(u16, u16)> = None;
    let disconnect_reason = loop {
        let resize_done = async {
            match resize_task.as_mut() {
                Some(handle) => {
                    let _ = handle.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            done = &mut writer_task => {
                break done.ok().and_then(Result::err).unwrap_or("eof");
            }
            permit = out_tx.reserve(), if !pending_out.is_empty() && !out_tx.is_closed() => {
                if let Ok(permit) = permit
                    && let Some(next) = pending_out.pop_front()
                {
                    permit.send(next);
                }
            }
            out = output.recv(), if pending_out.len() < ATTACH_QUEUE_FRAMES => match out {
                Ok(data) => pending_out.push_back(frame("output", data)),
                Err(RecvError::Lagged(skipped)) => {
                    host.append_host_log(&format!(
                        "attach event=lagged execution={execution} skipped={skipped}"
                    ));
                }
                Err(RecvError::Closed) => {
                    break "pty_closed";
                }
            },
            incoming = frames.recv() => {
                let raw = match incoming {
                    None => {
                        break "eof";
                    }
                    Some(Err(reason)) => {
                        break reason;
                    }
                    Some(Ok(raw)) => raw,
                };
                let Ok(f) = ipc::decode::<AttachFrame>(&raw) else {
                    break "decode_err";
                };
                match f.kind.as_str() {
                    "input" => {
                        host.on_attach_input();
                        if let Err(err) = session.write_input(&f.data) {
                            if err.code() == "pty_write_stalled" {
                                // The session's rate-limited callback logs queue saturation.
                                continue;
                            }
                            break "write_input_err";
                        }
                    }
                    "resize" => {
                        if resize_task.is_none() {
                            let s = session.clone();
                            let (rows, cols) = (f.rows, f.cols);
                            resize_task = Some(tokio::task::spawn_blocking(move || {
                                let _ = s.resize(rows, cols);
                            }));
                        } else {
                            pending_resize = Some((f.rows, f.cols));
                        }
                    }
                    "detach" => {
                        break "detach";
                    }
                    _ => {
                        break "decode_err";
                    }
                }
            }
            () = resize_done => {
                resize_task = None;
                if let Some((rows, cols)) = pending_resize.take() {
                    let s = session.clone();
                    resize_task = Some(tokio::task::spawn_blocking(move || {
                        let _ = s.resize(rows, cols);
                    }));
                }
            }
            () = crate::util::until_true(&mut exited) => {
                break if host.snapshot().stop_requested || host.is_shutting_down() {
                    "shutdown"
                } else {
                    "child_exit"
                };
            }
            () = crate::util::until_true(&mut shutdown) => break "shutdown",
        }
    };
    reader_task.abort();
    drop(guard);
    host.append_host_log(&format!(
        "attach event=disconnected execution={execution} reason={disconnect_reason}"
    ));

    // For child_exit, preserve normal write_timeout so the live client receives
    // the child's final output burst and `exit` frame without truncation; keep
    // the short ATTACH_CLOSE_TIMEOUT grace strictly for detach/shutdown/stuck peers.
    let close_budget = if disconnect_reason == "child_exit" {
        write_timeout
    } else {
        ATTACH_CLOSE_TIMEOUT
    };
    let deadline = Instant::now() + close_budget;
    let finish = async {
        let kind = match disconnect_reason {
            "detach" => "detach",
            "shutdown" => "exit",
            "child_exit" => {
                for next in pending_out {
                    out_tx.send(next).await.ok()?;
                }
                loop {
                    match output.try_recv() {
                        Ok(data) => out_tx.send(frame("output", data)).await.ok()?,
                        Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                "exit"
            }
            _ => return None,
        };
        out_tx.send(frame(kind, Vec::new())).await.ok()
    };
    let _ = tokio::time::timeout_at(deadline, finish).await;
    drop(out_tx);
    if !writer_task.is_finished()
        && tokio::time::timeout_at(deadline, &mut writer_task).await.is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
}

async fn accept_loop(
    host: Arc<Host>,
    listener: UnixListener,
    acl: ListenAcl,
    tls: Option<(TcpListener, crate::tls::ServerTls)>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_RPC));
    let wait_streams = Arc::new(StreamTracker::default());
    let mut shutdown = host.shutdown_rx();
    let (tcp, acceptor) = match tls {
        Some((l, a)) => (Some(l), Some(a)),
        None => (None, None),
    };
    loop {
        let tls_accept = async {
            match &tcp {
                Some(l) => l.accept().await.ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = crate::util::until_true(&mut shutdown) => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let Ok(io) = ipc::peer_allowed(stream, acl) else { continue };
                let Ok(permit) = slots.clone().acquire_owned().await else { break };
                tokio::spawn(handle(host.clone(), io, permit, Arc::clone(&wait_streams)));
            }
            accepted = tls_accept => {
                let (Some((stream, _)), Some(acceptor)) = (accepted, acceptor.clone()) else { continue };
                let host = host.clone();
                let slots = slots.clone();
                let wait_streams = Arc::clone(&wait_streams);
                tokio::spawn(async move {
                    let timeout = io_timeout(&host);
                    let Ok(Ok(tls)) = tokio::time::timeout(timeout, AuthenticatedIo::accept_tls(&acceptor, stream)).await else {
                        return;
                    };
                    let Ok(permit) = slots.acquire_owned().await else { return };
                    handle(host, tls, permit, wait_streams).await;
                });
            }
        }
    }
    // Wait for in-flight RPCs (notably `stop`) AND active `wait`/`drain`
    // streams (each bounded by `io_timeout` for ACK settlement + `io_timeout`
    // for final ACK response flush) before `run()` tears down storage and exits.
    let io_t = io_timeout(&host);
    let drain = io_t
        .saturating_mul(2)
        .saturating_add(Duration::from_secs(2))
        .max(Duration::from_secs(7));
    if tokio::time::timeout(drain, async {
        let _ = slots
            .acquire_many(u32::try_from(MAX_CONCURRENT_RPC).unwrap_or(32))
            .await;
        wait_streams.wait_idle().await;
    })
    .await
    .is_err()
    {
        eprintln!(
            "haligward-sanctuary: shutdown wait elapsed ({}ms) before all RPC/stream handlers settled for {}",
            drain.as_millis(),
            host.cfg.execution
        );
    }
}

async fn dispatcher(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    loop {
        let sleep_dur = host
            .next_burst_wait()
            .map_or(Duration::from_millis(250), |d| {
                d.min(Duration::from_millis(250))
            });
        tokio::select! {
            () = host.wake.notified() => {}
            () = tokio::time::sleep(sleep_dur) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        if host.interactive().is_some() {
            let _ = host.flush_interactive().await;
        } else {
            for _ in 0..64 {
                if !matches!(host.deliver_one().await, Ok(true)) {
                    break;
                }
                // Give external script runners (e.g. `run_lead.sh` echoing
                // `applied` just before spawning its agent child) a brief
                // settle window so `deliver_one`'s descendant gate observes the
                // spawned child before piping the next queued notice.
                if host.external_runner_pid().is_some() && host.has_queued_records() {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        () = crate::util::until_true(&mut shutdown) => break,
                    }
                }
            }
        }
    }
}

pub(super) async fn ticker(host: Arc<Host>) {
    let period = if host.cfg.poll_interval.is_zero() {
        Duration::from_secs(1)
    } else {
        host.cfg.poll_interval.max(Duration::from_millis(50))
    };
    let mut shutdown = host.shutdown_rx();
    loop {
        tokio::select! {
            () = tokio::time::sleep(period) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        host.tick().await;
    }
}

/// Independent queue-starvation watchdog (`HS-RSHELL-014`). Decoupled from
/// `ticker` so slow backend queries (e.g., 5s tmux capture timeout) cannot
/// delay starvation persistence or escalation past `arrival + 180_000 + Δ + W`.
pub(super) async fn starvation_watchdog(host: Arc<Host>) {
    let period = if host.cfg.poll_interval.is_zero() {
        Duration::from_millis(250)
    } else {
        host.cfg
            .poll_interval
            .clamp(Duration::from_millis(50), Duration::from_millis(250))
    };
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut shutdown = host.shutdown_rx();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        if host.is_shutting_down() {
            break;
        }
        host.evaluate_queue_starvation().await;
    }
}

fn drain_osc_reports(host: &Host, session: &crate::pty::NativeSession, expected_gen: u64) {
    let reports: Vec<_> = session
        .drain_osc_events()
        .into_iter()
        .filter_map(|ev| match ev {
            sanctuary_wire::Osc7501Event::Report(r) => Some(r),
            sanctuary_wire::Osc7501Event::Query => None,
        })
        .collect();
    if !reports.is_empty() {
        host.apply_osc7501_batch(reports, session.is_alive(), expected_gen);
    }
}

async fn watch_osc7501(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    let mut gen_rx = host.interactive_gen();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let current_gen = *gen_rx.borrow_and_update();
        let native = match host.interactive() {
            Some(Interactive::Native(s)) => Some(s),
            _ => None,
        };
        let Some(session) = native else {
            tokio::select! {
                res = gen_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
                () = crate::util::until_true(&mut shutdown) => break,
            }
            continue;
        };
        let notify = session.osc_notify();
        let mut reader_done = session.reader_done();
        let mut exited = session.exited();
        loop {
            drain_osc_reports(&host, &session, current_gen);
            if *reader_done.borrow() || *gen_rx.borrow() != current_gen {
                break;
            }
            tokio::select! {
                () = notify.notified() => {}
                () = crate::util::until_true(&mut reader_done) => break,
                res = gen_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    break;
                }
                () = crate::util::until_true(&mut exited) => {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        crate::util::until_true(&mut reader_done),
                    )
                    .await;
                    break;
                }
                () = crate::util::until_true(&mut shutdown) => return,
            }
        }
        // Drain any final OSC 7501 reports parsed before reader EOF, then wait
        // on the dedicated session-generation watch (never competing for
        // `host.wake`).
        drain_osc_reports(&host, &session, current_gen);
        if *gen_rx.borrow() != current_gen {
            continue;
        }
        tokio::select! {
            res = gen_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
    }
}

async fn watch_workload(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    let runner = host.runner_exited();
    let native = match host.interactive() {
        Some(Interactive::Native(s)) => {
            let gen_rx = host.interactive_gen();
            let expected_gen = *gen_rx.borrow();
            Some((s, expected_gen))
        }
        _ => None,
    };
    let wait_runner = async {
        match runner {
            Some(mut rx) => {
                let _ = rx.wait_for(|e| *e).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let wait_native = async {
        match &native {
            Some((s, _)) => {
                let mut exited = s.exited();
                let _ = exited.wait_for(|e| *e).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        () = wait_runner => {
            let _ = host.poll_runner_output(true).await;
            host.trigger_shutdown();
        }
        () = wait_native => {
            if let Some((session, expected_gen)) = native {
                let mut reader_done = session.reader_done();
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    crate::util::until_true(&mut reader_done),
                )
                .await;
                drain_osc_reports(&host, &session, expected_gen);
            }
            host.clear_transient_program_status();
            host.trigger_shutdown();
        }
        () = crate::util::until_true(&mut shutdown) => {}
    }
}

async fn watch_signals(host: Arc<Host>) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return;
    };
    let mut shutdown = host.shutdown_rx();
    tokio::select! {
        _ = term.recv() => host.trigger_shutdown(),
        _ = int.recv() => host.trigger_shutdown(),
        () = crate::util::until_true(&mut shutdown) => {}
    }
}

fn remove_quiet(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
}

async fn setup_tls(
    host: &Host,
) -> Result<Option<(TcpListener, crate::tls::ServerTls)>, TransportError> {
    let remote = host.snapshot().access_mode == Some(WireAccessMode::Remote);
    let Some(addr) = host.cfg.tls_listen.as_deref().filter(|a| !a.trim().is_empty()) else {
        return Ok(None);
    };
    if !remote {
        return Ok(None);
    }
    let tls = crate::tls::server_config(&host.cfg.home_dir)?;
    let listener = TcpListener::bind(addr).await?;
    host.set_tls_host_public_key(crate::tls::format_authorized_key(&tls.public, ""));
    Ok(Some((listener, tls)))
}

/// Address the TLS listener actually bound (for `127.0.0.1:0` configs).
pub(crate) fn tls_local_addr_file(cfg: &HostConfig) -> std::path::PathBuf {
    cfg.state_dir.join("tls.addr")
}

/// Full host lifecycle (`start` / `serve`).
pub(crate) async fn run(cfg: HostConfig) -> Result<(), TransportError> {
    sanctuary_wire::ExecutionId::parse(&cfg.execution).map_err(coded)?;
    let socket_path = sanctuary_store::SocketPath::parse(&cfg.host_socket)?;
    if cfg.mode == sanctuary_wire::WireMode::Headless {
        sanctuary_store::SocketPath::parse(&cfg.runner_socket)?;
    }
    let acl = ipc::resolve_acl(&cfg.socket_acl)?;
    ipc::check_socket_dir_separation(&socket_path, acl, &cfg.state_dir)?;
    if let Some(parent) = cfg.state_dir.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let store = sanctuary_store::SessionStore::open(&cfg.state_dir)?;
    if cfg.fresh {
        store.reset()?;
    }
    let prior = store.read()?;
    // Bind reclaims only positively stale sockets, under the same host lock.
    let listener = ipc::bind_socket(&socket_path, acl, Some(&cfg.state_dir)).await?;
    let socket = cfg.host_socket.clone();
    let host = match Host::new(cfg, store, prior) {
        Ok(host) => host,
        Err(e) => {
            remove_quiet(&socket);
            return Err(e);
        }
    };
    let started = async {
        let resolved = crate::ingress::resolve_seat_attachments(&host.cfg, &host).await?;
        let ingress_entries = if let Some(resolved) = resolved {
            if let Some(summary) = resolved.startup_attachments {
                host.apply_resolved_startup_attachments(summary);
            }
            resolved.ingress
        } else {
            Vec::new()
        };
        host.start().await?;
        if !ingress_entries.is_empty() {
            host.set_ingress_manager(crate::ingress::IngressManager::spawn(
                host.clone(),
                ingress_entries,
            ))
            .await;
        }
        setup_tls(&host).await
    }
    .await;
    let tls = match started {
        Ok(tls) => tls,
        Err(e) => {
            host.close().await;
            drop(host);
            return Err(e);
        }
    };
    if let Some((l, _)) = &tls
        && let Ok(addr) = l.local_addr() {
            let _ = std::fs::write(tls_local_addr_file(&host.cfg), addr.to_string());
        }
    let tasks = [
        tokio::spawn(dispatcher(host.clone())),
        tokio::spawn(ticker(host.clone())),
        tokio::spawn(starvation_watchdog(host.clone())),
        tokio::spawn(watch_osc7501(host.clone())),
        tokio::spawn(watch_workload(host.clone())),
        tokio::spawn(watch_signals(host.clone())),
    ];
    accept_loop(host.clone(), listener, acl, tls).await;
    host.trigger_shutdown();
    for task in &tasks {
        task.abort();
    }
    host.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::bound_observe_response;
    use crate::ipc;
    use sanctuary_wire::{GoBytes, MAX_FRAME_BYTES, Response, RunnerResponse, State};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn bound_observe_response_caps_native_tail_and_headless_prefix() -> TestResult {
        // 1. Huge native replay (200 KiB of multi-byte UTF-8 + tail marker):
        //    must fit within MAX_FRAME_BYTES, preserve UTF-8 boundary, and keep tail.
        let mut native_raw = "─".repeat(68_000).into_bytes();
        native_raw.extend_from_slice(b"TAIL_MARKER_END\n");
        let native_resp = Response {
            code: "ok".into(),
            state: State {
                execution: "cto".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(native_raw),
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(native_resp, true, 0);
        let frame = ipc::encode(&bounded)?;
        assert!(frame.len() <= MAX_FRAME_BYTES);
        let data: &[u8] = &bounded.runner.as_ref().ok_or("missing runner")?.data;
        assert!(!data.is_empty());
        assert_eq!(data[0] & 0xc0, 0xc0, "leading byte should be valid UTF-8 start");
        assert!(std::str::from_utf8(data)?.ends_with("TAIL_MARKER_END\n"));

        // 2. Huge headless output_log (64 KiB from offset 100):
        //    must keep prefix, set at_tail=false, and advance offset accurately.
        let headless_raw = vec![b'x'; 64 * 1024];
        let headless_resp = Response {
            code: "ok".into(),
            state: State {
                execution: "lead".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(headless_raw.clone()),
                offset: 100 + headless_raw.len() as i64,
                base_offset: 100,
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(headless_resp, false, 100);
        let frame = ipc::encode(&bounded)?;
        assert!(frame.len() <= MAX_FRAME_BYTES);
        let runner = bounded.runner.as_ref().ok_or("missing runner")?;
        assert!(!runner.at_tail);
        assert!(runner.data.len() > 30_000 && runner.data.len() < headless_raw.len());
        assert_eq!(runner.offset, 100 + runner.data.len() as i64);

        // 3. Positive control: small observe payload stays untouched.
        let small = Response {
            code: "ok".into(),
            state: State {
                execution: "small".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(b"hello".to_vec()),
                offset: 5,
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(small.clone(), true, 0);
        assert_eq!(bounded, small);
        Ok(())
    }
}
