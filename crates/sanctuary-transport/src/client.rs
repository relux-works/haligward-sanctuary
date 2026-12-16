//! Control-plane client: UDS (with anti-squatting `VerifyClientPeer`) or
//! TLS 1.3 mutual Ed25519. Responses decode additively (unknown fields OK).

use crate::{
    ControlEndpoint, TransportError, WaitResult, WaitStreamEvent,
    ipc::{self, BoxIo},
    util::coded,
};
use sanctuary_wire::{
    AttachFrame, MAX_FRAME_BYTES, Request, Response, State, WaitAck, WaitDelivery,
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};

/// Fallback per-operation I/O timeout when a caller passes `Duration::ZERO`.
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn effective_io_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_IO_TIMEOUT
    } else {
        timeout
    }
}

/// Read half of an `attach` stream. Partial frame bytes live in `pending`
/// (owned by the handle, not the future), and the only await point is the
/// cancel-safe `fill_buf`, after which bytes are moved and consumed
/// synchronously: dropping `recv` at any point never loses data.
pub(crate) struct AttachReaderInner {
    reader: BufReader<ReadHalf<BoxIo>>,
    pending: Vec<u8>,
}

impl AttachReaderInner {
    pub(crate) async fn recv(&mut self) -> Result<Option<AttachFrame>, TransportError> {
        let Self { reader, pending } = self;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if pending.is_empty() {
                    return Ok(None);
                }
                pending.clear();
                return Err(coded("invalid_frame"));
            }
            let (take, complete) = match available.iter().position(|b| *b == b'\n') {
                Some(pos) => (pos + 1, true),
                None => (available.len(), false),
            };
            if pending.len().saturating_add(take) > MAX_FRAME_BYTES {
                reader.consume(take);
                pending.clear();
                return Err(coded("frame_too_large"));
            }
            pending.extend_from_slice(&available[..take]);
            reader.consume(take);
            if complete {
                let frame = std::mem::take(pending);
                return Ok(Some(serde_json::from_slice(&frame)?));
            }
        }
    }
}

/// Write half of an `attach` stream.
pub(crate) struct AttachWriterInner {
    writer: Option<WriteHalf<BoxIo>>,
    write_timeout: Duration,
}

impl AttachWriterInner {
    pub(crate) async fn send(&mut self, frame: &AttachFrame) -> Result<(), TransportError> {
        let writer = self.writer.as_mut().ok_or_else(|| coded("attach_write_timeout"))?;
        match tokio::time::timeout(self.write_timeout, ipc::write_frame(writer, frame)).await {
            Ok(result) => result,
            Err(_) => {
                // A prefix of the NDJSON frame may already be on the wire.
                self.writer.take();
                Err(coded("attach_write_timeout"))
            }
        }
    }
}

pub(crate) struct AttachInner {
    pub reader: AttachReaderInner,
    pub writer: AttachWriterInner,
}

pub(crate) async fn connect(
    endpoint: &ControlEndpoint,
    timeout: Duration,
) -> Result<BoxIo, TransportError> {
    let timeout = effective_io_timeout(timeout);
    match endpoint {
        ControlEndpoint::Unix(path) => Ok(Box::new(ipc::connect_unix(path, timeout).await?)),
        ControlEndpoint::Tls {
            addr,
            identity_path,
            server_keys,
        } => Ok(Box::new(
            crate::tls::connect(addr, identity_path, server_keys, timeout).await?,
        )),
    }
}

async fn write_line(io: &mut BoxIo, line: &[u8], timeout: Duration) -> Result<(), TransportError> {
    let mut frame = line.strip_suffix(b"\n").unwrap_or(line).to_vec();
    if frame.contains(&b'\n') {
        return Err(coded("invalid_frame"));
    }
    frame.push(b'\n');
    if frame.len() > MAX_FRAME_BYTES {
        return Err(coded("frame_too_large"));
    }
    let write = async {
        io.write_all(&frame).await?;
        io.flush().await
    };
    match tokio::time::timeout(timeout, write).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(coded("host_request_unknown")),
    }
}

async fn read_response<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
) -> Result<Response, TransportError> {
    let read = ipc::read_frame(reader);
    let frame = match timeout {
        Some(t) => tokio::time::timeout(t, read)
            .await
            .map_err(|_| coded("host_response_unknown"))?,
        None => read.await,
    };
    match frame {
        Ok(Some(frame)) => {
            serde_json::from_slice(&frame).map_err(|_| coded("host_response_unknown"))
        }
        Ok(None) => Err(coded("host_response_unknown")),
        Err(e) if e.code() == "frame_too_large" => Err(e),
        Err(_) => Err(coded("host_response_unknown")),
    }
}

pub(crate) async fn raw_request(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    line: &[u8],
) -> Result<Response, TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect(endpoint, timeout).await?;
    write_line(&mut io, line, timeout).await?;
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, io);
    read_response(&mut reader, Some(timeout)).await
}

pub(crate) async fn connect_same_uid(
    endpoint: &ControlEndpoint,
    timeout: Duration,
) -> Result<BoxIo, TransportError> {
    let timeout = effective_io_timeout(timeout);
    match endpoint {
        ControlEndpoint::Unix(path) => {
            Ok(Box::new(ipc::connect_unix_same_uid(path, timeout).await?))
        }
        ControlEndpoint::Tls { .. } => Err(coded("peer_refused")),
    }
}

pub(crate) async fn request_same_uid(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    req: &Request,
) -> Result<Response, TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect_same_uid(endpoint, timeout).await?;
    let line = sanctuary_wire::to_go_json(req)?;
    write_line(&mut io, line.as_bytes(), timeout).await?;
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, io);
    read_response(&mut reader, Some(timeout)).await
}

pub(crate) async fn request(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    req: &Request,
) -> Result<Response, TransportError> {
    let line = sanctuary_wire::to_go_json(req)?;
    raw_request(endpoint, timeout, line.as_bytes()).await
}

/// Two-phase Tier-1 wait: receive a `WaitDelivery`, ACK it, expect `acked`.
pub(crate) async fn wait(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    execution: &str,
    wait_timeout: Duration,
) -> Result<WaitResult, TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect(endpoint, timeout).await?;
    let req = Request {
        op: "wait".to_owned(),
        execution: execution.to_owned(),
        wait_timeout_ms: i64::try_from(wait_timeout.as_millis()).unwrap_or(i64::MAX),
        ..Request::default()
    };
    write_line(&mut io, sanctuary_wire::to_go_json(&req)?.as_bytes(), timeout).await?;
    let (r, mut w) = tokio::io::split(io);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let overall = if wait_timeout.is_zero() {
        None
    } else {
        Some(wait_timeout.saturating_add(timeout))
    };
    let first = read_response(&mut reader, overall).await?;
    match (first.code.as_str(), first.wait_delivery) {
        ("ok", Some(mut delivery)) => {
            if delivery.combined.is_empty() && !delivery.items.is_empty() {
                delivery.combined = crate::host::coalesce_items(&delivery.items);
            }
            let ack = WaitAck {
                delivery_id: delivery.delivery_id.clone(),
                ..WaitAck::default()
            };
            let frame = ipc::encode(&ack)?;
            match tokio::time::timeout(timeout, async {
                w.write_all(&frame).await?;
                w.flush().await
            })
            .await
            {
                Ok(Ok(())) => {}
                _ => return Err(coded("host_request_unknown")),
            }
            let fin = read_response(&mut reader, Some(timeout)).await?;
            if fin.code != "acked" {
                return Err(TransportError::coded(fin.code.clone(), fin.code));
            }
            Ok(WaitResult::Delivered {
                delivery,
                state: fin.state,
            })
        }
        ("timeout", _) => Ok(WaitResult::Timeout { state: first.state }),
        (code, _) => Err(TransportError::coded(code, code)),
    }
}

pub(crate) struct DrainOfferInner {
    pub(crate) delivery: WaitDelivery,
    pub(crate) state: State,
    reader: BufReader<ReadHalf<BoxIo>>,
    writer: WriteHalf<BoxIo>,
    timeout: Duration,
}

impl DrainOfferInner {
    pub(crate) async fn ack(self) -> Result<State, TransportError> {
        self.ack_with(None).await
    }

    pub(crate) async fn ack_exact(
        self,
        item_id: &str,
        item_rev: u64,
    ) -> Result<State, TransportError> {
        self.ack_with(Some((item_id, item_rev))).await
    }

    async fn ack_with(
        mut self,
        exact: Option<(&str, u64)>,
    ) -> Result<State, TransportError> {
        let ack = match exact {
            Some((item_id, item_rev)) => WaitAck {
                delivery_id: self.delivery.delivery_id.clone(),
                item_id: item_id.to_owned(),
                item_rev,
            },
            None => WaitAck {
                delivery_id: self.delivery.delivery_id.clone(),
                ..WaitAck::default()
            },
        };
        let frame = ipc::encode(&ack)?;
        match tokio::time::timeout(self.timeout, async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        })
        .await
        {
            Ok(Ok(())) => {}
            _ => return Err(coded("host_request_unknown")),
        }
        let fin = read_response(&mut self.reader, Some(self.timeout)).await?;
        if fin.code != "acked" {
            return Err(TransportError::coded(fin.code.clone(), fin.code));
        }
        Ok(fin.state)
    }
}

/// Blocking single-item two-phase `wait` over strict same-UID local UDS for
/// `exec-loop` consumers (`HS-RSHELL-018`, `HS-RSHELL-019`).
pub(crate) async fn wait_begin_exclusive(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    execution: &str,
    epoch: u64,
    consumer_id: &str,
    expected_session_id: &str,
    wait_timeout: Duration,
) -> Result<Result<DrainOfferInner, State>, TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect_same_uid(endpoint, timeout).await?;
    let (wait_ms, clamped) = normalize_wait_timeout(wait_timeout);
    let req = Request {
        op: "wait".to_owned(),
        execution: execution.to_owned(),
        epoch,
        consumer_id: consumer_id.to_owned(),
        expected_session_id: expected_session_id.to_owned(),
        wait_timeout_ms: wait_ms,
        wait_max_items: Some(1),
        ..Request::default()
    };
    write_line(&mut io, sanctuary_wire::to_go_json(&req)?.as_bytes(), timeout).await?;
    let (r, writer) = tokio::io::split(io);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let overall = clamped.map(|c| c.saturating_add(timeout));
    let first = read_response(&mut reader, overall).await?;
    match (first.code.as_str(), first.wait_delivery) {
        ("ok", Some(mut delivery)) => {
            if delivery.combined.is_empty() && !delivery.items.is_empty() {
                delivery.combined = crate::host::coalesce_items(&delivery.items);
            }
            Ok(Ok(DrainOfferInner {
                delivery,
                state: first.state,
                reader,
                writer,
                timeout,
            }))
        }
        ("timeout", _) => Ok(Err(first.state)),
        (code, _) => Err(TransportError::coded(code, code)),
    }
}

/// Nonblocking two-phase `drain`: returns `Ok(Ok(offer))` when a batch was
/// claimed (caller flushes output before calling `offer.ack()`) or
/// `Ok(Err(state))` when the queue is empty/ineligible.
pub(crate) async fn drain_begin(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    execution: &str,
) -> Result<Result<DrainOfferInner, State>, TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect(endpoint, timeout).await?;
    let req = Request {
        op: "drain".to_owned(),
        execution: execution.to_owned(),
        ..Request::default()
    };
    write_line(&mut io, sanctuary_wire::to_go_json(&req)?.as_bytes(), timeout).await?;
    let (r, writer) = tokio::io::split(io);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let first = read_response(&mut reader, Some(timeout)).await?;
    match (first.code.as_str(), first.wait_delivery) {
        ("ok", Some(mut delivery)) => {
            if delivery.combined.is_empty() && !delivery.items.is_empty() {
                delivery.combined = crate::host::coalesce_items(&delivery.items);
            }
            Ok(Ok(DrainOfferInner {
                delivery,
                state: first.state,
                reader,
                writer,
                timeout,
            }))
        }
        ("empty", _) => Ok(Err(first.state)),
        (code, _) => Err(TransportError::coded(code, code)),
    }
}

async fn read_frame_cancel_safe(
    reader: &mut BufReader<ReadHalf<BoxIo>>,
    pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, TransportError> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if pending.is_empty() {
                return Ok(None);
            }
            pending.clear();
            return Err(coded("host_response_unknown"));
        }
        let (take, complete) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if pending.len().saturating_add(take) > MAX_FRAME_BYTES {
            reader.consume(take);
            pending.clear();
            return Err(coded("frame_too_large"));
        }
        pending.extend_from_slice(&available[..take]);
        reader.consume(take);
        if complete {
            let mut frame = std::mem::take(pending);
            if frame.ends_with(b"\n") {
                frame.pop();
            }
            if frame.ends_with(b"\r") {
                frame.pop();
            }
            return Ok(Some(frame));
        }
    }
}

fn normalize_wait_timeout(wait_timeout: Duration) -> (i64, Option<Duration>) {
    if wait_timeout.is_zero() {
        return (0, None);
    }
    let clamped = wait_timeout.clamp(Duration::from_millis(1), crate::server::MAX_WAIT);
    let ms = i64::try_from(clamped.as_millis()).unwrap_or(i64::MAX).max(1);
    (ms, Some(clamped))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AckPhase {
    Idle,
    Offered(String),
    Writing,
    AwaitingResponse(String),
}

pub(crate) struct WaitStreamInner {
    pub(crate) armed_state: State,
    reader: BufReader<ReadHalf<BoxIo>>,
    pending: Vec<u8>,
    writer: WriteHalf<BoxIo>,
    io_timeout: Duration,
    deadline: Option<tokio::time::Instant>,
    ack_phase: AckPhase,
    closed: bool,
    broken: bool,
}

impl WaitStreamInner {
    pub(crate) async fn next_event(&mut self) -> Result<Option<WaitStreamEvent>, TransportError> {
        if self.broken {
            return Err(coded("stream_disconnected"));
        }
        if self.closed {
            return Ok(None);
        }
        if self.ack_phase != AckPhase::Idle {
            return Err(coded("stream_ack_pending"));
        }
        let wait = self.deadline.map(|d| {
            d.saturating_duration_since(tokio::time::Instant::now())
                .saturating_add(self.io_timeout)
        });
        let raw = match wait {
            Some(limit) => {
                match tokio::time::timeout(
                    limit,
                    read_frame_cancel_safe(&mut self.reader, &mut self.pending),
                )
                .await
                {
                    Ok(Ok(opt)) => opt,
                    Ok(Err(e)) => {
                        self.broken = true;
                        return Err(e);
                    }
                    Err(_) => {
                        self.broken = true;
                        return Err(coded("host_response_unknown"));
                    }
                }
            }
            None => match read_frame_cancel_safe(&mut self.reader, &mut self.pending).await {
                Ok(opt) => opt,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            },
        };
        let Some(frame) = raw else {
            self.broken = true;
            return Err(coded("stream_disconnected"));
        };
        let resp: Response = ipc::decode(&frame).map_err(|_| {
            self.broken = true;
            coded("host_response_unknown")
        })?;
        match (resp.code.as_str(), resp.wait_delivery) {
            ("ok", Some(mut delivery)) => {
                if delivery.combined.is_empty() && !delivery.items.is_empty() {
                    delivery.combined = crate::host::coalesce_items(&delivery.items);
                }
                self.ack_phase = AckPhase::Offered(delivery.delivery_id.clone());
                Ok(Some(WaitStreamEvent::Batch {
                    delivery,
                    state: resp.state,
                }))
            }
            ("timeout", _) => {
                self.closed = true;
                Ok(Some(WaitStreamEvent::Timeout { state: resp.state }))
            }
            ("shutdown", _) => {
                self.closed = true;
                Ok(None)
            }
            (code, _) => {
                self.broken = true;
                Err(TransportError::coded(code, code))
            }
        }
    }

    pub(crate) async fn ack(&mut self, delivery_id: &str) -> Result<State, TransportError> {
        if self.broken {
            return Err(coded("stream_disconnected"));
        }
        let need_write = match &self.ack_phase {
            AckPhase::Offered(expected) if expected == delivery_id => true,
            AckPhase::AwaitingResponse(expected) if expected == delivery_id => false,
            AckPhase::Writing => {
                // Previous `ack()` future was dropped mid-write: the wire may
                // hold a partial NDJSON frame, so fail closed on this stream.
                self.broken = true;
                return Err(coded("stream_disconnected"));
            }
            _ => {
                self.broken = true;
                return Err(coded("invalid_ack"));
            }
        };
        if need_write {
            let ack = WaitAck {
                delivery_id: delivery_id.to_owned(),
                ..WaitAck::default()
            };
            let frame = ipc::encode(&ack)?;
            self.ack_phase = AckPhase::Writing;
            match tokio::time::timeout(self.io_timeout, async {
                self.writer.write_all(&frame).await?;
                self.writer.flush().await
            })
            .await
            {
                Ok(Ok(())) => {
                    self.ack_phase = AckPhase::AwaitingResponse(delivery_id.to_owned());
                }
                _ => {
                    self.broken = true;
                    return Err(coded("host_request_unknown"));
                }
            }
        }
        let fin_raw = match tokio::time::timeout(
            self.io_timeout,
            read_frame_cancel_safe(&mut self.reader, &mut self.pending),
        )
        .await
        {
            Ok(Ok(Some(f))) => f,
            _ => {
                self.broken = true;
                return Err(coded("host_response_unknown"));
            }
        };
        let fin: Response = ipc::decode(&fin_raw).map_err(|_| {
            self.broken = true;
            coded("host_response_unknown")
        })?;
        self.ack_phase = AckPhase::Idle;
        if fin.code != "acked" {
            self.broken = true;
            return Err(TransportError::coded(fin.code.clone(), fin.code));
        }
        Ok(fin.state)
    }
}

/// Persistent Tier-1 `wait --stream`: connects, waits for the explicit `"armed"`
/// frame confirming waiter registration before backlog inspection, and returns
/// the live stream handle.
pub(crate) async fn wait_stream(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    execution: &str,
    wait_timeout: Duration,
) -> Result<WaitStreamInner, TransportError> {
    let io_timeout = effective_io_timeout(timeout);
    let (wait_timeout_ms, eff_timeout) = normalize_wait_timeout(wait_timeout);
    let mut io = connect(endpoint, io_timeout).await?;
    let req = Request {
        op: "wait".to_owned(),
        execution: execution.to_owned(),
        wait_timeout_ms,
        wait_stream: true,
        ..Request::default()
    };
    write_line(
        &mut io,
        sanctuary_wire::to_go_json(&req)?.as_bytes(),
        io_timeout,
    )
    .await?;
    let (r, writer) = tokio::io::split(io);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let first = read_response(&mut reader, Some(io_timeout)).await?;
    if first.code != "armed" {
        return Err(TransportError::coded(first.code.clone(), first.code));
    }
    let deadline = eff_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d));
    Ok(WaitStreamInner {
        armed_state: first.state,
        reader,
        pending: Vec::new(),
        writer,
        io_timeout,
        deadline,
        ack_phase: AckPhase::Idle,
        closed: false,
        broken: false,
    })
}

pub(crate) async fn attach(
    endpoint: &ControlEndpoint,
    timeout: Duration,
    execution: &str,
    rows: u16,
    cols: u16,
) -> Result<(Response, AttachInner), TransportError> {
    let timeout = effective_io_timeout(timeout);
    let mut io = connect(endpoint, timeout).await?;
    let req = Request {
        op: "attach".to_owned(),
        execution: execution.to_owned(),
        attach_rows: rows,
        attach_cols: cols,
        ..Request::default()
    };
    write_line(&mut io, sanctuary_wire::to_go_json(&req)?.as_bytes(), timeout).await?;
    let (r, writer) = tokio::io::split(io);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let first = read_response(&mut reader, Some(timeout)).await?;
    if first.code != "ok" {
        return Err(TransportError::coded(first.code.clone(), first.code));
    }
    // Bytes already buffered behind the first response stay in `reader`.
    Ok((
        first,
        AttachInner {
            reader: AttachReaderInner {
                reader,
                pending: Vec::new(),
            },
            writer: AttachWriterInner {
                writer: Some(writer),
                write_timeout: timeout,
            },
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attach_writer_times_out_when_peer_stops_reading() -> Result<(), Box<dyn std::error::Error>> {
        let (socket, _unread_peer) = tokio::net::UnixStream::pair()?;
        nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::SndBuf, &8192)?;
        let (_, writer) = tokio::io::split(Box::new(socket) as BoxIo);
        let mut writer = AttachWriterInner {
            writer: Some(writer),
            write_timeout: Duration::from_millis(50),
        };
        let input = AttachFrame {
            kind: "input".into(),
            data: vec![b'x'; 32 * 1024].into(),
            ..Default::default()
        };
        let err = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(err) = writer.send(&input).await {
                    break err;
                }
            }
        }).await?;
        assert_eq!(err.code(), "attach_write_timeout");
        assert!(writer.writer.is_none(), "a partial frame must end the write stream");
        Ok(())
    }
}
