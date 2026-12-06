use crate::seat_files::open_regular;
use sanctuary_wire::{
    MAX_STARTUP_ATTACHMENTS_BYTES, StartupAttachments, StartupAttachmentsError, sanitize_startup_attachments,
    validate_startup_attachments,
};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::SystemTime,
};

const MAX_TAIL_BYTES: u64 = 64 * 1024;
pub(crate) type LogStamp = (SystemTime, u64);

pub(crate) fn checked(
    mut summary: StartupAttachments,
) -> Result<StartupAttachments, StartupAttachmentsError> {
    sanitize_startup_attachments(&mut summary);
    validate_startup_attachments(&summary)?;
    Ok(summary)
}

fn refuse_env_keys(mut raw: &[u8]) -> Result<(), StartupAttachmentsError> {
    // Decode complete string tokens so escaped keys and keys in duplicate
    // objects are checked too.
    while let Some(quote) = raw.iter().position(|&byte| byte == b'"') {
        let mut token = serde_json::Deserializer::from_slice(&raw[quote..]).into_iter::<String>();
        let value = token
            .next()
            .and_then(Result::ok)
            .ok_or(StartupAttachmentsError)?;
        raw = &raw[quote + token.byte_offset()..];
        if value == "env" && raw.trim_ascii_start().starts_with(b":") {
            return Err(StartupAttachmentsError);
        }
    }
    Ok(())
}

fn parse(raw: &[u8]) -> Result<StartupAttachments, StartupAttachmentsError> {
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err(StartupAttachmentsError);
    }
    checked(serde_json::from_slice(raw).map_err(|_| StartupAttachmentsError)?)
}

fn parse_explicit(raw: &[u8]) -> Result<StartupAttachments, StartupAttachmentsError> {
    if raw.len() > MAX_STARTUP_ATTACHMENTS_BYTES {
        return Err(StartupAttachmentsError);
    }
    refuse_env_keys(raw)?;
    parse(raw)
}

fn tail(mut file: File, len: u64) -> io::Result<Vec<u8>> {
    let start = len.saturating_sub(MAX_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut raw = Vec::new();
    file.take(len - start).read_to_end(&mut raw)?;
    // The first line is potentially cut through a JSON or UTF-8 sequence.
    if start != 0 {
        let end = raw
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |i| i + 1);
        raw.drain(..end);
    }
    Ok(raw)
}

/// Decodes an explicit inline summary or the last record in a regular file.
/// Raw environment data is never part of a startup summary.
pub fn parse_startup_attachments(
    input: &str,
) -> Result<StartupAttachments, StartupAttachmentsError> {
    if input.trim_start().starts_with('{') {
        return parse_explicit(input.as_bytes());
    }
    let file = open_regular(Path::new(input)).map_err(|_| StartupAttachmentsError)?;
    let len = file.metadata().map_err(|_| StartupAttachmentsError)?.len();
    let raw = tail(file, len).map_err(|_| StartupAttachmentsError)?;
    // Select the document or final JSONL record before checking its fields.
    // Treating a refused document as a log could hide the refusal.
    let record = if len <= MAX_TAIL_BYTES
        && serde_json::from_slice::<serde::de::IgnoredAny>(&raw).is_ok()
    {
        let end = raw.iter().rposition(|&b| b != b'\r' && b != b'\n').map_or(0, |i| i + 1);
        &raw[..end]
    } else {
        raw
            .rsplit(|&b| b == b'\n')
            .find(|line| !line.trim_ascii().is_empty())
            .ok_or(StartupAttachmentsError)?
    };
    parse_explicit(record.strip_suffix(b"\r").unwrap_or(record))
}

pub(crate) fn log_stamp(dir: &Path) -> Option<LogStamp> {
    stamp(&open_regular(&dir.join("startup.log")).ok()?)
}

fn stamp(file: &File) -> Option<LogStamp> {
    let meta = file.metadata().ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Finds the newest valid record for this seat. The stamp comes from the
/// same file descriptor as the read, so rotation is picked up on a later poll.
pub(crate) fn read_log(
    dir: &Path,
    seat: &str,
    previous: Option<LogStamp>,
) -> Option<(LogStamp, Option<StartupAttachments>)> {
    let file = open_regular(&dir.join("startup.log")).ok()?;
    let stamp = stamp(&file)?;
    if previous == Some(stamp) {
        return None;
    }
    let raw = tail(file, stamp.1).ok()?;
    let summary = std::iter::once(raw.as_slice())
        .chain(raw.rsplit(|&b| b == b'\n'))
        .filter_map(|record| parse(record).ok())
        .find(|summary| summary.seat.is_empty() || summary.seat == seat);
    Some((stamp, summary))
}
