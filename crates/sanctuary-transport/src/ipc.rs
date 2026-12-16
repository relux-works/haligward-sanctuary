//! UDS NDJSON framing, socket ACLs, kernel peer-credential checks and safe
//! stale-socket reclaim (`SPEC-008`, `HS-RSHELL-004`, `HS-RSHELL-006`).

use crate::{SocketAcl, TransportError, util::coded};
use nix::unistd::{Gid, Group, Uid, User, getegid, getgid, getuid};
use sanctuary_store::SocketPath;
use sanctuary_wire::{MAX_FRAME_BYTES, to_go_json};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

/// Object-safe duplex byte stream (UDS or TLS 1.3).
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type BoxIo = Box<dyn Io>;

/// Reads one `\n`-terminated frame of at most `MAX_FRAME_BYTES` (newline included).
/// `Ok(None)` is a clean EOF before the first byte.
pub(crate) async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut frame = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if frame.is_empty() {
                return Ok(None);
            }
            return Err(coded("invalid_frame"));
        }
        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if frame.len() + take > MAX_FRAME_BYTES {
                reader.consume(take);
                return Err(coded("frame_too_large"));
            }
            frame.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(frame));
        }
        let n = available.len();
        if frame.len() + n > MAX_FRAME_BYTES {
            reader.consume(n);
            return Err(coded("frame_too_large"));
        }
        frame.extend_from_slice(available);
        reader.consume(n);
    }
}

/// Strict decode: exactly one JSON value; unknown-field policy is the type's own
/// (`Request`/`WaitAck`/`AttachFrame` deny unknown fields).
pub(crate) fn decode<T: DeserializeOwned>(frame: &[u8]) -> Result<T, TransportError> {
    serde_json::from_slice(frame).map_err(|_| coded("invalid_frame"))
}

pub(crate) fn decode_request(frame: &[u8]) -> Result<sanctuary_wire::Request, TransportError> {
    sanctuary_wire::reject_duplicate_json_keys(frame).map_err(|_| coded("invalid_frame"))?;
    decode(frame)
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    let mut data = to_go_json(value)?.into_bytes();
    if data.len() + 1 > MAX_FRAME_BYTES {
        return Err(coded("frame_too_large"));
    }
    data.push(b'\n');
    Ok(data)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), TransportError> {
    let data = encode(value)?;
    writer.write_all(&data).await?;
    writer.flush().await?;
    Ok(())
}

/// Effective listener policy after validation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ListenAcl {
    Private,
    Shared(u32),
}

pub(crate) fn resolve_group_gid(name: &str) -> Result<u32, TransportError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(coded("invalid_socket_group"));
    }
    if let Ok(Some(group)) = Group::from_name(trimmed) {
        return Ok(group.gid.as_raw());
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| TransportError::coded("unknown_socket_group", trimmed))
}

/// NSS membership: primary group or supplementary member list.
pub(crate) fn uid_in_group(uid: u32, gid: u32) -> bool {
    let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
        return false;
    };
    if user.gid.as_raw() == gid {
        return true;
    }
    match Group::from_gid(Gid::from_raw(gid)) {
        Ok(Some(group)) => group.mem.iter().any(|member| member == &user.name),
        _ => false,
    }
}

fn self_in_group(gid: u32) -> bool {
    if getgid().as_raw() == gid || getegid().as_raw() == gid {
        return true;
    }
    uid_in_group(getuid().as_raw(), gid)
}

/// Resolve the effective mode and group once, before any mutation.
pub(crate) fn resolve_acl(acl: &SocketAcl) -> Result<ListenAcl, TransportError> {
    let group = acl.socket_group.as_deref().map(str::trim).filter(|g| !g.is_empty());
    match (acl.socket_mode, group) {
        (0o600, _) | (0, None) => Ok(ListenAcl::Private),
        (0 | 0o660, Some(name)) => resolve_group_gid(name).map(ListenAcl::Shared),
        (0o660, None) => Err(coded("socket_group_required")),
        _ => Err(coded("invalid_socket_mode")),
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// A group-shared (`0660`) socket needs a `0770` directory; that directory
/// must never be the private (`0700`) session `state_dir`, whose privacy the
/// `SessionStore` depends on. Cross-UID sockets belong in a separate run
/// directory such as `/opt/haligward/run/<exec>/host.sock`.
pub(crate) fn check_socket_dir_separation(
    socket: &SocketPath,
    acl: ListenAcl,
    state_dir: &Path,
) -> Result<(), TransportError> {
    if matches!(acl, ListenAcl::Private) {
        return Ok(());
    }
    let socket = socket.as_path();
    let parent = socket.parent().ok_or_else(|| coded("invalid_socket_path"))?;
    if same_dir(parent, state_dir) {
        return Err(TransportError::coded(
            "socket_directory_not_private",
            "a 0660 socket must not live in the 0700 state directory; use a separate 0770 run directory",
        ));
    }
    Ok(())
}

fn prepare_socket_dir(
    path: &SocketPath,
    acl: ListenAcl,
    state_dir: Option<&Path>,
) -> Result<(), TransportError> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let parent = path.as_path().parent().ok_or_else(|| coded("invalid_socket_path"))?;
    let refused = || coded("socket_directory_not_private");
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|_| refused())?;
    let info = dir.metadata()?;
    if !info.is_dir() || info.uid() != nix::unistd::geteuid().as_raw() {
        return Err(refused());
    }
    match acl {
        ListenAcl::Private => {
            if info.mode() & 0o7777 != 0o700 {
                return Err(refused());
            }
        }
        ListenAcl::Shared(gid) => {
            // Recheck the opened parent after state directory creation, when
            // aliases that could not be canonicalized during preflight exist.
            let state = fs::metadata(state_dir.ok_or_else(refused)?).map_err(|_| refused())?;
            if state.dev() == info.dev() && state.ino() == info.ino() {
                return Err(refused());
            }
            if info.gid() != gid {
                nix::unistd::fchown(dir.as_raw_fd(), None, Some(Gid::from_raw(gid)))
                    .map_err(|_| refused())?;
            }
            dir.set_permissions(fs::Permissions::from_mode(0o770))?;
            let after = dir.metadata()?;
            if after.gid() != gid || after.mode() & 0o7777 != 0o770 {
                return Err(refused());
            }
        }
    }
    Ok(())
}

/// Outcome of probing an existing socket path.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SocketProbe {
    Absent,
    Stale,
    Live,
}

/// Non-destructive liveness probe: a refused/missing endpoint is stale, an
/// accepting (or unresponsive) listener is live.
pub(crate) async fn probe_socket(path: &Path) -> Result<SocketProbe, TransportError> {
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    let info = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(SocketProbe::Absent),
        Err(e) => return Err(e.into()),
    };
    if !info.file_type().is_socket() {
        return Err(TransportError::coded(
            "invalid_socket_path",
            "socket path is occupied by a non-socket file",
        ));
    }
    match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
        Ok(Ok(_)) => Ok(SocketProbe::Live),
        Ok(Err(e))
            if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound =>
        {
            Ok(SocketProbe::Stale)
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Ok(SocketProbe::Live),
    }
}

/// Binds a control/runner socket. MUST be called only while the caller holds
/// the exclusive `host.lock` (`HS-RSHELL-006`): only then is a stale socket
/// file safely unlinked; a live listener is refused with `host_already_active`.
pub(crate) async fn bind_socket(
    socket: &SocketPath,
    acl: ListenAcl,
    state_dir: Option<&Path>,
) -> Result<UnixListener, TransportError> {
    prepare_socket_dir(socket, acl, state_dir)?;
    let path = socket.as_path();
    match probe_socket(path).await? {
        SocketProbe::Absent => {}
        SocketProbe::Stale => match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        },
        SocketProbe::Live => return Err(coded("host_already_active")),
    }
    let listener = UnixListener::bind(path)?;
    let finish = || -> Result<(), TransportError> {
        if let ListenAcl::Shared(gid) = acl {
            nix::unistd::chown(path, None, Some(Gid::from_raw(gid)))
                .map_err(|e| TransportError::coded("socket_group_chown_failed", e.to_string()))?;
        }
        let mode = match acl {
            ListenAcl::Private => 0o600,
            ListenAcl::Shared(_) => 0o660,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    if let Err(e) = finish() {
        drop(listener);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

/// Only the two authentication paths below can pair an identity with its stream.
pub(crate) struct AuthenticatedIo {
    io: BoxIo,
    peer: VerifiedPeer,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum VerifiedPeer {
    Unix { uid: u32, pid: Option<i64> },
    Tls { _client_key: [u8; 32] },
}

impl VerifiedPeer {
    /// Returns the kernel-verified peer PID iff the peer is a same-UID local
    /// Unix socket client with a valid PID (`> 1`).
    pub(crate) fn same_uid_pid(self) -> Option<i64> {
        match self {
            Self::Unix { uid, pid: Some(pid) }
                if uid == nix::unistd::geteuid().as_raw() && pid > 1 =>
            {
                Some(pid)
            }
            _ => None,
        }
    }
}

impl AuthenticatedIo {
    pub(crate) fn into_parts(self) -> (BoxIo, VerifiedPeer) {
        (self.io, self.peer)
    }

    pub(crate) async fn accept_tls(
        server: &crate::tls::ServerTls,
        stream: tokio::net::TcpStream,
    ) -> Result<Self, TransportError> {
        let (io, client_key) = server.accept(stream).await?;
        Ok(Self { io, peer: VerifiedPeer::Tls { _client_key: client_key } })
    }
}

pub(crate) fn peer_allowed(stream: UnixStream, acl: ListenAcl) -> Result<AuthenticatedIo, TransportError> {
    let cred = stream.peer_cred().map_err(|_| coded("peer_refused"))?;
    let uid = cred.uid();
    let pid = cred.pid().map(i64::from);
    if uid != nix::unistd::geteuid().as_raw() {
        let ListenAcl::Shared(gid) = acl else {
            return Err(coded("peer_refused"));
        };
        if cred.gid() != gid && !uid_in_group(uid, gid) {
            return Err(coded("peer_refused"));
        }
    }
    Ok(AuthenticatedIo {
        io: Box::new(stream),
        peer: VerifiedPeer::Unix { uid, pid },
    })
}

/// Client anti-squatting check: a cross-UID endpoint must be a group-shared
/// `0660` socket owned by the peer UID in a non-world-accessible directory.
pub(crate) fn verify_client_peer(path: &Path, stream: &UnixStream) -> Result<(), TransportError> {
    let refused = || coded("host_peer_refused");
    let cred = stream.peer_cred().map_err(|_| refused())?;
    let peer_uid = cred.uid();
    if peer_uid == getuid().as_raw() {
        return Ok(());
    }
    let info = fs::symlink_metadata(path).map_err(|_| refused())?;
    if !info.file_type().is_socket() {
        return Err(refused());
    }
    let perm = info.permissions().mode() & 0o777;
    if perm & 0o007 != 0 || perm & 0o060 != 0o060 {
        return Err(refused());
    }
    let parent = path.parent().ok_or_else(refused)?;
    let parent_info = fs::symlink_metadata(parent).map_err(|_| refused())?;
    if !parent_info.is_dir() || parent_info.permissions().mode() & 0o007 != 0 {
        return Err(refused());
    }
    if info.uid() != peer_uid {
        return Err(refused());
    }
    let gid = info.gid();
    if !self_in_group(gid) {
        return Err(refused());
    }
    if cred.gid() != gid && !uid_in_group(peer_uid, gid) {
        return Err(refused());
    }
    Ok(())
}

/// Strict same-UID client peer check for v1 `exec-loop` consumers (`HS-RSHELL-019`).
pub(crate) fn verify_client_peer_same_uid(stream: &UnixStream) -> Result<(), TransportError> {
    let refused = || coded("host_peer_refused");
    let cred = stream.peer_cred().map_err(|_| refused())?;
    if cred.uid() != nix::unistd::geteuid().as_raw() {
        return Err(refused());
    }
    Ok(())
}

/// Dials a host socket and applies the anti-squatting check.
pub(crate) async fn connect_unix(path: &Path, timeout: Duration) -> Result<UnixStream, TransportError> {
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    let stream = match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
        Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
    };
    verify_client_peer(path, &stream)?;
    Ok(stream)
}

/// Dials a local host socket requiring strict same-UID peer identity.
pub(crate) async fn connect_unix_same_uid(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, TransportError> {
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    let stream = match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
        Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
    };
    verify_client_peer_same_uid(&stream)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_private_mode_ignores_group() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let acl = resolve_acl(&SocketAcl {
            socket_mode: 0o600,
            socket_group: Some(getegid().as_raw().to_string()),
        })?;
        assert!(matches!(acl, ListenAcl::Private));
        prepare_socket_dir(&SocketPath::parse(&dir.path().join("test.sock"))?, acl, None)?;
        assert_eq!(fs::metadata(dir.path())?.mode() & 0o7777, 0o700);
        Ok(())
    }

    #[test]
    fn request_rejects_duplicates_before_nested_value_decoding() -> Result<(), TransportError> {
        decode_request(br#"{"op":"status","notice":null,"hook":null,"reminder":null}"#)?;
        decode_request(br#"{"op":"status","notice":{"id":"a"},"hook":{"id":"b"},"reminder":{"id":"c"},"goal":{"steps":[{"id":"d"},{"id":"e"}]}}"#)?;
        for frame in [
            r#"{"op":"status","notice":{"id":"a","\u0069d":"b"}}"#,
            r#"{"op":"status","hook":{"id":"a","id":"b"}}"#,
            r#"{"op":"status","reminder":{"id":"a","id":"b"}}"#,
            r#"{"op":"status","goal":{"steps":[{},{"id":"a","id":"b"}]}}"#,
        ] {
            assert!(matches!(decode_request(frame.as_bytes()), Err(e) if e.code() == "invalid_frame"));
        }
        Ok(())
    }
}
