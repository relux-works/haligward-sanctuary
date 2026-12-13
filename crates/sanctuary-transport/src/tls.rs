//! TLS 1.3-only (`rustls`, zero OpenSSL) mutual Ed25519 authentication
//! (`SPEC-003`, `HS-RSHELL-004`). Client leaf keys are pinned by the server's
//! `<home>/authorized_keys`; the server leaf key is the persistent
//! `<home>/host_ed25519.key` and every client pins it (`--server-key` or a
//! `known_hosts` entry) before any request leaves the process. Certificates
//! are short-lived self-signed Ed25519; trust comes only from the pinned key.

use crate::{TransportError, util::coded};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use rustls::{
    DigitallySignedStruct, DistinguishedName, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{
        ClientHello, ResolvesServerCert,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Ed25519 PKCS#8 v1 prefix (RFC 8410): SEQ{INT 0, SEQ{OID 1.3.101.112}, OCTET{OCTET[32]}}.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// Ed25519 AlgorithmIdentifier (RFC 8410): SEQ{OID 1.3.101.112}, parameters absent.
const ED25519_ALGORITHM_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
const ED25519_OID: &str = "1.3.101.112";
/// The only accepted PEM armour for an identity document.
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// Persistent host private key (64-hex `seed || public`, `0600`).
pub const HOST_KEY_FILE: &str = "host_ed25519.key";
/// OpenSSH public line of the host key, published for client pinning.
pub const HOST_PUB_FILE: &str = "host_ed25519.pub";
/// Default client pin file (`<host_pattern> ssh-ed25519 <b64> [comment]`).
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";
/// Server-side client key allow-list.
pub const AUTHORIZED_KEYS_FILE: &str = "authorized_keys";
const HOST_KEY_COMMENT: &str = "haligward-sanctuary-host";

const HOST_KEY_LIMIT: u64 = 4 * 1024;
const PUBLIC_FILE_LIMIT: u64 = 64 * 1024;
const KEY_LIST_LIMIT: u64 = 1024 * 1024;

/// Certificate window: back-dated for clock skew, short-lived, and re-issued
/// well before expiry so a long-running host never serves an expired leaf.
const CERT_BACKDATE_SECS: i64 = 3600;
const CERT_LIFETIME_SECS: i64 = 24 * 3600;
const CERT_ROTATE_MARGIN_SECS: u64 = 12 * 3600;

/// Refusal codes the pinned server verifier can raise; `connect` surfaces
/// them verbatim instead of a generic `remote_host_unavailable`.
const SERVER_REFUSALS: &[&str] = &[
    "server_key_required",
    "server_key_mismatch",
    "invalid_server_cert",
    "server_key_not_ed25519",
    "server_cert_expired",
    "server_cert_bad_signature",
    "server_signature_not_ed25519",
    "tls12_refused",
];

/// `ring` provider. rustls 0.23.48 deprecates it only for lacking hybrid
/// post-quantum key exchange; the alternative (`aws-lc-rs`) would add a C
/// toolchain dependency, so the pure-Rust `ring` provider is kept deliberately.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring_provider())
}

fn tls_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::coded("tls_unavailable", e.to_string())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Key encodings
// ---------------------------------------------------------------------------

/// Raw 64-hex, raw base64 (32 bytes), or base64 OpenSSH wire blob.
fn parse_raw_key(token: &str) -> Option<[u8; 32]> {
    if token.len() == 64
        && let Ok(bytes) = hex::decode(token)
        && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Some(key);
    }
    let bytes = STANDARD.decode(token).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .ok()
        .or_else(|| parse_ssh_blob(&bytes).ok())
}

/// Parses `authorized_keys`: OpenSSH `ssh-ed25519 <b64>`, raw 32-byte base64,
/// or 64-hex public keys. Comments/blank lines are skipped; any other line and
/// an empty result fail closed.
pub(crate) fn parse_authorized_keys(raw: &str) -> Result<Vec<[u8; 32]>, TransportError> {
    let mut keys = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "ssh-ed25519" {
            let blob = STANDARD
                .decode(fields[1])
                .map_err(|_| coded("invalid_authorized_key"))?;
            keys.push(parse_ssh_blob(&blob)?);
            continue;
        }
        match parse_raw_key(fields[0]) {
            Some(key) => keys.push(key),
            None => return Err(coded("invalid_authorized_key")),
        }
    }
    if keys.is_empty() {
        return Err(coded("no_authorized_keys"));
    }
    Ok(keys)
}

fn read_u32(blob: &[u8], at: usize) -> Option<usize> {
    let bytes: [u8; 4] = blob.get(at..at + 4)?.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(bytes)).ok()
}

/// Parses an OpenSSH `ssh-ed25519` wire blob: `string "ssh-ed25519"`,
/// `string key[32]` and nothing else — trailing bytes fail closed.
fn parse_ssh_blob(blob: &[u8]) -> Result<[u8; 32], TransportError> {
    let bad = || coded("invalid_ssh_blob");
    let klen = read_u32(blob, 0).ok_or_else(bad)?;
    let kind = blob.get(4..4usize.saturating_add(klen)).ok_or_else(bad)?;
    if kind != b"ssh-ed25519" {
        return Err(coded("invalid_ssh_key_type"));
    }
    let pos = 4 + klen;
    let plen = read_u32(blob, pos).ok_or_else(bad)?;
    if plen != 32 {
        return Err(coded("invalid_ssh_ed25519_length"));
    }
    if blob.len() != pos + 4 + 32 {
        return Err(bad());
    }
    let key = blob.get(pos + 4..).ok_or_else(bad)?;
    <[u8; 32]>::try_from(key).map_err(|_| bad())
}

fn ssh_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(public);
    blob
}

/// OpenSSH `authorized_keys` line for an Ed25519 public key.
pub fn format_authorized_key(public: &[u8; 32], comment: &str) -> String {
    let mut line = format!("ssh-ed25519 {}", STANDARD.encode(ssh_blob(public)));
    if !comment.is_empty() {
        line.push(' ');
        line.push_str(comment);
    }
    line
}

/// OpenSSH-style `SHA256:<base64-nopad>` fingerprint of an Ed25519 key.
pub fn ed25519_fingerprint(public: &[u8; 32]) -> String {
    use sha2::Digest;
    format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(sha2::Sha256::digest(ssh_blob(public)))
    )
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// Ed25519 identity held as a zeroized 32-byte seed.
pub(crate) struct Identity {
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity(<redacted>)")
    }
}

/// rcgen signer backed by the in-memory Ed25519 key pair, so certificates
/// are self-signed without handing rcgen an unprotected PKCS#8 copy.
struct SeedSigner {
    pair: ring::signature::Ed25519KeyPair,
    public: [u8; 32],
}

impl rcgen::RemoteKeyPair for SeedSigner {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.pair.sign(msg).as_ref().to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

impl Identity {
    pub(crate) fn generate() -> Result<Self, TransportError> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut seed[..])
            .map_err(|_| coded("rng_unavailable"))?;
        Ok(Self { seed })
    }

    pub(crate) fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self { seed }
    }

    /// PKCS#8 v1 encoding, only ever held in a zeroizing buffer and lent out.
    fn pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let mut der = Zeroizing::new(Vec::with_capacity(PKCS8_ED25519_PREFIX.len() + 32));
        der.extend_from_slice(&PKCS8_ED25519_PREFIX);
        der.extend_from_slice(&self.seed[..]);
        der
    }

    fn key_pair(&self) -> Result<ring::signature::Ed25519KeyPair, TransportError> {
        ring::signature::Ed25519KeyPair::from_seed_unchecked(&self.seed[..])
            .map_err(|_| coded("invalid_ed25519_private_key"))
    }

    pub(crate) fn public_key(&self) -> Result<[u8; 32], TransportError> {
        use ring::signature::KeyPair;
        <[u8; 32]>::try_from(self.key_pair()?.public_key().as_ref())
            .map_err(|_| coded("invalid_ed25519_private_key"))
    }

    /// Self-signed Ed25519 certificate for an explicit validity window plus
    /// its TLS signing key. The PKCS#8 encoding is only borrowed from a
    /// zeroizing buffer; no owned copy of the private key is made here.
    pub(crate) fn certified_key(
        &self,
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Result<CertifiedKey, TransportError> {
        use ring::signature::KeyPair;
        let pair = self.key_pair()?;
        let public = <[u8; 32]>::try_from(pair.public_key().as_ref())
            .map_err(|_| coded("invalid_ed25519_private_key"))?;
        let signer =
            rcgen::KeyPair::from_remote(Box::new(SeedSigner { pair, public })).map_err(tls_err)?;
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).map_err(tls_err)?;
        params.not_before = not_before;
        params.not_after = not_after;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "haligward-sanctuary-ed25519");
        let cert = params.self_signed(&signer).map_err(tls_err)?.der().clone();
        let der = self.pkcs8();
        let signing = rustls::crypto::ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(&der[..]))
            .map_err(tls_err)?;
        Ok(CertifiedKey::new(vec![cert], signing))
    }

    /// Self-signed 24 h Ed25519 certificate + signing key (back-dated 1 h).
    pub(crate) fn current_certified_key(&self) -> Result<CertifiedKey, TransportError> {
        let now = time::OffsetDateTime::now_utc();
        self.certified_key(
            now - time::Duration::seconds(CERT_BACKDATE_SECS),
            now + time::Duration::seconds(CERT_LIFETIME_SECS),
        )
    }

    /// Test helper: the leaf of [`Identity::current_certified_key`].
    #[cfg(test)]
    pub(crate) fn certificate(&self) -> Result<CertificateDer<'static>, TransportError> {
        leaf_of(self.current_certified_key()?)
    }

    /// Test helper: the leaf of [`Identity::certified_key`].
    #[cfg(test)]
    pub(crate) fn certificate_valid(
        &self,
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Result<CertificateDer<'static>, TransportError> {
        leaf_of(self.certified_key(not_before, not_after)?)
    }
}

#[cfg(test)]
fn leaf_of(key: CertifiedKey) -> Result<CertificateDer<'static>, TransportError> {
    key.cert.into_iter().next().ok_or_else(|| tls_err("empty chain"))
}

/// Parses an identity document: a single strict `PRIVATE KEY` PEM holding
/// an RFC 8410 Ed25519 PKCS#8 (v1 or v2), a 32-byte hex seed, or a 64-byte
/// hex Go `ed25519.PrivateKey` (seed || public, public verified). Every
/// decoded secret lives in a zeroizing buffer.
fn parse_identity(text: &str) -> Result<Identity, TransportError> {
    let trimmed = text.trim();
    if trimmed.starts_with("-----BEGIN") {
        return identity_from_pkcs8(&pem_private_key_der(trimmed)?);
    }
    let half = trimmed.len() / 2;
    let mut bytes = Zeroizing::new([0u8; 64]);
    if trimmed.len().is_multiple_of(2)
        && (half == 32 || half == 64)
        && hex::decode_to_slice(trimmed, &mut bytes[..half]).is_ok()
    {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        let identity = Identity::from_seed(seed);
        if half == 32 || bool::from(identity.public_key()?[..].ct_eq(&bytes[32..])) {
            return Ok(identity);
        }
        return Err(coded("invalid_ed25519_private_key"));
    }
    Err(coded("unsupported_ed25519_identity"))
}

/// Strict single-block PEM: exactly `-----BEGIN PRIVATE KEY-----` first and
/// `-----END PRIVATE KEY-----` last, no headers or other armour lines, and a
/// canonical padded base64 body. Decodes into a zeroizing buffer.
fn pem_private_key_der(trimmed: &str) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let bad = || coded("unsupported_ed25519_identity");
    let mut lines = trimmed.lines().map(str::trim);
    if lines.next() != Some(PEM_BEGIN) {
        return Err(bad());
    }
    let mut body = Zeroizing::new(String::with_capacity(trimmed.len()));
    let mut ended = false;
    for line in lines {
        if ended {
            return Err(bad());
        }
        if line == PEM_END {
            ended = true;
            continue;
        }
        if line.contains(['-', ':']) {
            return Err(bad());
        }
        body.push_str(line);
    }
    if !ended {
        return Err(bad());
    }
    let mut der = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(body.len())]);
    let len = STANDARD
        .decode_slice(body.as_bytes(), &mut der[..])
        .map_err(|_| bad())?;
    der.truncate(len);
    Ok(der)
}

/// One DER TLV with a definite, minimally encoded length (at most two
/// length octets): `(tag, content, rest)`.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0x00..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            if len < 0x80 {
                return None;
            }
            (usize::from(len), rest)
        }
        0x82 => {
            let (len, rest) = rest.split_at_checked(2)?;
            let len = u16::from_be_bytes(len.try_into().ok()?);
            if len < 0x100 {
                return None;
            }
            (usize::from(len), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Seed and optional embedded public key of an Ed25519 PKCS#8 document.
struct Pkcs8Ed25519<'a> {
    seed: &'a [u8],
    public: Option<&'a [u8]>,
}

/// Strict RFC 8410 / RFC 5958 Ed25519 `OneAsymmetricKey`:
/// `SEQ { INT 0|1, SEQ { OID 1.3.101.112 }, OCTET { OCTET[32] },
/// [0] attributes OPTIONAL, [1] publicKey OPTIONAL (v2 only) }` with exact
/// tags and lengths and no trailing bytes at any level. The v2 public key is
/// accepted as RFC 8410 `[1] IMPLICIT BIT STRING` or as the `[1] EXPLICIT`
/// form ring/rcgen emit.
fn parse_pkcs8_ed25519(der: &[u8]) -> Option<Pkcs8Ed25519<'_>> {
    let (0x30, body, []) = der_tlv(der)? else {
        return None;
    };
    let (0x02, version, rest) = der_tlv(body)? else {
        return None;
    };
    let v2 = match version {
        [0x00] => false,
        [0x01] => true,
        _ => return None,
    };
    let rest = rest.strip_prefix(&ED25519_ALGORITHM_ID[..])?;
    let (0x04, private, mut rest) = der_tlv(rest)? else {
        return None;
    };
    let (0x04, seed, []) = der_tlv(private)? else {
        return None;
    };
    if seed.len() != 32 {
        return None;
    }
    if let Some((0xa0, _attributes, after)) = der_tlv(rest) {
        rest = after;
    }
    let mut public = None;
    if v2 {
        match der_tlv(rest) {
            Some((0x81, [0x00, key @ ..], after)) if key.len() == 32 => {
                public = Some(key);
                rest = after;
            }
            Some((0xa1, inner, after)) => {
                let (0x03, [0x00, key @ ..], []) = der_tlv(inner)? else {
                    return None;
                };
                if key.len() != 32 {
                    return None;
                }
                public = Some(key);
                rest = after;
            }
            _ => {}
        }
    }
    rest.is_empty().then_some(Pkcs8Ed25519 { seed, public })
}

/// Builds the identity of a strict Ed25519 PKCS#8 document; an embedded v2
/// public key must match the seed (`invalid_ed25519_private_key`).
fn identity_from_pkcs8(der: &[u8]) -> Result<Identity, TransportError> {
    let parsed = parse_pkcs8_ed25519(der).ok_or_else(|| coded("unsupported_ed25519_identity"))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(parsed.seed);
    let identity = Identity::from_seed(seed);
    if let Some(public) = parsed.public
        && !bool::from(identity.public_key()?[..].ct_eq(public))
    {
        return Err(coded("invalid_ed25519_private_key"));
    }
    Ok(identity)
}

/// Loads a client identity file (see [`parse_identity`]) into a pre-sized
/// zeroizing buffer; files larger than 4 KiB are refused.
pub(crate) fn load_identity(path: &Path) -> Result<Identity, TransportError> {
    let raw = match read_leaf(path, HOST_KEY_LIMIT, LeafMode::Secret) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(coded("identity_unavailable")),
        Err(LeafError::Permissions(why)) => {
            return Err(TransportError::coded("identity_unavailable", why));
        }
        Err(LeafError::TooLarge) => return Err(coded("unsupported_ed25519_identity")),
        Err(LeafError::Unavailable(e)) => {
            return Err(TransportError::coded("identity_unavailable", e.to_string()));
        }
    };
    let text = std::str::from_utf8(&raw).map_err(|_| coded("unsupported_ed25519_identity"))?;
    parse_identity(text)
}

// ---------------------------------------------------------------------------
// Leaf files: O_NOFOLLOW, regular, owner and mode checked on the opened fd
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeafMode {
    /// Private key material: owned by the effective UID, no group/other bits.
    Secret,
    /// A public artefact this process publishes: owned by the effective UID,
    /// not group/other-writable.
    OwnedPublic,
    /// Operator-supplied public material (`authorized_keys`, `known_hosts`,
    /// pinned `.pub`): owned by the effective UID or root, not
    /// group/other-writable.
    Public,
}

#[derive(Debug)]
enum LeafError {
    /// Symlink, non-regular file, foreign owner, or loose mode bits.
    Permissions(&'static str),
    TooLarge,
    Unavailable(std::io::Error),
}

/// Reads a leaf file without following a final symlink (`O_NOFOLLOW`) and
/// without blocking on FIFOs (`O_NONBLOCK`); type/owner/mode are checked on
/// the opened descriptor so a swap between check and read is impossible.
/// `Ok(None)` means the file does not exist.
fn read_leaf(
    path: &Path,
    limit: u64,
    mode: LeafMode,
) -> Result<Option<Zeroizing<Vec<u8>>>, LeafError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(LeafError::Permissions("symlink"));
        }
        Err(e) => return Err(LeafError::Unavailable(e)),
    };
    let meta = file.metadata().map_err(LeafError::Unavailable)?;
    if !meta.is_file() {
        return Err(LeafError::Permissions("not_regular_file"));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if mode == LeafMode::Secret && meta.nlink() != 1 {
        return Err(LeafError::Permissions("multiple_links"));
    }
    let owner_ok = match mode {
        LeafMode::Public => meta.uid() == euid || meta.uid() == 0,
        LeafMode::Secret | LeafMode::OwnedPublic => meta.uid() == euid,
    };
    if !owner_ok {
        return Err(LeafError::Permissions("foreign_owner"));
    }
    let forbidden = match mode {
        LeafMode::Secret => 0o077,
        LeafMode::OwnedPublic | LeafMode::Public => 0o022,
    };
    if meta.mode() & forbidden != 0 {
        return Err(LeafError::Permissions("loose_mode"));
    }
    if meta.len() > limit {
        return Err(LeafError::TooLarge);
    }
    // Pre-sized so secret bytes are never left behind by a reallocation.
    let capacity = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(LeafError::Unavailable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(LeafError::TooLarge);
    }
    Ok(Some(bytes))
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(dir)?
        .sync_all()
}

/// Checks on an opened descriptor (`O_DIRECTORY | O_NOFOLLOW`, then
/// `fstat`) that `dir` is a directory owned by the effective UID with no
/// group/other permission bits. Called on the canonical home immediately
/// before every leaf read, write and atomic rename under it.
fn verify_private_dir(dir: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let handle = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(dir)
    {
        Ok(handle) => handle,
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => return Err("symlink"),
        Err(e) if e.raw_os_error() == Some(nix::libc::ENOTDIR) => return Err("not_directory"),
        Err(_) => return Err("unavailable"),
    };
    let meta = handle.metadata().map_err(|_| "unavailable")?;
    if !meta.is_dir() {
        return Err("not_directory");
    }
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err("foreign_owner");
    }
    if meta.mode() & 0o077 != 0 {
        return Err("loose_mode");
    }
    Ok(())
}

fn home_not_private(why: &str) -> TransportError {
    host_key_unavailable(format!("home directory is not private (0700): {why}"))
}

/// `fstat` check of a freshly created temp leaf: a regular file owned by the
/// effective UID with a single link (nothing else can reach its inode).
fn verify_new_leaf(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "temp leaf is not a private regular file",
        ));
    }
    Ok(())
}

/// Atomically publishes `dir/name` only if it does not exist: the content is
/// written and fsynced in a private temp file (checked with `fstat`), then
/// moved with a no-replace rename (never clobbering an existing file or
/// planted symlink), then the directory is fsynced. `dir` must be a private
/// (`0700`, owner-only) directory both before the temp file is created and
/// immediately before the rename. Returns `false` when `name` already existed.
fn write_leaf_noclobber(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> std::io::Result<bool> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let not_private = |why: &str| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("home directory is not private (0700): {why}"),
        )
    };
    verify_private_dir(dir).map_err(not_private)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".haligward-host-key-")
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)?;
    verify_new_leaf(tmp.as_file())?;
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    verify_private_dir(dir).map_err(not_private)?;
    match tmp.persist_noclobber(dir.join(name)) {
        Ok(_) => {
            sync_dir(dir)?;
            Ok(true)
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.error),
    }
}

// ---------------------------------------------------------------------------
// Persistent host key
// ---------------------------------------------------------------------------

fn host_key_unavailable(detail: impl std::fmt::Display) -> TransportError {
    TransportError::coded("host_key_unavailable", detail.to_string())
}

/// Resolves `<home>` with the store's symlinked-home model (every symlink
/// hop owned by the effective UID, canonical `0700` target), canonicalizes
/// it physically (an intermediate symlink followed by `..` resolves on disk,
/// never lexically) and requires the canonical directory to be owner-only.
/// Every leaf path is then built from — and re-verified against — this
/// canonical path.
fn private_home(home: &Path, create: bool) -> Result<PathBuf, TransportError> {
    let resolved = sanctuary_store::resolve_home_dir(home, create)
        .map_err(|e| host_key_unavailable(format!("home: {e}")))?
        .ok_or_else(|| host_key_unavailable("home directory does not exist"))?;
    let canonical = std::fs::canonicalize(&resolved).map_err(host_key_unavailable)?;
    verify_private_dir(&canonical).map_err(home_not_private)?;
    Ok(canonical)
}

/// Persistent host identity loaded from `<home>/host_ed25519.key`.
pub(crate) struct HostKey {
    pub(crate) identity: Identity,
    pub(crate) public: [u8; 32],
    pub(crate) key_path: PathBuf,
    pub(crate) pub_path: PathBuf,
}

fn read_host_identity(home: &Path, path: &Path) -> Result<Option<Identity>, TransportError> {
    verify_private_dir(home).map_err(home_not_private)?;
    match read_leaf(path, HOST_KEY_LIMIT, LeafMode::Secret) {
        Ok(None) => Ok(None),
        Ok(Some(raw)) => {
            let text = std::str::from_utf8(&raw).map_err(|_| coded("invalid_host_key"))?;
            parse_identity(text)
                .map(Some)
                .map_err(|e| TransportError::coded("invalid_host_key", e.code().to_owned()))
        }
        Err(LeafError::Permissions(why)) => Err(TransportError::coded(
            "invalid_host_key_permissions",
            format!("{HOST_KEY_FILE}: {why}"),
        )),
        Err(LeafError::TooLarge) => Err(coded("invalid_host_key")),
        Err(LeafError::Unavailable(e)) => Err(host_key_unavailable(e)),
    }
}

fn create_host_identity(home: &Path, key_path: &Path) -> Result<Identity, TransportError> {
    let identity = Identity::generate()?;
    let public = identity.public_key()?;
    let mut body = Zeroizing::new([0u8; 129]);
    hex::encode_to_slice(&identity.seed[..], &mut body[..64]).map_err(host_key_unavailable)?;
    hex::encode_to_slice(public, &mut body[64..128]).map_err(host_key_unavailable)?;
    body[128] = b'\n';
    if write_leaf_noclobber(home, HOST_KEY_FILE, &body[..], 0o600).map_err(host_key_unavailable)? {
        return Ok(identity);
    }
    // Another creator won the race (or something already sits there): the
    // existing leaf must pass exactly the same checks as any load.
    read_host_identity(home, key_path)?.ok_or_else(|| host_key_unavailable("host key vanished"))
}

fn verify_host_pub(raw: &[u8], public: &[u8; 32]) -> Result<(), TransportError> {
    let keys = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| parse_authorized_keys(text).ok());
    match keys.as_deref() {
        Some([only]) if bool::from(only[..].ct_eq(&public[..])) => Ok(()),
        _ => Err(TransportError::coded(
            "host_public_key_mismatch",
            format!("{HOST_PUB_FILE} does not match {HOST_KEY_FILE}"),
        )),
    }
}

/// Publishes `<home>/host_ed25519.pub` when absent and otherwise verifies it
/// matches the private key; a tampered, symlinked or foreign file is never
/// overwritten — the caller fails closed.
fn ensure_host_pub(home: &Path, pub_path: &Path, public: &[u8; 32]) -> Result<(), TransportError> {
    for _ in 0..2 {
        verify_private_dir(home).map_err(home_not_private)?;
        match read_leaf(pub_path, PUBLIC_FILE_LIMIT, LeafMode::OwnedPublic) {
            Ok(Some(raw)) => return verify_host_pub(&raw, public),
            Ok(None) => {
                let line = format!("{}\n", format_authorized_key(public, HOST_KEY_COMMENT));
                if write_leaf_noclobber(home, HOST_PUB_FILE, line.as_bytes(), 0o644)
                    .map_err(host_key_unavailable)?
                {
                    return Ok(());
                }
            }
            Err(LeafError::Permissions(why)) => {
                return Err(TransportError::coded(
                    "invalid_host_key_permissions",
                    format!("{HOST_PUB_FILE}: {why}"),
                ));
            }
            Err(LeafError::TooLarge) => {
                return Err(TransportError::coded(
                    "host_public_key_mismatch",
                    format!("{HOST_PUB_FILE} is oversized"),
                ));
            }
            Err(LeafError::Unavailable(e)) => return Err(host_key_unavailable(e)),
        }
    }
    Err(host_key_unavailable(
        "host public key could not be published",
    ))
}

/// Loads (or with `create`, atomically creates) the persistent host key.
pub(crate) fn load_host_key(home: &Path, create: bool) -> Result<HostKey, TransportError> {
    let home = private_home(home, create)?;
    let key_path = home.join(HOST_KEY_FILE);
    let pub_path = home.join(HOST_PUB_FILE);
    let identity = match read_host_identity(&home, &key_path)? {
        Some(identity) => identity,
        None if create => create_host_identity(&home, &key_path)?,
        None => {
            return Err(host_key_unavailable(format!(
                "{HOST_KEY_FILE} is absent; run `tls-fingerprint --init`"
            )));
        }
    };
    let public = identity.public_key()?;
    ensure_host_pub(&home, &pub_path, &public)?;
    Ok(HostKey {
        identity,
        public,
        key_path,
        pub_path,
    })
}

/// Public description of the persistent host key (`tls-fingerprint`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyInfo {
    /// `ssh-ed25519 <b64>` (no comment): paste into `--server-key` or `known_hosts`.
    pub public_key: String,
    /// `SHA256:<b64>` OpenSSH fingerprint.
    pub fingerprint: String,
    pub raw: [u8; 32],
    pub key_path: PathBuf,
    pub pub_path: PathBuf,
}

/// Reads the persistent host key under `home`; with `init` it is created when
/// absent. Without `init` a missing key fails `host_key_unavailable`.
pub fn host_key_info(home: &Path, init: bool) -> Result<HostKeyInfo, TransportError> {
    let key = load_host_key(home, init)?;
    Ok(HostKeyInfo {
        public_key: format_authorized_key(&key.public, ""),
        fingerprint: ed25519_fingerprint(&key.public),
        raw: key.public,
        key_path: key.key_path,
        pub_path: key.pub_path,
    })
}

// ---------------------------------------------------------------------------
// Client-side server pins: --server-key and known_hosts
// ---------------------------------------------------------------------------

fn invalid_server_key(detail: impl std::fmt::Display) -> TransportError {
    TransportError::coded("invalid_server_key", detail.to_string())
}

/// Nonempty Ed25519 pins resolved from an explicit key or matching known hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedServerKeys(Vec<[u8; 32]>);

impl PinnedServerKeys {
    fn checked(keys: Vec<[u8; 32]>) -> Result<Self, TransportError> {
        if keys.is_empty() {
            return Err(coded("server_key_required"));
        }
        Ok(Self(keys))
    }
}

/// Parses a `--server-key` value: an inline `ssh-ed25519 <b64> [comment]`
/// line, a raw 64-hex or base64 key, or otherwise a path to a `.pub` /
/// `authorized_keys`-style file (read with `O_NOFOLLOW`; every key in it is
/// pinned). Anything else fails closed.
pub fn parse_server_key(spec: &str) -> Result<PinnedServerKeys, TransportError> {
    PinnedServerKeys::checked(parse_explicit_keys(spec)?)
}

fn parse_explicit_keys(spec: &str) -> Result<Vec<[u8; 32]>, TransportError> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(invalid_server_key("empty server key"));
    }
    if spec.starts_with("ssh-ed25519") {
        return parse_authorized_keys(spec).map_err(|e| invalid_server_key(e.code()));
    }
    if let Some(key) = parse_raw_key(spec) {
        return Ok(vec![key]);
    }
    let raw = match read_leaf(Path::new(spec), PUBLIC_FILE_LIMIT, LeafMode::Public) {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            return Err(TransportError::coded(
                "server_key_unavailable",
                "--server-key is neither an Ed25519 key nor an existing file",
            ));
        }
        Err(LeafError::Permissions(why)) => {
            return Err(TransportError::coded("invalid_server_key_permissions", why));
        }
        Err(LeafError::TooLarge) => return Err(invalid_server_key("server key file oversized")),
        Err(LeafError::Unavailable(e)) => {
            return Err(TransportError::coded(
                "server_key_unavailable",
                e.to_string(),
            ));
        }
    };
    let text = std::str::from_utf8(&raw).map_err(|_| invalid_server_key("not UTF-8"))?;
    parse_authorized_keys(text).map_err(|e| invalid_server_key(e.code()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostPattern {
    /// `host` — any port.
    Any(String),
    /// `host:port` or `[host]:port`.
    WithPort(String, u16),
}

/// One `known_hosts` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHost {
    patterns: Vec<HostPattern>,
    key: [u8; 32],
}

impl KnownHost {
    pub fn key(&self) -> [u8; 32] {
        self.key
    }
}

fn normalize_host(host: &str) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '[' | ']' | '/' | ',' | '@'))
}

/// The host inside `[host]:port`: anything containing `:` must be a valid
/// IPv6 address (no zone); otherwise the OpenSSH form `[name]:port` /
/// `[IPv4]:port` with the usual host-character rules.
fn valid_bracketed_host(host: &str) -> bool {
    if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        valid_host(host)
    }
}

/// `host`, `host:port`, `[host]:port`, or a bare IPv6 address. Hashed
/// (`|1|`), wildcard (`*`, `?`) and negated (`!`) patterns are refused, and
/// a bracketed host with a colon that is not a valid IPv6 address fails.
fn parse_host_pattern(raw: &str) -> Option<HostPattern> {
    if raw.is_empty() || raw.starts_with('|') || raw.contains(['*', '?', '!']) {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if !valid_bracketed_host(host) {
            return None;
        }
        return Some(HostPattern::WithPort(
            normalize_host(host),
            parse_port(port)?,
        ));
    }
    match raw.matches(':').count() {
        0 => valid_host(raw).then(|| HostPattern::Any(normalize_host(raw))),
        1 => {
            let (host, port) = raw.split_once(':')?;
            if !valid_host(host) {
                return None;
            }
            Some(HostPattern::WithPort(
                normalize_host(host),
                parse_port(port)?,
            ))
        }
        _ => raw
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| HostPattern::Any(ip.to_string())),
    }
}

/// Parses `known_hosts`: `<patterns> ssh-ed25519 <b64> [comment]` or
/// `<patterns> <64-hex|b64> [comment]`, where `<patterns>` is a
/// comma-separated list of `host`, `host:port` or `[host]:port`. Blank lines
/// and `#` comments are skipped. Any malformed or unsupported line (markers,
/// hashed hosts, wildcards, non-Ed25519 keys) fails closed
/// (`invalid_known_hosts`).
pub fn parse_known_hosts(raw: &str) -> Result<Vec<KnownHost>, TransportError> {
    let mut entries = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |why: &str| {
            TransportError::coded("invalid_known_hosts", format!("line {}: {why}", index + 1))
        };
        let mut fields = line.split_whitespace();
        let hosts = fields.next().ok_or_else(|| bad("missing host pattern"))?;
        if hosts.starts_with('@') {
            return Err(bad("markers are not supported"));
        }
        let patterns = hosts
            .split(',')
            .map(parse_host_pattern)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("invalid host pattern"))?;
        let token = fields.next().ok_or_else(|| bad("missing key"))?;
        let key = if token == "ssh-ed25519" {
            let b64 = fields.next().ok_or_else(|| bad("missing key"))?;
            STANDARD
                .decode(b64)
                .ok()
                .and_then(|blob| parse_ssh_blob(&blob).ok())
                .ok_or_else(|| bad("invalid ssh-ed25519 key"))?
        } else {
            parse_raw_key(token).ok_or_else(|| bad("unsupported key"))?
        };
        entries.push(KnownHost { patterns, key });
    }
    Ok(entries)
}

/// Splits a dialed address into a normalized host and optional port.
fn split_addr(addr: &str) -> Option<(String, Option<u16>)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((normalize_host(host), Some(parse_port(port)?)));
    }
    match addr.matches(':').count() {
        0 => Some((normalize_host(addr), None)),
        1 => {
            let (host, port) = addr.split_once(':')?;
            Some((normalize_host(host), Some(parse_port(port)?)))
        }
        _ => Some((normalize_host(addr), None)),
    }
}

/// Every key whose `known_hosts` patterns match the dialed `addr`.
pub fn known_host_keys(entries: &[KnownHost], addr: &str) -> Vec<[u8; 32]> {
    let Some((host, port)) = split_addr(addr) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| {
            entry.patterns.iter().any(|pattern| match pattern {
                HostPattern::Any(h) => *h == host,
                HostPattern::WithPort(h, p) => *h == host && port == Some(*p),
            })
        })
        .map(|entry| entry.key)
        .collect()
}

/// Where a client takes the pinned server key(s) from.
#[derive(Clone, Debug, Default)]
pub struct ServerPinSource {
    /// Explicit `--server-key` (wins over `known_hosts`). `Some` whenever the
    /// flag was given — an empty or blank value fails closed
    /// (`invalid_server_key`) and never falls back to `known_hosts`.
    pub server_key: Option<String>,
    /// Explicit `--known-hosts`; when absent `<home>/known_hosts` is used. A
    /// given but empty or blank value fails closed (`invalid_known_hosts`).
    pub known_hosts: Option<PathBuf>,
    /// Client home for the default `known_hosts` (symlinked-home model).
    pub home: PathBuf,
}

fn known_hosts_unavailable(detail: impl std::fmt::Display) -> TransportError {
    TransportError::coded("known_hosts_unavailable", detail.to_string())
}

/// The default `<home>/known_hosts`: the home is resolved with the store's
/// symlinked-home model and canonicalized, and must be a private (`0700`,
/// owner-only) directory before the file is read. A missing home or a
/// missing file is `Ok(None)` (no pin); a non-private home holding a
/// `known_hosts` fails closed (`invalid_known_hosts_permissions`).
fn default_known_hosts(home: &Path) -> Result<Option<PathBuf>, TransportError> {
    let Some(resolved) =
        sanctuary_store::resolve_home_dir(home, false).map_err(known_hosts_unavailable)?
    else {
        return Ok(None);
    };
    let canonical = std::fs::canonicalize(&resolved).map_err(known_hosts_unavailable)?;
    let path = canonical.join(KNOWN_HOSTS_FILE);
    if let Err(why) = verify_private_dir(&canonical) {
        return match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(TransportError::coded(
                "invalid_known_hosts_permissions",
                format!("home directory is not private (0700): {why}"),
            )),
        };
    }
    Ok(Some(path))
}

/// Resolves the pinned server keys for `addr`: explicit `--server-key`, then
/// matching `known_hosts` entries, otherwise it fails closed
/// (`server_key_required` / `unpinned_server_key`). Never returns an empty set.
pub fn resolve_server_pins(
    source: &ServerPinSource,
    addr: &str,
) -> Result<PinnedServerKeys, TransportError> {
    let required = || {
        TransportError::coded(
            "server_key_required",
            format!("no --server-key and no known_hosts pin for {addr}"),
        )
    };
    if let Some(spec) = source.server_key.as_deref() {
        return parse_server_key(spec);
    }
    let (path, explicit) = match &source.known_hosts {
        Some(path) if path.to_string_lossy().trim().is_empty() => {
            return Err(TransportError::coded(
                "invalid_known_hosts",
                "empty --known-hosts path",
            ));
        }
        Some(path) => (path.clone(), true),
        None => match default_known_hosts(&source.home)? {
            Some(path) => (path, false),
            None => return Err(required()),
        },
    };
    let raw = match read_leaf(&path, KEY_LIST_LIMIT, LeafMode::Public) {
        Ok(Some(raw)) => raw,
        Ok(None) if explicit => {
            return Err(TransportError::coded(
                "known_hosts_unavailable",
                "--known-hosts file does not exist",
            ));
        }
        Ok(None) => return Err(required()),
        Err(LeafError::Permissions(why)) => {
            return Err(TransportError::coded(
                "invalid_known_hosts_permissions",
                why,
            ));
        }
        Err(LeafError::TooLarge) => {
            return Err(TransportError::coded(
                "invalid_known_hosts",
                "known_hosts oversized",
            ));
        }
        Err(LeafError::Unavailable(e)) => {
            return Err(TransportError::coded(
                "known_hosts_unavailable",
                e.to_string(),
            ));
        }
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| TransportError::coded("invalid_known_hosts", "known_hosts is not UTF-8"))?;
    let keys = known_host_keys(&parse_known_hosts(text)?, addr);
    if keys.is_empty() {
        return Err(TransportError::coded(
            "unpinned_server_key",
            format!("known_hosts has no entry for {addr}"),
        ));
    }
    PinnedServerKeys::checked(keys)
}

// ---------------------------------------------------------------------------
// Certificate verification
// ---------------------------------------------------------------------------

/// Why an Ed25519 leaf failed verification (mapped to role-specific codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafFault {
    Malformed,
    NotEd25519,
    OutOfWindow,
    BadSignature,
}

fn client_fault(fault: LeafFault) -> &'static str {
    match fault {
        LeafFault::Malformed => "invalid_client_cert",
        LeafFault::NotEd25519 => "client_key_not_ed25519",
        LeafFault::OutOfWindow => "client_cert_expired",
        LeafFault::BadSignature => "client_cert_bad_signature",
    }
}

fn server_fault(fault: LeafFault) -> &'static str {
    match fault {
        LeafFault::Malformed => "invalid_server_cert",
        LeafFault::NotEd25519 => "server_key_not_ed25519",
        LeafFault::OutOfWindow => "server_cert_expired",
        LeafFault::BadSignature => "server_cert_bad_signature",
    }
}

/// Full leaf verification: Ed25519 SubjectPublicKey, Ed25519 signature
/// algorithm, validity window containing `now_secs`, and a valid
/// self-signature over the exact `tbsCertificate` bytes under the leaf's own
/// key. Returns the pin-candidate public key only when all checks pass.
pub(crate) fn verify_ed25519_leaf(
    cert: &CertificateDer<'_>,
    now_secs: u64,
) -> Result<[u8; 32], LeafFault> {
    let (rest, parsed) =
        x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| LeafFault::Malformed)?;
    if !rest.is_empty() {
        return Err(LeafFault::Malformed);
    }
    let spki = parsed.public_key();
    if spki.algorithm.algorithm.to_id_string() != ED25519_OID
        || parsed.signature_algorithm.algorithm.to_id_string() != ED25519_OID
    {
        return Err(LeafFault::NotEd25519);
    }
    let key = <[u8; 32]>::try_from(spki.subject_public_key.data.as_ref())
        .map_err(|_| LeafFault::NotEd25519)?;
    let now = i64::try_from(now_secs)
        .ok()
        .and_then(|secs| x509_parser::time::ASN1Time::from_timestamp(secs).ok())
        .ok_or(LeafFault::OutOfWindow)?;
    if !parsed.validity().is_valid_at(now) {
        return Err(LeafFault::OutOfWindow);
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
        .verify(
            parsed.tbs_certificate.as_ref(),
            parsed.signature_value.data.as_ref(),
        )
        .map_err(|_| LeafFault::BadSignature)?;
    Ok(key)
}

/// Client-leaf variant of [`verify_ed25519_leaf`] with `client_*` codes.
pub(crate) fn verify_client_leaf(
    cert: &CertificateDer<'_>,
    now_secs: u64,
) -> Result<[u8; 32], TransportError> {
    verify_ed25519_leaf(cert, now_secs).map_err(|f| coded(client_fault(f)))
}

/// Constant-time membership test: every candidate is compared, no early exit.
fn pinned(keys: &[[u8; 32]], key: &[u8; 32]) -> bool {
    let mut allowed = subtle::Choice::from(0u8);
    for candidate in keys {
        allowed |= candidate[..].ct_eq(&key[..]);
    }
    bool::from(allowed)
}

fn algorithms() -> WebPkiSupportedAlgorithms {
    ring_provider().signature_verification_algorithms
}

fn verify_ed25519_tls13(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    refusal: &str,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(rustls::Error::General(refusal.into()));
    }
    rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
}

#[derive(Debug)]
struct AuthorizedKeysVerifier {
    keys: Vec<[u8; 32]>,
    subjects: Vec<DistinguishedName>,
}

impl ClientCertVerifier for AuthorizedKeysVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let key = verify_client_leaf(end_entity, now.as_secs())
            .map_err(|e| rustls::Error::General(e.code().to_owned()))?;
        if pinned(&self.keys, &key) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unauthorized_ed25519_key".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12_refused".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ed25519_tls13(message, cert, dss, "client_signature_not_ed25519")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Client-side server authentication: the server leaf must be a valid,
/// in-window, correctly self-signed Ed25519 certificate whose key equals one
/// of the pinned keys (constant-time). An empty pin set refuses every server.
#[derive(Debug)]
struct PinnedServerVerifier {
    keys: PinnedServerKeys,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let key = verify_ed25519_leaf(end_entity, now.as_secs())
            .map_err(|f| rustls::Error::General(server_fault(f).into()))?;
        if pinned(&self.keys.0, &key) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("server_key_mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12_refused".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ed25519_tls13(message, cert, dss, "server_signature_not_ed25519")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

// ---------------------------------------------------------------------------
// Server and client configs
// ---------------------------------------------------------------------------

struct IssuedCert {
    not_before: u64,
    not_after: u64,
    key: Arc<CertifiedKey>,
}

/// Serves certificates for the persistent host key, re-issuing the
/// short-lived leaf once less than 12 h of validity remain (or the clock moved
/// before its start) so a long-running host never presents an expired leaf.
/// Lookup and issuance use one clock reading; when re-issuance fails the
/// cached leaf is served only while that reading lies inside its validity
/// window, otherwise no certificate is offered and the handshake fails.
#[derive(Debug)]
struct RotatingHostCert {
    identity: Identity,
    cached: Mutex<Option<IssuedCert>>,
}

impl std::fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCert")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl RotatingHostCert {
    fn new(identity: Identity) -> Result<Self, TransportError> {
        let first = Self::issue(&identity, now_secs())?;
        Ok(Self {
            identity,
            cached: Mutex::new(Some(first)),
        })
    }

    /// Issues a leaf whose window is derived from `now` (the same clock
    /// reading the caller used to decide that a new leaf is needed).
    fn issue(identity: &Identity, now: u64) -> Result<IssuedCert, TransportError> {
        let at = i64::try_from(now)
            .ok()
            .and_then(|secs| time::OffsetDateTime::from_unix_timestamp(secs).ok())
            .ok_or_else(|| tls_err("clock out of range"))?;
        let not_before = at - time::Duration::seconds(CERT_BACKDATE_SECS);
        let not_after = at + time::Duration::seconds(CERT_LIFETIME_SECS);
        let key = identity.certified_key(not_before, not_after)?;
        Ok(IssuedCert {
            not_before: u64::try_from(not_before.unix_timestamp()).unwrap_or(0),
            not_after: u64::try_from(not_after.unix_timestamp()).unwrap_or(0),
            key: Arc::new(key),
        })
    }

    fn current_at(&self, now: u64) -> Option<Arc<CertifiedKey>> {
        self.current_with(now, Self::issue)
    }

    /// [`RotatingHostCert::current_at`] with an injectable issuer (tests
    /// simulate issuance failure through it).
    fn current_with(
        &self,
        now: u64,
        issue: impl FnOnce(&Identity, u64) -> Result<IssuedCert, TransportError>,
    ) -> Option<Arc<CertifiedKey>> {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = cached.as_ref().is_some_and(|c| {
            now >= c.not_before && now.saturating_add(CERT_ROTATE_MARGIN_SECS) < c.not_after
        });
        if !fresh {
            match issue(&self.identity, now) {
                Ok(issued) => *cached = Some(issued),
                // Fall back to the cached leaf only while it is still valid
                // at `now`; an expired or not-yet-valid leaf is never served.
                Err(_) => {
                    return cached
                        .as_ref()
                        .filter(|c| now >= c.not_before && now < c.not_after)
                        .map(|c| Arc::clone(&c.key));
                }
            }
        }
        cached.as_ref().map(|c| Arc::clone(&c.key))
    }
}

impl ResolvesServerCert for RotatingHostCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current_at(now_secs())
    }
}

/// Reads `<home>/authorized_keys` after re-verifying the canonical home.
fn load_authorized_keys(home: &Path) -> Result<Vec<[u8; 32]>, TransportError> {
    verify_private_dir(home).map_err(home_not_private)?;
    let raw = match read_leaf(&home.join(AUTHORIZED_KEYS_FILE), KEY_LIST_LIMIT, LeafMode::Public) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Err(coded("authorized_keys_unavailable")),
        Err(LeafError::Permissions(why)) => {
            return Err(TransportError::coded(
                "invalid_authorized_keys_permissions",
                format!("{AUTHORIZED_KEYS_FILE}: {why}"),
            ));
        }
        Err(LeafError::TooLarge) => return Err(coded("invalid_authorized_key")),
        Err(LeafError::Unavailable(e)) => {
            return Err(TransportError::coded(
                "authorized_keys_unavailable",
                e.to_string(),
            ));
        }
    };
    let text = std::str::from_utf8(&raw).map_err(|_| coded("invalid_authorized_key"))?;
    parse_authorized_keys(text)
}

/// Remote-mode server TLS material.
#[derive(Clone)]
pub(crate) struct ServerTls {
    config: Arc<rustls::ServerConfig>,
    pub(crate) public: [u8; 32],
}

impl ServerTls {
    /// The private config always requires AuthorizedKeysVerifier and disables
    /// resumption. Extract the identity from this connection after the handshake.
    pub(crate) async fn accept(
        &self,
        stream: tokio::net::TcpStream,
    ) -> Result<(crate::ipc::BoxIo, [u8; 32]), TransportError> {
        let tls = tokio_rustls::TlsAcceptor::from(self.config.clone()).accept(stream).await?;
        let cert = tls.get_ref().1.peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| coded("peer_refused"))?;
        let key = verify_client_leaf(cert, UnixTime::now().as_secs())?;
        Ok((Box::new(tls), key))
    }
}

/// Server config for `access_mode == remote`: refuses a missing, empty or
/// unsafe `<home>/authorized_keys`, and serves the persistent host key
/// (created on first use) instead of a throwaway identity. Server-side
/// session resumption is disabled (no session cache, no TLS 1.3 tickets) so
/// every connection runs the full client-certificate verification, including
/// its validity window, against the pinned `authorized_keys`.
pub(crate) fn server_config(home: &Path) -> Result<ServerTls, TransportError> {
    let resolved = private_home(home, false)?;
    let keys = load_authorized_keys(&resolved)?;
    let host_key = load_host_key(&resolved, true)?;
    let public = host_key.public;
    let resolver = Arc::new(RotatingHostCert::new(host_key.identity)?);
    let verifier = Arc::new(AuthorizedKeysVerifier {
        keys,
        subjects: Vec::new(),
    });
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(ServerTls {
        config: Arc::new(config),
        public,
    })
}

pub(crate) fn client_config(
    identity_path: &Path,
    server_keys: &PinnedServerKeys,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    // Fail closed before reading the identity or touching the network.
    let verifier = Arc::new(PinnedServerVerifier { keys: server_keys.clone() });
    let identity = load_identity(identity_path)?;
    let certified = identity.current_certified_key()?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    // Every connection runs the pinned verifier: no session resumption.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// Maps a handshake failure raised by [`PinnedServerVerifier`] to its code.
fn handshake_refusal(error: &TransportError) -> Option<TransportError> {
    let TransportError::Io(io) = error else {
        return None;
    };
    match io.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::General(code) if SERVER_REFUSALS.contains(&code.as_str()) => Some(
            TransportError::coded(code.clone(), "remote server identity refused"),
        ),
        _ => None,
    }
}

/// Dials a remote host over TLS 1.3 with the client identity, authenticating
/// the server against `server_keys` (never empty; see [`resolve_server_pins`]).
pub(crate) async fn connect(
    addr: &str,
    identity_path: &Path,
    server_keys: &PinnedServerKeys,
    timeout: std::time::Duration,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, TransportError> {
    let config = client_config(identity_path, server_keys)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let fut = async {
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost").map_err(tls_err)?;
        let stream = connector.connect(name, tcp).await?;
        Ok::<_, TransportError>(stream)
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(handshake_refusal(&e)
            .unwrap_or_else(|| TransportError::coded("remote_host_unavailable", e.to_string()))),
        Err(_) => Err(TransportError::coded(
            "remote_host_unavailable",
            "tls connect timeout",
        )),
    }
}

/// Writes a fresh Ed25519 identity (64-hex seed||public, mode 0600) and returns
/// its OpenSSH `authorized_keys` line. Test and provisioning helper.
pub fn generate_identity_file(path: &Path) -> Result<String, TransportError> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let identity = Identity::generate()?;
    let public = identity.public_key()?;
    let mut body = Zeroizing::new([0u8; 129]);
    hex::encode_to_slice(&identity.seed[..], &mut body[..64]).map_err(tls_err)?;
    hex::encode_to_slice(public, &mut body[64..128]).map_err(tls_err)?;
    body[128] = b'\n';
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&body[..])?;
    file.sync_all()?;
    Ok(format_authorized_key(&public, "sanctuary"))
}

#[cfg(test)]
mod tests;
