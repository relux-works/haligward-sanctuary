use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn tmp() -> Result<tempfile::TempDir, std::io::Error> {
    tempfile::Builder::new()
        .prefix("sanctuary-test-")
        .tempdir_in("/tmp")
}

fn private_dir() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let dir = tmp()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn chmod(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

fn write_mode(path: &Path, body: &str, mode: u32) -> std::io::Result<()> {
    std::fs::write(path, body)?;
    chmod(path, mode)
}

fn at(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
}

fn code_of(err: &rustls::Error) -> String {
    match err {
        rustls::Error::General(code) => code.clone(),
        other => format!("{other:?}"),
    }
}

fn err_code<T>(result: Result<T, TransportError>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

fn mode_of(path: &Path) -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::symlink_metadata(path)?.mode() & 0o7777)
}

// ---------------------------------------------------------------------------
// Client-leaf verifier (server side)
// ---------------------------------------------------------------------------

fn client_verifier_for(identity: &Identity) -> Result<AuthorizedKeysVerifier, TransportError> {
    Ok(AuthorizedKeysVerifier {
        keys: vec![identity.public_key()?],
        subjects: Vec::new(),
    })
}

fn verify_client(
    v: &AuthorizedKeysVerifier,
    der: &[u8],
) -> Result<ClientCertVerified, rustls::Error> {
    v.verify_client_cert(&CertificateDer::from(der.to_vec()), &[], at(now_secs()))
}

// Claim: an untouched, in-window certificate of a pinned key is admitted
// (positive control), while flipping one bit of the X.509 signature
// BIT STRING (the final DER byte) or of the signed tbsCertificate makes
// `verify_client_cert` refuse it although the SubjectPublicKey still
// matches the pinned key.
#[test]
fn tampered_signature_or_tbs_refused() -> TestResult {
    let identity = Identity::generate()?;
    let v = client_verifier_for(&identity)?;
    let cert = identity.certificate()?;
    assert!(verify_client(&v, cert.as_ref()).is_ok());

    let mut sig_flip = cert.as_ref().to_vec();
    let last = sig_flip.len() - 1;
    sig_flip[last] ^= 0x01;
    let err = verify_client(&v, &sig_flip).err().ok_or("accepted")?;
    assert_eq!(
        err,
        rustls::Error::General("client_cert_bad_signature".into())
    );

    let cn = b"haligward-sanctuary-ed25519";
    let at = cert
        .as_ref()
        .windows(cn.len())
        .position(|w| w == cn)
        .ok_or("cn")?;
    let mut tbs_flip = cert.as_ref().to_vec();
    tbs_flip[at] ^= 0x01;
    let err = verify_client(&v, &tbs_flip).err().ok_or("accepted")?;
    assert_eq!(
        err,
        rustls::Error::General("client_cert_bad_signature".into())
    );
    Ok(())
}

// Claim: a correctly self-signed certificate of a pinned key is refused
// once outside its validity window (expired, and not yet valid).
#[test]
fn out_of_window_certificate_refused() -> TestResult {
    let identity = Identity::generate()?;
    let v = client_verifier_for(&identity)?;
    let now = time::OffsetDateTime::now_utc();
    let expired = identity.certificate_valid(
        now - time::Duration::hours(48),
        now - time::Duration::hours(24),
    )?;
    let err = verify_client(&v, expired.as_ref())
        .err()
        .ok_or("accepted")?;
    assert_eq!(err, rustls::Error::General("client_cert_expired".into()));
    let future = identity.certificate_valid(
        now + time::Duration::hours(24),
        now + time::Duration::hours(48),
    )?;
    let err = verify_client(&v, future.as_ref()).err().ok_or("accepted")?;
    assert_eq!(err, rustls::Error::General("client_cert_expired".into()));
    Ok(())
}

// Claim: a valid certificate of a key that is not pinned is refused
// (the signature/validity checks do not replace the pin check).
#[test]
fn unpinned_valid_certificate_refused() -> TestResult {
    let pinned = Identity::generate()?;
    let other = Identity::generate()?;
    let v = client_verifier_for(&pinned)?;
    let cert = other.certificate()?;
    let err = verify_client(&v, cert.as_ref()).err().ok_or("accepted")?;
    assert_eq!(
        err,
        rustls::Error::General("unauthorized_ed25519_key".into())
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Pinned server verifier (client side)
// ---------------------------------------------------------------------------

fn verify_server(
    keys: Vec<[u8; 32]>,
    der: &[u8],
    now: u64,
) -> Result<ServerCertVerified, rustls::Error> {
    let name =
        ServerName::try_from("localhost").map_err(|e| rustls::Error::General(e.to_string()))?;
    let keys = PinnedServerKeys::checked(keys)
        .map_err(|e| rustls::Error::General(e.code().to_owned()))?;
    PinnedServerVerifier { keys }.verify_server_cert(
        &CertificateDer::from(der.to_vec()),
        &[],
        &name,
        &[],
        at(now),
    )
}

// Claim: the server leaf is admitted only when its key equals a pinned key:
// the server's own key and a second (rotation) pin are admitted, while a
// valid, in-window, correctly self-signed certificate of any other key is
// refused with `server_key_mismatch`.
#[test]
fn pinned_server_verifier_admits_only_pinned_keys() -> TestResult {
    let server = Identity::generate()?;
    let other = Identity::generate()?;
    let cert = server.certificate()?;
    let now = now_secs();
    assert!(verify_server(vec![server.public_key()?], cert.as_ref(), now).is_ok());
    assert!(
        verify_server(
            vec![other.public_key()?, server.public_key()?],
            cert.as_ref(),
            now
        )
        .is_ok()
    );
    let err = verify_server(vec![other.public_key()?], cert.as_ref(), now)
        .err()
        .ok_or("rogue accepted")?;
    assert_eq!(code_of(&err), "server_key_mismatch");
    Ok(())
}

// Claim: with no pinned key the client cannot be built (`server_key_required`)
// and a verifier with an empty pin set refuses even a perfectly valid leaf.
#[test]
fn pinned_server_verifier_refuses_empty_pin_set() -> TestResult {
    assert_eq!(
        err_code(PinnedServerKeys::checked(Vec::new())),
        "server_key_required"
    );
    let server = Identity::generate()?;
    let cert = server.certificate()?;
    let err = verify_server(Vec::new(), cert.as_ref(), now_secs())
        .err()
        .ok_or("unpinned accepted")?;
    assert_eq!(code_of(&err), "server_key_required");
    Ok(())
}

// Claim: a leaf carrying the pinned key is still refused when its
// self-signature is forged (signature bit or tbsCertificate bit flipped),
// when it is expired or not yet valid, or when the DER is malformed or has
// trailing bytes — the pin match never short-circuits leaf validation.
#[test]
fn pinned_server_verifier_refuses_forged_expired_and_malformed_leaf() -> TestResult {
    let server = Identity::generate()?;
    let pin = vec![server.public_key()?];
    let cert = server.certificate()?;
    let now = now_secs();

    let mut sig_flip = cert.as_ref().to_vec();
    let last = sig_flip.len() - 1;
    sig_flip[last] ^= 0x01;
    let err = verify_server(pin.clone(), &sig_flip, now)
        .err()
        .ok_or("forged accepted")?;
    assert_eq!(code_of(&err), "server_cert_bad_signature");

    let cn = b"haligward-sanctuary-ed25519";
    let at_cn = cert
        .as_ref()
        .windows(cn.len())
        .position(|w| w == cn)
        .ok_or("cn")?;
    let mut tbs_flip = cert.as_ref().to_vec();
    tbs_flip[at_cn] ^= 0x01;
    let err = verify_server(pin.clone(), &tbs_flip, now)
        .err()
        .ok_or("forged accepted")?;
    assert_eq!(code_of(&err), "server_cert_bad_signature");

    let t = time::OffsetDateTime::now_utc();
    let expired =
        server.certificate_valid(t - time::Duration::hours(48), t - time::Duration::hours(1))?;
    let err = verify_server(pin.clone(), expired.as_ref(), now)
        .err()
        .ok_or("expired accepted")?;
    assert_eq!(code_of(&err), "server_cert_expired");
    let future =
        server.certificate_valid(t + time::Duration::hours(1), t + time::Duration::hours(48))?;
    let err = verify_server(pin.clone(), future.as_ref(), now)
        .err()
        .ok_or("future accepted")?;
    assert_eq!(code_of(&err), "server_cert_expired");

    let err = verify_server(pin.clone(), b"not a certificate", now)
        .err()
        .ok_or("garbage accepted")?;
    assert_eq!(code_of(&err), "invalid_server_cert");
    let mut trailing = cert.as_ref().to_vec();
    trailing.push(0);
    let err = verify_server(pin, &trailing, now)
        .err()
        .ok_or("trailing accepted")?;
    assert_eq!(code_of(&err), "invalid_server_cert");
    Ok(())
}

// Claim: a non-Ed25519 (ECDSA P-256) server certificate is refused with
// `server_key_not_ed25519` even when the client pins some Ed25519 key.
#[test]
fn pinned_server_verifier_refuses_non_ed25519_leaf() -> TestResult {
    let ecdsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&ecdsa)?;
    let pin = vec![Identity::generate()?.public_key()?];
    let err = verify_server(pin, cert.der().as_ref(), now_secs())
        .err()
        .ok_or("ecdsa accepted")?;
    assert_eq!(code_of(&err), "server_key_not_ed25519");
    Ok(())
}

// Claim: the host cert resolver serves the cached leaf while it has more than
// the rotation margin left (no needless re-issue), and re-issues a fresh leaf
// for the same key once inside the margin, which is valid at that instant.
#[test]
fn rotating_cert_reissues_before_expiry() -> TestResult {
    let identity = Identity::generate()?;
    let public = identity.public_key()?;
    let rotating = RotatingHostCert::new(identity)?;
    let now = now_secs();
    let first = rotating.current_at(now).ok_or("no cert")?;
    let again = rotating.current_at(now).ok_or("no cert")?;
    assert!(Arc::ptr_eq(&first, &again));
    let later = now + 13 * 3600;
    let rotated = rotating.current_at(later).ok_or("no cert")?;
    assert!(!Arc::ptr_eq(&first, &rotated));
    let leaf = rotated.cert.first().ok_or("empty chain")?;
    assert_eq!(verify_ed25519_leaf(leaf, later), Ok(public));
    let first_leaf = first.cert.first().ok_or("empty chain")?;
    assert_eq!(
        verify_ed25519_leaf(first_leaf, now + 25 * 3600),
        Err(LeafFault::OutOfWindow)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// known_hosts and --server-key parsing
// ---------------------------------------------------------------------------

fn key(n: u8) -> Result<[u8; 32], TransportError> {
    Identity::from_seed(Zeroizing::new([n; 32])).public_key()
}

// Claim: every supported known_hosts form parses (OpenSSH line with comment,
// raw hex, raw base64, comma lists, `[host]:port`, bare IPv6), comments and
// blank lines are skipped, and lookups honour host+port scoping: a `host:port`
// pin matches only that port, a bare `host` pin matches any port, hostnames
// compare case-insensitively and IP literals compare by value.
#[test]
fn known_hosts_forms_and_port_scoped_matching() -> TestResult {
    let (a, b, c, d) = (key(1)?, key(2)?, key(3)?, key(4)?);
    let raw = format!(
        "# pins\n\n127.0.0.1:4000 {} laptop\n[::1]:4567 {}\nExample.COM {}\nalpha,beta:9 {}\n  # indented comment\n",
        format_authorized_key(&a, ""),
        hex::encode(b),
        STANDARD.encode(c),
        STANDARD.encode(ssh_blob(&d)),
    );
    let entries = parse_known_hosts(&raw)?;
    assert_eq!(entries.len(), 4);
    assert_eq!(known_host_keys(&entries, "127.0.0.1:4000"), vec![a]);
    assert!(known_host_keys(&entries, "127.0.0.1:4001").is_empty());
    assert!(known_host_keys(&entries, "127.0.0.2:4000").is_empty());
    assert_eq!(known_host_keys(&entries, "[::1]:4567"), vec![b]);
    assert_eq!(known_host_keys(&entries, "[0:0::1]:4567"), vec![b]);
    assert!(known_host_keys(&entries, "[::1]:4568").is_empty());
    assert_eq!(known_host_keys(&entries, "example.com:1"), vec![c]);
    assert_eq!(known_host_keys(&entries, "EXAMPLE.com:65535"), vec![c]);
    assert_eq!(known_host_keys(&entries, "alpha:22"), vec![d]);
    assert_eq!(known_host_keys(&entries, "beta:9"), vec![d]);
    assert!(known_host_keys(&entries, "beta:10").is_empty());
    assert!(known_host_keys(&entries, "gamma:9").is_empty());
    assert!(known_host_keys(&entries, "not-an-addr:port").is_empty());
    let both = parse_known_hosts(&format!(
        "host:1 {}\nhost:1 {}\n",
        hex::encode(a),
        hex::encode(b)
    ))?;
    assert_eq!(known_host_keys(&both, "host:1"), vec![a, b]);
    Ok(())
}

// Claim: each malformed or unsupported known_hosts line fails the whole file
// closed with `invalid_known_hosts` (markers, hashed hosts, wildcards,
// negation, non-Ed25519 key types, missing/garbled keys, bad ports, bracket
// form without port, invalid bare IPv6), while the same file with only the
// valid control line parses.
#[test]
fn known_hosts_malformed_lines_fail_closed() -> TestResult {
    let k = format_authorized_key(&key(5)?, "");
    let valid = format!("host:1 {k}");
    assert_eq!(parse_known_hosts(&valid)?.len(), 1);
    let bad = [
        format!("@cert-authority host {k}"),
        format!("@revoked host {k}"),
        format!("|1|c2FsdA==|aGFzaA== {k}"),
        format!("*.example {k}"),
        format!("host? {k}"),
        format!("!host {k}"),
        "host ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ".to_owned(),
        "host".to_owned(),
        "host ssh-ed25519".to_owned(),
        "host ssh-ed25519 !!!notbase64".to_owned(),
        format!("host ssh-ed25519 {}", STANDARD.encode([0u8; 32])),
        "host zzzz".to_owned(),
        format!("host:0 {k}"),
        format!("host:65536 {k}"),
        format!("host:+80 {k}"),
        format!("host: {k}"),
        format!("[host] {k}"),
        format!("[]:22 {k}"),
        format!("1:2:3:zz {k}"),
        format!("a,,b {k}"),
    ];
    for line in bad {
        let raw = format!("{valid}\n{line}\n");
        assert_eq!(
            err_code(parse_known_hosts(&raw)),
            "invalid_known_hosts",
            "{line}"
        );
    }
    Ok(())
}

// Claim: `--server-key` accepts an inline OpenSSH line (with or without a
// comment), raw 64-hex, raw base64, a base64 OpenSSH blob, and a path to a
// `.pub` / authorized_keys-style file (all keys pinned).
#[test]
fn server_key_inline_and_file_forms() -> TestResult {
    let (a, b) = (key(6)?, key(7)?);
    assert_eq!(
        parse_server_key(&format_authorized_key(&a, "host"))?.0,
        vec![a]
    );
    assert_eq!(parse_server_key(&format_authorized_key(&a, ""))?.0, vec![a]);
    assert_eq!(parse_server_key(&hex::encode(a))?.0, vec![a]);
    assert_eq!(
        parse_server_key(&format!("  {}  ", STANDARD.encode(a)))?.0,
        vec![a]
    );
    assert_eq!(parse_server_key(&STANDARD.encode(ssh_blob(&a)))?.0, vec![a]);
    let dir = tmp()?;
    let file = dir.path().join("server.pub");
    write_mode(
        &file,
        &format!("{}\n", format_authorized_key(&a, "x")),
        0o644,
    )?;
    assert_eq!(parse_server_key(&file.to_string_lossy())?.0, vec![a]);
    let two = dir.path().join("two.pub");
    write_mode(
        &two,
        &format!(
            "# rotation\n{}\n{}\n",
            format_authorized_key(&a, ""),
            hex::encode(b)
        ),
        0o600,
    )?;
    assert_eq!(parse_server_key(&two.to_string_lossy())?.0, vec![a, b]);
    Ok(())
}

// Claim: an empty, garbled, missing, symlinked, group-writable or garbage
// `--server-key` is refused with a specific code instead of being ignored.
#[test]
fn server_key_invalid_forms_refused() -> TestResult {
    assert_eq!(err_code(parse_server_key("   ")), "invalid_server_key");
    assert_eq!(
        err_code(parse_server_key("ssh-ed25519 AAAA")),
        "invalid_server_key"
    );
    assert_eq!(
        err_code(parse_server_key("ssh-ed25519")),
        "invalid_server_key"
    );
    let dir = tmp()?;
    let missing = dir.path().join("missing.pub");
    assert_eq!(
        err_code(parse_server_key(&missing.to_string_lossy())),
        "server_key_unavailable"
    );
    let real = dir.path().join("real.pub");
    write_mode(
        &real,
        &format!("{}\n", format_authorized_key(&key(8)?, "")),
        0o644,
    )?;
    let link = dir.path().join("link.pub");
    symlink(&real, &link)?;
    assert_eq!(
        err_code(parse_server_key(&link.to_string_lossy())),
        "invalid_server_key_permissions"
    );
    chmod(&real, 0o664)?;
    assert_eq!(
        err_code(parse_server_key(&real.to_string_lossy())),
        "invalid_server_key_permissions"
    );
    let garbage = dir.path().join("garbage.pub");
    write_mode(&garbage, "hello world\n", 0o644)?;
    assert_eq!(
        err_code(parse_server_key(&garbage.to_string_lossy())),
        "invalid_server_key"
    );
    Ok(())
}

// Claim: pin resolution prefers an explicit --server-key over known_hosts,
// otherwise uses the home's known_hosts entry for the dialed address, and
// fails closed when nothing pins the address: no known_hosts / no home
// (`server_key_required`), no matching entry (`unpinned_server_key`), an
// explicit missing --known-hosts (`known_hosts_unavailable`), a symlinked
// known_hosts (`invalid_known_hosts_permissions`), or a malformed one
// (`invalid_known_hosts`). It never returns an empty pin set.
#[test]
fn server_pin_resolution_precedence_and_refusals() -> TestResult {
    let (a, b) = (key(9)?, key(10)?);
    let home = private_dir()?;
    let source = |server_key: Option<String>, known_hosts: Option<PathBuf>| ServerPinSource {
        server_key,
        known_hosts,
        home: home.path().to_path_buf(),
    };
    assert_eq!(
        err_code(resolve_server_pins(&source(None, None), "h:1")),
        "server_key_required"
    );
    let kh = home.path().join(KNOWN_HOSTS_FILE);
    write_mode(
        &kh,
        &format!("h:1 {}\n", format_authorized_key(&a, "")),
        0o600,
    )?;
    assert_eq!(resolve_server_pins(&source(None, None), "h:1")?.0, vec![a]);
    assert_eq!(
        err_code(resolve_server_pins(&source(None, None), "h:2")),
        "unpinned_server_key"
    );
    assert_eq!(
        resolve_server_pins(&source(Some(hex::encode(b)), None), "h:1")?.0,
        vec![b],
        "explicit --server-key must win over known_hosts"
    );
    let other = home.path().join("other_known_hosts");
    write_mode(&other, &format!("h:2 {}\n", hex::encode(b)), 0o644)?;
    assert_eq!(
        resolve_server_pins(&source(None, Some(other.clone())), "h:2")?.0,
        vec![b]
    );
    assert_eq!(
        err_code(resolve_server_pins(
            &source(None, Some(home.path().join("nope"))),
            "h:2"
        )),
        "known_hosts_unavailable"
    );
    let link = home.path().join("link_known_hosts");
    symlink(&other, &link)?;
    assert_eq!(
        err_code(resolve_server_pins(&source(None, Some(link)), "h:2")),
        "invalid_known_hosts_permissions"
    );
    write_mode(&kh, "h:1 ssh-rsa AAAA\n", 0o600)?;
    assert_eq!(
        err_code(resolve_server_pins(&source(None, None), "h:1")),
        "invalid_known_hosts"
    );
    let absent = ServerPinSource {
        home: home.path().join("no-such-home"),
        ..ServerPinSource::default()
    };
    assert_eq!(
        err_code(resolve_server_pins(&absent, "h:1")),
        "server_key_required"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Persistent host key lifecycle
// ---------------------------------------------------------------------------

// Claim: `--init` creates a 0600 regular host key and a matching
// `ssh-ed25519 <b64> haligward-sanctuary-host` public file; a later load
// without init returns the identical key and fingerprint; the fingerprint is
// `SHA256:` + unpadded base64 of the OpenSSH blob digest.
#[test]
fn host_key_created_private_and_reloaded() -> TestResult {
    use sha2::Digest;
    let home = private_dir()?;
    let created = host_key_info(home.path(), true)?;
    assert_eq!(mode_of(&created.key_path)?, 0o600);
    assert!(std::fs::symlink_metadata(&created.key_path)?.is_file());
    assert_eq!(std::fs::read(&created.key_path)?.len(), 129);
    assert_eq!(
        std::fs::read_to_string(&created.pub_path)?,
        format!(
            "{}\n",
            format_authorized_key(&created.raw, HOST_KEY_COMMENT)
        )
    );
    assert_eq!(created.public_key, format_authorized_key(&created.raw, ""));
    assert_eq!(
        created.fingerprint,
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(sha2::Sha256::digest(ssh_blob(&created.raw)))
        )
    );
    let reloaded = host_key_info(home.path(), false)?;
    assert_eq!(reloaded, created);
    assert_eq!(host_key_info(home.path(), true)?, created);
    Ok(())
}

// Claim: without --init a missing host key is refused with
// `host_key_unavailable` and nothing is written to the home.
#[test]
fn host_key_absent_without_init_refused() -> TestResult {
    let home = private_dir()?;
    assert_eq!(
        err_code(host_key_info(home.path(), false)),
        "host_key_unavailable"
    );
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    Ok(())
}

// Claim: a host key readable or writable by group/other (0644, 0640, 0604,
// 0620) is refused with `invalid_host_key_permissions` both with and without
// --init and is left untouched; restoring 0600 makes the same key load
// (positive control).
#[test]
fn host_key_loose_permissions_refused() -> TestResult {
    let home = private_dir()?;
    let created = host_key_info(home.path(), true)?;
    let before = std::fs::read(&created.key_path)?;
    for mode in [0o644, 0o640, 0o604, 0o620] {
        chmod(&created.key_path, mode)?;
        assert_eq!(
            err_code(host_key_info(home.path(), false)),
            "invalid_host_key_permissions"
        );
        assert_eq!(
            err_code(host_key_info(home.path(), true)),
            "invalid_host_key_permissions"
        );
        assert_eq!(std::fs::read(&created.key_path)?, before);
    }
    chmod(&created.key_path, 0o600)?;
    assert_eq!(host_key_info(home.path(), false)?.raw, created.raw);
    Ok(())
}

// Claim: a symlinked host_ed25519.key (even to a valid 0600 key) is refused
// with `invalid_host_key_permissions`, and --init never replaces the planted
// symlink with a fresh key.
#[test]
fn host_key_symlink_refused_and_never_replaced() -> TestResult {
    let elsewhere = private_dir()?;
    let real = host_key_info(elsewhere.path(), true)?;
    let home = private_dir()?;
    let link = home.path().join(HOST_KEY_FILE);
    symlink(&real.key_path, &link)?;
    assert_eq!(
        err_code(host_key_info(home.path(), false)),
        "invalid_host_key_permissions"
    );
    assert_eq!(
        err_code(host_key_info(home.path(), true)),
        "invalid_host_key_permissions"
    );
    assert!(std::fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert!(!home.path().join(HOST_PUB_FILE).exists());
    let dangling = private_dir()?;
    symlink(
        dangling.path().join("missing"),
        dangling.path().join(HOST_KEY_FILE),
    )?;
    assert_eq!(
        err_code(host_key_info(dangling.path(), true)),
        "invalid_host_key_permissions"
    );
    Ok(())
}

// Claim: a tampered host_ed25519.pub (another key) fails closed with
// `host_public_key_mismatch` and is not overwritten; a symlinked or
// group-writable .pub fails `invalid_host_key_permissions`; a deleted .pub is
// re-published from the private key (positive control).
#[test]
fn host_pub_tampered_or_symlinked_refused() -> TestResult {
    let home = private_dir()?;
    let created = host_key_info(home.path(), true)?;
    let forged = format!("{}\n", format_authorized_key(&key(11)?, HOST_KEY_COMMENT));
    write_mode(&created.pub_path, &forged, 0o644)?;
    assert_eq!(
        err_code(host_key_info(home.path(), false)),
        "host_public_key_mismatch"
    );
    assert_eq!(
        err_code(host_key_info(home.path(), true)),
        "host_public_key_mismatch"
    );
    assert_eq!(std::fs::read_to_string(&created.pub_path)?, forged);

    std::fs::remove_file(&created.pub_path)?;
    let elsewhere = tmp()?;
    let target = elsewhere.path().join("pub");
    write_mode(
        &target,
        &format!("{}\n", format_authorized_key(&created.raw, "")),
        0o644,
    )?;
    symlink(&target, &created.pub_path)?;
    assert_eq!(
        err_code(host_key_info(home.path(), true)),
        "invalid_host_key_permissions"
    );
    assert!(
        std::fs::symlink_metadata(&created.pub_path)?
            .file_type()
            .is_symlink()
    );
    std::fs::remove_file(&created.pub_path)?;

    assert_eq!(host_key_info(home.path(), false)?.raw, created.raw);
    chmod(&created.pub_path, 0o664)?;
    assert_eq!(
        err_code(host_key_info(home.path(), false)),
        "invalid_host_key_permissions"
    );
    chmod(&created.pub_path, 0o644)?;
    assert_eq!(host_key_info(home.path(), false)?.raw, created.raw);
    Ok(())
}

// Claim: corrupt key content (garbage, or a 64-byte hex whose public half
// does not match its seed) is refused with `invalid_host_key`.
#[test]
fn host_key_corrupt_content_refused() -> TestResult {
    let home = private_dir()?;
    let path = home.path().join(HOST_KEY_FILE);
    write_mode(&path, "not a key\n", 0o600)?;
    assert_eq!(
        err_code(host_key_info(home.path(), true)),
        "invalid_host_key"
    );
    let wrong = format!("{}{}\n", hex::encode([1u8; 32]), hex::encode(key(2)?));
    write_mode(&path, &wrong, 0o600)?;
    assert_eq!(
        err_code(host_key_info(home.path(), true)),
        "invalid_host_key"
    );
    Ok(())
}

// Claim: a home that is group/other-accessible (0755, 0770) is refused with
// `host_key_unavailable` and no key is created there; 0700 succeeds.
#[test]
fn host_home_not_private_refused() -> TestResult {
    let home = tmp()?;
    for mode in [0o755, 0o770, 0o701] {
        chmod(home.path(), mode)?;
        assert_eq!(
            err_code(host_key_info(home.path(), true)),
            "host_key_unavailable"
        );
        assert!(!home.path().join(HOST_KEY_FILE).exists());
    }
    chmod(home.path(), 0o700)?;
    assert!(host_key_info(home.path(), true).is_ok());
    Ok(())
}

// Claim: a symlinked home (store model: link owned by the user, canonical
// 0700 target) is accepted and the key lands in the canonical target, while a
// symlinked home whose target is 0755 is refused.
#[test]
fn host_key_symlinked_home_follows_store_model() -> TestResult {
    let root = tmp()?;
    let target = root.path().join("target");
    std::fs::create_dir(&target)?;
    chmod(&target, 0o700)?;
    let link = root.path().join("link");
    symlink(&target, &link)?;
    let info = host_key_info(&link, true)?;
    let canonical = std::fs::canonicalize(&target)?;
    assert_eq!(info.key_path, canonical.join(HOST_KEY_FILE));
    assert!(target.join(HOST_KEY_FILE).is_file());
    assert_eq!(host_key_info(&target, false)?.raw, info.raw);
    chmod(&target, 0o755)?;
    assert_eq!(
        err_code(host_key_info(&link, false)),
        "host_key_unavailable"
    );
    Ok(())
}

// Claim: concurrent first-time initialisations converge on one key: every
// caller observes the same public key and exactly one key file exists (the
// no-clobber publish never lets a later writer replace the winner).
#[test]
fn host_key_concurrent_init_converges() -> TestResult {
    let home = private_dir()?;
    let path = home.path().to_path_buf();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || host_key_info(&path, true).map(|i| i.raw))
        })
        .collect();
    let mut keys = Vec::new();
    for handle in handles {
        keys.push(handle.join().map_err(|_| "thread panicked")??);
    }
    keys.dedup();
    assert_eq!(keys.len(), 1);
    assert_eq!(host_key_info(&path, false)?.raw, keys[0]);
    let leftovers = std::fs::read_dir(&path)?
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".haligward-host-key-")
        })
        .count();
    assert_eq!(leftovers, 0);
    Ok(())
}

// Claim: the server refuses a symlinked or group-writable authorized_keys
// (`invalid_authorized_keys_permissions`) and a missing one
// (`authorized_keys_unavailable`), while a 0644 regular file is accepted.
#[test]
fn authorized_keys_leaf_hygiene() -> TestResult {
    let home = private_dir()?;
    let auth = home.path().join(AUTHORIZED_KEYS_FILE);
    assert_eq!(
        err_code(server_config(home.path())),
        "authorized_keys_unavailable"
    );
    let elsewhere = tmp()?;
    let real = elsewhere.path().join("keys");
    write_mode(&real, &format!("{}\n", hex::encode(key(12)?)), 0o644)?;
    symlink(&real, &auth)?;
    assert_eq!(
        err_code(server_config(home.path())),
        "invalid_authorized_keys_permissions"
    );
    std::fs::remove_file(&auth)?;
    write_mode(&auth, &format!("{}\n", hex::encode(key(12)?)), 0o664)?;
    assert_eq!(
        err_code(server_config(home.path())),
        "invalid_authorized_keys_permissions"
    );
    chmod(&auth, 0o644)?;
    let tls = server_config(home.path())?;
    assert_eq!(tls.public, host_key_info(home.path(), false)?.raw);
    Ok(())
}

// ---------------------------------------------------------------------------
// Hardening regressions: physical home resolution, pin sources, rotation,
// resumption, strict identity and known_hosts parsing
// ---------------------------------------------------------------------------

// Claim (regression): a home spelled `<link>/..`, whose symlink target's
// parent is a private 0700 directory while the lexical parent is a 0755
// directory, resolves physically: the key is created in the canonical
// physical directory, reported under that canonical path, and nothing is
// written to the lexical parent.
#[test]
fn host_key_home_dotdot_after_symlink_resolves_physically() -> TestResult {
    let root = tmp()?;
    chmod(root.path(), 0o755)?;
    let physical = root.path().join("a");
    std::fs::create_dir(&physical)?;
    chmod(&physical, 0o700)?;
    let private = physical.join("priv");
    std::fs::create_dir(&private)?;
    chmod(&private, 0o700)?;
    let link = root.path().join("link");
    symlink(&private, &link)?;
    let info = host_key_info(&link.join(".."), true)?;
    let canonical = std::fs::canonicalize(&physical)?;
    assert_eq!(info.key_path, canonical.join(HOST_KEY_FILE));
    assert_eq!(info.pub_path, canonical.join(HOST_PUB_FILE));
    assert!(physical.join(HOST_KEY_FILE).is_file());
    assert!(!root.path().join(HOST_KEY_FILE).exists());
    assert!(!private.join(HOST_KEY_FILE).exists());
    Ok(())
}

// Claim (negative, regression): `<link>/sub/..` whose physical directory is
// a 0755 symlink target is refused for the host key (`host_key_unavailable`,
// nothing written) and for the default known_hosts
// (`invalid_known_hosts_permissions`); making the target 0700 admits the
// same known_hosts pin (positive control).
#[test]
fn home_symlink_sub_dotdot_to_0755_dir_refused() -> TestResult {
    let root = tmp()?;
    let target = root.path().join("target");
    std::fs::create_dir(&target)?;
    chmod(&target, 0o755)?;
    let sub = target.join("sub");
    std::fs::create_dir(&sub)?;
    chmod(&sub, 0o700)?;
    let link = root.path().join("link");
    symlink(&target, &link)?;
    let home = link.join("sub").join("..");
    assert_eq!(err_code(host_key_info(&home, true)), "host_key_unavailable");
    assert!(!target.join(HOST_KEY_FILE).exists());
    let k = key(30)?;
    write_mode(&target.join(KNOWN_HOSTS_FILE), &format!("h:1 {}\n", hex::encode(k)), 0o600)?;
    let source = ServerPinSource {
        home,
        ..ServerPinSource::default()
    };
    assert_eq!(
        err_code(resolve_server_pins(&source, "h:1")),
        "invalid_known_hosts_permissions"
    );
    chmod(&target, 0o700)?;
    assert_eq!(resolve_server_pins(&source, "h:1")?.0, vec![k]);
    Ok(())
}

// Claim (negative): leaf I/O re-verifies the directory itself, not only the
// initial home resolution: the no-clobber writer refuses a 0755 or symlinked
// directory (PermissionDenied, no file and no temp file created) and the host
// key reader refuses a home that turned 0755 after resolution
// (`host_key_unavailable`); a 0700 directory publishes (positive control).
#[test]
fn leaf_io_reverifies_private_dir() -> TestResult {
    let dir = tmp()?;
    chmod(dir.path(), 0o755)?;
    let err = write_leaf_noclobber(dir.path(), "leaf", b"x", 0o600)
        .err()
        .ok_or("0755 directory accepted")?;
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
    let other = private_dir()?;
    let link = dir.path().join("link");
    symlink(other.path(), &link)?;
    assert!(write_leaf_noclobber(&link, "leaf", b"x", 0o600).is_err());
    assert_eq!(std::fs::read_dir(other.path())?.count(), 0);
    chmod(dir.path(), 0o700)?;
    assert!(write_leaf_noclobber(dir.path(), "leaf", b"x", 0o600)?);
    assert_eq!(std::fs::read(dir.path().join("leaf"))?, b"x");

    let home = private_dir()?;
    let created = host_key_info(home.path(), true)?;
    chmod(home.path(), 0o755)?;
    assert_eq!(
        err_code(read_host_identity(home.path(), &created.key_path)),
        "host_key_unavailable"
    );
    chmod(home.path(), 0o700)?;
    assert!(read_host_identity(home.path(), &created.key_path)?.is_some());
    Ok(())
}

// Claim (negative, regression): an explicitly given but empty or blank
// `--server-key` / `--known-hosts` fails closed (`invalid_server_key` /
// `invalid_known_hosts`) even though `<home>/known_hosts` pins the address;
// omitting both flags uses that pin (positive control).
#[test]
fn explicit_empty_pin_flags_fail_closed() -> TestResult {
    let a = key(20)?;
    let home = private_dir()?;
    write_mode(
        &home.path().join(KNOWN_HOSTS_FILE),
        &format!("h:1 {}\n", hex::encode(a)),
        0o600,
    )?;
    let source = |server_key: Option<&str>, known_hosts: Option<&str>| ServerPinSource {
        server_key: server_key.map(str::to_owned),
        known_hosts: known_hosts.map(PathBuf::from),
        home: home.path().to_path_buf(),
    };
    assert_eq!(resolve_server_pins(&source(None, None), "h:1")?.0, vec![a]);
    for blank in ["", "   ", "\t"] {
        assert_eq!(
            err_code(resolve_server_pins(&source(Some(blank), None), "h:1")),
            "invalid_server_key",
            "{blank:?}"
        );
        assert_eq!(
            err_code(resolve_server_pins(&source(None, Some(blank)), "h:1")),
            "invalid_known_hosts",
            "{blank:?}"
        );
    }
    Ok(())
}

// Claim (negative, regression): the default `<home>/known_hosts` is read only
// from a private home: an owned 0770 (or 0755) home holding a valid 0600
// known_hosts fails closed (`invalid_known_hosts_permissions`); a 0770 home
// without known_hosts and a missing home stay `server_key_required`; the same
// file in a 0700 home pins the address (positive control).
#[test]
fn default_known_hosts_requires_private_home() -> TestResult {
    let a = key(22)?;
    let home = tmp()?;
    let source = ServerPinSource {
        home: home.path().to_path_buf(),
        ..ServerPinSource::default()
    };
    chmod(home.path(), 0o770)?;
    assert_eq!(err_code(resolve_server_pins(&source, "h:1")), "server_key_required");
    write_mode(
        &home.path().join(KNOWN_HOSTS_FILE),
        &format!("h:1 {}\n", hex::encode(a)),
        0o600,
    )?;
    for mode in [0o770, 0o755, 0o701] {
        chmod(home.path(), mode)?;
        assert_eq!(
            err_code(resolve_server_pins(&source, "h:1")),
            "invalid_known_hosts_permissions",
            "{mode:o}"
        );
    }
    chmod(home.path(), 0o700)?;
    assert_eq!(resolve_server_pins(&source, "h:1")?.0, vec![a]);
    let missing = ServerPinSource {
        home: home.path().join("absent"),
        ..ServerPinSource::default()
    };
    assert_eq!(err_code(resolve_server_pins(&missing, "h:1")), "server_key_required");
    Ok(())
}

fn failing_issue(_: &Identity, _: u64) -> Result<IssuedCert, TransportError> {
    Err(coded("simulated_issue_failure"))
}

// Claim (regression): lookup and issuance use one clock reading — a leaf
// issued for an instant far from the wall clock is valid at exactly that
// instant and not at the wall clock. When re-issuance fails, the cached leaf
// is served only while that reading lies inside its window: inside the
// rotation margin it is served (positive), at/after `not_after` or before
// `not_before` no certificate is offered (fail closed).
#[test]
fn rotating_cert_unified_clock_and_fail_closed_fallback() -> TestResult {
    let identity = Identity::generate()?;
    let public = identity.public_key()?;
    let rotating = RotatingHostCert::new(identity)?;
    let (not_before, not_after) = {
        let cached = rotating.cached.lock().map_err(|_| "poisoned")?;
        let c = cached.as_ref().ok_or("no cached leaf")?;
        (c.not_before, c.not_after)
    };
    let first = rotating
        .current_at(not_before + 3600)
        .ok_or("no cert")?;
    let inside_margin = not_after - 3600;
    let served = rotating
        .current_with(inside_margin, failing_issue)
        .ok_or("valid cached leaf refused")?;
    assert!(Arc::ptr_eq(&first, &served));
    for at_instant in [not_after, not_after + 1, not_after + 86_400, not_before - 1] {
        assert!(
            rotating.current_with(at_instant, failing_issue).is_none(),
            "out-of-window cached leaf served at {at_instant}"
        );
    }
    let far = now_secs() + 100 * 86_400;
    let issued = rotating.current_at(far).ok_or("no cert")?;
    let leaf = issued.cert.first().ok_or("empty chain")?;
    assert_eq!(verify_ed25519_leaf(leaf, far), Ok(public));
    assert_eq!(
        verify_ed25519_leaf(leaf, now_secs()),
        Err(LeafFault::OutOfWindow)
    );
    Ok(())
}

#[derive(Debug)]
struct TestClock(std::sync::atomic::AtomicU64);

impl rustls::time_provider::TimeProvider for TestClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(at(self.0.load(std::sync::atomic::Ordering::SeqCst)))
    }
}

fn io_err(e: std::io::Error) -> rustls::Error {
    rustls::Error::General(format!("io: {e}"))
}

/// Moves TLS records between two in-memory endpoints until both are idle.
fn pump(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) -> Result<(), rustls::Error> {
    for _ in 0..32 {
        let mut moved = false;
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).map_err(io_err)?;
        }
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            moved = true;
            server.read_tls(&mut rd).map_err(io_err)?;
            server.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).map_err(io_err)?;
        }
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            moved = true;
            client.read_tls(&mut rd).map_err(io_err)?;
            client.process_new_packets()?;
        }
        if !moved {
            break;
        }
    }
    Ok(())
}

/// One full in-memory connection; the client's view of the handshake kind.
fn connect_in_memory(
    client_cfg: &Arc<rustls::ClientConfig>,
    server_cfg: &Arc<rustls::ServerConfig>,
) -> Result<Option<rustls::HandshakeKind>, rustls::Error> {
    let name = ServerName::try_from("localhost").map_err(|e| rustls::Error::General(e.to_string()))?;
    let mut client = rustls::ClientConnection::new(Arc::clone(client_cfg), name)?;
    let mut server = rustls::ServerConnection::new(Arc::clone(server_cfg))?;
    pump(&mut client, &mut server)?;
    if client.is_handshaking() || server.is_handshaking() {
        return Err(rustls::Error::General("handshake incomplete".into()));
    }
    Ok(client.handshake_kind())
}

// Claim (negative, security, regression): the remote server config disables
// session resumption (no session cache, zero TLS 1.3 tickets), so a
// resumption-capable client whose certificate expired between two
// connections is refused on reconnect with `client_cert_expired`.
// Instrument control: the same server with rustls' default session cache and
// two TLS 1.3 tickets DOES resume that client past the expiry, proving the
// scenario actually exercises the resumption bypass.
#[test]
fn server_resumption_disabled_expired_client_cert_refused() -> TestResult {
    use std::sync::atomic::Ordering;
    let home = private_dir()?;
    let client_id = Identity::generate()?;
    write_mode(
        &home.path().join(AUTHORIZED_KEYS_FILE),
        &format!("{}\n", format_authorized_key(&client_id.public_key()?, "client")),
        0o600,
    )?;
    let tls = server_config(home.path())?;
    assert_eq!(tls.config.send_tls13_tickets, 0);
    let wall = now_secs();
    let clock = Arc::new(TestClock(std::sync::atomic::AtomicU64::new(wall)));
    let mut hardened = (*tls.config).clone();
    hardened.time_provider = clock.clone();
    let mut resumable = hardened.clone();
    resumable.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
    resumable.send_tls13_tickets = 2;

    let t = time::OffsetDateTime::from_unix_timestamp(i64::try_from(wall)?)?;
    let short_lived = client_id.certified_key(
        t - time::Duration::hours(1),
        t + time::Duration::minutes(10),
    )?;
    for (label, server, resumes) in [("control", resumable, true), ("hardened", hardened, false)] {
        let server = Arc::new(server);
        // Default client resumption: in-memory ticket store.
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier { keys: parse_server_key(&hex::encode(tls.public))? }))
                .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                    short_lived.clone(),
                ))),
        );
        clock.0.store(wall, Ordering::SeqCst);
        assert_eq!(
            connect_in_memory(&client, &server)?,
            Some(rustls::HandshakeKind::Full),
            "{label}: first connection"
        );
        clock.0.store(wall + 3600, Ordering::SeqCst);
        let second = connect_in_memory(&client, &server);
        if resumes {
            assert_eq!(second?, Some(rustls::HandshakeKind::Resumed), "{label}");
        } else {
            let err = second.err().ok_or("expired client admitted on reconnect")?;
            assert_eq!(code_of(&err), "client_cert_expired", "{label}");
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct IdentityVector {
    name: String,
    text: String,
    result: String,
    #[serde(default)]
    public_hex: String,
}

#[derive(serde::Deserialize)]
struct IdentityVectors {
    vectors: Vec<IdentityVector>,
}

/// Shared with the Go suite (`internal/sessionhost`).
const IDENTITY_VECTORS: &str = include_str!("../../../../testdata/tls/ed25519_identity_vectors.json");

// Claim (regression): every shared identity vector — valid RFC 8410 PKCS#8
// v1/v2 (implicit and explicit public key, attributes) and hex forms, plus
// corrupt PEMs (damaged outer SEQUENCE length, trailing bytes at every level,
// wrong OID/version/lengths, foreign labels, headers, second blocks,
// non-canonical base64) — yields exactly its expected result here; the Go
// suite asserts the same file, so both implementations agree vector by
// vector. Valid vectors also load from a 0600 file via `load_identity`.
#[test]
fn identity_vectors_shared_with_go() -> TestResult {
    let doc: IdentityVectors = serde_json::from_str(IDENTITY_VECTORS)?;
    assert!(doc.vectors.len() >= 40, "vector file truncated");
    assert!(doc.vectors.iter().any(|v| v.result == "ok"));
    assert!(doc.vectors.iter().any(|v| v.result == "unsupported_ed25519_identity"));
    let dir = private_dir()?;
    for v in &doc.vectors {
        match parse_identity(&v.text) {
            Ok(identity) => {
                assert_eq!(v.result, "ok", "{} accepted", v.name);
                assert_eq!(hex::encode(identity.public_key()?), v.public_hex, "{}", v.name);
                let path = dir.path().join(&v.name);
                write_mode(&path, &v.text, 0o600)?;
                assert_eq!(load_identity(&path)?.public_key()?, identity.public_key()?, "{}", v.name);
            }
            Err(e) => assert_eq!(e.code(), v.result, "{}", v.name),
        }
    }
    Ok(())
}

// Claim (negative): an identity file over 4 KiB is refused
// (`unsupported_ed25519_identity`) instead of being read unbounded, and a
// missing file is `identity_unavailable`.
#[test]
fn load_identity_bounded() -> TestResult {
    let dir = private_dir()?;
    let secret = dir.path().join("identity");
    generate_identity_file(&secret)?;
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&secret, &alias)?;
    assert_eq!(err_code(load_identity(&alias)), "identity_unavailable");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644))?;
    assert_eq!(err_code(load_identity(&secret)), "identity_unavailable");
    let big = dir.path().join("big");
    write_mode(&big, &format!("{}\n{}", hex::encode([7u8; 32]), " ".repeat(5000)), 0o600)?;
    assert_eq!(err_code(load_identity(&big)), "unsupported_ed25519_identity");
    assert_eq!(err_code(load_identity(&dir.path().join("absent"))), "identity_unavailable");
    Ok(())
}

// Claim (negative, regression): an ssh-ed25519 blob with a trailing byte, and
// a bracketed host containing colons that is not a valid IPv6 address (bad
// text, nine groups, zone, double `::`), each fail the whole known_hosts
// closed next to a valid entry; the trailing-byte blob is also refused in
// authorized_keys and as an inline --server-key. Positive controls:
// `[::1]`, `[::ffff:127.0.0.1]`, `[127.0.0.1]` and `[Example.COM]` with a
// port parse and match the dialed address.
#[test]
fn known_hosts_strict_blob_and_bracketed_ipv6() -> TestResult {
    let k = key(21)?;
    let h = hex::encode(k);
    let valid = format!("host:1 {}", format_authorized_key(&k, ""));
    let mut long_blob = ssh_blob(&k);
    long_blob.push(0);
    let trailing = STANDARD.encode(&long_blob);
    let bad = [
        format!("host:2 ssh-ed25519 {trailing}"),
        format!("host:2 {trailing}"),
        format!("[bad:address]:443 {h}"),
        format!("[1:2:3:4:5:6:7:8:9]:22 {h}"),
        format!("[fe80::1%en0]:22 {h}"),
        format!("[::1::2]:22 {h}"),
    ];
    for line in &bad {
        assert_eq!(
            err_code(parse_known_hosts(&format!("{valid}\n{line}\n"))),
            "invalid_known_hosts",
            "{line}"
        );
    }
    let good_line = format_authorized_key(&k, "");
    assert_eq!(
        err_code(parse_authorized_keys(&format!("{good_line}\nssh-ed25519 {trailing}\n"))),
        "invalid_ssh_blob"
    );
    assert_eq!(err_code(parse_ssh_blob(&long_blob)), "invalid_ssh_blob");
    assert_eq!(
        err_code(parse_server_key(&format!("ssh-ed25519 {trailing}"))),
        "invalid_server_key"
    );
    let entries = parse_known_hosts(&format!(
        "[::1]:22 {h}\n[::ffff:127.0.0.1]:23 {h}\n[127.0.0.1]:24 {h}\n[Example.COM]:25 {h}\n"
    ))?;
    assert_eq!(known_host_keys(&entries, "[::1]:22"), vec![k]);
    assert_eq!(known_host_keys(&entries, "[::ffff:127.0.0.1]:23"), vec![k]);
    assert_eq!(known_host_keys(&entries, "127.0.0.1:24"), vec![k]);
    assert_eq!(known_host_keys(&entries, "example.com:25"), vec![k]);
    assert_eq!(parse_ssh_blob(&ssh_blob(&k))?, k);
    Ok(())
}
