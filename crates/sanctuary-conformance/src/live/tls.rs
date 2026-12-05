use super::*;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::Digest;
use std::{
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// DER content of the RFC 8410 Ed25519 AlgorithmIdentifier
/// (`OID 1.3.101.112`, parameters absent). The X.509 reader below is an
/// oracle independent of the product verifier (no shared parser).
const ED25519_ALGORITHM: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
const SSH_ED25519_BLOB_PREFIX: [u8; 19] = [
    0, 0, 0, 11, b's', b's', b'h', b'-', b'e', b'd', b'2', b'5', b'5', b'1', b'9', 0, 0, 0, 32,
];
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(bytes: &[u8], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            out.push_str(&"=".repeat(3 - chunk.len()));
        }
    }
    out
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let digits = text
        .trim_end_matches('=')
        .bytes()
        .map(|c| B64.iter().position(|b| *b == c).map(|v| v as u32))
        .collect::<Option<Vec<_>>>()?;
    let mut out = Vec::new();
    for chunk in digits.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, v)| acc | v << (18 - 6 * i));
        for i in 0..chunk.len() - 1 {
            out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Some(out)
}

fn ssh_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut blob = SSH_ED25519_BLOB_PREFIX.to_vec();
    blob.extend_from_slice(key);
    blob
}

/// `ssh-ed25519 <b64> [comment]` -> key, accepting only the exact 51-byte blob.
fn parse_ssh_line(line: &str) -> Option<[u8; 32]> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "ssh-ed25519" {
        return None;
    }
    let blob = b64_decode(fields.next()?)?;
    if blob.len() != 51 || blob[..19] != SSH_ED25519_BLOB_PREFIX {
        return None;
    }
    blob[19..].try_into().ok()
}

fn ssh_line(key: &[u8; 32]) -> String {
    format!("ssh-ed25519 {}", b64_encode(&ssh_blob(key), true))
}

/// One DER TLV with a definite, minimally encoded length (at most two
/// length octets): `(tag, content, rest)`.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0x00..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            (len >= 0x80).then_some((usize::from(len), rest))?
        }
        0x82 => {
            let (len, rest) = rest.split_at_checked(2)?;
            let len = u16::from_be_bytes(len.try_into().ok()?);
            (len >= 0x100).then_some((usize::from(len), rest))?
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (civil-from-days
/// inverse; Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// RFC 5280 `Time`: `UTCTime` (`YYMMDDHHMMSSZ`, 1950-2049) or
/// `GeneralizedTime` (`YYYYMMDDHHMMSSZ`) as Unix seconds.
fn x509_time(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, text.len()) {
        (0x17, 12) => {
            let yy: i64 = text.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, text.get(2..)?)
        }
        (0x18, 14) => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let field = |at: usize| -> Option<i64> { rest.get(at..at + 2)?.parse().ok() };
    let (month, day, hour, minute, second) = (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// An Ed25519 X.509 leaf as the oracle sees it.
#[derive(Debug)]
struct Leaf<'a> {
    /// Exact DER bytes of `tbsCertificate` (what the signature covers).
    tbs: &'a [u8],
    key: [u8; 32],
    signature: &'a [u8],
    not_before: i64,
    not_after: i64,
}

/// Strictly parses a DER X.509 certificate whose signature algorithm (outer
/// and inside `tbsCertificate`) and SubjectPublicKeyInfo are Ed25519, with
/// no trailing bytes at any level. `Err` carries the refusal code.
fn parse_leaf(der: &[u8]) -> std::result::Result<Leaf<'_>, &'static str> {
    const MALFORMED: &str = "invalid_server_cert";
    const NOT_ED25519: &str = "server_key_not_ed25519";
    let Some((0x30, cert, [])) = tlv(der) else {
        return Err(MALFORMED);
    };
    let Some((0x30, tbs_body, after_tbs)) = tlv(cert) else {
        return Err(MALFORMED);
    };
    let tbs = cert.get(..cert.len() - after_tbs.len()).ok_or(MALFORMED)?;
    let Some((0x30, outer_alg, rest)) = tlv(after_tbs) else {
        return Err(MALFORMED);
    };
    if outer_alg != ED25519_ALGORITHM {
        return Err(NOT_ED25519);
    }
    let Some((0x03, [0x00, signature @ ..], [])) = tlv(rest) else {
        return Err(MALFORMED);
    };
    if signature.len() != 64 {
        return Err(MALFORMED);
    }
    let mut r = tbs_body;
    if let Some((0xa0, version, rest)) = tlv(r) {
        if version != [0x02, 0x01, 0x02] {
            return Err(MALFORMED);
        }
        r = rest;
    }
    let Some((0x02, _serial, r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    let Some((0x30, inner_alg, r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    if inner_alg != ED25519_ALGORITHM {
        return Err(NOT_ED25519);
    }
    let Some((0x30, _issuer, r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    let Some((0x30, validity, r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    let (nb_tag, nb, rest) = tlv(validity).ok_or(MALFORMED)?;
    let Some((na_tag, na, [])) = tlv(rest) else {
        return Err(MALFORMED);
    };
    let not_before = x509_time(nb_tag, nb).ok_or(MALFORMED)?;
    let not_after = x509_time(na_tag, na).ok_or(MALFORMED)?;
    let Some((0x30, _subject, r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    let Some((0x30, spki, mut r)) = tlv(r) else {
        return Err(MALFORMED);
    };
    let Some((0x30, spki_alg, spki_rest)) = tlv(spki) else {
        return Err(MALFORMED);
    };
    if spki_alg != ED25519_ALGORITHM {
        return Err(NOT_ED25519);
    }
    let Some((0x03, [0x00, key @ ..], [])) = tlv(spki_rest) else {
        return Err(NOT_ED25519);
    };
    let key: [u8; 32] = key.try_into().map_err(|_| NOT_ED25519)?;
    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    while !r.is_empty() {
        match tlv(r) {
            Some((0x81 | 0x82 | 0xa3, _, rest)) => r = rest,
            _ => return Err(MALFORMED),
        }
    }
    Ok(Leaf {
        tbs,
        key,
        signature,
        not_before,
        not_after,
    })
}

/// Ed25519 self-signature over the exact `tbsCertificate` bytes under the
/// leaf's own key, through the ring provider's signature verifier.
fn self_signed(leaf: &Leaf<'_>) -> bool {
    fixture_crypto()
        .signature_verification_algorithms
        .mapping
        .iter()
        .filter(|(scheme, _)| *scheme == SignatureScheme::ED25519)
        .flat_map(|(_, algs)| algs.iter())
        .any(|alg| alg.verify_signature(&leaf.key, leaf.tbs, leaf.signature).is_ok())
}

/// Constant-time equality: every byte is compared, no early exit.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Full oracle verdict on a server leaf at `now` (Unix seconds): strict
/// Ed25519 X.509 structure, valid self-signature, validity window containing
/// `now`, and a constant-time match against the pinned key.
fn verify_pinned_leaf(der: &[u8], pin: &[u8; 32], now: i64) -> std::result::Result<(), &'static str> {
    let leaf = parse_leaf(der)?;
    if !self_signed(&leaf) {
        return Err("server_cert_bad_signature");
    }
    if now < leaf.not_before || now > leaf.not_after {
        return Err("server_cert_expired");
    }
    if !ct_eq(&leaf.key, pin) {
        return Err("server_key_mismatch");
    }
    Ok(())
}

/// Fixture client verifier: admits the server only if its leaf is a strictly
/// parsed, correctly self-signed, in-window Ed25519 certificate of the pinned
/// key (constant-time match), and checks the TLS 1.3 handshake signature
/// (proof of possession of that key) with rustls/ring.
#[derive(Debug)]
struct PinnedFixtureVerifier {
    pin: [u8; 32],
}
impl ServerCertVerifier for PinnedFixtureVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let now = i64::try_from(now.as_secs()).map_err(|_| Error::General("clock".into()))?;
        verify_pinned_leaf(end.as_ref(), &self.pin, now)
            .map(|()| ServerCertVerified::assertion())
            .map_err(|code| Error::General(code.into()))
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &fixture_crypto().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(Error::General("server did not use Ed25519".into()));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &fixture_crypto().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
struct Identity {
    key: rcgen::KeyPair,
    cert: CertificateDer<'static>,
}
impl Identity {
    fn new() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.self_signed(&key)?.der().clone();
        Ok(Self { key, cert })
    }
    fn raw(&self) -> Result<[u8; 32]> {
        Ok(self.key.public_key_raw().try_into()?)
    }
}
fn tls_request(
    addr: &str,
    identity: Option<&Identity>,
    version: &'static rustls::SupportedProtocolVersion,
    pin: [u8; 32],
) -> Result<(Value, rustls::ProtocolVersion)> {
    let builder = ClientConfig::builder_with_provider(Arc::new(fixture_crypto()))
        .with_protocol_versions(&[version])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedFixtureVerifier { pin }));
    let config = if let Some(identity) = identity {
        builder.with_client_auth_cert(
            vec![identity.cert.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.serialize_der())),
        )?
    } else {
        builder.with_no_client_auth()
    };
    let socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(SHORT))?;
    socket.set_write_timeout(Some(SHORT))?;
    let mut conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let mut socket = socket;
    conn.complete_io(&mut socket)?;
    let negotiated = conn
        .protocol_version()
        .context("no negotiated TLS version")?;
    let mut tls = StreamOwned::new(conn, socket);
    send(&mut tls, &json!({"op":"status"}))?;
    let response = read_frame(&mut BufReader::new(tls))?;
    Ok((response, negotiated))
}

/// An on-path attacker: a working TLS 1.3 server with a valid self-signed
/// Ed25519 certificate of its own key that records every request line.
struct Rogue {
    addr: String,
    pin: [u8; 32],
    received: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Rogue {
    fn start() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let pin: [u8; 32] = key.public_key_raw().try_into()?;
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])?
            .self_signed(&key)?
            .der()
            .clone();
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(fixture_crypto()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )?,
        );
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?.to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, halt) = (Arc::clone(&received), Arc::clone(&stop));
        let thread = thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                let socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = Self::serve(&config, socket, &sink);
            }
        });
        Ok(Self {
            addr,
            pin,
            received,
            stop,
            thread: Some(thread),
        })
    }
    fn serve(
        config: &Arc<ServerConfig>,
        socket: TcpStream,
        sink: &Mutex<Vec<String>>,
    ) -> Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(SHORT))?;
        socket.set_write_timeout(Some(SHORT))?;
        let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(config))?, socket);
        let mut line = String::new();
        BufReader::new(&mut tls).read_line(&mut line)?;
        if !line.is_empty() {
            sink.lock()
                .map_err(|_| anyhow::anyhow!("poisoned"))?
                .push(line);
            tls.write_all(b"{\"code\":\"rogue_answer\",\"state\":{}}\n")?;
            tls.flush()?;
        }
        Ok(())
    }
    fn received(&self) -> Vec<String> {
        self.received.lock().map(|v| v.clone()).unwrap_or_default()
    }
}
impl Drop for Rogue {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn reserve_addr() -> Result<String> {
    // Port reservation is loopback-only; the daemon is the only spawned server.
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    Ok(reservation.local_addr()?.to_string())
}

fn private_dir(fixture: &Fixture, name: &str) -> Result<PathBuf> {
    let dir = fixture.root.path().join(name);
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// Reads the published host key and checks the private key leaf is a
/// regular `0600` file.
fn published_pin(home: &Path) -> Result<[u8; 32]> {
    use std::os::unix::fs::MetadataExt;
    let key = fs::symlink_metadata(home.join("host_ed25519.key"))?;
    ensure!(
        key.is_file() && key.mode() & 0o777 == 0o600,
        "host_ed25519.key is not a regular 0600 file"
    );
    let line = fs::read_to_string(home.join("host_ed25519.pub"))?;
    ensure!(
        line.ends_with(" haligward-sanctuary-host\n"),
        "host_ed25519.pub comment"
    );
    parse_ssh_line(&line).context("host_ed25519.pub is not an ssh-ed25519 line")
}

fn refused(output: &Output, code: &str) -> Result<()> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        !output.status.success() && stderr.starts_with(code) && output.stdout.is_empty(),
        "expected refusal {code}, got exit {} stderr={stderr} stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}

pub(super) fn mtls(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let allowed = Identity::new()?;
    let denied = Identity::new()?;
    write_private(
        &fixture.home.join("authorized_keys"),
        format!("{}\n", hex::encode(allowed.key.public_key_raw())).as_bytes(),
    )?;
    let addr = reserve_addr()?;
    let mut daemon = Daemon::start(
        &fixture,
        binary,
        "tls",
        &["--access=remote", "--listen", &addr],
    )?;
    eventually(START, || Ok(TcpStream::connect(&addr).is_ok()))?;
    let pin = published_pin(&fixture.home)?;
    let public = ssh_line(&pin);

    // tls-fingerprint reports the published key and its OpenSSH fingerprint.
    let fp = fixture
        .execute(
            binary,
            &[
                "tls-fingerprint".into(),
                "--home".into(),
                path(&fixture.home),
            ],
            SHORT,
        )?
        .json()?;
    ensure!(
        fp["public_key"] == public.as_str(),
        "tls-fingerprint public_key {fp}"
    );
    ensure!(
        fp["fingerprint"]
            == format!(
                "SHA256:{}",
                b64_encode(&sha2::Sha256::digest(ssh_blob(&pin)), false)
            )
            .as_str(),
        "tls-fingerprint fingerprint {fp}"
    );
    ensure!(
        fp["key_path"]
            .as_str()
            .is_some_and(|p| p.ends_with("/host_ed25519.key"))
            && fp["pub_path"]
                .as_str()
                .is_some_and(|p| p.ends_with("/host_ed25519.pub")),
        "tls-fingerprint paths {fp}"
    );

    // Mutual TLS 1.3 with an independently pinned server key.
    let (response, version) = tls_request(&addr, Some(&allowed), &rustls::version::TLS13, pin)?;
    ensure!(
        response["code"] == "ok" && version == rustls::ProtocolVersion::TLSv1_3,
        "authorized TLS 1.3 failed"
    );
    ensure!(
        response["tls_host_public_key"] == public.as_str(),
        "status lacks tls_host_public_key"
    );
    ensure!(
        tls_request(
            &addr,
            Some(&allowed),
            &rustls::version::TLS13,
            denied.raw()?
        )
        .is_err(),
        "fixture oracle admitted a server outside its pin"
    );
    ensure!(
        tls_request(&addr, Some(&denied), &rustls::version::TLS13, pin).is_err(),
        "unauthorized Ed25519 client admitted"
    );
    ensure!(
        tls_request(&addr, Some(&allowed), &rustls::version::TLS13, pin)?.0["code"] == "ok",
        "daemon failed after unauthorized client"
    );
    ensure!(
        tls_request(&addr, None, &rustls::version::TLS13, pin).is_err(),
        "anonymous client admitted"
    );
    ensure!(
        tls_request(&addr, Some(&allowed), &rustls::version::TLS13, pin)?.0["code"] == "ok",
        "daemon failed after anonymous client"
    );
    ensure!(
        tls_request(&addr, Some(&allowed), &rustls::version::TLS12, pin).is_err(),
        "TLS 1.2 admitted"
    );
    ensure!(
        tls_request(&addr, Some(&allowed), &rustls::version::TLS13, pin)?.0["code"] == "ok",
        "daemon failed after TLS 1.2 client"
    );

    // CLI: status --remote is pinned by --server-key or known_hosts.
    let identity = fixture.root.path().join("identity.pem");
    write_private(&identity, allowed.key.serialize_pem().as_bytes())?;
    let client_home = private_dir(&fixture, "client")?;
    let status = |target: &str, extra: &[String]| {
        let mut args = vec![
            "status".into(),
            "--home".into(),
            path(&client_home),
            "--remote".into(),
            target.to_owned(),
            "--identity".into(),
            path(&identity),
            "--timeout=2s".into(),
        ];
        args.extend_from_slice(extra);
        fixture.execute(binary, &args, SHORT)
    };
    let pub_path = path(&fixture.home.join("host_ed25519.pub"));
    for pinned in [public.clone(), pub_path] {
        let result = status(&addr, &["--server-key".into(), pinned])?.json()?;
        ensure!(
            result["state"]["execution"] == "tls"
                && result["tls_host_public_key"] == public.as_str(),
            "TLS CLI status mismatch {result}"
        );
    }
    refused(&status(&addr, &[])?, "server_key_required")?;
    refused(
        &status(&addr, &["--server-key".into(), hex::encode(denied.raw()?)])?,
        "server_key_mismatch",
    )?;
    let known_hosts = client_home.join("known_hosts");
    write_private(
        &known_hosts,
        format!("# pins\n{addr} {public} host\n").as_bytes(),
    )?;
    ensure!(
        status(&addr, &[])?.json()?["state"]["execution"] == "tls",
        "known_hosts pin not honoured"
    );

    // MITM: a rogue server with a valid self-signed Ed25519 certificate never
    // receives a request from a client pinned to the real host key, whether
    // the pin comes from --server-key or a bare-host known_hosts entry.
    let rogue = Rogue::start()?;
    refused(
        &status(&rogue.addr, &["--server-key".into(), public.clone()])?,
        "server_key_mismatch",
    )?;
    write_private(&known_hosts, format!("127.0.0.1 {public}\n").as_bytes())?;
    refused(&status(&rogue.addr, &[])?, "server_key_mismatch")?;
    ensure!(
        rogue.received().is_empty(),
        "request leaked to the rogue server"
    );
    // Positive control: pinned to the rogue's own key, the rogue does receive it.
    let _ = status(&rogue.addr, &["--server-key".into(), ssh_line(&rogue.pin)])?;
    ensure!(
        rogue
            .received()
            .iter()
            .any(|l| l.contains("\"op\":\"status\"")),
        "rogue control server never received the pinned request"
    );
    drop(rogue);

    // The host key persists across a daemon restart.
    daemon.stop()?;
    let addr = reserve_addr()?;
    let mut daemon = Daemon::start(
        &fixture,
        binary,
        "tls",
        &["--access=remote", "--listen", &addr],
    )?;
    eventually(START, || Ok(TcpStream::connect(&addr).is_ok()))?;
    ensure!(
        published_pin(&fixture.home)? == pin,
        "host key changed across restart"
    );
    let result = status(&addr, &["--server-key".into(), public.clone()])?.json()?;
    ensure!(
        result["tls_host_public_key"] == public.as_str(),
        "restarted host serves a different key"
    );
    daemon.stop()
}

// SPEC-011 pins the ring/Ed25519 interop suite. PQ negotiation is outside
// these classical Go compatibility vectors. Keep the exception local.
#[allow(deprecated)]
fn fixture_crypto() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed_cert(
        window: Option<(i32, i32)>,
    ) -> std::result::Result<([u8; 32], Vec<u8>), Box<dyn std::error::Error>> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        if let Some((from, to)) = window {
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
        }
        let der = params.self_signed(&key)?.der().to_vec();
        Ok((key.public_key_raw().try_into()?, der))
    }

    fn unix(year: i64, month: i64, day: i64) -> i64 {
        days_from_civil(year, month, day) * 86_400
    }

    // Claim: the oracle's RFC 5280 time reader maps UTCTime (both century
    // halves) and GeneralizedTime (incl. a leap day) to the right Unix
    // seconds, and refuses out-of-range fields, wrong lengths and a missing Z.
    #[test]
    fn oracle_x509_time() {
        assert_eq!(x509_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(x509_time(0x17, b"500101000000Z"), Some(-631_152_000));
        assert_eq!(x509_time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(x509_time(0x18, b"20000229120000Z"), Some(951_825_600));
        for (tag, bad) in [
            (0x18, &b"20001301000000Z"[..]),
            (0x18, b"20000132000000Z"),
            (0x18, b"20000101240000Z"),
            (0x17, b"20000101000000Z"),
            (0x18, b"000101000000Z"),
            (0x17, b"700101000000"),
            (0x17, b"7001010000+0Z"),
            (0x04, b"700101000000Z"),
        ] {
            assert_eq!(x509_time(tag, bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    // Claim: the oracle admits an untouched in-window Ed25519 leaf of the
    // pinned key (positive control) and refuses: another pin
    // (`server_key_mismatch`), a flipped signature or tbsCertificate bit
    // (`server_cert_bad_signature`), instants before/after the window
    // (`server_cert_expired`), trailing/truncated DER (`invalid_server_cert`)
    // and an ECDSA P-256 leaf (`server_key_not_ed25519`) — i.e. it checks the
    // full X.509 self-signature and validity window, not a DER prefix.
    #[test]
    fn oracle_verifies_full_ed25519_leaf() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (pin, der) = ed_cert(Some((2000, 2001)))?;
        let inside = unix(2000, 6, 1);
        assert_eq!(verify_pinned_leaf(&der, &pin, inside), Ok(()));
        let mut other = pin;
        other[31] ^= 1;
        assert_eq!(verify_pinned_leaf(&der, &other, inside), Err("server_key_mismatch"));
        let mut forged = der.clone();
        if let Some(last) = forged.last_mut() {
            *last ^= 1;
        }
        assert_eq!(verify_pinned_leaf(&forged, &pin, inside), Err("server_cert_bad_signature"));
        let cn = der
            .windows(5)
            .position(|w| w == b"rcgen")
            .ok_or("subject marker not found")?;
        let mut tampered = der.clone();
        tampered[cn] ^= 0x20;
        assert_eq!(verify_pinned_leaf(&tampered, &pin, inside), Err("server_cert_bad_signature"));
        assert_eq!(verify_pinned_leaf(&der, &pin, unix(1999, 12, 31)), Err("server_cert_expired"));
        assert_eq!(verify_pinned_leaf(&der, &pin, unix(2001, 1, 2)), Err("server_cert_expired"));
        let mut trailing = der.clone();
        trailing.push(0);
        assert_eq!(verify_pinned_leaf(&trailing, &pin, inside), Err("invalid_server_cert"));
        assert_eq!(verify_pinned_leaf(&der[..der.len() - 3], &pin, inside), Err("invalid_server_cert"));
        let ec_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let ec = rcgen::CertificateParams::new(vec!["localhost".into()])?
            .self_signed(&ec_key)?
            .der()
            .to_vec();
        assert_eq!(verify_pinned_leaf(&ec, &pin, inside), Err("server_key_not_ed25519"));
        let (default_pin, default_der) = ed_cert(None)?;
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        )?;
        assert_eq!(verify_pinned_leaf(&default_der, &default_pin, now), Ok(()));
        Ok(())
    }

    // Claim: the fixture's own base64/SSH oracle round-trips RFC 4648 vectors
    // and rejects a blob that is not exactly an ssh-ed25519 key.
    #[test]
    fn fixture_oracle_encodings() {
        for (raw, padded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(b64_encode(raw.as_bytes(), true), padded);
            assert_eq!(b64_decode(padded).as_deref(), Some(raw.as_bytes()));
        }
        assert_eq!(b64_encode(b"fo", false), "Zm8");
        let key = [7u8; 32];
        assert_eq!(parse_ssh_line(&format!("{} c", ssh_line(&key))), Some(key));
        assert_eq!(
            parse_ssh_line(&format!("ssh-ed25519 {}", b64_encode(&key, true))),
            None
        );
        assert_eq!(
            parse_ssh_line(&format!("ssh-rsa {}", b64_encode(&ssh_blob(&key), true))),
            None
        );
    }
}
