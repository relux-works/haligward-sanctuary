//! Remote TLS 1.3 server-key pinning (MITM regression): the client must
//! authenticate the persistent host key before any request leaves the
//! process, and the host key must persist across restarts.

mod common;
use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sanctuary_transport::{
    ControlClient, HOST_KEY_FILE, HostConfig, KNOWN_HOSTS_FILE, ServerPinSource,
    format_authorized_key, generate_identity_file, host_key_info, parse_server_key, resolve_server_pins, run_host,
};
use sanctuary_wire::{Request, WireAccessMode};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const IO: Duration = Duration::from_secs(5);

fn status_req() -> Request {
    Request {
        op: "status".to_owned(),
        ..Request::default()
    }
}

fn code<T>(result: Result<T, sanctuary_transport::TransportError>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

struct Remote {
    running: Running,
    addr: String,
    identity: PathBuf,
    pin: [u8; 32],
}

/// Owner-only (`0700`) home: remote mode keeps the persistent host key there
/// and refuses a group/other-accessible home (`tmp_home` is created `0755`).
fn private_home() -> Res<tempfile::TempDir> {
    let home = tmp_home()?;
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(home)
}

fn remote_cfg(home: &Path, execution: &str) -> Res<HostConfig> {
    let mut c = cfg(home, execution)?;
    c.access_mode = WireAccessMode::Remote;
    c.tls_listen = Some("127.0.0.1:0".to_owned());
    Ok(c)
}

fn authorize(home: &Path) -> Res<PathBuf> {
    let identity = home.join("client.key");
    if !identity.exists() {
        let line = generate_identity_file(&identity)?;
        std::fs::write(home.join("authorized_keys"), format!("{line}\n"))?;
    }
    Ok(identity)
}

async fn start_remote(home: &Path, execution: &str) -> Res<Remote> {
    let identity = authorize(home)?;
    let running = start(remote_cfg(home, execution)?).await?;
    let addr = std::fs::read_to_string(running.cfg.state_dir.join("tls.addr"))?
        .trim()
        .to_owned();
    let pin = host_key_info(home, false)?.raw;
    Ok(Remote {
        running,
        addr,
        identity,
        pin,
    })
}

/// A rogue TLS 1.3 server (an on-path attacker): presents `cert`, never asks
/// for a client certificate, and records every request line it receives.
struct Rogue {
    addr: String,
    received: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Rogue {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[allow(deprecated)]
fn ring() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

async fn rogue_server(cert: CertificateDer<'static>, key: &rcgen::KeyPair) -> Res<Rogue> {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(ring()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(Ok(tls)) = tokio::time::timeout(IO, acceptor.accept(tcp)).await else {
                continue;
            };
            let mut reader = BufReader::new(tls);
            let mut line = String::new();
            if let Ok(Ok(n)) = tokio::time::timeout(IO, reader.read_line(&mut line)).await
                && n > 0
            {
                sink.lock().unwrap_or_else(|e| e.into_inner()).push(line);
                let _ = reader
                    .get_mut()
                    .write_all(b"{\"code\":\"rogue_answer\",\"state\":{}}\n")
                    .await;
                let _ = reader.get_mut().flush().await;
            }
        }
    });
    Ok(Rogue {
        addr,
        received,
        task,
    })
}

fn ed25519_cert(
    key: &rcgen::KeyPair,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> Res<CertificateDer<'static>> {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?;
    params.not_before = not_before;
    params.not_after = not_after;
    Ok(params.self_signed(key)?.der().clone())
}

fn raw_key(key: &rcgen::KeyPair) -> Res<[u8; 32]> {
    Ok(<[u8; 32]>::try_from(key.public_key_raw())?)
}

fn received(rogue: &Rogue) -> Vec<String> {
    rogue
        .received
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

// Claim: a client pinned to the persistent host key is admitted over TLS 1.3,
// and `status` (over both UDS and TLS) reports the pinnable
// `tls_host_public_key`, equal to `tls-fingerprint`'s `public_key`; a
// local-mode host omits the field entirely from its JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_client_admitted_and_status_reports_host_key() -> TestResult {
    let home = private_home()?;
    let remote = start_remote(home.path(), "pinned").await?;
    let info = host_key_info(home.path(), false)?;
    let local_status = status(&remote.running.cfg).await?;
    assert_eq!(
        local_status.tls_host_public_key.as_deref(),
        Some(info.public_key.as_str())
    );
    let client = ControlClient::tls(&remote.addr, &remote.identity, parse_server_key(&hex::encode(remote.pin))?, IO);
    let over_tls = client.request(&status_req()).await?;
    assert_eq!(over_tls.code, "ok");
    assert_eq!(
        over_tls.tls_host_public_key.as_deref(),
        Some(info.public_key.as_str())
    );
    stop(remote.running).await?;

    let local_home = private_home()?;
    let local = start(cfg(local_home.path(), "local")?).await?;
    let st = status(&local.cfg).await?;
    assert_eq!(st.tls_host_public_key, None);
    assert!(!sanctuary_wire::to_go_json(&st)?.contains("tls_host_public_key"));
    stop(local).await?;
    Ok(())
}

// Claim: an unpinned client (empty pin set) is refused with
// `server_key_required` and a client pinned to a different Ed25519 key is
// refused with `server_key_mismatch`, while the correct pin on the same
// endpoint succeeds (positive control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpinned_and_wrong_pin_refused() -> TestResult {
    let home = private_home()?;
    let remote = start_remote(home.path(), "wrongpin").await?;
    let unpinned = ServerPinSource {
        home: home.path().to_owned(),
        server_key: None,
        known_hosts: None,
    };
    assert_eq!(code(resolve_server_pins(&unpinned, &remote.addr)), "server_key_required");
    let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let wrong = ControlClient::tls(&remote.addr, &remote.identity, parse_server_key(&hex::encode(raw_key(&other)?))?, IO);
    assert_eq!(
        code(wrong.request(&status_req()).await),
        "server_key_mismatch"
    );
    let right = ControlClient::tls(&remote.addr, &remote.identity, parse_server_key(&hex::encode(remote.pin))?, IO);
    assert_eq!(right.request(&status_req()).await?.code, "ok");
    stop(remote.running).await?;
    Ok(())
}

// Claim: a rogue TLS 1.3 server presenting a valid, in-window, self-signed
// Ed25519 certificate of its own key is refused with `server_key_mismatch`
// when the client pins the real host key, and the rogue never receives the
// request bytes; pinning the rogue's key instead lets the same rogue receive
// the request (positive control proving the rogue is a working TLS server).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rogue_mitm_server_refused_before_request() -> TestResult {
    let home = private_home()?;
    let remote = start_remote(home.path(), "mitm").await?;
    let rogue_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let now = time::OffsetDateTime::now_utc();
    let cert = ed25519_cert(
        &rogue_key,
        now - time::Duration::hours(1),
        now + time::Duration::hours(24),
    )?;
    let rogue = rogue_server(cert, &rogue_key).await?;

    let victim = ControlClient::tls(&rogue.addr, &remote.identity, parse_server_key(&hex::encode(remote.pin))?, IO);
    assert_eq!(
        code(victim.request(&status_req()).await),
        "server_key_mismatch"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        received(&rogue).is_empty(),
        "request leaked to the rogue server"
    );

    let control = ControlClient::tls(
        &rogue.addr,
        &remote.identity,
        parse_server_key(&hex::encode(raw_key(&rogue_key)?))?,
        IO,
    );
    assert_eq!(control.request(&status_req()).await?.code, "rogue_answer");
    let got = received(&rogue);
    assert_eq!(got.len(), 1);
    assert!(got[0].contains("\"op\":\"status\""));
    stop(remote.running).await?;
    Ok(())
}

// Claim: a server holding the pinned key is still refused when its leaf is
// expired (`server_cert_expired`), not yet valid, or carries a forged
// self-signature (`server_cert_bad_signature`); the same key with a valid
// leaf is admitted (positive control). No request reaches a refused server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_or_forged_server_cert_refused() -> TestResult {
    let home = private_home()?;
    let identity = authorize(home.path())?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let pin = parse_server_key(&hex::encode(raw_key(&key)?))?;
    let now = time::OffsetDateTime::now_utc();

    let expired = ed25519_cert(
        &key,
        now - time::Duration::hours(48),
        now - time::Duration::hours(1),
    )?;
    let rogue = rogue_server(expired, &key).await?;
    let c = ControlClient::tls(&rogue.addr, &identity, pin.clone(), IO);
    assert_eq!(code(c.request(&status_req()).await), "server_cert_expired");
    assert!(received(&rogue).is_empty());
    drop(rogue);

    let future = ed25519_cert(
        &key,
        now + time::Duration::hours(1),
        now + time::Duration::hours(48),
    )?;
    let rogue = rogue_server(future, &key).await?;
    let c = ControlClient::tls(&rogue.addr, &identity, pin.clone(), IO);
    assert_eq!(code(c.request(&status_req()).await), "server_cert_expired");
    drop(rogue);

    let valid = ed25519_cert(
        &key,
        now - time::Duration::hours(1),
        now + time::Duration::hours(24),
    )?;
    let mut forged = valid.as_ref().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    let rogue = rogue_server(CertificateDer::from(forged), &key).await?;
    let c = ControlClient::tls(&rogue.addr, &identity, pin.clone(), IO);
    assert_eq!(
        code(c.request(&status_req()).await),
        "server_cert_bad_signature"
    );
    assert!(received(&rogue).is_empty());
    drop(rogue);

    let rogue = rogue_server(valid, &key).await?;
    let c = ControlClient::tls(&rogue.addr, &identity, pin, IO);
    assert_eq!(c.request(&status_req()).await?.code, "rogue_answer");
    Ok(())
}

// Claim: with no --server-key, the client home's `known_hosts` pins the
// dialed address (`[host]:port` and bare-host forms both admit the real
// host); an entry for another port yields `unpinned_server_key`, and a
// known_hosts entry for the real host's address does not admit a rogue
// server on a different address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_hosts_pins_dialed_address() -> TestResult {
    let home = private_home()?;
    let remote = start_remote(home.path(), "knownhosts").await?;
    let client_home = private_home()?;
    let line = format_authorized_key(&remote.pin, "");
    let port = remote
        .addr
        .rsplit_once(':')
        .map(|(_, p)| p.to_owned())
        .ok_or("port")?;
    let source = ServerPinSource {
        home: client_home.path().to_path_buf(),
        ..ServerPinSource::default()
    };
    let kh = client_home.path().join(KNOWN_HOSTS_FILE);
    for entry in [
        format!("[127.0.0.1]:{port} {line} host"),
        format!("127.0.0.1 {line}"),
    ] {
        std::fs::write(&kh, format!("# pins\n{entry}\n"))?;
        let pins = resolve_server_pins(&source, &remote.addr)?;
        let c = ControlClient::tls(&remote.addr, &remote.identity, pins, IO);
        assert_eq!(c.request(&status_req()).await?.code, "ok", "{entry}");
    }
    let other_port = if port == "1" { "2" } else { "1" };
    std::fs::write(&kh, format!("127.0.0.1:{other_port} {line}\n"))?;
    assert_eq!(
        code(resolve_server_pins(&source, &remote.addr)),
        "unpinned_server_key"
    );

    let rogue_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let now = time::OffsetDateTime::now_utc();
    let cert = ed25519_cert(
        &rogue_key,
        now - time::Duration::hours(1),
        now + time::Duration::hours(24),
    )?;
    let rogue = rogue_server(cert, &rogue_key).await?;
    std::fs::write(&kh, format!("127.0.0.1 {line}\n"))?;
    let pins = resolve_server_pins(&source, &rogue.addr)?;
    let c = ControlClient::tls(&rogue.addr, &remote.identity, pins, IO);
    assert_eq!(code(c.request(&status_req()).await), "server_key_mismatch");
    assert!(received(&rogue).is_empty());
    stop(remote.running).await?;
    Ok(())
}

// Claim: the host key persists across a full host restart: the restarted
// host serves the identical public key and the original pin still connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_key_survives_restart() -> TestResult {
    let home = private_home()?;
    let first = start_remote(home.path(), "restart").await?;
    let pin = first.pin;
    let line = status(&first.running.cfg).await?.tls_host_public_key;
    stop(first.running).await?;
    let second = start_remote(home.path(), "restart").await?;
    assert_eq!(second.pin, pin);
    assert_eq!(status(&second.running.cfg).await?.tls_host_public_key, line);
    let c = ControlClient::tls(&second.addr, &second.identity, parse_server_key(&hex::encode(pin))?, IO);
    assert_eq!(c.request(&status_req()).await?.code, "ok");
    stop(second.running).await?;
    Ok(())
}

// Claim: a world-readable (0644) or symlinked host_ed25519.key blocks a
// remote-mode start with `invalid_host_key_permissions`, leaves no control
// socket behind and does not replace the key; restoring 0600 lets the same
// home start with the same key (positive control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsafe_host_key_blocks_remote_start() -> TestResult {
    let home = private_home()?;
    authorize(home.path())?;
    let info = host_key_info(home.path(), true)?;
    let original = std::fs::read(&info.key_path)?;
    let c = remote_cfg(home.path(), "unsafe")?;

    std::fs::set_permissions(&info.key_path, std::fs::Permissions::from_mode(0o644))?;
    let refused = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(code(refused), "invalid_host_key_permissions");
    assert!(!c.host_socket.exists());
    assert_eq!(std::fs::read(&info.key_path)?, original);

    let elsewhere = tmp_home()?;
    let moved = elsewhere.path().join(HOST_KEY_FILE);
    std::fs::rename(&info.key_path, &moved)?;
    std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o600))?;
    symlink(&moved, &info.key_path)?;
    let refused = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(code(refused), "invalid_host_key_permissions");
    assert!(!c.host_socket.exists());
    assert!(
        std::fs::symlink_metadata(&info.key_path)?
            .file_type()
            .is_symlink()
    );

    std::fs::remove_file(&info.key_path)?;
    std::fs::rename(&moved, &info.key_path)?;
    let restarted = start_remote(home.path(), "unsafe").await?;
    assert_eq!(restarted.pin, info.raw);
    stop(restarted.running).await?;
    Ok(())
}
