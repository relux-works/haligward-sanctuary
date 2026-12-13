//! Remote TLS 1.3 mutual Ed25519 transport (HS-RSHELL-004, HS-SUP-009).

mod common;
use common::*;
use sanctuary_transport::{
    ControlClient, WaitResult, generate_identity_file, host_key_info, run_host,
};
use sanctuary_wire::{Request, WireAccessMode};
use std::{os::unix::fs::PermissionsExt, time::Duration};

/// Remote mode keeps the persistent host key in the home, which must be
/// owner-only (`0700`); `tmp_home` directories are created `0755`.
fn private_home() -> Res<tempfile::TempDir> {
    let home = tmp_home()?;
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(home)
}

fn status_req() -> Request {
    Request { op: "status".to_owned(), ..Request::default() }
}

// Claim: with access_mode=remote, a client whose Ed25519 key is listed in
// authorized_keys (and that pins the host key) is admitted for RPC and
// streaming wait over TLS 1.3, while a client with an unlisted key is
// rejected at the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_admits_authorized_and_rejects_unknown() -> TestResult {
    let home = private_home()?;
    let good = home.path().join("good.key");
    let bad = home.path().join("bad.key");
    let line = generate_identity_file(&good)?;
    generate_identity_file(&bad)?;
    std::fs::write(home.path().join("authorized_keys"), format!("{line}\n"))?;
    let mut c = cfg(home.path(), "remote")?;
    c.access_mode = WireAccessMode::Remote;
    c.tls_listen = Some("127.0.0.1:0".to_owned());
    let host = start(c).await?;
    let addr = std::fs::read_to_string(host.cfg.state_dir.join("tls.addr"))?;
    let pin = sanctuary_transport::parse_server_key(&hex::encode(host_key_info(home.path(), false)?.raw))?;
    let ok = ControlClient::tls(addr.trim(), &good, pin.clone(), Duration::from_secs(5));
    assert_eq!(ok.request(&status_req()).await?.code, "ok");
    let waited = ok.wait("remote", Duration::from_millis(300)).await?;
    assert!(matches!(waited, WaitResult::Timeout { .. }));
    let denied = ControlClient::tls(addr.trim(), &bad, pin, Duration::from_secs(5));
    assert!(denied.request(&status_req()).await.is_err());
    stop(host).await?;
    Ok(())
}

fn refusal(result: Result<(), sanctuary_transport::TransportError>) -> String {
    result
        .err()
        .map(|e| e.code().to_owned())
        .unwrap_or_default()
}

// Claim: remote mode refuses to start with a missing
// (`authorized_keys_unavailable`) or empty (`no_authorized_keys`)
// authorized_keys file in a private home, and with a group/other-accessible
// home (`host_key_unavailable`), leaving no socket behind in every case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_requires_authorized_keys() -> TestResult {
    let home = private_home()?;
    let mut c = cfg(home.path(), "nokeys")?;
    c.access_mode = WireAccessMode::Remote;
    c.tls_listen = Some("127.0.0.1:0".to_owned());
    let missing = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(refusal(missing), "authorized_keys_unavailable");
    assert!(!c.host_socket.exists());
    std::fs::write(home.path().join("authorized_keys"), "\n# nothing here\n")?;
    let empty = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(refusal(empty), "no_authorized_keys");
    assert!(!c.host_socket.exists());
    let line = generate_identity_file(&home.path().join("id.key"))?;
    std::fs::write(home.path().join("authorized_keys"), format!("{line}\n"))?;
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o755))?;
    let shared = tokio::time::timeout(Duration::from_secs(10), run_host(c.clone())).await?;
    assert_eq!(refusal(shared), "host_key_unavailable");
    assert!(!c.host_socket.exists());
    assert!(!home.path().join("host_ed25519.key").exists());
    Ok(())
}
