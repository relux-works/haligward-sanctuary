//! Black-box `haligward-sanctuary` remote TLS pinning: `tls-fingerprint`,
//! and `status --remote` with `--server-key` / `known_hosts`, run against a
//! real detached remote host in private `/tmp` homes.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const BIN: &str = env!("CARGO_BIN_EXE_haligward-sanctuary");

fn private_home(prefix: &str) -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let dir = tempfile::Builder::new().prefix(prefix).tempdir_in("/tmp")?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn run(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", "/tmp")
        .args(args)
        .output()
}

fn s(p: &Path) -> Result<&str, &'static str> {
    p.to_str().ok_or("non-UTF-8 path")
}

fn json(out: &Output) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if !out.status.success() {
        return Err(format!(
            "exit {:?}: {} {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn refused(out: &Output, exit: i32, code: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(exit), "stderr={stderr}");
    assert!(stderr.starts_with(code), "expected {code}, stderr={stderr}");
    assert!(out.stdout.is_empty(), "refusal must not print a response");
}

// Claim: `tls-fingerprint` without --init refuses a missing key
// (`host_key_unavailable`, exit 1) and writes nothing; `--init` creates a
// 0600 key and prints `{code, public_key, fingerprint, key_path, pub_path}`;
// a later call without --init prints the identical document; a
// world-readable key is refused (`invalid_host_key_permissions`).
#[test]
fn tls_fingerprint_init_reload_and_refusals() -> TestResult {
    let home = private_home("scli-fp-")?;
    let h = s(home.path())?;
    refused(
        &run(home.path(), &["tls-fingerprint", "--home", h])?,
        1,
        "host_key_unavailable",
    );
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);

    let created = json(&run(
        home.path(),
        &["tls-fingerprint", "--home", h, "--init"],
    )?)?;
    assert_eq!(created["code"], "ok");
    let public = created["public_key"].as_str().ok_or("public_key")?;
    assert!(public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    assert_eq!(public.split_whitespace().count(), 2);
    assert!(
        created["fingerprint"]
            .as_str()
            .is_some_and(|f| f.starts_with("SHA256:") && f.len() == 50)
    );
    let key_path = PathBuf::from(created["key_path"].as_str().ok_or("key_path")?);
    let pub_path = PathBuf::from(created["pub_path"].as_str().ok_or("pub_path")?);
    assert!(key_path.ends_with("host_ed25519.key") && pub_path.ends_with("host_ed25519.pub"));
    assert_eq!(
        std::fs::metadata(&key_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(&pub_path)?,
        format!("{public} haligward-sanctuary-host\n")
    );
    let reloaded = json(&run(home.path(), &["tls-fingerprint", "--home", h])?)?;
    assert_eq!(reloaded, created);

    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
    refused(
        &run(home.path(), &["tls-fingerprint", "--home", h])?,
        1,
        "invalid_host_key_permissions",
    );
    Ok(())
}

struct StopGuard<'a> {
    home: &'a Path,
    execution: &'a str,
}

impl Drop for StopGuard<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.home.to_str() {
            let _ = run(
                self.home,
                &["stop", "--execution", self.execution, "--home", h],
            );
        }
    }
}

// Claim: against a live remote host, `status --remote` with no --server-key
// and no known_hosts is refused before dialing (`server_key_required`, exit
// 2); a wrong pin is refused at the handshake (`server_key_mismatch`, exit
// 1) without printing a response; the host key given inline, as the
// published `.pub` file, or via the client home's `known_hosts` is admitted
// and `status` reports the same `tls_host_public_key`; a known_hosts entry
// for another port yields `unpinned_server_key`. Regressions: an explicitly
// empty/blank `--server-key` / `--known-hosts` is refused (exit 2,
// `invalid_server_key` / `invalid_known_hosts`) although the client home's
// matching known_hosts would admit the host, and that known_hosts is refused
// (`invalid_known_hosts_permissions`) while the client home is 0770.
#[test]
fn remote_status_requires_pin_and_refuses_mismatch() -> TestResult {
    let home = private_home("scli-tls-")?;
    let client = private_home("scli-tlsc-")?;
    let h = s(home.path())?;
    let c = s(client.path())?;
    let identity = client.path().join("id.key");
    let line = sanctuary_transport::generate_identity_file(&identity)?;
    std::fs::write(home.path().join("authorized_keys"), format!("{line}\n"))?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let addr = format!("127.0.0.1:{port}");
    let _guard = StopGuard {
        home: home.path(),
        execution: "tls-cli",
    };
    let started = run(
        home.path(),
        &[
            "start",
            "--execution",
            "tls-cli",
            "--home",
            h,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--cmd",
            "/bin/sh -c 'sleep 30'",
            "--access=remote",
            "--listen",
            &addr,
            "--fresh",
            "--detach",
        ],
    )?;
    assert!(
        started.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    let fp = json(&run(home.path(), &["tls-fingerprint", "--home", h])?)?;
    let public = fp["public_key"].as_str().ok_or("public_key")?.to_owned();
    let pub_path = fp["pub_path"].as_str().ok_or("pub_path")?.to_owned();
    let id = s(&identity)?;
    let remote = |extra: &[&str]| {
        let mut args = vec![
            "status",
            "--home",
            c,
            "--remote",
            &addr,
            "--identity",
            id,
            "--timeout=3s",
        ];
        args.extend_from_slice(extra);
        run(client.path(), &args)
    };

    refused(&remote(&[])?, 2, "server_key_required");
    let other = "11".repeat(32);
    refused(
        &remote(&["--server-key", &other])?,
        1,
        "server_key_mismatch",
    );
    refused(
        &remote(&["--server-key", "/nonexistent/server.pub"])?,
        2,
        "server_key_unavailable",
    );

    for pin in [public.as_str(), pub_path.as_str()] {
        let st = json(&remote(&["--server-key", pin])?)?;
        assert_eq!(st["code"], "ok");
        assert_eq!(st["state"]["execution"], "tls-cli");
        assert_eq!(st["tls_host_public_key"], public.as_str());
    }

    let known_hosts = client.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!("# pins\n[127.0.0.1]:{port} {public} host\n"),
    )?;
    assert_eq!(json(&remote(&[])?)?["code"], "ok");
    // Regression: an explicitly empty or blank pin flag fails closed before
    // dialing even though the matching known_hosts above would admit the
    // host; it is never treated as "flag not given".
    for flag in ["--server-key=", "--server-key=   "] {
        refused(&remote(&[flag])?, 2, "invalid_server_key");
    }
    refused(&remote(&["--server-key", ""])?, 2, "invalid_server_key");
    for flag in ["--known-hosts=", "--known-hosts= "] {
        refused(&remote(&[flag])?, 2, "invalid_known_hosts");
    }
    refused(&remote(&["--known-hosts", ""])?, 2, "invalid_known_hosts");
    // The default known_hosts is only trusted inside a private (0700) home.
    std::fs::set_permissions(client.path(), std::fs::Permissions::from_mode(0o770))?;
    refused(&remote(&[])?, 2, "invalid_known_hosts_permissions");
    std::fs::set_permissions(client.path(), std::fs::Permissions::from_mode(0o700))?;
    assert_eq!(json(&remote(&[])?)?["code"], "ok");
    let other_port = if port == 1 { 2 } else { port - 1 };
    let elsewhere = client.path().join("other_known_hosts");
    std::fs::write(&elsewhere, format!("127.0.0.1:{other_port} {public}\n"))?;
    refused(
        &remote(&["--known-hosts", s(&elsewhere)?])?,
        2,
        "unpinned_server_key",
    );
    Ok(())
}
