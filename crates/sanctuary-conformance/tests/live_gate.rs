//! Executable conformance gate for `HS-RSHELL-009`: isolated `/tmp` live
//! harness execution (`SHELL-V03` strict UDS + `SHELL-V04` interactive PTY
//! wait/ACK), `[backend=live]`/`[backend=mock]` output tagging, and fail-closed
//! refusal when required live binaries or unpermitted skips occur.

use sanctuary_conformance::{
    harness::require_live,
    live::{Fixture, run_vector},
};
use std::path::PathBuf;
use std::process::Command;

fn resolve_rust_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = std::env::var_os("SANCTUARY_RUST_BIN") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
    }
    let conf_bin = PathBuf::from(env!("CARGO_BIN_EXE_sanctuary-conformance"));
    let dir = conf_bin
        .parent()
        .ok_or("conformance binary has no parent directory")?;
    let sibling = dir.join("haligward-sanctuary");
    if sibling.is_file() {
        return Ok(sibling);
    }
    Err(format!(
        "haligward-sanctuary binary not found at {} (prebuild sanctuary-cli or set SANCTUARY_RUST_BIN)",
        sibling.display()
    )
    .into())
}

#[test]
fn hs_rshell_009_isolated_tmp_live_interop_and_missing_binary_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Fail-closed refusal when required live binaries are missing.
    let missing = PathBuf::from("/tmp/nonexistent-sanctuary-binary-hs-rshell-009");
    assert!(
        require_live(true, None, Some(&missing)).is_err(),
        "require_live must fail closed when required live binary is missing"
    );
    assert!(
        require_live(true, None, None).is_err(),
        "require_live must fail closed when no live binaries are supplied"
    );

    // 2. Fixture session homes are strictly isolated under /tmp.
    let fixture = Fixture::new()?;
    let (state, sock) = fixture.paths("hs-rshell-009-iso");
    assert!(
        sock.starts_with("/tmp") || sock.starts_with("/private/tmp"),
        "fixture socket escaped /tmp: {}",
        sock.display()
    );
    assert!(
        state.starts_with("/tmp") || state.starts_with("/private/tmp"),
        "fixture state escaped /tmp: {}",
        state.display()
    );

    // 3. Conformance CLI fails closed under SANCTUARY_REQUIRE_LIVE=1 without
    // binaries AND fails closed on unpermitted skips without --allow-skip.
    let conf_bin = env!("CARGO_BIN_EXE_sanctuary-conformance");
    let fail_closed = Command::new(conf_bin)
        .args(["--suite", "shell", "--rust", "/tmp/nonexistent-hs-rshell-009"])
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_closed.status.success(),
        "conformance CLI must fail closed when SANCTUARY_REQUIRE_LIVE=1 and binary missing"
    );
    let skip_denied = Command::new(conf_bin)
        .args(["--suite", "shell"])
        .env_remove("SANCTUARY_REQUIRE_LIVE")
        .output()?;
    assert!(
        !skip_denied.status.success(),
        "conformance CLI must fail closed when skips occur without --allow-skip"
    );

    // 4. Positive control: conformance CLI tags every vector with `[backend=live]`
    // or `[backend=mock]` when `--allow-skip` is explicit.
    let ok = Command::new(conf_bin)
        .args(["--suite", "all", "--allow-skip"])
        .env_remove("SANCTUARY_REQUIRE_LIVE")
        .output()?;
    assert!(
        ok.status.success(),
        "conformance CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8(ok.stdout)?;
    assert!(
        stdout.contains("[backend=live]"),
        "missing [backend=live] tag: {stdout}"
    );
    assert!(
        stdout.contains("CORE-V01"),
        "missing CORE-V01 vector output: {stdout}"
    );
    assert!(
        stdout.contains("SHELL-V01"),
        "missing SHELL-V01 vector output: {stdout}"
    );

    // 5. Real isolated /tmp live daemon vectors against the freshly built
    // `haligward-sanctuary` binary (strict UDS framing + interactive PTY wait/ACK).
    let rust_bin = resolve_rust_binary()?;
    run_vector("SHELL-V03", Some(&rust_bin), None)?;
    run_vector("SHELL-V04", Some(&rust_bin), None)?;
    Ok(())
}
