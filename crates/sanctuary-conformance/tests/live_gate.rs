//! Executable conformance gate for `HS-RSHELL-009`: isolated `/tmp` live
//! bidirectional Go<->Rust interop (`SHELL-V10`), full live suite execution
//! under `SANCTUARY_REQUIRE_LIVE=1`, per-vector `[backend=live]`/`[backend=mock]`
//! output validation, and fail-closed refusal when either binary is missing or
//! skips occur without `--allow-skip`.

use sanctuary_conformance::{
    harness::require_live,
    live::{Fixture, run_vector},
};
use std::path::PathBuf;
use std::process::Command;

fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    if manifest.join("go.mod").is_file() {
        return Ok(manifest);
    }
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .ok_or("cannot derive workspace root from CARGO_MANIFEST_DIR")?
        .to_path_buf();
    if root.join("go.mod").is_file() {
        return Ok(root);
    }
    Err(format!("go.mod not found under {}", root.display()).into())
}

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

fn resolve_go_bin() -> PathBuf {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("go");
            if cand.is_file() {
                return cand;
            }
        }
    }
    for fallback in ["/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/local/bin/go"] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("go")
}

fn resolve_or_build_go_binary(
    tmp_dir: &std::path::Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = std::env::var_os("SANCTUARY_GO_BIN") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
    }
    let root = workspace_root()?;
    let out = tmp_dir.join("haligward-sanctuary-go");
    let build = Command::new(resolve_go_bin())
        .args(["build", "-trimpath", "-o"])
        .arg(&out)
        .arg("./cmd/haligward-sanctuary")
        .current_dir(&root)
        .output()?;
    if !build.status.success() {
        return Err(format!(
            "failed to build legacy Go interop binary: stdout={} stderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        )
        .into());
    }
    Ok(out)
}

#[test]
fn hs_rshell_009_isolated_tmp_live_interop_and_missing_binary_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("hs-rshell-009-")
        .tempdir_in("/tmp")?;
    let rust_bin = resolve_rust_binary()?;
    let go_bin = resolve_or_build_go_binary(tmp.path())?;

    // 1. Fail-closed refusal when either required live binary is missing.
    let missing = PathBuf::from("/tmp/nonexistent-sanctuary-binary-hs-rshell-009");
    assert!(
        require_live(true, Some(&go_bin), Some(&missing)).is_err(),
        "require_live must fail closed when Rust binary is missing"
    );
    assert!(
        require_live(true, Some(&missing), Some(&rust_bin)).is_err(),
        "require_live must fail closed when Go binary is missing"
    );
    assert!(
        require_live(true, None, Some(&rust_bin)).is_err(),
        "require_live must fail closed when Go binary is omitted"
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

    // 3. Conformance CLI fails closed under SANCTUARY_REQUIRE_LIVE=1 when either
    // binary is missing AND fails closed on unpermitted skips without --allow-skip.
    let conf_bin = env!("CARGO_BIN_EXE_sanctuary-conformance");
    let fail_missing_go = Command::new(conf_bin)
        .args(["--suite", "shell", "--rust-bin"])
        .arg(&rust_bin)
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_missing_go.status.success(),
        "conformance CLI must fail closed when SANCTUARY_REQUIRE_LIVE=1 and Go binary omitted"
    );
    let fail_missing_rust = Command::new(conf_bin)
        .args(["--suite", "shell", "--go-bin"])
        .arg(&go_bin)
        .args(["--rust-bin", "/tmp/nonexistent-hs-rshell-009"])
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_missing_rust.status.success(),
        "conformance CLI must fail closed when SANCTUARY_REQUIRE_LIVE=1 and Rust binary missing"
    );
    let skip_denied = Command::new(conf_bin)
        .args(["--suite", "shell"])
        .env_remove("SANCTUARY_REQUIRE_LIVE")
        .output()?;
    assert!(
        !skip_denied.status.success(),
        "conformance CLI must fail closed when skips occur without --allow-skip"
    );

    // 4. Direct isolated `/tmp` bidirectional Go<->Rust interop vector (`SHELL-V10`)
    // requiring BOTH distinct Go and Rust binaries.
    run_vector("SHELL-V10", Some(&rust_bin), Some(&go_bin))?;

    // 5. Full live conformance CLI run under `SANCTUARY_REQUIRE_LIVE=1` (zero skips):
    // EVERY single vector line must carry `[backend=live] PASS` including `SHELL-V10`.
    let live_run = Command::new(conf_bin)
        .args(["--suite", "all", "--rust-bin"])
        .arg(&rust_bin)
        .arg("--go-bin")
        .arg(&go_bin)
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        live_run.status.success(),
        "full live conformance CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live_run.stdout),
        String::from_utf8_lossy(&live_run.stderr)
    );
    let stdout = String::from_utf8(live_run.stdout)?;
    let mut vector_lines = 0usize;
    let mut saw_shell_v10 = false;
    let mut saw_live_summary = false;
    for line in stdout.lines() {
        if line.starts_with("VECTOR ") {
            vector_lines += 1;
            assert!(
                line.contains("[backend=live] PASS"),
                "non-live or non-PASS vector line under SANCTUARY_REQUIRE_LIVE=1: {line}"
            );
            assert!(
                !line.contains("[backend=mock]"),
                "unexpected mock backend tag on vector line: {line}"
            );
            if line.starts_with("VECTOR SHELL-V10 [backend=live] PASS") {
                saw_shell_v10 = true;
            }
        } else if line.starts_with("SUMMARY ") {
            assert!(
                line.starts_with("SUMMARY [backend=live] ")
                    && line.contains("failed=0 skipped=0"),
                "unexpected summary line under SANCTUARY_REQUIRE_LIVE=1: {line}"
            );
            saw_live_summary = true;
        } else {
            return Err(format!("untagged conformance output line: {line}").into());
        }
    }
    assert!(
        vector_lines >= 30,
        "expected full core+shell vector set (>=30), saw {vector_lines}: {stdout}"
    );
    assert!(saw_shell_v10, "missing live SHELL-V10 PASS line: {stdout}");
    assert!(saw_live_summary, "missing live SUMMARY line: {stdout}");
    Ok(())
}
