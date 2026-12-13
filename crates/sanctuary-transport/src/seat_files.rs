use crate::util::now_rfc3339;
use nix::{errno::Errno, fcntl::{Flock, FlockArg}};
use ring::rand::{SecureRandom, SystemRandom};
use rustix::fs::{self, Mode, OFlags};
use sanctuary_wire::{
    MAX_RUNTIME_PROVIDER_RESPONSE, RunnerPlan, RuntimeSnapshot, SEAT_RUNTIME_VERSION,
    has_ascii_control, valid_seat_name,
};
use std::{
    fs::{File, Metadata},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::{Duration, Instant},
};

const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MAX_SEAT_FILE_BYTES: usize = MAX_RUNTIME_PROVIDER_RESPONSE;
const RUNTIME_FILE: &str = "runtime.json";
const RUNTIME_LOCK: &str = "runtime.lock";
const RUNTIME_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
pub(crate) const PLAN_FILE: &str = "plan.json";

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    regular(fs::open(path, READ_FLAGS, Mode::empty())?.into())
}

fn regular(file: File) -> io::Result<File> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn seat_file(file: File, private: bool) -> io::Result<File> {
    let file = regular(file)?;
    let meta = file.metadata()?;
    if meta.uid() != nix::unistd::geteuid().as_raw() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid owner or link count",
        ));
    }
    if private && meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "seat file permissions {:04o} are too permissive (must be 0600); run `chmod 0600` to migrate legacy seat file",
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(file)
}

fn open_dir(path: &Path) -> io::Result<File> {
    Ok(fs::open(path, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())?.into())
}

pub(crate) fn open_seat_lock(dir: &Path, name: &str) -> io::Result<File> {
    open_lock(&open_dir(dir)?, name)
}

fn open_lock(dir: &File, name: &str) -> io::Result<File> {
    let flags = OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    seat_file(fs::openat(dir, name, flags, RUNTIME_MODE)?.into(), true)
}

fn open_seat_file(path: &Path, name: &str) -> io::Result<File> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dir = open_dir(parent)?;
    let fd = fs::openat(&dir, name, READ_FLAGS, Mode::empty())?;
    seat_file(fd.into(), matches!(name, RUNTIME_FILE | RUNTIME_LOCK | "up.lock"))
}

fn read_bounded(file: &File) -> io::Result<Vec<u8>> {
    let limit = MAX_SEAT_FILE_BYTES as u64;
    let too_large = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("exceeds {MAX_SEAT_FILE_BYTES} bytes"),
        )
    };
    if file.metadata()?.len() > limit {
        return Err(too_large());
    }
    let mut raw = Vec::new();
    file.take(limit + 1).read_to_end(&mut raw)?;
    if raw.len() > MAX_SEAT_FILE_BYTES {
        return Err(too_large());
    }
    Ok(raw)
}

pub(crate) fn read_seat_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("seat file");
    match open_seat_file(path, name) {
        Ok(file) => read_bounded(&file)
            .map(Some)
            .map_err(|e| format!("{name}: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => Err(format!("{name} is a symlink")),
        Err(e) => Err(format!("{name} cannot be opened: {e}")),
    }
}

pub(crate) fn require_json_object(raw: &[u8], name: &str) -> Result<(), String> {
    match raw
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        Some(b'{') => Ok(()),
        _ => Err(format!("{name}: document must be a JSON object")),
    }
}

fn decode_runtime(raw: &[u8], seat: &str) -> Result<RuntimeSnapshot, String> {
    require_json_object(raw, RUNTIME_FILE)?;
    let snapshot: RuntimeSnapshot =
        serde_json::from_slice(raw).map_err(|e| format!("{RUNTIME_FILE}: {e}"))?;
    snapshot
        .validate_for(seat)
        .map_err(|e| format!("{RUNTIME_FILE}: {e}"))?;
    Ok(snapshot)
}

pub(crate) fn load_runtime(dir: &Path, seat: &str) -> Result<Option<RuntimeSnapshot>, String> {
    read_seat_file(&dir.join(RUNTIME_FILE))?
        .map(|raw| decode_runtime(&raw, seat))
        .transpose()
}

fn validate_headless_plan(plan: &RunnerPlan) -> Result<(), String> {
    if plan.binary.is_empty() || has_ascii_control(&plan.binary) {
        return Err(format!(
            "{PLAN_FILE}: binary must be a non-empty path without control characters"
        ));
    }
    let bin = Path::new(&plan.binary);
    if !bin.is_absolute() {
        return Err(format!(
            "{PLAN_FILE}: binary must be an absolute path, got {:?}",
            plan.binary
        ));
    }
    let meta = std::fs::symlink_metadata(bin).map_err(|e| {
        format!(
            "{PLAN_FILE}: binary {:?} cannot be inspected: {e}",
            plan.binary
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{PLAN_FILE}: binary {:?} must not be a symlink",
            plan.binary
        ));
    }
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "{PLAN_FILE}: binary {:?} must be an executable regular file",
            plan.binary
        ));
    }
    for arg in plan.args.iter() {
        if arg.contains('\0') {
            return Err(format!("{PLAN_FILE}: args must not contain NUL bytes"));
        }
    }
    if !plan.cwd.is_empty()
        && (has_ascii_control(&plan.cwd) || !Path::new(&plan.cwd).is_absolute())
    {
        return Err(format!(
            "{PLAN_FILE}: cwd must be an absolute path without control characters, got {:?}",
            plan.cwd
        ));
    }
    for entry in plan.env.iter() {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(format!("{PLAN_FILE}: env entry must be KEY=VALUE"));
        };
        if key.is_empty() || has_ascii_control(key) || value.contains('\0') {
            return Err(format!("{PLAN_FILE}: invalid env entry for key {key:?}"));
        }
    }
    Ok(())
}

pub(crate) fn load_headless_plan(dir: &Path) -> Result<Option<RunnerPlan>, String> {
    read_seat_file(&dir.join(PLAN_FILE))?
        .map(|raw| {
            require_json_object(&raw, PLAN_FILE)?;
            let plan: RunnerPlan =
                serde_json::from_slice(&raw).map_err(|e| format!("{PLAN_FILE}: {e}"))?;
            validate_headless_plan(&plan)?;
            Ok(plan)
        })
        .transpose()
}

fn open_runtime(dir: &File) -> io::Result<Option<File>> {
    match fs::openat(dir, RUNTIME_FILE, READ_FLAGS, Mode::empty()) {
        Ok(fd) => seat_file(fd.into(), true).map(Some),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn lock_runtime(dir: &File, limit: Duration) -> io::Result<Flock<File>> {
    let mut file = open_lock(dir, RUNTIME_LOCK)?;
    let deadline = Instant::now() + limit;
    loop {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => return Ok(lock),
            Err((busy, Errno::EWOULDBLOCK | Errno::EINTR)) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "runtime.lock is busy"));
                }
                file = busy;
                std::thread::sleep(remaining.min(Duration::from_millis(50)));
            }
            Err((_, error)) => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
}

fn same_file(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.modified().ok() == after.modified().ok()
}

fn write_runtime(
    dir: &File,
    original: Option<&Metadata>,
    snapshot: &RuntimeSnapshot,
) -> io::Result<()> {
    let mut raw = serde_json::to_vec(snapshot)?;
    raw.push(b'\n');
    if raw.len() > MAX_SEAT_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "updated runtime exceeds size limit",
        ));
    }
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("cannot name runtime temp file"))?;
    let temp = format!(".runtime-{}", hex::encode(nonce));
    let file = File::from(fs::openat(
        dir,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        RUNTIME_MODE,
    )?);
    let result = (|| {
        fs::fchmod(&file, RUNTIME_MODE)?;
        let mut file = seat_file(file, true)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        if let Some(before) = original {
            let current = open_runtime(dir)?
                .ok_or_else(|| io::Error::other("runtime disappeared during update"))?;
            if !same_file(before, &current.metadata()?) {
                return Err(io::Error::other("runtime changed during update"));
            }
            fs::renameat(dir, temp.as_str(), dir, RUNTIME_FILE)?;
        } else {
            #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
            fs::renameat_with(
                dir,
                temp.as_str(),
                dir,
                RUNTIME_FILE,
                fs::RenameFlags::NOREPLACE,
            )?;
            #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
            {
                fs::linkat(dir, temp.as_str(), dir, RUNTIME_FILE, fs::AtFlags::empty())?;
                fs::unlinkat(dir, temp.as_str(), fs::AtFlags::empty())?;
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::unlinkat(dir, temp.as_str(), fs::AtFlags::empty());
    }
    result
}

/// Serialize runtime updates with Go and publish through the same directory descriptor.
fn update_runtime(
    dir: &Path,
    seat: &str,
    update: impl FnOnce(Option<RuntimeSnapshot>) -> Option<RuntimeSnapshot>,
) -> Result<(), String> {
    let file_error = |e: io::Error| format!("{RUNTIME_FILE}: {e}");
    let dir = open_dir(dir).map_err(file_error)?;
    let _lock = lock_runtime(&dir, Duration::from_secs(5))
        .map_err(|error| format!("{RUNTIME_LOCK}: {error}"))?;
    let file = open_runtime(&dir).map_err(file_error)?;
    let metadata = file
        .as_ref()
        .map(File::metadata)
        .transpose()
        .map_err(file_error)?;
    let snapshot = if let Some(file) = &file {
        let raw = read_bounded(file).map_err(file_error)?;
        Some(decode_runtime(&raw, seat)?)
    } else {
        None
    };
    if let Some(next) = update(snapshot) {
        write_runtime(&dir, metadata.as_ref(), &next).map_err(file_error)?;
    }
    dir.sync_all().map_err(file_error)
}

pub(crate) fn clear_resume(dir: &Path, seat: &str) -> Result<(), String> {
    update_runtime(dir, seat, |snapshot| {
        let mut snapshot = snapshot.filter(|s| !s.last_conversation_id.is_empty())?;
        snapshot.last_conversation_id.clear();
        Some(snapshot)
    })
}

const SAFETY_QUARANTINE_REASON: &str = "content_safety_poisoned";

pub(crate) fn quarantine_runtime(dir: &Path, seat: &str) -> Result<(), String> {
    if !valid_seat_name(seat) {
        return Err("invalid_seat_name".into());
    }
    update_runtime(dir, seat, |snapshot| {
        let mut snapshot = snapshot.unwrap_or_else(|| RuntimeSnapshot {
            version: SEAT_RUNTIME_VERSION.into(),
            seat: seat.into(),
            ..RuntimeSnapshot::default()
        });
        if snapshot.last_conversation_id.is_empty()
            && snapshot.quarantined_reason == SAFETY_QUARANTINE_REASON
            && !snapshot.quarantined_at.is_empty()
        {
            return None;
        }
        if !snapshot.last_conversation_id.is_empty() {
            snapshot.quarantined_conversation_id =
                std::mem::take(&mut snapshot.last_conversation_id);
        }
        snapshot.quarantined_reason = SAFETY_QUARANTINE_REASON.into();
        snapshot.quarantined_at = now_rfc3339();
        Some(snapshot)
    })
}

pub(crate) fn unquarantine_runtime(dir: &Path, seat: &str) -> Result<(), String> {
    update_runtime(dir, seat, |snapshot| {
        let mut snapshot = snapshot.filter(|s| s.quarantined_reason == SAFETY_QUARANTINE_REASON)?;
        let previous = std::mem::take(&mut snapshot.quarantined_conversation_id);
        if snapshot.last_conversation_id.is_empty() {
            snapshot.last_conversation_id = previous;
        }
        snapshot.quarantined_reason.clear();
        snapshot.quarantined_at.clear();
        Some(snapshot)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, sync::mpsc};

    const SEAT: &str = "seat";
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn put_runtime(path: &Path, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(path, bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }

    #[test]
    fn runtime_and_locks_refuse_loose_modes_and_extra_links() -> TestResult {
        let dir = tempfile::tempdir()?;
        for name in [RUNTIME_FILE, RUNTIME_LOCK, "up.lock"] {
            let path = dir.path().join(name);
            put_runtime(&path, &serde_json::to_vec(&snapshot())?)?;
            let rejected = || {
                if name == RUNTIME_FILE {
                    load_runtime(dir.path(), SEAT).is_err()
                } else {
                    open_seat_lock(dir.path(), name).is_err()
                }
            };
            assert!(!rejected());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
            assert!(rejected());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            std::fs::hard_link(&path, dir.path().join(format!("{name}.link")))?;
            assert!(rejected());
        }
        for name in ["launch.json", PLAN_FILE] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"{}")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
            assert!(read_seat_file(&path)?.is_some());
        }
        Ok(())
    }

    fn snapshot() -> RuntimeSnapshot {
        RuntimeSnapshot {
            version: SEAT_RUNTIME_VERSION.into(),
            seat: SEAT.into(),
            last_conversation_id: "previous".into(),
            ..RuntimeSnapshot::default()
        }
    }

    #[test]
    fn quarantine_replaces_the_previous_poisoned_id() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(RUNTIME_FILE);
        put_runtime(&path, &serde_json::to_vec(&snapshot())?)?;
        quarantine_runtime(dir.path(), SEAT)?;
        let mut state = load_runtime(dir.path(), SEAT)?.ok_or("missing runtime")?;
        assert_eq!(state.quarantined_conversation_id, "previous");
        state.last_conversation_id = "current".into();
        state.quarantined_at = "2026-01-01T00:00:00Z".into();
        std::fs::write(&path, serde_json::to_vec(&state)?)?;
        quarantine_runtime(dir.path(), SEAT)?;
        let next = load_runtime(dir.path(), SEAT)?.ok_or("missing runtime")?;
        assert!(next.last_conversation_id.is_empty());
        assert_eq!(next.quarantined_conversation_id, "current");
        assert_eq!(next.quarantined_reason, "content_safety_poisoned");
        assert_ne!(next.quarantined_at, state.quarantined_at);
        let metadata = std::fs::metadata(&path)?;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        quarantine_runtime(dir.path(), SEAT)?;
        assert_eq!(load_runtime(dir.path(), SEAT)?.as_ref(), Some(&next));
        assert_eq!(std::fs::metadata(path)?.ino(), metadata.ino());
        Ok(())
    }

    #[test]
    fn revocation_restores_the_id_unless_a_new_one_was_recorded() -> TestResult {
        let dir = tempfile::tempdir()?;
        for current in ["", "newer"] {
            let mut rt = snapshot();
            rt.last_conversation_id = current.into();
            rt.quarantined_conversation_id = "previous".into();
            rt.quarantined_reason = SAFETY_QUARANTINE_REASON.into();
            rt.quarantined_at = "2026-01-01T00:00:00Z".into();
            put_runtime(&dir.path().join(RUNTIME_FILE), &serde_json::to_vec(&rt)?)?;
            unquarantine_runtime(dir.path(), SEAT)?;
            let expected = if current.is_empty() { snapshot() } else {
                RuntimeSnapshot { last_conversation_id: current.into(), ..snapshot() }
            };
            assert_eq!(load_runtime(dir.path(), SEAT)?, Some(expected));
        }
        Ok(())
    }

    #[test]
    fn revocation_leaves_absent_and_unrelated_runtime_untouched() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(RUNTIME_FILE);
        unquarantine_runtime(dir.path(), SEAT)?;
        assert!(!path.exists());
        for reason in ["", "other"] {
            let rt = RuntimeSnapshot { quarantined_reason: reason.into(), ..snapshot() };
            let bytes = serde_json::to_vec(&rt)?;
            put_runtime(&path, &bytes)?;
            unquarantine_runtime(dir.path(), SEAT)?;
            assert_eq!(std::fs::read(&path)?, bytes);
        }
        Ok(())
    }

    #[test]
    fn concurrent_clear_and_quarantine_wait_for_runtime_flock() -> TestResult {
        let dir = tempfile::tempdir()?;
        let seat_dir = dir.path();
        let path = seat_dir.join(RUNTIME_FILE);
        put_runtime(&path, &serde_json::to_vec(&snapshot())?)?;
        let descriptor = File::open(seat_dir)?;
        let held = lock_runtime(&descriptor, Duration::ZERO)?;
        assert_eq!(held.metadata()?.permissions().mode() & 0o777, 0o600);
        let timeout = lock_runtime(&descriptor, Duration::from_millis(20)).err().ok_or("lock was not exclusive")?;
        assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);

        std::thread::scope(|scope| -> TestResult {
            let (finished, done) = mpsc::channel();
            let quarantined = finished.clone();
            scope.spawn(move || { let _ = finished.send(clear_resume(seat_dir, SEAT)); });
            scope.spawn(move || { let _ = quarantined.send(quarantine_runtime(seat_dir, SEAT)); });
            let premature = done.recv_timeout(Duration::from_millis(125));
            let state = RuntimeSnapshot {
                last_conversation_id: "current".into(),
                profile_rev: "retained".into(),
                ..snapshot()
            };
            let written = std::fs::write(&path, serde_json::to_vec(&state)?);
            drop(held);
            written?;
            assert_eq!(premature, Err(mpsc::RecvTimeoutError::Timeout));
            done.recv_timeout(Duration::from_secs(5))??;
            done.recv_timeout(Duration::from_secs(5))??;
            Ok(())
        })?;
        let next = load_runtime(seat_dir, SEAT)?.ok_or("missing runtime")?;
        assert!(next.last_conversation_id.is_empty());
        assert!(matches!(next.quarantined_conversation_id.as_str(), "" | "current"));
        assert_eq!(next.quarantined_reason, "content_safety_poisoned");
        assert_eq!(next.profile_rev, "retained");
        Ok(())
    }

    #[test]
    fn runtime_lock_refuses_symlinks_and_special_files() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock_path = dir.path().join(RUNTIME_LOCK);
        let sentinel = dir.path().join("sentinel");
        std::fs::write(&sentinel, b"keep")?;
        std::os::unix::fs::symlink(&sentinel, &lock_path)?;
        assert!(clear_resume(dir.path(), SEAT).is_err());
        assert_eq!(std::fs::read(sentinel)?, b"keep");
        std::fs::remove_file(&lock_path)?;
        nix::unistd::mkfifo(&lock_path, nix::sys::stat::Mode::S_IRUSR)?;
        assert!(quarantine_runtime(dir.path(), SEAT).is_err());
        assert!(!dir.path().join(RUNTIME_FILE).exists());
        Ok(())
    }
}
