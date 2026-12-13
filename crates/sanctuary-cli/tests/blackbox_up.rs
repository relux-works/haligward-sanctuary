//! Black-box E2E for `haligward-sanctuary up`: drives only the compiled binary
//! against private `/tmp/sbup-*` homes with a scrubbed environment and a fake
//! `haligward` that records its argv, working directory and environment. The
//! real `haligward` is never reachable (`PATH=/usr/bin:/bin`, `HOME` =
//! sandbox). Tmux tests use a private server (`TMUX_TMPDIR` in the sandbox)
//! and never touch the user's tmux server.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::HashSet,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

type Res<T> = Result<T, Box<dyn std::error::Error>>;
const BIN: &str = env!("CARGO_BIN_EXE_haligward-sanctuary");

/// One recorded fake `haligward` start: `(pid, argv, cwd)`.
type Invocation = (i32, Vec<String>, String);

struct Sandbox {
    dir: tempfile::TempDir,
    /// Seats to stop on drop (live tests).
    live: RefCell<Vec<String>>,
    /// PIDs confirmed dead; never signalled again (they may be recycled).
    retired: RefCell<HashSet<i32>>,
    /// Private tmux server directory (`TMUX_TMPDIR`) when tmux is in use.
    tmux: Option<PathBuf>,
}

impl Sandbox {
    fn new() -> Res<Self> {
        Self::build(false)
    }

    /// Sandbox whose PATH also exposes `tmux` (and nothing else from the
    /// tmux directory) and whose tmux server is private. `None` when no tmux
    /// is installed on this host.
    fn with_tmux() -> Res<Option<Self>> {
        if which_host("tmux").is_none() {
            return Ok(None);
        }
        Self::build(true).map(Some)
    }

    fn build(tmux: bool) -> Res<Self> {
        let dir = tempfile::Builder::new()
            .prefix("sbup-")
            .tempdir_in("/tmp")?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let tmux_dir = if tmux {
            let tbin = dir.path().join("tbin");
            std::fs::create_dir_all(&tbin)?;
            let host_tmux = which_host("tmux").ok_or("tmux disappeared")?;
            std::os::unix::fs::symlink(host_tmux, tbin.join("tmux"))?;
            let private = dir.path().join("tmux");
            std::fs::create_dir_all(&private)?;
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))?;
            Some(private)
        } else {
            None
        };
        let sb = Self {
            dir,
            live: RefCell::new(Vec::new()),
            retired: RefCell::new(HashSet::new()),
            tmux: tmux_dir,
        };
        sb.write_fake("haligward", false)?;
        sb.write_fake("wrapper", true)?;
        Ok(sb)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn home_str(&self) -> Res<String> {
        Ok(self.dir.path().to_str().ok_or("utf8 home")?.to_owned())
    }

    fn fake(&self) -> PathBuf {
        self.path("bin/haligward")
    }

    fn fake_str(&self) -> Res<String> {
        Ok(self.fake().to_str().ok_or("utf8 fake path")?.to_owned())
    }

    /// Sandbox-private symlink to `/bin/sleep`: every fake sleep runs as
    /// `<sandbox>/bin/sbsleep 30`, a command line unique to this sandbox,
    /// which is what the fallback cleanup matches.
    fn sleep_path(&self) -> PathBuf {
        self.path("bin/sbsleep")
    }

    /// Fake `haligward`: atomically publishes `argv/<pid>` (one arg per line)
    /// after `argv/<pid>.cwd` and `argv/<pid>.env`. The plain fake then
    /// `exec`s the sandbox sleep like an interactive harness; the `wrapper`
    /// fake stays a non-`exec` shell that starts a child sandbox sleep
    /// (recorded in `argv/<pid>.child`) and waits for it. Absolute tool
    /// paths only: headless runner plans carry an allowlisted env.
    fn write_fake(&self, name: &str, wrapper: bool) -> Res<()> {
        std::fs::create_dir_all(self.path("bin"))?;
        std::fs::create_dir_all(self.path("argv"))?;
        let sleep = self.sleep_path();
        if std::fs::symlink_metadata(&sleep).is_err() {
            std::os::unix::fs::symlink("/bin/sleep", &sleep)?;
        }
        let argv = self.path("argv");
        let sleep = sleep.display();
        let tail = if wrapper {
            format!("'{sleep}' 30 &\nchild=$!\nprintf '%s\\n' \"$child\" > \"$f.child\"\n/bin/mv \"$f.tmp\" \"$f\"\nwait \"$child\"\n")
        } else {
            format!("/bin/mv \"$f.tmp\" \"$f\"\nexec '{sleep}' 30\n")
        };
        let script = format!(
            "#!/bin/sh\nf='{dir}'/$$\nprintf '%s\\n' \"$PWD\" > \"$f.cwd\"\n/usr/bin/env > \"$f.env\"\n: > \"$f.tmp\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$f.tmp\"; done\n{tail}",
            dir = argv.display()
        );
        let path = self.path("bin").join(name);
        std::fs::write(&path, script)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.env_clear()
            .env("HOME", self.dir.path())
            .env("TMPDIR", "/tmp");
        match &self.tmux {
            Some(private) => {
                cmd.env("PATH", format!("{}:/usr/bin:/bin", self.path("tbin").display()))
                    .env("TMUX_TMPDIR", private);
            }
            None => {
                cmd.env("PATH", "/usr/bin:/bin");
            }
        }
        cmd
    }

    fn tmux_cmd(&self, args: &[&str]) -> Res<Output> {
        let private = self.tmux.as_ref().ok_or("tmux not enabled")?;
        Ok(Command::new(self.path("tbin").join("tmux"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir.path())
            .env("TMUX_TMPDIR", private)
            .args(args)
            .stdin(Stdio::null())
            .output()?)
    }

    fn run(&self, args: &[&str]) -> Res<Output> {
        Ok(self
            .command()
            .args(args)
            .arg("--home")
            .arg(self.dir.path())
            .output()?)
    }

    fn up(&self, args: &[&str]) -> Res<Output> {
        let mut full = vec!["up"];
        full.extend(args);
        self.run(&full)
    }

    fn write_seat(&self, dir: &str, spec: &Value, runtime: Option<&Value>) -> Res<()> {
        let seat = self.seat_dir(dir)?;
        std::fs::write(seat.join("launch.json"), spec.to_string())?;
        if let Some(rt) = runtime {
            std::fs::write(seat.join("runtime.json"), rt.to_string())?;
            std::fs::set_permissions(seat.join("runtime.json"), std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn write_plan(&self, dir: &str, plan: &Value) -> Res<()> {
        let seat = self.seat_dir(dir)?;
        std::fs::write(seat.join("plan.json"), plan.to_string())?;
        Ok(())
    }

    fn seat_dir(&self, dir: &str) -> Res<PathBuf> {
        let sessions = self.path("sessions");
        let seat = sessions.join(dir);
        std::fs::create_dir_all(&seat)?;
        for d in [&sessions, &seat] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(seat)
    }

    /// Recorded fake invocations, oldest first by mtime.
    fn invocations(&self) -> Res<Vec<Invocation>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self.path("argv"))? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(pid) = name.parse::<i32>() else {
                continue;
            };
            let argv = std::fs::read_to_string(&path)?
                .lines()
                .map(str::to_owned)
                .collect();
            let cwd = std::fs::read_to_string(path.with_extension("cwd"))?
                .trim_end()
                .to_owned();
            let at = path.metadata()?.modified()?;
            out.push((at, pid, argv, cwd));
        }
        out.sort_by_key(|(at, pid, ..)| (*at, *pid));
        Ok(out
            .into_iter()
            .map(|(_, pid, argv, cwd)| (pid, argv, cwd))
            .collect())
    }

    /// `KEY=value` lines the fake saw in its environment.
    fn recorded_env(&self, pid: i32) -> Res<Vec<String>> {
        Ok(std::fs::read_to_string(self.path("argv").join(format!("{pid}.env")))?
            .lines()
            .map(str::to_owned)
            .collect())
    }

    /// PID of the child sleep a `wrapper` fake started.
    fn recorded_child(&self, pid: i32) -> Res<i32> {
        Ok(std::fs::read_to_string(self.path("argv").join(format!("{pid}.child")))?
            .trim()
            .parse()?)
    }

    fn wait_invocations(&self, n: usize) -> Res<Vec<Invocation>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let got = self.invocations()?;
            if got.len() >= n {
                return Ok(got);
            }
            if Instant::now() > deadline {
                return Err(format!("expected {n} fake invocations, got {got:?}").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until `pid` is gone, then retires it so it is never signalled
    /// again.
    fn wait_dead(&self, pid: i32) -> Res<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive(pid) {
            if Instant::now() > deadline {
                return Err(format!("pid {pid} still alive").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.retired.borrow_mut().insert(pid);
        Ok(())
    }

    /// Live host status; an unreachable host or unparsable output is an
    /// error, never a null value.
    fn status(&self, seat: &str) -> Res<Value> {
        let out = self.run(&["status", "--execution", seat])?;
        if !out.status.success() {
            return Err(format!("status {seat} failed: {}", text(&out)).into());
        }
        let v: Value = serde_json::from_slice(&out.stdout)?;
        if v["code"] != "ok" {
            return Err(format!("status {seat} not ok: {v}").into());
        }
        Ok(v)
    }

    /// Waits until the seat's host is positively gone: `status` fails with
    /// `host_unavailable` AND its `host.lock` is free.
    fn wait_host_gone(&self, seat: &str) -> Res<()> {
        let state_dir = self.path("sessions").join(seat);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let out = self.run(&["status", "--execution", seat])?;
            let unavailable = !out.status.success()
                && String::from_utf8_lossy(&out.stderr).starts_with("host_unavailable");
            let lock_free = matches!(sanctuary_store::is_lock_held(&state_dir), Ok(false));
            if unavailable && lock_free {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "host {seat} not gone (lock_free={lock_free}): {}",
                    text(&out)
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn track(&self, seat: &str) {
        self.live.borrow_mut().push(seat.to_owned());
    }

    /// Starts `wait` for `seat`, waits until the host counts it as a
    /// subscriber, enqueues `prompt` and returns the waiter's JSON output.
    fn enqueue_and_wait(&self, seat: &str, id: &str, prompt: &str) -> Res<Value> {
        let mut waiter = self
            .command()
            .args(["wait", "--execution", seat, "--timeout", "20s", "--home"])
            .arg(self.dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let result = (|| -> Res<Value> {
            let deadline = Instant::now() + Duration::from_secs(10);
            while self.status(seat)?["state"]["wait_subscribers"]
                .as_i64()
                .unwrap_or(0)
                < 1
            {
                if Instant::now() > deadline {
                    return Err("waiter never subscribed".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let enq = self.run(&["enqueue", "--execution", seat, "--id", id, "--prompt", prompt])?;
            if !enq.status.success() {
                return Err(format!("enqueue refused: {}", text(&enq)).into());
            }
            Ok(Value::Null)
        })();
        if let Err(e) = result {
            reap(&mut waiter);
            return Err(e);
        }
        let out = wait_child(waiter, Duration::from_secs(20))?;
        if !out.status.success() {
            return Err(format!("wait failed: {}", text(&out)).into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        for seat in self.live.borrow().iter() {
            let _ = self.run(&["stop", "--execution", seat]);
        }
        if self.tmux.is_some() {
            let _ = self.tmux_cmd(&["kill-server"]);
        }
        // Fallback: never leave a fake harness behind. Only PIDs not yet
        // confirmed dead and still running this sandbox's own fake (its
        // sandbox sleep or wrapper script) are signalled.
        let retired = self.retired.borrow();
        if let Ok(invocations) = self.invocations() {
            let sleep = format!("{} 30", self.sleep_path().display());
            let wrapper = self.path("bin/wrapper").display().to_string();
            for (pid, ..) in invocations {
                let child = std::fs::read_to_string(self.path("argv").join(format!("{pid}.child")))
                    .ok()
                    .and_then(|c| c.trim().parse::<i32>().ok());
                for p in std::iter::once(pid).chain(child) {
                    if p > 1 && !retired.contains(&p) && is_fake_process(p, &sleep, &wrapper) {
                        let _ = nix::sys::signal::kill(
                            nix::unistd::Pid::from_raw(p),
                            nix::sys::signal::Signal::SIGKILL,
                        );
                    }
                }
            }
        }
    }
}

/// `tmux` (or another tool) on this test process's own PATH.
fn which_host(binary: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(binary))
            .find(|p| p.is_file())
    })
}

/// True when `pid` still runs this sandbox's fake: exactly its sandbox sleep
/// (`<sandbox>/bin/sbsleep 30`) or its wrapper script. A bare
/// `/bin/sleep 30` of anyone else, or a recycled PID, never matches.
fn is_fake_process(pid: i32, sleep: &str, wrapper: &str) -> bool {
    Command::new("/bin/ps")
        .args(["-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .is_some_and(|cmd| cmd == sleep || cmd.split_whitespace().nth(1) == Some(wrapper))
}

/// Kills and reaps a child that is no longer needed.
fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Waits for `child` up to `limit`; a child still running is killed and
/// reaped before the error is returned.
fn wait_child(mut child: Child, limit: Duration) -> Res<Output> {
    let deadline = Instant::now() + limit;
    loop {
        if child.try_wait()?.is_some() {
            return Ok(child.wait_with_output()?);
        }
        if Instant::now() > deadline {
            reap(&mut child);
            return Err(format!("child did not exit within {limit:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(out: &Output) -> String {
    format!(
        "exit={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

fn seat_report<'a>(report: &'a Value, seat: &str) -> Res<&'a Value> {
    report["seats"]
        .as_array()
        .and_then(|s| s.iter().find(|r| r["seat"] == seat))
        .ok_or_else(|| format!("seat {seat} missing in {report}").into())
}

fn json_strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The harness working directory, compared physically (`/tmp` is a symlink on macOS).
fn assert_same_dir(recorded: &str, expected: &Path) -> Res<()> {
    assert_eq!(
        Path::new(recorded).canonicalize()?,
        expected.canonicalize()?,
        "harness cwd"
    );
    Ok(())
}

fn alive(pid: i32) -> bool {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
}

/// Interactive `cto`-like seat with a valid runtime snapshot.
fn cto_seat(sb: &Sandbox, work: &Path) -> Res<Vec<String>> {
    let work_s = work.to_str().ok_or("utf8 work")?;
    sb.write_seat(
        "cto",
        &json!({"version": "launch-spec/v1", "seat": "cto", "environment": "cto", "harness": "claude",
                "model": "model-x", "effort": "high", "permissions": "yolo", "cwd": work_s,
                "resume": "last", "tags": ["lead"]}),
        Some(&json!({"version": "seat-runtime/v1", "seat": "cto", "last_conversation_id": "conv-7"})),
    )?;
    Ok(strings(&[
        "run",
        "claude_code",
        "--profile",
        "cto",
        "--model",
        "model-x",
        "--reasoning",
        "high",
        "--workspace",
        work_s,
        "--seat",
        "cto",
        "--permissions",
        "yolo",
        "--resume",
        "conv-7",
        "--no-save",
    ]))
}

fn assert_no_legacy(s: &str) {
    for legacy in ["pantheon", "haligward up", " up cto", "--once", "--fresh"] {
        assert!(!s.contains(legacy), "legacy launch {legacy:?} in {s}");
    }
}

fn assert_up_error(sb: &Sandbox, output: &Output, exit: i32, code: &str, dry_run: bool) -> Res<Value> {
    assert_eq!(output.status.code(), Some(exit), "{}", text(output));
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["home_dir"], json!(sb.dir.path()));
    assert_eq!(report["dry_run"], dry_run);
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"], code);
    assert!(report["message"].as_str().is_some_and(|message| !message.is_empty()));
    let seats = report["seats"].as_array().ok_or("seats array")?;
    if exit == 2 || code == "sessions_unreadable" {
        assert!(seats.is_empty(), "expected empty seats for {code}: {seats:?}");
    } else {
        assert!(!seats.is_empty(), "expected preserved seat outcomes for {code}: {report}");
    }
    assert_eq!(report.as_object().map(serde_json::Map::len), Some(6));
    Ok(report)
}

/// Runs `up cto --dry-run` with `chunks` written to a piped stdin, `gap`
/// apart, then closes it; returns the output.
fn up_with_stdin(sb: &Sandbox, fake: &str, chunks: &[&str], gap: Duration) -> Res<Output> {
    let mut child = sb
        .command()
        .args(["up", "cto", "--dry-run", "--haligward-bin", fake, "--home"])
        .arg(sb.dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("stdin")?;
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(gap);
        }
        // A child that already exited closes the pipe; its output tells why.
        if stdin.write_all(chunk.as_bytes()).is_err() {
            break;
        }
    }
    drop(stdin);
    wait_child(child, Duration::from_secs(20))
}

// Claim (a): `up --dry-run` plans `haligward run ... --no-save` for an
// interactive native seat (one quoted --cmd), a headless seat (runner plan,
// no shell, allowlisted env only: HOME/PATH/TMPDIR forwarded, an ambient
// SECRET_TOKEN not) and a tmux seat (`start` plus ONE quoted tmux shell
// command), every seat with `--resume-stopped=true`, in text, `--json` and
// auto-JSON (piped `{"launch_specs":...}`, also when written in two split
// writes) output, with zero legacy `up --once` launches and zero fake
// invocations. Non-request pipes, /dev/null and an open silent pipe keep text
// output and return promptly.
#[test]
fn up_dry_run_plans_haligward_run() -> Res<()> {
    let sb = Sandbox::new()?;
    let work = sb.path("work");
    std::fs::create_dir_all(&work)?;
    let cto_args = cto_seat(&sb, &work)?;
    let fake = sb.fake_str()?;
    let home = sb.home_str()?;
    sb.write_seat(
        "worker",
        &json!({"version": "launch-spec/v1", "seat": "worker", "harness": "codex",
        "mode": "headless", "supervisor": "cto"}),
        None,
    )?;
    sb.write_plan(
        "worker",
        &json!({
            "binary": fake,
            "args": ["--flag", "a b"],
            "cwd": work,
            "env": ["PATH=/usr/bin:/bin", format!("HOME={home}"), "TMPDIR=/tmp"],
        }),
    )?;
    sb.write_seat(
        "pane",
        &json!({"version": "launch-spec/v1", "seat": "pane", "harness": "agy",
        "backend": "tmux"}),
        None,
    )?;

    let out = sb.up(&["--all", "--dry-run", "--haligward-bin", &fake])?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        stdout.contains("[DRY-RUN] cto")
            && stdout.contains("[DRY-RUN] worker")
            && stdout.contains("[DRY-RUN] pane"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("{fake} run claude_code")) && stdout.contains("--no-save"),
        "{stdout}"
    );
    assert_no_legacy(&stdout);

    let out = sb
        .command()
        .env("SECRET_TOKEN", "leak")
        .args(["up", "--all", "--dry-run", "--json", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_no_legacy(&report.to_string());
    assert!(!report.to_string().contains("leak"), "{report}");
    let cto = seat_report(&report, "cto")?;
    assert_eq!(
        (cto["action"].as_str(), cto["mode"].as_str()),
        (Some("dry_run"), Some("interactive"))
    );
    assert_eq!(json_strings(&cto["haligward_args"]), cto_args);
    let sanctuary = json_strings(&cto["sanctuary_args"]);
    assert_eq!(sanctuary.first().map(String::as_str), Some("start"));
    let cmd_at = sanctuary
        .iter()
        .position(|a| a == "--cmd")
        .ok_or("no --cmd")?;
    let cmd = sanctuary.get(cmd_at + 1).ok_or("no --cmd value")?;
    assert!(
        cmd.starts_with(&format!("{fake} run claude_code --profile cto "))
            && cmd.ends_with(" --resume conv-7 --no-save"),
        "{cmd}"
    );
    assert!(!cmd.starts_with("exec "));

    let worker = seat_report(&report, "worker")?;
    let worker_args = strings(&["--flag", "a b"]);
    assert!(json_strings(&worker["haligward_args"]).is_empty());
    assert_eq!(
        worker["runner_plan"]["binary"].as_str(),
        Some(fake.as_str())
    );
    assert_eq!(json_strings(&worker["runner_plan"]["args"]), worker_args);
    assert_eq!(
        json_strings(&worker["runner_plan"]["env"]),
        strings(&["PATH=/usr/bin:/bin", &format!("HOME={home}"), "TMPDIR=/tmp"])
    );
    let worker_sanctuary = json_strings(&worker["sanctuary_args"]);
    assert!(
        worker_sanctuary
            .windows(2)
            .any(|w| w == ["--mode", "headless"])
    );
    assert!(
        worker_sanctuary
            .windows(2)
            .any(|w| w == ["--input-state", "idle"])
    );
    assert!(!worker_sanctuary.iter().any(|a| a == "--cmd"));
    assert!(
        worker_sanctuary
            .windows(3)
            .any(|w| w == ["--supervisor", "cto", "--auto-supervisor-hook=true"])
    );

    let pane = seat_report(&report, "pane")?;
    assert_eq!(
        json_strings(&pane["tmux_command"]),
        strings(&[
            "tmux",
            "new-session",
            "-d",
            "-P",
            "-F",
            "#{session_id}",
            "-s",
            "pane",
            &format!("{fake} run antigravity --seat pane --no-save"),
        ])
    );
    let pane_sanctuary = json_strings(&pane["sanctuary_args"]);
    assert_eq!(pane_sanctuary.first().map(String::as_str), Some("start"));
    assert!(pane_sanctuary.windows(2).any(|w| w == ["--tmux-session", "pane"]));
    for seat in [cto, worker, pane] {
        assert!(
            json_strings(&seat["sanctuary_args"]).contains(&"--resume-stopped=true".to_owned()),
            "{seat}"
        );
    }

    // Piped `haligward up` request without --json -> structured JSON report,
    // also when the request arrives in two writes 150ms apart.
    let request = json!({"launch_specs": [{"seat": "cto"}]}).to_string();
    let (head, tail) = request.split_at(request.len() / 2);
    for (chunks, want_json) in [
        (vec![request.as_str()], true),
        (vec![head, tail], true),
        (vec![r#"{"other":1}"#], false),
        (vec!["not json"], false),
    ] {
        let out = up_with_stdin(&sb, &fake, &chunks, Duration::from_millis(150))?;
        assert!(out.status.success(), "{}", text(&out));
        let parsed = serde_json::from_slice::<Value>(&out.stdout);
        assert_eq!(parsed.is_ok(), want_json, "{chunks:?}: {}", text(&out));
        if let Ok(report) = parsed {
            assert_eq!(
                json_strings(&seat_report(&report, "cto")?["haligward_args"]),
                cto_args
            );
        }
    }
    // /dev/null stdin keeps text output.
    let out = sb
        .command()
        .args(["up", "cto", "--dry-run", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .stdin(Stdio::null())
        .output()?;
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("[DRY-RUN] cto"),
        "{}",
        text(&out)
    );
    // An open pipe that never delivers or closes must not hang `up`.
    let started = Instant::now();
    let mut child = sb
        .command()
        .args(["up", "cto", "--dry-run", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let held_stdin = child.stdin.take();
    let out = wait_child(child, Duration::from_secs(10));
    drop(held_stdin);
    let out = out.map_err(|e| format!("up hung on an open, silent stdin pipe: {e}"))?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("[DRY-RUN] cto"),
        "{}",
        text(&out)
    );

    assert!(
        sb.invocations()?.is_empty(),
        "dry-run must not launch haligward"
    );
    Ok(())
}

// Claim (b): every single-field violation of launch-spec/v1 (including a
// space-padded version) and every unsafe seat file (symlinked or FIFO
// launch.json, symlinked seat directory, corrupt or option-like runtime.json)
// is refused as `invalid_seat_launch_spec` (exit 1, without blocking on the
// FIFO) while a valid seat in the same run is still planned (positive
// control); an empty/option-like/control-bearing --haligward-bin or
// HALIGWARD_BIN and an unsafe seat name fail closed with exit 2; a headless
// seat refuses a non-absolute haligward binary.
#[test]
fn up_rejects_invalid_specs_and_bins() -> Res<()> {
    let sb = Sandbox::new()?;
    let fake = sb.fake_str()?;
    sb.write_seat(
        "good",
        &json!({"version": "launch-spec/v1", "seat": "good", "harness": "codex"}),
        None,
    )?;
    let bad = [
        (
            "v1",
            json!({"version": "1", "seat": "v1", "harness": "codex"}),
        ),
        (
            "padded",
            json!({"version": " launch-spec/v1", "seat": "padded", "harness": "codex"}),
        ),
        (
            "mismatch",
            json!({"version": "launch-spec/v1", "seat": "other", "harness": "codex"}),
        ),
        (
            "harness",
            json!({"version": "launch-spec/v1", "seat": "harness", "harness": "-x"}),
        ),
        (
            "cwd",
            json!({"version": "launch-spec/v1", "seat": "cwd", "harness": "codex", "cwd": "rel/dir"}),
        ),
        (
            "model",
            json!({"version": "launch-spec/v1", "seat": "model", "harness": "codex", "model": "--evil"}),
        ),
        (
            "mode",
            json!({"version": "launch-spec/v1", "seat": "mode", "harness": "codex", "mode": "headless", "backend": "tmux"}),
        ),
        (
            "extra",
            json!({"version": "launch-spec/v1", "seat": "extra", "harness": "codex", "extra_args": ["a\nb"]}),
        ),
        (
            "perms",
            json!({"version": "launch-spec/v1", "seat": "perms", "harness": "codex", "permissions": "root"}),
        ),
        (
            "env",
            json!({"version": "launch-spec/v1", "seat": "env", "harness": "codex", "environment": "../x"}),
        ),
        (
            "unknown",
            json!({"version": "launch-spec/v1", "seat": "unknown", "harness": "codex", "command": "rm -rf /"}),
        ),
    ];
    for (dir, spec) in &bad {
        sb.write_seat(dir, spec, None)?;
    }
    for (dir, runtime) in [
        ("rtcorrupt", "{corrupt"),
        (
            "rtoption",
            r#"{"version":"seat-runtime/v1","seat":"rtoption","last_conversation_id":"--exec"}"#,
        ),
    ] {
        let seat = sb.seat_dir(dir)?;
        std::fs::write(
            seat.join("launch.json"),
            json!({"version": "launch-spec/v1", "seat": dir, "harness": "codex", "resume": "last"})
                .to_string(),
        )?;
        std::fs::write(seat.join("runtime.json"), runtime)?;
        std::fs::set_permissions(seat.join("runtime.json"), std::fs::Permissions::from_mode(0o600))?;
    }
    let fifo = sb.seat_dir("fifo")?.join("launch.json");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
    let linked = sb.seat_dir("linked")?;
    std::os::unix::fs::symlink(
        sb.path("sessions").join("good").join("launch.json"),
        linked.join("launch.json"),
    )?;
    let started = Instant::now();
    let out = sb.up(&["--all", "--dry-run", "--json", "--haligward-bin", &fake])?;
    assert!(started.elapsed() < Duration::from_secs(10), "FIFO blocked up");
    assert_up_error(&sb, &out, 1, "invalid_seat_launch_spec", true)?;
    let refused = bad
        .iter()
        .map(|(dir, _)| *dir)
        .chain(["rtcorrupt", "rtoption", "fifo", "linked"]);
    for dir in refused {
        let out = sb.up(&[dir, "--dry-run", "--json", "--haligward-bin", &fake])?;
        assert_up_error(&sb, &out, 1, "invalid_seat_launch_spec", true)?;
    }
    // An explicitly selected symlinked seat directory is refused too.
    std::os::unix::fs::symlink(sb.path("sessions").join("good"), sb.path("sessions").join("alias"))?;
    let out = sb.up(&["alias", "--dry-run", "--json", "--haligward-bin", &fake])?;
    assert_up_error(&sb, &out, 1, "invalid_seat_launch_spec", true)?;
    let out = sb.up(&["cwd", "--dry-run", "--haligward-bin", &fake])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid_seat_launch_spec"),
        "{}",
        text(&out)
    );

    for flag in ["", "  ", "-x", "--evil", "/x/hw\n", "\t/x/hw"] {
        let out = sb.up(&["good", "--dry-run", "--haligward-bin", flag])?;
        assert_eq!(out.status.code(), Some(2), "{flag:?}: {}", text(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid_haligward_bin"),
            "{}",
            text(&out)
        );
    }
    for env in ["", "-x", "/x/hw\n"] {
        let out = sb
            .command()
            .env("HALIGWARD_BIN", env)
            .args(["up", "good", "--dry-run", "--home"])
            .arg(sb.dir.path())
            .output()?;
        assert_eq!(out.status.code(), Some(2), "{env:?}: {}", text(&out));
    }
    // The explicit flag wins before the environment is even read.
    let out = sb
        .command()
        .env("HALIGWARD_BIN", "-x")
        .args(["up", "good", "--dry-run", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert!(out.status.success(), "{}", text(&out));
    let out = sb
        .command()
        .env("HALIGWARD_BIN", &fake)
        .args(["up", "good", "--dry-run", "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains(&format!("{fake} run codex_cli")),
        "{}",
        text(&out)
    );
    // `--runtime-provider` is accepted as a no-op and never changes the launch.
    let out = sb.up(&[
        "good",
        "--dry-run",
        "--runtime-provider",
        "/x/provider",
        "--haligward-bin",
        &fake,
    ])?;
    assert!(out.status.success(), "{}", text(&out));
    assert_no_legacy(&String::from_utf8_lossy(&out.stdout));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("/x/provider"));

    for name in ["../escape", "a..b", "-x"] {
        let out = sb.up(&["--seat", name, "--dry-run", "--haligward-bin", &fake])?;
        assert_eq!(out.status.code(), Some(2), "{name}: {}", text(&out));
    }
    sb.write_seat(
        "hl",
        &json!({"version": "launch-spec/v1", "seat": "hl", "harness": "codex", "mode": "headless"}),
        None,
    )?;
    // Missing plan.json fails closed with headless_plan_not_found.
    let out = sb.up(&["hl", "--dry-run", "--haligward-bin", &fake])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("headless_plan_not_found"),
        "{}",
        text(&out)
    );
    // Relative binary inside plan.json fails closed with invalid_seat_launch_spec.
    sb.write_plan("hl", &json!({"binary": "haligward", "args": []}))?;
    let out = sb.up(&["hl", "--dry-run", "--haligward-bin", &fake])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid_seat_launch_spec"),
        "{}",
        text(&out)
    );
    assert!(sb.invocations()?.is_empty());
    Ok(())
}

#[test]
fn up_json_errors_keep_the_exit_code_and_have_one_envelope() -> Res<()> {
    let sb = Sandbox::new()?;
    let fake = sb.fake_str()?;
    for (code, args) in [
        ("unknown_flag", vec!["--unknown", "--dry-run", "--json=true"]),
        ("invalid_boolean", vec!["--fresh=maybe", "--json", "--dry-run"]),
        ("invalid_seat_arguments", vec!["one", "two", "--json", "--dry-run"]),
        ("invalid_seat_selection", vec!["one", "--all", "--json", "--dry-run"]),
        ("invalid_request", vec!["one", "--tag", "group", "--json", "--dry-run"]),
        ("invalid_request", vec!["--json", "--dry-run"]),
        ("invalid_seat_name", vec!["../seat", "--json", "--dry-run"]),
        ("unsupported_interactive_backend", vec!["one", "--backend", "other", "--json", "--dry-run"]),
        ("invalid_duration", vec!["one", "--timeout", "soon", "--json", "--dry-run"]),
        ("invalid_haligward_bin", vec!["one", "--haligward-bin=-bin", "--json", "--dry-run"]),
    ] {
        let out = sb.up(&args)?;
        assert_up_error(&sb, &out, 2, code, true)?;
    }
    let mut child = sb.command()
        .args(["up", "--unknown", "--dry-run", "--home"])
        .arg(sb.dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(br#"{"launch_specs":[]}"#)?;
    let output = wait_child(child, Duration::from_secs(5))?;
    assert_up_error(&sb, &output, 2, "unknown_flag", true)?;

    use std::os::unix::ffi::OsStringExt;
    let out = sb.command()
        .args(["up", "--seat"])
        .arg(std::ffi::OsString::from_vec(vec![0xff]))
        .args(["--dry-run", "--json", "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert_up_error(&sb, &out, 2, "invalid_utf8_arg", true)?;

    std::fs::write(sb.path("sessions"), b"not a directory")?;
    let out = sb.up(&["--all", "--json", "--haligward-bin", &fake])?;
    assert_up_error(&sb, &out, 1, "sessions_unreadable", false)?;
    let out = sb.up(&["--unknown", "--json=false"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty() && String::from_utf8_lossy(&out.stderr).contains("unknown_flag"));
    assert!(sb.invocations()?.is_empty());
    Ok(())
}

#[test]
fn up_reports_quarantine_skipped_for_requested_continuation() -> Res<()> {
    let sb = Sandbox::new()?;
    let fake = sb.fake_str()?;
    let timestamp = "2026-01-01T00:00:00Z";
    for (seat, resume_mode) in [("worker-cont", "continue"), ("worker-last", "last")] {
        sb.write_seat(seat, &json!({
            "version":"launch-spec/v1", "seat":seat, "harness":"codex", "resume":resume_mode,
        }), Some(&json!({
            "version":"seat-runtime/v1", "seat":seat, "quarantined_conversation_id":"saved",
            "quarantined_reason":"content_safety_poisoned", "quarantined_at":timestamp,
        })))?;
        let expected_warn = format!(
            "[WARN] {seat}: skipped --continue/--resume because runtime.json quarantined saved (reason=content_safety_poisoned, at={timestamp}); starting fresh session (--resume new); clear with: haligward up {seat} --fresh --attach"
        );
        let human = sb.up(&[seat, "--dry-run", "--json=false", "--haligward-bin", &fake])?;
        assert!(human.status.success(), "{}", text(&human));
        assert!(
            String::from_utf8(human.stderr)?.lines().any(|line| line == expected_warn),
            "missing expected quarantine warning for {seat}"
        );
        for fresh in [false, true] {
            let mut args = vec![seat, "--dry-run", "--json", "--haligward-bin", &fake];
            if fresh { args.push("--fresh"); }
            let out = sb.up(&args)?;
            assert!(out.status.success(), "{}", text(&out));
            let stderr = String::from_utf8(out.stderr)?;
            let report: Value = serde_json::from_slice(&out.stdout)?;
            let row = seat_report(&report, seat)?;
            if fresh {
                assert!(row.get("quarantine_skipped").is_none());
                assert!(stderr.is_empty(), "unexpected stderr on --fresh: {stderr}");
            } else {
                assert_eq!(row["quarantine_skipped"], json!({
                    "conversation_id":"saved", "reason":"content_safety_poisoned", "quarantined_at":timestamp,
                }));
                assert!(
                    stderr.lines().any(|line| line == expected_warn),
                    "missing expected quarantine warning in --json stderr for {seat}: {stderr}"
                );
            }
            let argv = json_strings(&row["haligward_args"]);
            assert!(
                argv.windows(2).any(|w| w == ["--resume", "new"]),
                "expected --resume new for {seat} (fresh={fresh}): {argv:?}"
            );
            assert!(!argv.iter().any(|arg| matches!(arg.as_str(), "--continue" | "saved")));
        }
    }
    // Negative control: unquarantined seats resume normally with zero quarantine warning.
    sb.write_seat("healthy-id", &json!({
        "version":"launch-spec/v1", "seat":"healthy-id", "harness":"codex", "resume":"last",
    }), Some(&json!({
        "version":"seat-runtime/v1", "seat":"healthy-id", "last_conversation_id":"conv-ok",
    })))?;
    sb.write_seat("healthy-cont", &json!({
        "version":"launch-spec/v1", "seat":"healthy-cont", "harness":"codex", "resume":"continue",
    }), None)?;
    for (seat, expected_pair, expected_single) in [
        ("healthy-id", Some(["--resume", "conv-ok"]), None),
        ("healthy-cont", None, Some("--continue")),
    ] {
        let out = sb.up(&[seat, "--dry-run", "--json", "--haligward-bin", &fake])?;
        assert!(out.status.success(), "{}", text(&out));
        assert!(out.stderr.is_empty(), "unexpected stderr for unquarantined {seat}");
        let report: Value = serde_json::from_slice(&out.stdout)?;
        let row = seat_report(&report, seat)?;
        assert!(row.get("quarantine_skipped").is_none());
        let argv = json_strings(&row["haligward_args"]);
        if let Some(pair) = expected_pair {
            assert!(argv.windows(2).any(|w| w == pair), "{argv:?}");
        }
        if let Some(flag) = expected_single {
            assert!(argv.iter().any(|a| a == flag), "{argv:?}");
        }
        assert!(!argv.windows(2).any(|w| w == ["--resume", "new"]), "{argv:?}");
    }
    Ok(())
}

#[test]
fn up_rebuilds_the_launch_after_the_old_host_quarantines_during_stop() -> Res<()> {
    use std::{io::{BufRead, BufReader}, os::unix::net::UnixListener};
    let sb = Sandbox::new()?;
    let seat = "late-quarantine";
    let fake = sb.fake_str()?;
    sb.write_seat(seat, &json!({
        "version":"launch-spec/v1", "seat":seat, "harness":"codex", "resume":"last", "mode":"interactive",
    }), Some(&json!({
        "version":"seat-runtime/v1", "seat":seat, "last_conversation_id":"late-id",
    })))?;
    let dir = sb.seat_dir(seat)?;
    let before = sb.up(&[seat, "--dry-run", "--json", "--haligward-bin", &fake])?;
    assert!(before.status.success(), "{}", text(&before));
    let before: Value = serde_json::from_slice(&before.stdout)?;
    let before_args = json_strings(&seat_report(&before, seat)?["haligward_args"]);
    assert!(before_args.windows(2).any(|pair| pair == ["--resume", "late-id"]));

    let socket = dir.join("host.sock");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let old_host = std::thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        for expected in ["status", "stop"] {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => return Err(error),
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut raw = String::new();
            BufReader::new(&stream).read_line(&mut raw)?;
            let request: Value = serde_json::from_str(&raw)?;
            assert_eq!(request["op"], expected);
            if expected == "stop" {
                assert!(dir.join("up.lock").is_file());
                let runtime = json!({
                    "version":"seat-runtime/v1", "seat":seat, "quarantined_conversation_id":"late-id",
                    "quarantined_reason":"content_safety_poisoned", "quarantined_at":"2026-01-01T00:00:00Z",
                });
                std::fs::write(dir.join("runtime.json"), runtime.to_string())?;
                std::fs::set_permissions(dir.join("runtime.json"), std::fs::Permissions::from_mode(0o600))?;
                std::fs::remove_file(&socket)?;
            }
            writeln!(stream, "{}", json!({"code":"ok","state":{"execution":seat,"epoch":1}}))?;
        }
        Ok(())
    });
    sb.track(seat);
    let out = sb.up(&[seat, "--restart", "--json", "--haligward-bin", &fake])?;
    old_host.join().map_err(|_| "old host fixture failed")??;
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    let row = seat_report(&report, seat)?;
    assert_eq!(row["action"], "restarted");
    assert_eq!(row["quarantine_skipped"]["conversation_id"], "late-id");
    let args = json_strings(&row["haligward_args"]);
    assert!(args.windows(2).any(|w| w == ["--resume", "new"]), "{args:?}");
    assert!(args.iter().all(|arg| !matches!(arg.as_str(), "--continue" | "late-id")));
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        stderr.contains("quarantined late-id")
            && stderr.contains("haligward up late-quarantine --fresh --attach"),
        "expected quarantine warning on stderr: {stderr}"
    );
    let calls = sb.wait_invocations(1)?;
    assert_eq!(calls.first().map(|(_, argv, _)| argv), Some(&args));
    assert!(sb.run(&["stop", "--execution", seat])?.status.success());
    sb.wait_host_gone(seat)?;
    Ok(())
}

// Claim (b, live): shell metacharacters in cwd and extra_args reach the
// fake `haligward` as literal argv through the native `/bin/sh -c` launch:
// the recorded argv equals the planned argv byte for byte, the PTY runs in
// the literal cwd, and no `touch` marker is ever created.
#[test]
fn up_live_native_is_shell_injection_safe() -> Res<()> {
    let sb = Sandbox::new()?;
    let marker = sb.path("marker");
    let m = marker.to_str().ok_or("utf8 marker")?;
    let weird = sb.path("w $(touch marker) ; touch marker 'q' `touch marker`");
    std::fs::create_dir_all(&weird)?;
    let weird_s = weird.to_str().ok_or("utf8 weird")?;
    let extra = [
        format!("$(touch {m})"),
        format!("; touch {m}"),
        "it's".to_owned(),
        "a  b".to_owned(),
        format!("`touch {m}`"),
        "--".to_owned(),
        String::new(),
        "x;".to_owned(),
    ];
    sb.write_seat("inj", &json!({"version": "launch-spec/v1", "seat": "inj", "harness": "codex", "cwd": weird_s, "extra_args": extra}), None)?;
    let fake = sb.fake_str()?;
    sb.track("inj");
    let out = sb.up(&["inj", "--haligward-bin", &fake])?;
    assert!(out.status.success(), "{}", text(&out));
    let calls = sb.wait_invocations(1)?;
    let (pid, argv, cwd) = calls.first().ok_or("no invocation")?;
    let mut want = strings(&[
        "run",
        "codex_cli",
        "--workspace",
        weird_s,
        "--seat",
        "inj",
        "--no-save",
        "--",
    ]);
    want.extend(extra.iter().cloned());
    assert_eq!(argv, &want);
    assert_same_dir(cwd, &weird)?;
    assert!(
        !marker.exists() && !weird.join("marker").exists(),
        "shell evaluated a launch.json value"
    );
    assert_eq!(
        sb.run(&["stop", "--execution", "inj"])?.status.code(),
        Some(0)
    );
    sb.wait_dead(*pid)?;
    sb.wait_host_gone("inj")?;
    assert!(!marker.exists() && !weird.join("marker").exists());
    Ok(())
}

// Claim (c): live `up` starts a native seat running `haligward run ...
// --no-save`; a duplicate `up` reports already_running without relaunching;
// `up --restart` stops the old host (its harness exits, socket and lock are
// released), keeps persisted state (a WakeHook added before the restart
// survives, the epoch advances: no --fresh) AND clears the ordinary stop
// latch, so a notice enqueued after the restart is delivered to `wait`;
// `stop` then tears everything down.
#[test]
fn up_live_restart_preserves_state() -> Res<()> {
    let sb = Sandbox::new()?;
    let work = sb.path("work");
    std::fs::create_dir_all(&work)?;
    let want = cto_seat(&sb, &work)?;
    let fake = sb.fake_str()?;
    sb.track("cto");

    let out = sb.up(&["cto", "--haligward-bin", &fake])?;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("[STARTED] cto"),
        "{}",
        text(&out)
    );
    let calls = sb.wait_invocations(1)?;
    let (first_pid, argv, cwd) = calls.first().cloned().ok_or("no invocation")?;
    assert_eq!(argv, want);
    assert_same_dir(&cwd, &work)?;
    let epoch1 = sb.status("cto")?["state"]["epoch"]
        .as_u64()
        .ok_or("no epoch")?;

    let hook = sb.run(&[
        "hooks",
        "add",
        "--execution",
        "cto",
        "--id",
        "keep-me",
        "--on",
        "goal_stalled",
        "--notify-execution",
        "cto",
    ])?;
    assert!(hook.status.success(), "{}", text(&hook));

    let out = sb.up(&["cto", "--json", "--haligward-bin", &fake])?;
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(seat_report(&report, "cto")?["action"], "already_running");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(sb.invocations()?.len(), 1, "duplicate up must not relaunch");

    let out = sb.up(&["cto", "--restart", "--haligward-bin", &fake])?;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("[RESTARTED] cto"),
        "{}",
        text(&out)
    );
    sb.wait_dead(first_pid)?;
    let calls = sb.wait_invocations(2)?;
    let (second_pid, argv2, _) = calls.get(1).cloned().ok_or("no second invocation")?;
    assert_ne!(second_pid, first_pid);
    assert_eq!(argv2, want);
    let status = sb.status("cto")?;
    assert!(
        status["state"]["epoch"]
            .as_u64()
            .is_some_and(|e| e > epoch1),
        "{status}"
    );
    assert_ne!(status["state"]["stop_requested"], json!(true), "{status}");
    let hooks = sb.run(&["hooks", "list", "--execution", "cto"])?;
    assert!(
        String::from_utf8_lossy(&hooks.stdout).contains("\"keep-me\""),
        "WakeHook lost on restart: {}",
        text(&hooks)
    );
    let delivered = sb.enqueue_and_wait("cto", "after-restart", "hello after restart")?;
    assert_eq!(delivered["code"], "ok", "{delivered}");
    assert!(
        delivered["combined"]
            .as_str()
            .is_some_and(|c| c.contains("hello after restart")),
        "{delivered}"
    );

    assert_eq!(
        sb.run(&["stop", "--execution", "cto"])?.status.code(),
        Some(0)
    );
    sb.wait_dead(second_pid)?;
    sb.wait_host_gone("cto")?;
    Ok(())
}

#[test]
fn up_fresh_restarts_live_seat_and_keeps_durable_state() -> Res<()> {
    let sb = Sandbox::new()?;
    let seat = "fresh-seat";
    let runtime = json!({
        "version": "seat-runtime/v1", "seat": seat, "last_conversation_id": "previous",
        "quarantined_conversation_id": "older",
        "quarantined_reason": "content_safety_poisoned",
        "quarantined_at": "2026-01-01T00:00:00Z",
        "profile_rev": "rev-1",
    });
    sb.write_seat(
        seat,
        &json!({
            "version":"launch-spec/v1", "seat":seat, "harness":"codex", "resume":"last",
        }),
        Some(&runtime),
    )?;
    let fake = sb.fake_str()?;
    sb.track(seat);
    let initial = sb.up(&[seat, "--json", "--haligward-bin", &fake])?;
    assert!(initial.status.success(), "{}", text(&initial));
    let initial: Value = serde_json::from_slice(&initial.stdout)?;
    assert!(initial.get("fresh").is_none());
    assert!(
        json_strings(&seat_report(&initial, seat)?["haligward_args"]).contains(&"previous".into())
    );
    let (pid, _, _) = sb
        .wait_invocations(1)?
        .into_iter()
        .next()
        .ok_or("missing invocation")?;
    for args in [
        vec![
            "goal",
            "set",
            "--objective",
            "Retain objective",
            "--grace-ms",
            "60000",
        ],
        vec![
            "reminders",
            "add",
            "--id",
            "retain-reminder",
            "--prompt",
            "Reminder",
            "--after",
            "1h",
        ],
        vec![
            "hooks",
            "add",
            "--id",
            "retain-hook",
            "--on",
            "goal_stalled",
            "--notify-execution",
            seat,
        ],
    ] {
        let mut args = args;
        args.extend(["--execution", seat]);
        let out = sb.run(&args)?;
        assert!(out.status.success(), "{}", text(&out));
    }
    let epoch = sb.status(seat)?["state"]["epoch"]
        .as_u64()
        .ok_or("missing epoch")?;
    let rt_path = sb.path(&format!("sessions/{seat}/runtime.json"));
    let before = std::fs::read(&rt_path)?;
    let plan = sb.up(&[
        seat,
        "--reset-resume",
        "--dry-run",
        "--json",
        "--haligward-bin",
        &fake,
    ])?;
    assert!(
        plan.status.success() && plan.stderr.is_empty(),
        "{}",
        text(&plan)
    );
    let plan: Value = serde_json::from_slice(&plan.stdout)?;
    assert_eq!(plan["fresh"], true);
    assert_eq!(plan["dry_run"], true);
    let planned = seat_report(&plan, seat)?;
    assert_eq!(planned["action"], "dry_run");
    let planned_args = json_strings(&planned["haligward_args"]);
    assert!(planned_args.windows(2).any(|w| w == ["--resume", "new"]), "{planned_args:?}");
    assert!(planned_args.iter().all(|a| a != "--continue" && a != "conv-1"));
    assert_eq!(std::fs::read(&rt_path)?, before);
    assert_eq!(sb.status(seat)?["state"]["epoch"], epoch);

    let fresh = sb.up(&[seat, "--fresh", "--json", "--haligward-bin", &fake])?;
    assert!(
        fresh.status.success() && fresh.stderr.is_empty(),
        "{}",
        text(&fresh)
    );
    let fresh: Value = serde_json::from_slice(&fresh.stdout)?;
    assert_eq!(fresh["fresh"], true);
    let row = seat_report(&fresh, seat)?;
    assert_eq!(row["action"], "restarted");
    let start = json_strings(&row["sanctuary_args"]);
    assert!(start.contains(&"--resume-stopped=true".into()) && !start.contains(&"--fresh".into()));
    sb.wait_dead(pid)?;
    let calls = sb.wait_invocations(2)?;
    let (new_pid, argv, _) = calls
        .iter()
        .find(|(p, _, _)| *p != pid)
        .ok_or("no new workload")?;
    assert_eq!(*argv, json_strings(&row["haligward_args"]));
    assert!(argv.windows(2).any(|w| w == ["--resume", "new"]), "{argv:?}");
    assert!(argv.iter().all(|a| a != "--continue" && a != "conv-1"));
    let rt: Value = serde_json::from_slice(&std::fs::read(&rt_path)?)?;
    let mut wanted = runtime;
    wanted
        .as_object_mut()
        .ok_or("runtime object")?
        .remove("last_conversation_id");
    assert_eq!(rt, wanted);
    assert_eq!(
        std::fs::metadata(&rt_path)?.permissions().mode() & 0o777,
        0o600
    );

    let status = sb.status(seat)?;
    let state = &status["state"];
    assert!(state["epoch"].as_u64().is_some_and(|next| next > epoch));
    assert_eq!(state["stop_requested"], false);
    assert_eq!(state["goal"]["spec"]["objective"], "Retain objective");
    assert_eq!(state["reminders"][0]["id"], "retain-reminder");
    assert_eq!(state["wake_hooks"][0]["id"], "retain-hook");
    assert!(sb.run(&["stop", "--execution", seat])?.status.success());
    sb.wait_dead(*new_pid)?;
    sb.wait_host_gone(seat)?;
    Ok(())
}

#[test]
fn startup_attachments_are_visible_on_all_six_surfaces() -> Res<()> {
    let sb = Sandbox::new()?;
    let seat = "cto";
    let fake = sb.fake_str()?;
    sb.write_seat(
        seat,
        &json!({
            "version":"launch-spec/v1", "seat":seat, "harness":"codex",
            "attachments":[{"slot":"comms","required":true},{"slot":"metrics"}],
        }),
        None,
    )?;
    let dir = sb.seat_dir(seat)?;
    let log = dir.join("startup.log");
    let mut summary = json!({
        "seat":seat, "overall_status":"degraded",
        "attachments":[
            {"slot":"comms","status":"degraded","provider":"fixture","env_keys":["SLOT_KEY"],
             "warnings":[{"code":"unavailable","message":"Access expired\u{1b}",
                             "hint":"Refresh credentials"}]},
            {"slot":"metrics","status":"ok"},
        ],
        "env":{"SLOT_KEY":"private-value"},
    });
    std::fs::write(&log, format!("{summary}\n"))?;
    let dry = sb.up(&[seat, "--dry-run", "--json", "--haligward-bin", &fake])?;
    assert!(
        dry.status.success() && dry.stderr.is_empty(),
        "{}",
        text(&dry)
    );
    let dry: Value = serde_json::from_slice(&dry.stdout)?;
    assert_eq!(
        seat_report(&dry, seat)?["startup_attachments"]["overall_status"],
        "degraded"
    );
    assert!(!dir.join("state.json").exists() && !dir.join("up.lock").exists());
    let request = json!({"launch_specs": [{"seat":seat}]}).to_string();
    let piped = up_with_stdin(&sb, &fake, &[&request], Duration::from_millis(150))?;
    assert!(
        piped.status.success() && piped.stderr.is_empty(),
        "{}",
        text(&piped)
    );
    let piped: Value = serde_json::from_slice(&piped.stdout)?;
    assert_eq!(
        seat_report(&piped, seat)?["startup_attachments"]["overall_status"],
        "degraded"
    );
    sb.track(seat);
    let started = sb.up(&[seat, "--json", "--haligward-bin", &fake])?;
    assert!(
        started.status.success() && started.stderr.is_empty(),
        "{}",
        text(&started)
    );
    let started: Value = serde_json::from_slice(&started.stdout)?;
    assert_eq!(
        seat_report(&started, seat)?["startup_attachments"]["overall_status"],
        "degraded"
    );

    for degraded in [true, false] {
        if !degraded {
            summary["overall_status"] = json!("ok");
            summary["attachments"][0]["status"] = json!("ok");
            summary["attachments"][0]
                .as_object_mut()
                .ok_or("attachment object")?
                .remove("warnings");
            std::fs::write(&log, serde_json::to_vec_pretty(&summary)?)?;
        }
        let expected = if degraded { "degraded" } else { "ok" };
        let st = sb.status(seat)?;
        let state_summary = &st["state"]["startup_attachments"];
        assert_eq!(state_summary["overall_status"], expected);
        assert!(state_summary.get("env").is_none());
        assert_eq!(state_summary["attachments"][0]["env_keys"][0], "SLOT_KEY");
        let inspect = sb.run(&["inspect", "--execution", seat])?;
        assert!(inspect.status.success(), "{}", text(&inspect));
        let inspect: Value = serde_json::from_slice(&inspect.stdout)?;
        assert_eq!(&inspect["startup_attachments"], state_summary);
        assert_eq!(&inspect["state"]["startup_attachments"], state_summary);
        let guide = sb.run(&["guide", "--execution", seat])?;
        assert!(guide.status.success(), "{}", text(&guide));
        let guide = String::from_utf8(guide.stdout)?;
        assert!(guide.contains("Attachments") && guide.contains(expected));
        assert_eq!(guide.contains("[WARN] DEGRADED"), degraded);
        assert_eq!(guide.contains("Refresh credentials"), degraded);
        assert!(!guide.contains('\u{1b}'));
        let report = sb.run(&[
            "doctor",
            "--execution",
            seat,
            "--json",
            "--check-clis=false",
        ])?;
        assert!(report.status.success(), "{}", text(&report));
        let report: Value = serde_json::from_slice(&report.stdout)?;
        let findings = report["findings"].as_array().ok_or("missing findings")?;
        let attachment = findings.iter().find(|f| f["code"] == "degraded_attachment");
        if degraded {
            let finding = attachment.ok_or("missing degraded attachment finding")?;
            assert_eq!(finding["subject"], "comms");
            assert_eq!(finding["hint"], "Refresh credentials");
        } else {
            assert!(attachment.is_none());
        }
        let up = sb.up(&[seat, "--haligward-bin", &fake])?;
        assert!(up.status.success(), "{}", text(&up));
        assert_eq!(
            String::from_utf8_lossy(&up.stderr).contains("[WARN] DEGRADED"),
            degraded
        );
        assert!(!String::from_utf8_lossy(&up.stdout).contains("[WARN]"));

        let attach = sb
            .command()
            .args(["attach", "--execution", seat, "--home"])
            .arg(sb.dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let attach = wait_child(attach, Duration::from_secs(8))?;
        assert!(attach.status.success(), "{}", text(&attach));
        let stderr = String::from_utf8(attach.stderr)?;
        assert_eq!(stderr.starts_with("[WARN] DEGRADED"), degraded, "{stderr}");
        assert_eq!(stderr.contains("Refresh credentials"), degraded, "{stderr}");
    }
    Ok(())
}

#[test]
fn start_attachment_flag_overrides_env_and_serve_refuses_raw_env() -> Res<()> {
    let sb = Sandbox::new()?;
    let report = |status| {
        json!({
            "overall_status":status, "attachments":[{"slot":"identity","status":status}],
        })
        .to_string()
    };
    let file = sb.path("startup-report.jsonl");
    std::fs::write(&file, format!("{}\n{}\n", report("ok"), report("degraded")))?;
    for (seat, from_flag) in [("from-env", false), ("from-flag", true)] {
        sb.track(seat);
        let mut cmd = sb.command();
        cmd.env("HALIGWARD_STARTUP_ATTACHMENTS", report("ok"))
            .args([
                "start",
                "--detach",
                "--execution",
                seat,
                "--mode",
                "interactive",
                "--cmd",
                "/bin/sleep 30",
                "--home",
            ])
            .arg(sb.dir.path());
        if from_flag {
            cmd.arg("--startup-attachments").arg(&file);
        }
        let output = cmd.output()?;
        assert!(output.status.success(), "{}", text(&output));
        assert_eq!(
            sb.status(seat)?["state"]["startup_attachments"]["overall_status"],
            if from_flag { "degraded" } else { "ok" }
        );
    }
    let error = sb.run(&[
        "serve",
        "--execution",
        "invalid",
        "--adapter",
        "json-fixture",
        "--startup-attachments",
        r#"{"overall_status":"ok","env":{"SLOT_KEY":"private-value"}}"#,
    ])?;
    assert_eq!(error.status.code(), Some(2), "{}", text(&error));
    let stderr = String::from_utf8(error.stderr)?;
    assert!(stderr.contains("invalid_startup_attachments") && !stderr.contains("private-value"));
    Ok(())
}

// Claim (d): a live headless seat launches the fake `haligward` directly from
// the piped RunnerPlan (no shell): metacharacter extra_args arrive literally,
// the plan cwd is used, the harness environment holds the allowlisted HOME
// and PATH but not the caller's SECRET_TOKEN, the host reports headless mode
// with idle input, and `stop` ends it. A non-`exec` wrapper harness that
// starts a child sleep loses that child on `stop` too (process-group stop).
#[test]
fn up_live_headless_runner_plan() -> Res<()> {
    let sb = Sandbox::new()?;
    let work = sb.path("work dir");
    std::fs::create_dir_all(&work)?;
    let work_s = work.to_str().ok_or("utf8")?;
    let marker = sb.path("marker");
    let extra = [format!("$(touch {})", marker.display()), "a b".to_owned()];
    let fake = sb.fake_str()?;
    let home = sb.home_str()?;
    sb.write_seat(
        "worker",
        &json!({"version": "launch-spec/v1", "seat": "worker", "harness": "codex",
        "mode": "headless", "cwd": work_s, "resume": "new"}),
        None,
    )?;
    sb.write_plan(
        "worker",
        &json!({
            "binary": fake,
            "args": extra,
            "cwd": work_s,
            "env": ["PATH=/usr/bin:/bin", format!("HOME={home}")],
        }),
    )?;
    sb.track("worker");
    let out = sb
        .command()
        .env("SECRET_TOKEN", "leak")
        .args(["up", "worker", "--json", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    let r = seat_report(&report, "worker")?;
    assert_eq!(
        (r["action"].as_str(), r["mode"].as_str()),
        (Some("started"), Some("headless"))
    );
    let calls = sb.wait_invocations(1)?;
    let (pid, argv, cwd) = calls.first().cloned().ok_or("no invocation")?;
    let want: Vec<String> = extra.to_vec();
    assert_eq!(argv, want);
    assert_eq!(json_strings(&r["runner_plan"]["args"]), want);
    assert!(json_strings(&r["haligward_args"]).is_empty());
    assert_same_dir(&cwd, &work)?;
    assert!(!marker.exists());
    let env = sb.recorded_env(pid)?;
    assert!(env.contains(&format!("HOME={home}")), "{env:?}");
    assert!(env.contains(&"PATH=/usr/bin:/bin".to_owned()), "{env:?}");
    assert!(!env.iter().any(|e| e.starts_with("SECRET_TOKEN=") || e.contains("leak")), "{env:?}");
    let status = sb.status("worker")?;
    assert_eq!(status["state"]["mode"], "headless", "{status}");
    assert_eq!(status["state"]["input_state"], "idle", "{status}");
    assert_eq!(
        sb.run(&["stop", "--execution", "worker"])?.status.code(),
        Some(0)
    );
    sb.wait_dead(pid)?;
    sb.wait_host_gone("worker")?;

    // Child-tree: the wrapper stays a shell (no exec) with a child sleep.
    let wrapper = sb.path("bin/wrapper");
    let wrapper_s = wrapper.to_str().ok_or("utf8")?;
    sb.write_seat(
        "tree",
        &json!({"version": "launch-spec/v1", "seat": "tree", "harness": "codex", "mode": "headless"}),
        None,
    )?;
    sb.write_plan(
        "tree",
        &json!({
            "binary": wrapper_s,
            "args": [],
            "cwd": work_s,
            "env": ["PATH=/usr/bin:/bin", format!("HOME={home}")],
        }),
    )?;
    sb.track("tree");
    let out = sb.up(&["tree", "--haligward-bin", &fake])?;
    assert!(out.status.success(), "{}", text(&out));
    let calls = sb.wait_invocations(2)?;
    let (shell_pid, ..) = calls
        .iter()
        .find(|(p, ..)| *p != pid)
        .cloned()
        .ok_or("no wrapper invocation")?;
    let child = sb.recorded_child(shell_pid)?;
    assert!(alive(child) && child != shell_pid, "child sleep {child} not running");
    assert_eq!(
        sb.run(&["stop", "--execution", "tree"])?.status.code(),
        Some(0)
    );
    sb.wait_dead(shell_pid)?;
    sb.wait_dead(child)
        .map_err(|e| format!("wrapper child survived stop: {e}"))?;
    sb.wait_host_gone("tree")?;
    Ok(())
}

// Claim (e, tmux, private server): `up` creates the managed tmux session,
// tags it `@sanctuary_home=<canonical home>` and launches the harness through
// ONE quoted shell command, so extra_args ending in `;` arrive literally (tmux
// never splits them); `up --restart` kills and recreates only that owned
// session (old harness exits, new one tagged) and the restarted host delivers
// a new notice to `wait`. A same-named session `up` did not create is refused
// with `tmux_session_not_owned` and left running, and a session created for a
// host that then fails to start is rolled back (by its `$session_id`). A
// dotted seat (`team.one`) is created, tagged and supervised as tmux session
// `team_one`, and its cwd holding `;` and `#{session_name}` is the pane's
// literal working directory.
#[test]
fn up_live_tmux_ownership_and_restart() -> Res<()> {
    let Some(sb) = Sandbox::with_tmux()? else {
        eprintln!("SKIPPED: tmux is not installed on this host");
        return Ok(());
    };
    let work = sb.path("work");
    std::fs::create_dir_all(&work)?;
    let work_s = work.to_str().ok_or("utf8")?;
    let fake = sb.fake_str()?;
    let canonical = sb.dir.path().canonicalize()?;
    let canonical = canonical.to_str().ok_or("utf8")?.to_owned();
    sb.write_seat(
        "pane",
        &json!({"version": "launch-spec/v1", "seat": "pane", "harness": "codex", "backend": "tmux",
        "cwd": work_s, "extra_args": ["x;", ";", "a b"]}),
        None,
    )?;
    sb.track("pane");
    let out = sb.up(&["pane", "--haligward-bin", &fake])?;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("[STARTED] pane"),
        "{}",
        text(&out)
    );
    let calls = sb.wait_invocations(1)?;
    let (first_pid, argv, cwd) = calls.first().cloned().ok_or("no invocation")?;
    assert_eq!(
        argv,
        strings(&["run", "codex_cli", "--workspace", work_s, "--seat", "pane", "--no-save", "--", "x;", ";", "a b"])
    );
    assert_same_dir(&cwd, &work)?;
    let tag = |sb: &Sandbox| -> Res<String> {
        let out = sb.tmux_cmd(&["show-option", "-t", "=pane:", "-qv", "@sanctuary_home"])?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    assert_eq!(tag(&sb)?, canonical);
    assert_eq!(sb.status("pane")?["state"]["tmux_session"], "pane");

    let out = sb.up(&["pane", "--restart", "--haligward-bin", &fake])?;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("[RESTARTED] pane"),
        "{}",
        text(&out)
    );
    sb.wait_dead(first_pid)?;
    let calls = sb.wait_invocations(2)?;
    assert!(calls.iter().any(|(p, ..)| *p != first_pid), "{calls:?}");
    assert_eq!(tag(&sb)?, canonical);
    let delivered = sb.enqueue_and_wait("pane", "tmux-after-restart", "tmux notice")?;
    assert!(
        delivered["combined"].as_str().is_some_and(|c| c.contains("tmux notice")),
        "{delivered}"
    );

    // A dotted seat lives in tmux session team_one (tmux renames '.'); it is
    // tagged and supervised through that name, and a cwd holding `;` and
    // `#{session_name}` is the pane's literal working directory (never tmux
    // -c, which would format-expand it).
    let odd = sb.path("w;#{session_name}");
    std::fs::create_dir_all(&odd)?;
    let odd_s = odd.to_str().ok_or("utf8")?;
    sb.write_seat(
        "team.one",
        &json!({"version": "launch-spec/v1", "seat": "team.one", "harness": "codex", "backend": "tmux", "cwd": odd_s}),
        None,
    )?;
    sb.track("team.one");
    let before = sb.invocations()?.len();
    let out = sb.up(&["team.one", "--haligward-bin", &fake])?;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("[STARTED] team.one"),
        "{}",
        text(&out)
    );
    let dotted_tag = sb.tmux_cmd(&["show-option", "-t", "=team_one:", "-qv", "@sanctuary_home"])?;
    assert_eq!(String::from_utf8_lossy(&dotted_tag.stdout).strip_suffix('\n'), Some(canonical.as_str()));
    let calls = sb.wait_invocations(before + 1)?;
    let (_, _, dotted_cwd) = calls.get(before).cloned().ok_or("no dotted invocation")?;
    assert_same_dir(&dotted_cwd, &odd)?;
    assert_eq!(sb.status("team.one")?["state"]["tmux_session"], "team_one");
    let again = sb.up(&["team.one", "--json", "--haligward-bin", &fake])?;
    let report: Value = serde_json::from_slice(&again.stdout)?;
    assert_eq!(seat_report(&report, "team.one")?["action"].as_str(), Some("already_running"), "{report}");

    // A foreign session with the seat's name is never adopted or killed.
    sb.write_seat(
        "squat",
        &json!({"version": "launch-spec/v1", "seat": "squat", "harness": "codex", "backend": "tmux"}),
        None,
    )?;
    let made = sb.tmux_cmd(&["new-session", "-d", "-s", "squat", "/bin/sleep 30"])?;
    assert!(made.status.success(), "{}", text(&made));
    for restart in [false, true] {
        let mut args = vec!["squat", "--json", "--haligward-bin", &fake];
        if restart {
            args.push("--restart");
        }
        let out = sb.up(&args)?;
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            seat_report(&report, "squat")?["code"].as_str(),
            Some("tmux_session_not_owned"),
            "{report}"
        );
        assert!(sb.tmux_cmd(&["has-session", "-t", "=squat"])?.status.success());
    }

    // Rollback: the host start fails, so the session created for it goes.
    sb.write_seat(
        "rb",
        &json!({"version": "launch-spec/v1", "seat": "rb", "harness": "codex", "backend": "tmux"}),
        None,
    )?;
    let out = sb
        .command()
        .env("HALIGWARD_SANCTUARY_BIN", "/usr/bin/false")
        .args(["up", "rb", "--json", "--haligward-bin", &fake, "--home"])
        .arg(sb.dir.path())
        .output()?;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(seat_report(&report, "rb")?["code"].as_str(), Some("daemon_start_failed"));
    assert!(
        !sb.tmux_cmd(&["has-session", "-t", "=rb"])?.status.success(),
        "rolled-back tmux session still present"
    );

    for seat in ["pane", "team.one"] {
        assert_eq!(sb.run(&["stop", "--execution", seat])?.status.code(), Some(0));
        sb.wait_host_gone(seat)?;
    }
    Ok(())
}
