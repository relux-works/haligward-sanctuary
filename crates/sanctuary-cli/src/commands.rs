use crate::{
    CliError, EXECUTION_ENV, Result, SELF_TOKEN_ENV,
    args::{Flags, parse_bool},
    duration::reminder_seconds,
    first_env, host, terminal,
};
use sanctuary_store as store;
use sanctuary_transport::{
    self as transport, ControlClient, DoctorOptions, UnstuckRule, UpOptions, WaitResult,
    WaitStreamEvent,
};
use sanctuary_wire::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const COMMON: &str = "home execution session socket timeout";
const REMOTE: &str = "home execution session socket timeout remote identity server-key known-hosts";
pub(crate) fn emit(value: &impl Serialize) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", to_go_json(value)?)?;
    Ok(())
}
pub(crate) fn home(f: &Flags) -> PathBuf {
    f.optional("home")
        .map(PathBuf::from)
        .unwrap_or_else(store::default_home_dir)
}
pub(crate) fn execution(f: &Flags) -> String {
    f.optional("execution")
        .unwrap_or_else(|| first_env(EXECUTION_ENV))
}
pub(crate) fn enum_flag<T: std::str::FromStr>(value: &str, code: &str) -> Result<T> {
    value
        .trim()
        .to_ascii_lowercase()
        .parse()
        .map_err(|_| CliError::args(code))
}
pub(crate) fn timeout(f: &Flags, default: &str, zero: bool) -> Result<Duration> {
    let timeout = f.duration("timeout", default)?;
    if !zero && timeout.is_zero() {
        return Err(CliError::args("invalid_timeout"));
    }
    Ok(timeout)
}
pub(crate) fn client(f: &Flags, duration: Duration) -> Result<ControlClient> {
    if let Some(remote) = f.optional("remote") {
        let identity = f
            .optional("identity")
            .ok_or_else(|| CliError::args("identity_required"))?;
        // Fail closed before dialing: an unpinned remote is never contacted.
        // Flag presence is kept: an explicit `--server-key=` / `--known-hosts=`
        // with an empty value is refused, never treated as "not given".
        let source = transport::ServerPinSource {
            server_key: f.get("server-key").map(str::to_owned),
            known_hosts: f.get("known-hosts").map(PathBuf::from),
            home: home(f),
        };
        let pins = transport::resolve_server_pins(&source, &remote)
            .map_err(|e| CliError::args(e.to_string()))?;
        return Ok(ControlClient::tls(remote, identity, pins, duration));
    }
    let socket = if let Some(socket) = f.optional("socket") {
        PathBuf::from(socket)
    } else {
        let execution = execution(f);
        if execution.is_empty() {
            return Err(CliError::args(
                "invalid_request: execution or socket required",
            ));
        }
        // An explicit home is an isolation boundary: never fall back to the
        // machine's shared /opt fleet when it is supplied.
        if f.has("home") {
            store::resolve_session_paths(Some(&home(f)), &execution, None, None, None)?.host_socket
        } else {
            store::resolve_existing_host_socket(Some(&home(f)), &execution)?
        }
    };
    store::validate_socket_path(&socket).map_err(|e| CliError::args(e.to_string()))?;
    Ok(ControlClient::unix(socket, duration))
}
fn response_exit(response: &Response) -> u8 {
    u8::from(response.code != "ok")
}
async fn status(client: &ControlClient) -> Result<Response> {
    let response = client
        .request(&Request {
            op: "status".into(),
            ..Default::default()
        })
        .await?;
    if response.code != "ok" {
        return Err(CliError::runtime(response.code));
    }
    Ok(response)
}
fn subcommand(args: &[String]) -> Result<(&str, &[String])> {
    let (sub, rest) = args
        .split_first()
        .ok_or_else(|| CliError::args("subcommand_required"))?;
    Ok((sub, rest))
}
fn parse(args: &[String], strings: &str, booleans: &str) -> Result<Flags> {
    let flags = Flags::parse(args, strings, booleans)?;
    flags.no_positionals()?;
    Ok(flags)
}
pub async fn run(args: &[String]) -> Result<u8> {
    let (command, args) = subcommand(args)?;
    let default_exec = crate::help::default_execution_label();
    if let Some(usage) = crate::help::try_command_help(command, args, &default_exec) {
        print!("{usage}");
        return Ok(0);
    }
    match command {
        "__nop-runner" => {
            parse(args, "", "")?;
            transport::run_nop_runner()?;
            Ok(0)
        }
        "start" | "serve" => host::run(command, args).await,
        "features" => {
            let (sub, args) = subcommand(args)?;
            let f = Flags::parse(args, "home", "")?;
            emit(&features(sub, &f)?)?;
            Ok(0)
        }
        "rules" => rules(args),
        "guide" => guide(args).await,
        "list" => {
            let f = parse(args, "home timeout", "active")?;
            let sessions = transport::list_sessions(
                &home(&f),
                f.boolean("active", false),
                timeout(&f, "500ms", false)?,
            )
            .await?;
            emit(&sessions)?;
            Ok(0)
        }
        "doctor" => doctor(args).await,
        "up" => up(args).await,
        "wait" => wait(args).await,
        "drain" => drain(args).await,
        "exec-loop" => exec_loop_cmd(args).await,
        "request" => {
            let f = parse(args, "socket timeout", "")?;
            let timeout = timeout(&f, "0", false)?;
            if timeout > Duration::from_secs(60) {
                return Err(CliError::args("invalid_timeout"));
            }
            let client = client(&f, timeout)?;
            let mut raw = Vec::new();
            std::io::stdin()
                .take(MAX_FRAME_BYTES as u64 + 1)
                .read_to_end(&mut raw)?;
            if raw.len() > MAX_FRAME_BYTES {
                return Err(CliError::args("frame_too_large"));
            }
            let _: Request =
                serde_json::from_slice(&raw).map_err(|_| CliError::args("invalid_frame"))?;
            let response = client.raw_request(&raw).await?;
            emit(&response)?;
            Ok(response_exit(&response))
        }
        "inspect" => {
            let f = parse(args, REMOTE, "")?;
            let response = status(&client(&f, timeout(&f, "5s", false)?)?).await?;
            emit(&inspection(
                &response,
                &store::load_global_config(home(&f))?.features,
            ))?;
            Ok(0)
        }
        "attach" => attach(args).await,
        "tls-fingerprint" => {
            let f = parse(args, "home", "init")?;
            let info = transport::host_key_info(&home(&f), f.boolean("init", false))?;
            emit(&json!({
                "code": "ok",
                "public_key": info.public_key,
                "fingerprint": info.fingerprint,
                "key_path": info.key_path,
                "pub_path": info.pub_path,
            }))?;
            Ok(0)
        }
        "freeze" | "unfreeze" => freeze(command, args).await,
        "status" | "observe" | "enqueue" | "send" | "hold" | "release" | "stop"
        | "switch-mode" | "goal" | "hooks" | "reminders" | "model" => rpc(command, args).await,
        "help" | "--help" | "-help" | "-h" => {
            if command == "help"
                && let Some((target, rest)) = args.split_first()
            {
                let sub = rest.first().map(String::as_str);
                if let Some(usage) = crate::help::render_subcommand_help(target, sub, &default_exec) {
                    print!("{usage}");
                    return Ok(0);
                }
                return Err(CliError::args("unknown_command"));
            }
            println!("{}", render_guide(None, &default_exec));
            Ok(0)
        }
        _ => Err(CliError::args("unknown_command")),
    }
}

pub(crate) fn features(sub: &str, f: &Flags) -> Result<Value> {
    let expected = match sub {
        "list" => 0,
        "get" => 1,
        "set" => 2,
        _ => return Err(CliError::args("unknown_features_subcommand")),
    };
    if f.positional.len() != expected {
        return Err(CliError::args("invalid_features_arguments"));
    }
    let mut cfg = store::load_global_config(home(f))?;
    let mut values = serde_json::to_value(&cfg.features)?;
    if sub == "list" {
        return Ok(json!({"code":"ok", "features":values}));
    }
    let key = f.positional[0]
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    let slot = values
        .get_mut(&key)
        .ok_or_else(|| CliError::args("unknown_feature"))?;
    if sub == "set" {
        let raw = f.positional[1].trim();
        *slot = if slot.is_boolean() {
            json!(parse_feature_bool(raw)?)
        } else if key == "interactive_scrollback_lines" {
            let lines: i64 = raw
                .parse()
                .map_err(|_| CliError::args("invalid_interactive_scrollback_lines"))?;
            if !(100..=500_000).contains(&lines) {
                return Err(CliError::args("invalid_interactive_scrollback_lines"));
            }
            json!(lines)
        } else {
            let normalized = raw.to_ascii_lowercase();
            match key.as_str() {
                "interactive_backend" => {
                    enum_flag::<WireInteractiveBackend>(
                        &normalized,
                        "unsupported_interactive_backend",
                    )?;
                }
                "interactive_scroll_mode" => {
                    enum_flag::<WireScrollMode>(
                        &normalized,
                        "unsupported_interactive_scroll_mode",
                    )?;
                }
                "interactive_detach_key" => {
                    terminal::DetachFilter::new(&normalized)?;
                }
                "interactive_delivery" => {
                    enum_flag::<WireInteractiveDelivery>(
                        &normalized,
                        "unsupported_interactive_delivery",
                    )?;
                }
                _ => return Err(CliError::args("unknown_feature")),
            }
            json!(normalized)
        };
        cfg.features = serde_json::from_value(values)?;
        store::save_global_config(home(f), &cfg).map_err(|e| CliError::args(e.to_string()))?;
        cfg = store::load_global_config(home(f))?;
        values = serde_json::to_value(&cfg.features)?;
    }
    let value = values
        .get(&key)
        .cloned()
        .ok_or_else(|| CliError::args("unknown_feature"))?;
    if sub == "set" {
        Ok(json!({"code":"ok","key":f.positional[0],"value":value,"features":values}))
    } else {
        Ok(json!({"code":"ok","key":f.positional[0],"value":value}))
    }
}
fn parse_feature_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "on" | "yes" | "enabled" => Ok(true),
        "off" | "no" | "disabled" => Ok(false),
        _ => parse_bool(raw),
    }
}
fn rules_config_in_home(home_dir: &std::path::Path, prefer_existing: bool) -> PathBuf {
    let json = home_dir.join("unstuck.json");
    let toml = home_dir.join("unstuck.toml");
    if prefer_existing && !json.exists() && toml.exists() {
        toml
    } else {
        json
    }
}

fn rules(args: &[String]) -> Result<u8> {
    let (sub, args) = subcommand(args)?;
    let (extra, boolean) = match sub {
        "list" => ("", ""),
        "add" => (
            "id harness match action payload cooldown-ms max-retries suggested-action",
            "notify-supervisor match-when-modal",
        ),
        "test" => ("harness text input", ""),
        _ => return Err(CliError::args("unknown_rules_subcommand")),
    };
    let f = parse(args, &format!("config home {extra}"), boolean)?;
    let path = f
        .optional("config")
        .map(PathBuf::from)
        .or_else(|| f.has("home").then(|| rules_config_in_home(&home(&f), sub != "add")));
    match sub {
        "list" => {
            let rules = transport::load_unstuck_rules(path.as_deref())?;
            let values = rules.iter().map(rule_json).collect::<Result<Vec<_>>>()?;
            emit(&values)?;
        }
        "add" => {
            let rule = rule_from_flags(&f)?;
            transport::add_unstuck_rule(path.as_deref(), rule.clone())?;
            emit(&json!({"code":"ok","rule":rule_json(&rule)?}))?;
        }
        "test" => {
            if f.has("input") {
                if f.has("text") {
                    return Err(CliError::args("conflicting_rules_test_flags"));
                }
                let found = transport::test_input_guard(
                    path.as_deref(),
                    f.value("harness", "*"),
                    f.value("input", ""),
                )?;
                emit(&json!({"matched":found.is_some(),"mode":"input_guard","result":found}))?;
                return Ok(u8::from(found.is_none()));
            }
            let found = transport::test_unstuck_text(
                path.as_deref(),
                f.value("harness", "*"),
                f.value("text", ""),
            )?;
            emit(&json!({"matched":found.is_some(),"result":found}))?;
            return Ok(u8::from(found.is_none()));
        }
        _ => return Err(CliError::args("unknown_rules_subcommand")),
    }
    Ok(0)
}
fn rule_json(rule: &UnstuckRule) -> Result<Value> {
    let mut value = serde_json::to_value(rule)?;
    if let Some(fields) = value.as_object_mut()
        && let Some(pattern) = fields.remove("match_regex")
    {
        fields.insert("match".into(), pattern);
    }
    Ok(value)
}
pub(crate) fn rule_from_flags(f: &Flags) -> Result<UnstuckRule> {
    let rule = UnstuckRule {
        id: f.string("id"),
        harness: f.value("harness", "*").into(),
        match_regex: f.string("match"),
        action: f.value("action", "keys").into(),
        payload: f.string("payload"),
        cooldown_ms: f.number("cooldown-ms", 5000)?,
        max_retries: f.number("max-retries", 3)?,
        notify_supervisor: f.boolean("notify-supervisor", false),
        match_when_modal: f.boolean("match-when-modal", false),
        suggested_action: f.string("suggested-action"),
    };
    if rule.id.is_empty()
        || rule.match_regex.is_empty()
        || rule.cooldown_ms < 0
        || rule.max_retries < 0
        || !["text", "keys", "continue", "notify_supervisor"].contains(&rule.action.as_str())
    {
        return Err(CliError::args("invalid_unstuck_rule"));
    }
    Ok(rule)
}

pub(crate) fn render_guide(state: Option<&State>, execution: &str) -> String {
    let default = State::default();
    let s = state.unwrap_or(&default);
    let execution = if s.execution.is_empty() {
        execution
    } else {
        &s.execution
    };
    let access = s.access_mode.unwrap_or_default();
    let backend = s.interactive_backend.unwrap_or_default();
    let delivery = s.interactive_delivery.unwrap_or_default();
    let mode = s.mode.unwrap_or_default();
    let tier2_line = if delivery == WireInteractiveDelivery::WaitOnly {
        "Tier 2: disabled (interactive_delivery=wait_only; notices stay queued until a Tier 1 wait subscriber claims them, with zero PTY writes)."
    } else {
        "Tier 2: when no wait subscriber is connected, interactive delivery uses an atomic paste after the empty-input draft guard (deferred for 15s after attached human input)."
    };
    let mut text = format!(
        "Sanctuary session: {execution}\nMode: {mode}; interactive backend: {backend}; interactive delivery: {delivery}; access: {access}\n\nhaligward-sanctuary guide --execution {execution}\nhaligward-sanctuary status --execution {execution}\nhaligward-sanctuary inspect --execution {execution}\n\nTier 1: haligward-sanctuary wait --execution {execution} --timeout 30m --format json\nWait delivers and ACKs notices out of band. Exit 0: delivery; 124: timeout; 1: host error; 2: invalid arguments.\n{tier2_line}\nUse enqueue/send --prompt TEXT; --urgent prioritizes the notice, and --interrupt implies urgent and preempts the active turn.\n"
    );
    if let Some(summary) = &s.startup_attachments
        && validate_startup_attachments(summary).is_ok()
    {
        text.push_str(&format!("\nAttachments: {}\n", summary.overall_status));
        if let Some(banner) = format_degraded_attachments_banner(execution, summary) {
            text.push_str(&format!("{banner}\n"));
        }
    }
    if access == WireAccessMode::Locked {
        text.push_str("External attach, prompts, and goals are locked; use the injected self-token for authorized self goals.\n");
    }
    text.push_str("\nCommands: start serve up list doctor guide status inspect features wait drain exec-loop enqueue send observe hold release stop request rules goal hooks reminders model freeze unfreeze switch-mode attach tls-fingerprint\nRemote: --remote HOST:PORT --identity KEY pins the host key via --server-key KEY|FILE or known_hosts (`tls-fingerprint` prints it).\nGoal: set --objective TEXT [--step 'objective::check-command'], status, advance/complete, clear.\nHooks: add/subscribe-supervisor, list, remove --id ID, clear. Default events: intervention_needed,goal_stalled,goal_completed.\nReminders: add --prompt TEXT (--every 30m | --after 1h | --on goal_step), list, remove, clear.\nFeatures: list, get KEY, set KEY VALUE. Attach detach chord: ctrl-] d; send the prefix twice for a literal byte.\n");
    if let Some(goal) = &s.goal {
        let total = goal.steps.len().max(1);
        let step_num = usize::try_from(goal.current_index)
            .ok()
            .map_or(1, |i| i.saturating_add(1))
            .clamp(1, total);
        let objective = goal.active_objective();
        if goal.completed {
            text.push_str(&format!(
                "\nGoal: {} ({}; completed; step {}/{})\n",
                objective, goal.state, step_num, total
            ));
        } else {
            text.push_str(&format!(
                "\nGoal: {} ({}; step {}/{})\n",
                objective, goal.state, step_num, total
            ));
        }
    }
    text
}
async fn guide(args: &[String]) -> Result<u8> {
    let f = parse(args, COMMON, "")?;
    let execution = execution(&f);
    let timeout = timeout(&f, "3s", false)?;
    let state = if execution.is_empty() && f.optional("socket").is_none() {
        None
    } else {
        Some(status(&client(&f, timeout)?).await?.state)
    };
    let execution = if execution.is_empty() {
        "default"
    } else {
        &execution
    };
    let text = transport::render_guide(state.as_ref(), &home(&f), execution);
    print!(
        "{}",
        if text.is_empty() {
            render_guide(state.as_ref(), execution)
        } else {
            text
        }
    );
    Ok(0)
}
pub(crate) fn doctor_exit(report: &DoctorReport, strict: bool) -> u8 {
    u8::from(report.error_count > 0 || strict && report.warn_count > 0)
}
async fn doctor(args: &[String]) -> Result<u8> {
    let f = parse(
        args,
        "home execution session timeout runtime-provider",
        "active-only check-clis json strict",
    )?;
    let report = transport::run_doctor(DoctorOptions {
        home_dir: home(&f),
        execution: f.optional("execution"),
        active_only: f.boolean("active-only", false),
        check_clis: f.boolean("check-clis", true),
        timeout: timeout(&f, "500ms", false)?,
        runtime_provider: provider(&f),
    })
    .await?;
    if f.boolean("json", false) {
        println!("{}", to_go_json_pretty(&report)?);
    } else {
        println!(
            "Sanctuary Doctor: {} (home={} sessions={} active={} errors={} warnings={})",
            if report.error_count > 0 {
                "UNHEALTHY"
            } else if report.warn_count > 0 {
                "WARN"
            } else {
                "OK"
            },
            report.home_dir,
            report.sessions_total,
            report.active_sessions,
            report.error_count,
            report.warn_count
        );
        for finding in report.findings.iter() {
            println!(
                "{} {} {}: {}",
                finding.severity, finding.execution, finding.code, finding.detail
            );
            if !finding.hint.is_empty() {
                println!("  {}", finding.hint);
            }
        }
    }
    Ok(doctor_exit(&report, f.boolean("strict", false)))
}
pub(crate) fn provider(f: &Flags) -> Option<String> {
    f.optional("runtime-provider").or_else(|| {
        let env = first_env(&[
            "HALIGWARD_RUNTIME_PROVIDER",
            "ARCHON_RUNTIME_PROVIDER",
            "CURATOR_RUNTIME_PROVIDER",
        ]);
        (!env.is_empty()).then_some(env)
    })
}
/// Initial wait for a piped `up` request on stdin.
const UP_STDIN_PROBE: Duration = Duration::from_millis(50);
/// Once request bytes arrive, how long split writes may take to complete.
const UP_STDIN_COMPLETE: Duration = Duration::from_millis(500);

/// True when stdin is a pipe/FIFO (never a TTY, `/dev/null` or a file) that
/// starts delivering within [`UP_STDIN_PROBE`] and then, within
/// [`UP_STDIN_COMPLETE`] and at most `MAX_RUNTIME_PROVIDER_RESPONSE` bytes,
/// a JSON object with a `launch_specs` key: the structured request
/// `haligward up` sends.
fn piped_launch_specs_request() -> bool {
    use std::os::{fd::AsFd, unix::fs::FileTypeExt};
    let Ok(fd) = std::io::stdin().as_fd().try_clone_to_owned() else {
        return false;
    };
    let file = std::fs::File::from(fd);
    if !file.metadata().is_ok_and(|m| m.file_type().is_fifo()) {
        return false;
    }
    // O_NONBLOCK lives on the open file description shared with stdin: a
    // read after `poll` can then never block (another reader may drain the
    // pipe in between). The caller's mode is restored afterwards.
    let Some(restore) = set_nonblocking(&file) else {
        return false;
    };
    let raw = read_pipe_window(&file, UP_STDIN_PROBE, UP_STDIN_COMPLETE, MAX_RUNTIME_PROVIDER_RESPONSE);
    restore_flags(&file, restore);
    serde_json::from_slice::<Value>(&raw)
        .is_ok_and(|v| v.as_object().is_some_and(|o| o.contains_key("launch_specs")))
}

/// Sets `O_NONBLOCK` on `file` and returns its previous status flags.
fn set_nonblocking(file: &std::fs::File) -> Option<nix::fcntl::OFlag> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::os::fd::AsRawFd;
    let flags = OFlag::from_bits_truncate(fcntl(file.as_raw_fd(), FcntlArg::F_GETFL).ok()?);
    fcntl(file.as_raw_fd(), FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).ok()?;
    Some(flags)
}

/// Restores status flags saved by [`set_nonblocking`].
fn restore_flags(file: &std::fs::File, flags: nix::fcntl::OFlag) {
    use std::os::fd::AsRawFd;
    let _ = nix::fcntl::fcntl(file.as_raw_fd(), nix::fcntl::FcntlArg::F_SETFL(flags));
}

/// Reads a pipe on the calling thread without ever blocking past its
/// windows: every `read` follows a `poll` that reported the pipe readable
/// (data or hang-up), and on a non-blocking descriptor a read that finds
/// the pipe drained after all (`WouldBlock`) goes back to the
/// deadline-bounded `poll`, so an open but silent pipe leaves no blocked
/// reader behind. Nothing within `probe` yields no bytes; after the first
/// bytes the window becomes `complete` (split writes) and EOF ends it early.
/// More than `cap` bytes yields no bytes.
pub(crate) fn read_pipe_window(file: &std::fs::File, probe: Duration, complete: Duration, cap: usize) -> Vec<u8> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let mut deadline = std::time::Instant::now() + probe;
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        let wait = PollTimeout::from(u16::try_from(left.as_millis()).unwrap_or(u16::MAX));
        let mut fds = [PollFd::new(file.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, wait) {
            Ok(0) => break,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
        let ready = fds
            .first()
            .and_then(|fd| fd.revents())
            .is_some_and(|r| r.intersects(PollFlags::POLLIN | PollFlags::POLLHUP));
        if !ready {
            break;
        }
        match (&*file).read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.is_empty() {
                    deadline = std::time::Instant::now() + complete;
                }
                raw.extend_from_slice(buf.get(..n).unwrap_or_default());
                if raw.len() > cap {
                    return Vec::new();
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) => continue,
            Err(_) => break,
        }
    }
    raw
}

const UP_VALUE_FLAGS: &[&str] = &[
    "home",
    "seat",
    "tag",
    "backend",
    "timeout",
    "runtime-provider",
    "haligward-bin",
];

/// Reads the reporting flags even when the full argument list is invalid.
fn up_reporting_flag<'a>(args: &'a [String], name: &str, boolean: bool) -> Option<&'a str> {
    let mut value = None;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if argument == "--" {
            break;
        }
        let Some(flag) = argument.strip_prefix("--").or_else(|| argument.strip_prefix('-')) else {
            index += 1;
            continue;
        };
        let (flag, inline) = flag.split_once('=').map_or((flag, None), |(key, val)| (key, Some(val)));
        if flag == name {
            value = if boolean {
                Some(inline.unwrap_or("true"))
            } else {
                inline.or_else(|| args.get(index + 1).map(String::as_str))
            };
        }
        if inline.is_none() && UP_VALUE_FLAGS.contains(&flag) {
            index += 2;
        } else {
            index += 1;
        }
    }
    value
}

fn up_error_with_seats(
    home_dir: &std::path::Path,
    dry_run: bool,
    seats: &[transport::UpSeatResult],
    error: &CliError,
) -> Result<u8> {
    let (code, message) = error.message.split_once(": ").unwrap_or((&error.message, &error.message));
    emit(&json!({
        "home_dir": home_dir.to_string_lossy(),
        "dry_run": dry_run,
        "ok": false,
        "error": code,
        "message": message,
        "seats": seats,
    }))?;
    Ok(error.exit)
}

fn up_error(home_dir: &std::path::Path, dry_run: bool, error: &CliError) -> Result<u8> {
    up_error_with_seats(home_dir, dry_run, &[], error)
}

fn up_json_requested(args: &[String]) -> bool {
    match up_reporting_flag(args, "json", true) {
        Some(val) => parse_bool(val).unwrap_or(true),
        None => piped_launch_specs_request(),
    }
}

fn up_argument_error(args: &[String], error: &CliError) -> Result<u8> {
    let home_dir = up_reporting_flag(args, "home", false)
        .filter(|val| !val.is_empty())
        .map_or_else(store::default_home_dir, PathBuf::from);
    let dry_run = up_reporting_flag(args, "dry-run", true)
        .and_then(|val| parse_bool(val).ok())
        .unwrap_or(false);
    up_error(&home_dir, dry_run, error)
}

/// Handles a process argument decoding failure before the command dispatcher.
pub fn up_utf8_error(args: &[std::ffi::OsString], error: &CliError) -> Result<Option<u8>> {
    let Some((command, args)) = args.split_first() else {
        return Ok(None);
    };
    if command != "up" {
        return Ok(None);
    }
    let args: Vec<_> = args.iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
    if up_json_requested(&args) {
        return up_argument_error(&args, error).map(Some);
    }
    Ok(None)
}

async fn plan_up(f: &Flags, home_dir: &std::path::Path, dry_run: bool, fresh: bool) -> Result<Vec<transport::UpSeatResult>> {
    if f.positional.len() > 1 || !f.positional.is_empty() && f.has("seat") {
        return Err(CliError::args("invalid_seat_arguments"));
    }
    let seats = f
        .optional("seat")
        .or_else(|| f.positional.first().cloned())
        .into_iter()
        .collect::<Vec<_>>();
    if f.boolean("all", false) && !seats.is_empty() {
        return Err(CliError::args("invalid_seat_selection"));
    }
    // `--runtime-provider` is accepted as a compatibility no-op: seats always
    // launch `haligward run`, never a provider's `up --once`.
    transport::run_up(UpOptions {
        home_dir: home_dir.to_path_buf(),
        seats,
        all: f.boolean("all", false),
        tag: f.optional("tag"),
        backend: f
            .optional("backend")
            .map(|b| enum_flag(&b, "unsupported_interactive_backend"))
            .transpose()?,
        restart: f.boolean("restart", false),
        fresh,
        dry_run,
        timeout: timeout(f, "500ms", false)?,
        haligward_bin: f.get("haligward-bin").map(str::to_owned),
    })
    .await
    .map_err(|e| match e.code() {
        "invalid_haligward_bin" | "invalid_seat_name" | "invalid_request" => {
            CliError::args(e.to_string())
        }
        _ => e.into(),
    })
}

async fn up(args: &[String]) -> Result<u8> {
    let json = up_json_requested(args);
    let f = match Flags::parse(
        args,
        "home seat tag backend timeout runtime-provider haligward-bin",
        "all restart fresh reset-resume dry-run json",
    ) {
        Ok(flags) => flags,
        Err(error) if json => return up_argument_error(args, &error),
        Err(error) => return Err(error),
    };
    let json = f.boolean("json", json);
    let home_dir = home(&f);
    let dry_run = f.boolean("dry-run", false);
    let fresh = f.boolean("fresh", false) || f.boolean("reset-resume", false);
    let results = match plan_up(&f, &home_dir, dry_run, fresh).await {
        Ok(results) => results,
        Err(error) if json => return up_error(&home_dir, dry_run, &error),
        Err(error) => return Err(error),
    };
    if json {
        if let Some(refused) = results.iter().find(|seat| !seat.ok && (seat.action == "error" || matches!(seat.code.as_str(),
            "invalid_seat_launch_spec" | "seat_launch_spec_not_found" | "headless_plan_not_found" | "invalid_interactive_backend" | "invalid_haligward_bin"
        ))) {
            return up_error_with_seats(
                &home_dir,
                dry_run,
                &results,
                &CliError::runtime(format!("{}: {}", refused.code, refused.message)),
            );
        }
        #[derive(Serialize)]
        struct UpReport<'a> {
            home_dir: &'a std::path::Path,
            dry_run: bool,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            fresh: bool,
            seats: &'a [transport::UpSeatResult],
        }
        for r in &results {
            if let Some(skip) = &r.quarantine_skipped {
                warn_quarantine_skipped(&r.seat, skip);
            }
        }
        match to_go_json_pretty(&UpReport {
            home_dir: &home_dir,
            dry_run,
            fresh,
            seats: &results,
        }) {
            Ok(report) => println!("{report}"),
            Err(error) => return up_error(&home_dir, dry_run, &CliError::runtime(format!("invalid_frame: {error}"))),
        }
    } else {
        if results.is_empty() {
            println!(
                "haligward-sanctuary up: no declarative seats found under {}/sessions/*/launch.json",
                home_dir.display()
            );
        }
        for r in &results {
            if let Some(skip) = &r.quarantine_skipped {
                warn_quarantine_skipped(&r.seat, skip);
            }
            warn_startup_attachments(&r.seat, r.startup_attachments.as_ref());
            if !r.ok {
                eprintln!(
                    "[ERROR] {}: {}{}",
                    r.seat,
                    r.code,
                    if r.message.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", r.message)
                    }
                );
            } else {
                let label = match r.action.as_str() {
                    "already_running" | "running" => "RUNNING",
                    "dry_run" | "dry-run" => "DRY-RUN",
                    "restarted" => "RESTARTED",
                    _ => "STARTED",
                };
                println!(
                    "[{label}] {}{}",
                    r.seat,
                    if r.message.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", r.message)
                    }
                );
            }
        }
    }
    Ok(u8::from(results.iter().any(|r| !r.ok)))
}

pub(crate) fn wait_output(result: WaitResult, format: &str) -> Result<(u8, String)> {
    if format != "json" && format != "text" {
        return Err(CliError::args("invalid_wait_format"));
    }
    match result {
        WaitResult::Timeout { state } => Ok((
            124,
            if format == "json" {
                format!(
                    "{}\n",
                    to_go_json(
                        &json!({"code":"timeout","execution":state.execution,"count":0,"items":[]})
                    )?
                )
            } else {
                String::new()
            },
        )),
        WaitResult::Delivered { delivery, state } => {
            let text = if format == "json" {
                format!(
                    "{}\n",
                    to_go_json(
                        &json!({"code":"ok","execution":state.execution,"delivery_id":delivery.delivery_id,"count":delivery.items.len(),"items":delivery.items,"combined":delivery.combined})
                    )?
                )
            } else {
                delivery
                    .items
                    .iter()
                    .map(|item| {
                        format!(
                            "{}{}{}\n",
                            if item.urgent { "[URGENT] " } else { "" },
                            if item.source.is_empty() {
                                String::new()
                            } else {
                                format!("[{}] ", item.source)
                            },
                            item.prompt
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((0, text))
        }
    }
}
const DEFAULT_WAIT_IO_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn wait_client_and_deadline(f: &Flags) -> Result<(ControlClient, Duration)> {
    let deadline = timeout(f, "0", true)?;
    let client = client(f, DEFAULT_WAIT_IO_TIMEOUT)?;
    Ok((client, deadline))
}

fn write_and_flush(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

async fn drain(args: &[String]) -> Result<u8> {
    let f = parse(args, &format!("{COMMON} format"), "")?;
    let format = f.value("format", "json").trim().to_ascii_lowercase();
    if !["json", "text"].contains(&format.as_str()) {
        return Err(CliError::args("invalid_wait_format"));
    }
    let client = client(&f, timeout(&f, "5s", false)?)?;
    match client.drain_begin(&execution(&f)).await? {
        Ok(offer) => {
            let (code, text) = wait_output(
                WaitResult::Delivered {
                    delivery: offer.delivery().clone(),
                    state: offer.state().clone(),
                },
                &format,
            )?;
            // Flush output BEFORE ACKing so a stdout error or crash never drops items.
            write_and_flush(&text)?;
            let _ = offer.ack().await?;
            Ok(code)
        }
        Err(state) => {
            if format == "json" {
                let line = format!(
                    "{}\n",
                    to_go_json(&json!({
                        "code": "empty",
                        "execution": state.execution,
                        "count": 0,
                        "items": []
                    }))?
                );
                write_and_flush(&line)?;
            }
            Ok(0)
        }
    }
}

async fn wait(args: &[String]) -> Result<u8> {
    let f = parse(args, &format!("{COMMON} format"), "stream subscribe")?;
    let format = f.value("format", "json").trim().to_ascii_lowercase();
    if !["json", "text"].contains(&format.as_str()) {
        return Err(CliError::args("invalid_wait_format"));
    }
    let (client, deadline) = wait_client_and_deadline(&f)?;
    if f.boolean("stream", false) || f.boolean("subscribe", false) {
        let mut stream = client.wait_stream(&execution(&f), deadline).await?;
        if format == "json" {
            let armed = format!(
                "{}\n",
                to_go_json(&json!({
                    "code": "armed",
                    "execution": stream.armed_state().execution
                }))?
            );
            write_and_flush(&armed)?;
        }
        while let Some(event) = stream.next_event().await? {
            match event {
                WaitStreamEvent::Batch { delivery, state } => {
                    let delivery_id = delivery.delivery_id.clone();
                    let (_, text) =
                        wait_output(WaitResult::Delivered { delivery, state }, &format)?;
                    // Print & flush BEFORE sending WaitAck so the consumer records
                    // every batch before the host removes it.
                    write_and_flush(&text)?;
                    let _ = stream.ack(&delivery_id).await?;
                }
                WaitStreamEvent::Timeout { state } => {
                    let (code, text) = wait_output(WaitResult::Timeout { state }, &format)?;
                    write_and_flush(&text)?;
                    return Ok(code);
                }
            }
        }
        return Ok(0);
    }
    let result = client.wait(&execution(&f), deadline).await?;
    let (code, text) = wait_output(result, &format)?;
    write_and_flush(&text)?;
    Ok(code)
}
fn csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn read_prompt_stdin(reader: &mut dyn Read) -> Result<String> {
    let mut raw = Vec::new();
    reader
        .take(MAX_NOTICE_PAYLOAD as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_NOTICE_PAYLOAD {
        return Err(CliError::args("payload_too_large"));
    }
    if raw.contains(&0) {
        return Err(CliError::args("invalid_notice"));
    }
    let text = String::from_utf8(raw).map_err(|_| CliError::args("invalid_utf8_prompt"))?;
    let normalized = if let Some(stripped) = text.strip_suffix("\r\n") {
        stripped.to_owned()
    } else if let Some(stripped) = text.strip_suffix('\n') {
        stripped.to_owned()
    } else {
        text
    };
    if normalized.trim().is_empty() {
        return Err(CliError::args("empty_prompt"));
    }
    Ok(normalized)
}

/// Parse and validate before contacting a host. Tests inspect the actual DTO
/// used by dispatch; status supplies execution/epoch immediately before send.
pub(crate) fn rpc_request(command: &str, args: &[String]) -> Result<(Flags, Request)> {
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    rpc_request_with_stdin(command, args, &mut locked)
}

pub(crate) fn rpc_request_with_stdin(
    command: &str,
    args: &[String],
    stdin: &mut dyn Read,
) -> Result<(Flags, Request)> {
    let (sub, args) = if matches!(command, "goal" | "hooks" | "reminders" | "model") {
        subcommand(args)?
    } else {
        ("", args)
    };
    let (extra, booleans, op) = match (command, sub) {
        ("status", _) => ("", "", "status"),
        ("observe", _) => ("offset", "", "observe"),
        ("enqueue" | "send", _) => (
            "id ref prompt coalesce-key",
            "urgent interrupt prompt-stdin",
            "enqueue",
        ),
        ("hold", _) => ("", "", "hold"),
        ("release", _) => ("", "", "release"),
        ("stop", _) => ("", "", "stop"),
        ("switch-mode", _) => ("mode interactive-backend", "", "switch_mode"),
        ("goal", "set") => (
            "self-token objective check-cmd axiloom-story step grace-ms max-nudges",
            "",
            "goal.set",
        ),
        ("goal", "status") => ("self-token", "", "goal.status"),
        ("goal", "advance" | "complete") => ("self-token", "", "goal.advance"),
        ("goal", "clear") => ("self-token", "", "goal.clear"),
        ("hooks", "add" | "subscribe-supervisor") => (
            "id on notify-execution notify-socket target-socket tmux command prompt",
            "once repeatable",
            "hook.add",
        ),
        ("hooks", "list") => ("", "", "hook.list"),
        ("hooks", "remove") => ("id", "", "hook.remove"),
        ("hooks", "clear") => ("", "", "hook.clear"),
        ("reminders", "add") => ("id prompt every after on", "once", "reminder.add"),
        ("reminders", "list") => ("", "", "reminder.list"),
        ("reminders", "remove") => ("id", "", "reminder.remove"),
        ("reminders", "clear") => ("", "", "reminder.clear"),
        ("model", "set") => ("vendor model reasoning revert-on", "", "model.set"),
        ("model", "status") => ("", "", "model.status"),
        ("model", "revert") => ("", "", "model.revert"),
        _ => return Err(CliError::args(format!("unknown_{command}_subcommand"))),
    };
    let remote = if matches!(
        command,
        "status" | "observe" | "enqueue" | "send" | "hold" | "release" | "stop"
    ) {
        REMOTE
    } else {
        COMMON
    };
    let f = parse(args, &format!("{remote} {extra}"), booleans)?;
    let mut req = Request {
        op: op.into(),
        ..Default::default()
    };
    if command == "goal" {
        req.self_token = f
            .get("self-token")
            .map(str::to_owned)
            .unwrap_or_else(|| first_env(SELF_TOKEN_ENV));
    }
    match op {
        "enqueue" => {
            let coalesce_key = f.string("coalesce-key");
            let keyed = !coalesce_key.is_empty();
            if keyed {
                CoalesceKey::parse(&coalesce_key).map_err(CliError::args)?;
                if f.optional("id").is_some() {
                    return Err(CliError::args("conflicting_id_and_coalesce_key"));
                }
            }
            let prompt_stdin = f.boolean("prompt-stdin", false);
            let (prompt, reference, preserve_prompt) = if prompt_stdin {
                if f.has("prompt") || f.has("ref") {
                    return Err(CliError::args("conflicting_prompt_input"));
                }
                (read_prompt_stdin(stdin)?, String::new(), true)
            } else {
                let prompt = f.string("prompt");
                let reference = f.string("ref");
                if keyed && !prompt.is_empty() && !reference.is_empty() {
                    return Err(CliError::args("conflicting_prompt_input"));
                }
                (prompt, reference, false)
            };
            let id = if keyed {
                String::new()
            } else {
                f.optional("id").unwrap_or_else(|| {
                    format!(
                        "msg-{}",
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos()
                    )
                })
            };
            let interrupt = f.boolean("interrupt", false);
            let urgent = if keyed {
                f.boolean("urgent", false)
            } else {
                f.boolean("urgent", false) || interrupt
            };
            req.notice = Notice {
                id,
                reference,
                prompt,
                urgent,
                interrupt,
                coalesce_key,
                coalesced_count: 0,
                preserve_prompt,
            };
        }
        "observe" => {
            req.offset = f.number("offset", 0)?;
            if req.offset < 0 {
                return Err(CliError::args("invalid_offset"));
            }
        }
        "goal.set" => {
            let steps = f
                .all("step")
                .iter()
                .map(|s| {
                    let (objective, check) = s.split_once("::").unwrap_or((s, ""));
                    GoalStep {
                        objective: objective.trim().into(),
                        check_cmd: check.trim().into(),
                        ..Default::default()
                    }
                })
                .collect::<Vec<_>>();
            let grace_ms = f.number("grace-ms", 500)?;
            let max_nudges = f.number("max-nudges", 10)?;
            if grace_ms < 0
                || max_nudges < 0
                || steps.iter().any(|s| s.objective.is_empty())
                || steps.is_empty() && f.string("objective").trim().is_empty()
            {
                return Err(CliError::args("invalid_goal_objective"));
            }
            req.goal = Some(GoalControl {
                objective: f.string("objective"),
                check_cmd: f.string("check-cmd"),
                axiloom_story: f.string("axiloom-story"),
                steps: steps.into(),
                grace_ms,
                max_nudges,
                ..Default::default()
            });
        }
        "hook.add" => {
            let mut id = f.string("id");
            if id.is_empty() && sub == "subscribe-supervisor" {
                let supervisor = f
                    .optional("notify-execution")
                    .or_else(|| f.optional("tmux"))
                    .unwrap_or_else(|| "supervisor".into());
                id = format!("sup-{supervisor}-"); // execution is appended after status
            }
            req.hook = Some(WakeHook {
                id,
                events: csv(f.value("on", "intervention_needed,goal_stalled,goal_completed"))
                    .into(),
                target_execution: f.string("notify-execution"),
                target_socket: f.string("notify-socket"),
                tmux_session: f.string("tmux"),
                command: f.string("command"),
                prompt_template: f.string("prompt"),
                once: f.boolean("once", false) || !f.boolean("repeatable", true),
                ..Default::default()
            });
        }
        "hook.remove" => {
            req.hook_id = f
                .optional("id")
                .ok_or_else(|| CliError::args("hook_id_required"))?
        }
        "reminder.add" => {
            req.reminder = Some(Reminder {
                id: f.string("id"),
                prompt: f.string("prompt"),
                every_seconds: reminder_seconds(f.value("every", "0"))?,
                after_seconds: reminder_seconds(f.value("after", "0"))?,
                trigger_event: f.string("on"),
                once: f.boolean("once", false),
                enabled: true,
                ..Default::default()
            });
        }
        "reminder.remove" => {
            req.reminder_id = f
                .optional("id")
                .ok_or_else(|| CliError::args("reminder_id_required"))?
        }
        "model.set" => {
            req.model_ctrl = Some(ModelSwitchControl {
                vendor: f.string("vendor"),
                model: f.string("model"),
                reasoning: f.string("reasoning"),
                revert_on_event: f.string("revert-on"),
            })
        }
        "switch_mode" => {
            req.mode = enum_flag::<WireMode>(f.value("mode", ""), "unsupported_mode")?.to_string();
            if let Some(b) = f.optional("interactive-backend") {
                req.interactive_backend =
                    enum_flag::<WireInteractiveBackend>(&b, "unsupported_interactive_backend")?
                        .to_string();
            }
        }
        _ => (),
    }
    Ok((f, req))
}
async fn rpc(command: &str, args: &[String]) -> Result<u8> {
    let (f, mut req) = rpc_request(command, args)?;
    let timeout = timeout(&f, "5s", false)?;
    if timeout > Duration::from_secs(60) {
        return Err(CliError::args("invalid_timeout"));
    }
    let client = client(&f, timeout)?;
    if !matches!(req.op.as_str(), "status" | "observe") {
        let st = status(&client).await?.state;
        req.execution = st.execution;
        req.epoch = st.epoch;
        if let Some(hook) = &mut req.hook
            && args.first().is_some_and(|s| s == "subscribe-supervisor")
            && f.string("id").is_empty()
        {
            hook.id.push_str(&req.execution);
        }
        match req.op.as_str() {
            "hook.list" => {
                emit(&st.wake_hooks)?;
                return Ok(0);
            }
            "reminder.list" => {
                emit(
                    &json!({"reminders":st.reminders,"pending_interactive":st.pending_interactive}),
                )?;
                return Ok(0);
            }
            "model.status" => {
                emit(
                    &json!({"selection":st.selection,"saved_selection":st.saved_selection,"revert_on_event":st.revert_on_event}),
                )?;
                return Ok(0);
            }
            _ => (),
        }
    }
    let response = client.request(&req).await?;
    if matches!(req.op.as_str(), "goal.status" | "goal.advance") {
        emit(&compact_goal_response(&response, &req.execution))?;
    } else {
        emit(&response)?;
    }
    Ok(response_exit(&response))
}
pub(crate) fn compact_goal_response(response: &Response, fallback_execution: &str) -> Value {
    let execution = if response.state.execution.is_empty() {
        fallback_execution
    } else {
        response.state.execution.as_str()
    };
    let goal = response.state.goal.as_ref().map(|g| {
        let mut value = serde_json::to_value(g).unwrap_or(Value::Null);
        if let Some(obj) = value.as_object_mut() {
            obj.insert("completed".to_owned(), Value::Bool(g.completed));
        }
        value
    });
    json!({
        "code": response.code,
        "execution": execution,
        "goal": goal,
    })
}
pub(crate) fn inspection(response: &Response, features: &Features) -> Value {
    let s = &response.state;
    let mut view = json!({"code":response.code,"execution":s.execution,"mode":s.mode,
        "interactive_backend":s.interactive_backend.or(features.interactive_backend).unwrap_or_default(),
        "interactive_scrollback_lines":if s.interactive_scrollback_lines > 0 { s.interactive_scrollback_lines } else { features.interactive_scrollback_lines },
        "interactive_scroll_mode":s.interactive_scroll_mode.or(features.interactive_scroll_mode).unwrap_or_default(),
        "interactive_detach_key":if s.interactive_detach_key.is_empty() { &features.interactive_detach_key } else { &s.interactive_detach_key },
        "interactive_delivery":s.interactive_delivery.or(features.interactive_delivery).unwrap_or_default(),
        "tmux_session":s.tmux_session,"native_session":s.native_session,"access_mode":s.access_mode,"runner_pid":s.runner_pid,"wait_subscribers":s.wait_subscribers,
        "pending_interactive_count":s.pending_interactive.len(),"frozen":s.frozen,"features":s.features,"state":s});
    if let Some(summary) = &s.startup_attachments {
        view["startup_attachments"] = json!(summary);
    }
    if !s.ingress.is_empty() {
        view["ingress"] = json!(s.ingress);
    }
    view
}
async fn freeze(command: &str, args: &[String]) -> Result<u8> {
    let f = parse(args, &format!("{COMMON} except reason"), "all include-tmux")?;
    let all = f.boolean("all", false);
    if all && (f.has("execution") || f.has("socket")) || !all && f.has("except") {
        return Err(CliError::args("invalid_freeze_selection"));
    }
    let deadline = timeout(&f, "5s", false)?;
    if all {
        let except = csv(f.value("except", ""));
        let result = if command == "freeze" {
            transport::freeze_fleet(
                &home(&f),
                &except,
                f.value("reason", "operator_vpn_switch"),
                f.boolean("include-tmux", true),
                deadline,
            )
            .await?
        } else {
            transport::unfreeze_fleet(
                &home(&f),
                &except,
                f.boolean("include-tmux", true),
                deadline,
            )
            .await?
        };
        emit(&result)?;
        return Ok(u8::from(
            result
                .get("code")
                .and_then(Value::as_str)
                .is_some_and(|s| s != "ok"),
        ));
    }
    let client = client(&f, deadline)?;
    let st = status(&client).await?.state;
    let response = client
        .request(&Request {
            op: command.into(),
            execution: st.execution,
            epoch: st.epoch,
            reason: if command == "freeze" {
                f.value("reason", "operator_vpn_switch").into()
            } else {
                f.string("reason")
            },
            ..Default::default()
        })
        .await?;
    emit(
        &json!({"code":response.code,"operation":command,"sessions":[{"execution":response.state.execution,"code":response.code,"frozen":response.state.frozen,"freeze_reason":response.state.freeze_reason,"frozen_pids":response.state.frozen_pids}],"standalone_tmux":null}),
    )?;
    Ok(response_exit(&response))
}
fn warn_quarantine_skipped(seat: &str, skip: &transport::QuarantineSkipped) {
    let conv = if skip.conversation_id.trim().is_empty() {
        "<unknown>"
    } else {
        skip.conversation_id.trim()
    };
    let reason = if skip.reason.trim().is_empty() {
        "unknown"
    } else {
        skip.reason.trim()
    };
    let at = if skip.quarantined_at.trim().is_empty() {
        "unknown"
    } else {
        skip.quarantined_at.trim()
    };
    eprintln!(
        "[WARN] {seat}: skipped --continue/--resume because runtime.json quarantined {conv} (reason={reason}, at={at}); starting fresh session (--resume new); clear with: haligward up {seat} --fresh --attach"
    );
}

fn warn_startup_attachments(seat: &str, summary: Option<&StartupAttachments>) {
    if let Some(banner) = summary.and_then(|sa| format_degraded_attachments_banner(seat, sa)) {
        eprintln!("{banner}");
    }
}

async fn attach(args: &[String]) -> Result<u8> {
    let f = parse(
        args,
        &format!("{REMOTE} interactive-backend scroll-mode detach-key osc7501"),
        "",
    )?;
    let osc_mode = f
        .optional("osc7501")
        .map(|v| enum_flag::<terminal::Osc7501Mode>(&v, "invalid_osc7501_mode"))
        .transpose()?
        .unwrap_or_default();
    let client = client(&f, timeout(&f, "5s", false)?)?;
    let s = status(&client).await?.state;
    warn_startup_attachments(&s.execution, s.startup_attachments.as_ref());
    if s.access_mode == Some(WireAccessMode::Locked)
        || s.features.as_ref().is_some_and(|f| !f.external_attach)
    {
        return Err(CliError::runtime("access_locked"));
    }
    let global = store::load_global_config(home(&f))?.features;
    let backend = f
        .optional("interactive-backend")
        .map(|v| enum_flag::<WireInteractiveBackend>(&v, "unsupported_interactive_backend"))
        .transpose()?
        .or(s.interactive_backend)
        .or(global.interactive_backend)
        .unwrap_or_default();
    if backend == WireInteractiveBackend::Tmux {
        if f.has("remote") {
            return Err(CliError::args("tmux_remote_attach_unsupported"));
        }
        let session = if s.tmux_session.is_empty() {
            format!("sanctuary-{}", s.execution)
        } else {
            s.tmux_session.clone()
        };
        transport::run_tmux_attach(&session)?;
    } else {
        let scroll = f
            .optional("scroll-mode")
            .map(|v| enum_flag::<WireScrollMode>(&v, "unsupported_interactive_scroll_mode"))
            .transpose()?
            .or(s.interactive_scroll_mode)
            .or(global.interactive_scroll_mode)
            .unwrap_or_default();
        let key = f.optional("detach-key").unwrap_or({
            if s.interactive_detach_key.is_empty() {
                global.interactive_detach_key
            } else {
                s.interactive_detach_key
            }
        });
        let unstuck_cfg = f
            .has("home")
            .then(|| rules_config_in_home(&home(&f), true));
        terminal::attach(&client, &s.execution, scroll, &key, osc_mode, unstuck_cfg.as_deref()).await?;
    }
    Ok(0)
}

async fn exec_loop_cmd(args: &[String]) -> Result<u8> {
    let f = Flags::parse(
        args,
        &format!(
            "{COMMON} state-dir turn-timeout wait-timeout supervisor supervisor-socket pass-env"
        ),
        "flush-dead-letters",
    )?;
    let state_dir = f
        .optional("state-dir")
        .map(PathBuf::from)
        .ok_or_else(|| CliError::args("invalid_state_directory"))?;
    let io_timeout = timeout(&f, "5s", false)?;
    let turn_timeout = f.duration("turn-timeout", "90s")?;
    if turn_timeout.is_zero() {
        return Err(CliError::args("invalid_timeout"));
    }
    let wait_timeout = f.duration("wait-timeout", "30s")?;
    if wait_timeout.is_zero() {
        return Err(CliError::args("invalid_timeout"));
    }
    let home_dir = home(&f);
    let supervisor_execution = f.optional("supervisor");
    let supervisor_socket = f.optional("supervisor-socket").map(PathBuf::from);
    let pass_env: Vec<String> = f.all("pass-env").to_vec();
    for name in &pass_env {
        transport::validate_pass_env_name(name)
            .map_err(|e| CliError::args(e.code().to_owned()))?;
    }
    if f.boolean("flush-dead-letters", false) {
        f.no_positionals()?;
        let cfg = transport::ExecLoopConfig {
            execution: execution(&f),
            socket_path: f.optional("socket").map(PathBuf::from).unwrap_or_default(),
            state_dir,
            command: Vec::new(),
            turn_timeout,
            wait_timeout,
            io_timeout,
            supervisor_execution,
            supervisor_socket,
            pass_env,
            home_dir,
            retry_base_delay: Duration::from_secs(1),
        };
        let summary = transport::flush_dead_letters(&cfg).await?;
        emit(&summary)?;
        return Ok(0);
    }
    let exec = execution(&f);
    if exec.is_empty() {
        return Err(CliError::args("invalid_execution"));
    }
    if f.positional.is_empty() {
        return Err(CliError::args("invalid_exec_loop_command"));
    }
    let socket_path = if let Some(explicit) = f.optional("socket") {
        PathBuf::from(explicit)
    } else if f.has("home") {
        transport::resolve_exec_loop_socket(None, &home_dir, &exec)?
    } else {
        store::resolve_existing_host_socket(Some(&home_dir), &exec)?
    };
    store::validate_socket_path(&socket_path).map_err(|e| CliError::args(e.to_string()))?;
    let cfg = transport::ExecLoopConfig {
        execution: exec,
        socket_path,
        state_dir,
        command: f.positional.clone(),
        turn_timeout,
        wait_timeout,
        io_timeout,
        supervisor_execution,
        supervisor_socket,
        pass_env,
        home_dir,
        retry_base_delay: Duration::from_secs(1),
    };
    cfg.validate_for_run()
        .map_err(|e| CliError::args(e.code().to_owned()))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(s) = sigint.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        let _ = sig_tx.send(true);
    });
    let stats = transport::run_exec_loop(cfg, shutdown_rx).await?;
    emit(&stats)?;
    Ok(0)
}

#[cfg(test)]
mod tests;
