use crate::{EXECUTION_ENV, first_env_with};

const COMMON_FLAGS: &str = "home execution session socket timeout";
const REMOTE_FLAGS: &str =
    "home execution session socket timeout remote identity server-key known-hosts";
const START_FLAGS: &str = "home socket socket-group socket-mode runner state execution session supervisor supervisor-socket adapter mode interactive-backend interactive-delivery scrollback-lines scroll-mode detach-key cmd tmux-session runner-pid access listen unstuck-config notice-mode codex-policy input-state vendor model reasoning io-timeout native-release workspace poll-interval plan stop-signal runtime-provider haligward-bin startup-attachments";
const UP_FLAGS: &str = "home seat tag backend timeout runtime-provider haligward-bin";

pub(crate) fn is_help_token(arg: &str) -> bool {
    matches!(arg, "-h" | "--help" | "-help")
}

pub(crate) fn default_execution_label_with(lookup: impl Fn(&str) -> Option<String>) -> String {
    let env_exec = first_env_with(EXECUTION_ENV, lookup);
    if env_exec.is_empty() {
        "default".to_owned()
    } else {
        env_exec
    }
}

pub(crate) fn default_execution_label() -> String {
    default_execution_label_with(|key| std::env::var(key).ok())
}

/// Returns `true` iff `args` contains a standalone `-h`/`--help`/`-help` flag
/// before `--`, skipping values consumed by `value_flags` so invocations such
/// as `send --prompt --help` or `exec-loop ... -- child --help` are never
/// falsely intercepted.
pub(crate) fn has_help_flag(args: &[String], value_flags: &str) -> bool {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if is_help_token(arg) {
            return true;
        }
        if let Some(raw) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))
            && !raw.contains('=')
            && value_flags.split_whitespace().any(|f| f == raw)
        {
            let _ = iter.next();
        }
    }
    false
}

pub(crate) fn try_command_help(command: &str, args: &[String], execution: &str) -> Option<String> {
    if matches!(
        command,
        "goal" | "hooks" | "reminders" | "model" | "features" | "rules"
    ) {
        let first = args.first()?.as_str();
        if is_help_token(first) || first == "help" {
            let sub = args.get(1).map(String::as_str).filter(|s| !is_help_token(s));
            return render_subcommand_help(command, sub, execution)
                .or_else(|| render_subcommand_help(command, None, execution));
        }
        let vf = grouped_value_flags(command, first)?;
        if has_help_flag(&args[1..], vf) {
            return render_subcommand_help(command, Some(first), execution);
        }
        return None;
    }
    let vf = top_level_value_flags(command)?;
    if has_help_flag(args, vf) {
        return render_subcommand_help(command, None, execution);
    }
    None
}

fn grouped_value_flags(command: &str, sub: &str) -> Option<&'static str> {
    match (command, sub) {
        ("goal", "set") => Some("home execution session socket timeout self-token objective check-cmd axiloom-story step grace-ms max-nudges"),
        ("goal", "status" | "advance" | "complete" | "clear") => Some("home execution session socket timeout self-token"),
        ("hooks", "add" | "subscribe-supervisor") => Some("home execution session socket timeout id on notify-execution notify-socket target-socket tmux command prompt"),
        ("hooks", "remove") => Some("home execution session socket timeout id"),
        ("hooks", "list" | "clear") => Some(COMMON_FLAGS),
        ("reminders", "add") => Some("home execution session socket timeout id prompt every after on"),
        ("reminders", "remove") => Some("home execution session socket timeout id"),
        ("reminders", "list" | "clear") => Some(COMMON_FLAGS),
        ("model", "set") => Some("home execution session socket timeout vendor model reasoning revert-on"),
        ("model", "status" | "revert") => Some(COMMON_FLAGS),
        ("features", "list" | "get" | "set") => Some("home"),
        ("rules", "list") => Some("config home"),
        ("rules", "add") => Some("config home id harness match action payload cooldown-ms max-retries suggested-action"),
        ("rules", "test") => Some("config home harness text input"),
        _ => None,
    }
}

fn top_level_value_flags(command: &str) -> Option<&'static str> {
    match command {
        "start" | "serve" => Some(START_FLAGS),
        "up" => Some(UP_FLAGS),
        "list" => Some("home timeout"),
        "doctor" => Some("home execution session timeout runtime-provider"),
        "guide" => Some(COMMON_FLAGS),
        "wait" | "drain" => Some("home execution session socket timeout format"),
        "exec-loop" => Some("home execution session socket timeout state-dir turn-timeout wait-timeout supervisor supervisor-socket pass-env"),
        "request" => Some("socket timeout"),
        "inspect" | "status" | "hold" | "release" | "stop" => Some(REMOTE_FLAGS),
        "observe" => Some("home execution session socket timeout remote identity server-key known-hosts offset"),
        "enqueue" | "send" => Some("home execution session socket timeout remote identity server-key known-hosts id ref prompt coalesce-key"),
        "switch-mode" => Some("home execution session socket timeout mode interactive-backend"),
        "attach" => Some("home execution session socket timeout detach-key"),
        "freeze" | "unfreeze" => Some("home execution session socket timeout except reason"),
        "tls-fingerprint" => Some("home"),
        _ => None,
    }
}

pub(crate) fn render_subcommand_help(
    command: &str,
    sub: Option<&str>,
    execution: &str,
) -> Option<String> {
    let text = match (command, sub) {
        ("goal", None) => format!(
            "Usage: haligward-sanctuary goal <subcommand> [flags]\n\n\
             Subcommands:\n  \
             set       Set a single goal or multi-step GoalChain (--objective TEXT, --step 'obj[::check-cmd]')\n  \
             status    Show compact goal state for --execution {execution}\n  \
             advance   Advance active GoalChain step (or complete final step)\n  \
             complete  Alias for `goal advance`\n  \
             clear     Clear the active goal\n\n\
             Run `haligward-sanctuary goal <subcommand> --help` for flags.\n"
        ),
        ("goal", Some("set")) => format!(
            "Usage: haligward-sanctuary goal set --execution {execution} (--objective TEXT | --step 'objective[::check-cmd]' ...) [flags]\n\n\
             Flags:\n  \
             --objective TEXT      Goal objective (defaults to first --step when omitted)\n  \
             --step SPEC           Repeatable step (`objective` or `objective::check-cmd`)\n  \
             --check-cmd CMD       Completion check command for single-step goal\n  \
             --axiloom-story KEY   Optional Axiloom story reference\n  \
             --grace-ms N          Idle grace period before nudge (default: 500)\n  \
             --max-nudges N        Max continuation nudges before stalled (default: 10)\n  \
             --self-token TOKEN    Injected self-goal token (defaults to $HALIGWARD_SESSION_SELF_TOKEN)\n  \
             --execution NAME      Target session (default: $HALIGWARD_SESSION_EXECUTION)\n"
        ),
        ("goal", Some("status")) => format!(
            "Usage: haligward-sanctuary goal status --execution {execution} [--self-token TOKEN] [--timeout 5s]\n\n\
             Returns compact JSON (`code`, `execution`, `goal`) without dumping session `records`.\n"
        ),
        ("goal", Some("advance" | "complete")) => format!(
            "Usage: haligward-sanctuary goal advance|complete --execution {execution} [--self-token TOKEN] [--timeout 5s]\n\n\
             Advances the active GoalChain step (or completes the goal) and returns compact JSON (`code`, `execution`, `goal`).\n"
        ),
        ("goal", Some("clear")) => format!(
            "Usage: haligward-sanctuary goal clear --execution {execution} [--self-token TOKEN] [--timeout 5s]\n\n\
             Clears the active goal on the target session.\n"
        ),
        ("enqueue" | "send", None) => format!(
            "Usage: haligward-sanctuary {command} --execution {execution} (--prompt TEXT | --prompt-stdin | --ref REF) [flags]\n\n\
             Flags:\n  \
             --prompt TEXT         Prompt payload to enqueue\n  \
             --prompt-stdin        Read prompt payload from stdin (mutually exclusive with --prompt/--ref)\n  \
             --ref REF             External reference payload\n  \
             --coalesce-key KEY    Coalesce-to-latest key ([A-Za-z0-9._:-]{{1,128}}; incompatible with --id)\n  \
             --id ID               Explicit idempotency notice ID (unkeyed only)\n  \
             --urgent              Prioritize notice ahead of normal queue items\n  \
             --interrupt           Implies urgent and preempts active interactive turn\n  \
             --execution NAME      Target session (default: $HALIGWARD_SESSION_EXECUTION)\n"
        ),
        ("wait", None) => format!(
            "Usage: haligward-sanctuary wait --execution {execution} [--timeout 30m] [--format json|text] [--stream|--subscribe]\n\n\
             Receives queued interactive notices over host.sock with two-phase ACK.\n\
             Exit codes: 0 delivered, 124 timeout, 1 host error, 2 invalid arguments.\n"
        ),
        ("drain", None) => format!(
            "Usage: haligward-sanctuary drain --execution {execution} [--format json|text] [--timeout 5s]\n\n\
             Non-blocking single drain of currently queued interactive notices (returns code=empty when idle).\n"
        ),
        ("exec-loop", None) => format!(
            "Usage: haligward-sanctuary exec-loop --execution {execution} --state-dir DIR [--turn-timeout 90s] [--wait-timeout 30s] [--pass-env VAR ...] -- <cmd> [args...]\n\n\
             Stateless durable single-item consumer loop for `interactive_delivery=wait_only` sessions.\n\
             Use `--flush-dead-letters --state-dir DIR` to retry pending dead-letter escalations.\n"
        ),
        ("reminders", None) => format!(
            "Usage: haligward-sanctuary reminders <add|list|remove|clear> --execution {execution} [flags]\n\n\
             Subcommands:\n  \
             add     Schedule reminder (--prompt TEXT, --every 30m | --after 1h | --on EVENT, [--once], [--id ID])\n  \
             list    List active reminders and pending interactive queue\n  \
             remove  Remove reminder by --id ID\n  \
             clear   Clear all reminders\n"
        ),
        ("reminders", Some("add")) => format!(
            "Usage: haligward-sanctuary reminders add --execution {execution} --prompt TEXT (--every 30m | --after 1h | --on EVENT) [--once] [--id ID]\n"
        ),
        ("reminders", Some("list")) => format!(
            "Usage: haligward-sanctuary reminders list --execution {execution} [--timeout 5s]\n"
        ),
        ("reminders", Some("remove")) => format!(
            "Usage: haligward-sanctuary reminders remove --execution {execution} --id ID\n"
        ),
        ("reminders", Some("clear")) => format!(
            "Usage: haligward-sanctuary reminders clear --execution {execution}\n"
        ),
        ("hooks", None) => format!(
            "Usage: haligward-sanctuary hooks <add|subscribe-supervisor|list|remove|clear> --execution {execution} [flags]\n\n\
             Subcommands:\n  \
             add                   Register WakeHook (--on EVENTS, --notify-execution|--notify-socket|--command|--tmux, [--once|--repeatable])\n  \
             subscribe-supervisor  Shorthand for supervisor WakeHook subscription\n  \
             list                  List registered WakeHooks\n  \
             remove                Remove WakeHook by --id ID\n  \
             clear                 Clear all WakeHooks\n"
        ),
        ("hooks", Some("add" | "subscribe-supervisor")) => format!(
            "Usage: haligward-sanctuary hooks {sub} --execution {execution} [--id ID] [--on EVENTS] [--notify-execution SEAT | --notify-socket PATH | --command CMD | --tmux SESSION] [--prompt TEXT] [--once | --repeatable]\n",
            sub = sub.unwrap_or("add")
        ),
        ("hooks", Some("list")) => format!(
            "Usage: haligward-sanctuary hooks list --execution {execution} [--timeout 5s]\n"
        ),
        ("hooks", Some("remove")) => format!(
            "Usage: haligward-sanctuary hooks remove --execution {execution} --id ID\n"
        ),
        ("hooks", Some("clear")) => format!(
            "Usage: haligward-sanctuary hooks clear --execution {execution}\n"
        ),
        ("start" | "serve", None) => format!(
            "Usage: haligward-sanctuary {command} --execution {execution} [flags]\n\n\
             Key flags:\n  \
             --mode headless|interactive          Session mode (default: headless)\n  \
             --interactive-backend native|tmux    Interactive PTY backend\n  \
             --interactive-delivery auto|wait_only Interactive delivery mode\n  \
             --adapter NAME                       Runner adapter (json-fixture, codex, claude, ...)\n  \
             --cmd COMMAND                        Interactive native PTY command\n  \
             --plan FILE                          Runner plan JSON file (or stdin)\n  \
             --access local|remote|locked         Session access ceiling\n  \
             --supervisor SEAT                    Supervisor execution for WakeHooks\n  \
             --detach                             Daemonize host process\n"
        ),
        ("status", None) => format!(
            "Usage: haligward-sanctuary status --execution {execution} [--timeout 5s] [--remote HOST:PORT --identity KEY]\n\n\
             Returns full session state JSON (including `records` and `goal`).\n"
        ),
        ("inspect", None) => format!(
            "Usage: haligward-sanctuary inspect --execution {execution} [--timeout 5s]\n\n\
             Returns detailed session inspection JSON including effective features and full `state`.\n"
        ),
        ("guide", None) => format!(
            "Usage: haligward-sanctuary guide [--execution {execution}] [--timeout 3s]\n\n\
             Prints live session orientation, active GoalChain step objective, and delivery commands.\n"
        ),
        ("list", None) => {
            "Usage: haligward-sanctuary list [--home DIR] [--active] [--timeout 500ms]\n".to_owned()
        }
        ("doctor", None) => {
            "Usage: haligward-sanctuary doctor [--home DIR] [--execution SEAT] [--active-only] [--json] [--strict]\n".to_owned()
        }
        ("up", None) => {
            "Usage: haligward-sanctuary up [SEAT | --seat SEAT | --all] [--tag TAG] [--backend native|tmux] [--restart] [--fresh] [--dry-run] [--json]\n".to_owned()
        }
        ("observe", None) => format!(
            "Usage: haligward-sanctuary observe --execution {execution} [--offset N] [--timeout 5s]\n"
        ),
        ("hold" | "release" | "stop", None) => format!(
            "Usage: haligward-sanctuary {command} --execution {execution} [--timeout 5s]\n"
        ),
        ("switch-mode", None) => format!(
            "Usage: haligward-sanctuary switch-mode --execution {execution} --mode headless|interactive [--interactive-backend native|tmux]\n"
        ),
        ("attach", None) => format!(
            "Usage: haligward-sanctuary attach --execution {execution} [--detach-key 'ctrl-] d']\n"
        ),
        ("freeze" | "unfreeze", None) => format!(
            "Usage: haligward-sanctuary {command} (--execution {execution} | --all [--except SEAT,...]) [--reason TEXT] [--include-tmux]\n"
        ),
        ("request", None) => {
            "Usage: haligward-sanctuary request --socket PATH [--timeout 5s] < request.json\n".to_owned()
        }
        ("tls-fingerprint", None) => {
            "Usage: haligward-sanctuary tls-fingerprint [--home DIR] [--init]\n".to_owned()
        }
        ("features", None | Some("list" | "get" | "set")) => {
            "Usage: haligward-sanctuary features <list | get KEY | set KEY VALUE> [--home DIR]\n".to_owned()
        }
        ("rules", None | Some("list" | "add" | "test")) => {
            "Usage: haligward-sanctuary rules <list | add ... | test --harness H (--text T | --input I)> [--config FILE] [--home DIR]\n".to_owned()
        }
        ("model", None | Some("set" | "status" | "revert")) => format!(
            "Usage: haligward-sanctuary model <set --vendor V --model M [--reasoning R] [--revert-on E] | status | revert> --execution {execution}\n"
        ),
        _ => return None,
    };
    Some(text)
}
