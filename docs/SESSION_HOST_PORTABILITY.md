# Session Host Portability

This document states how the Sanctuary session host runs as a standalone,
orchestrator-neutral `providers.session_host` executable. It covers what the
code couples to, how every brand-specific default is overridden, and how to run
the host next to any orchestrator (for example `herdr-core`) with no
`haligward` binary or configuration installed.

Every claim below was checked against the canonical Rust CLI/crates (`crates/*`).
Go compatibility packages (`internal/sessionhost`, `internal/unstuck`) preserve
wire parity (`runner_started_at`), `~/.curator/session-host` home resolution,
and PID-wraparound identity checks. Where a behaviour is a known limitation, it
is listed under [Known limitations](#known-limitations) rather than hidden.

## 1. Zero-Coupling Audit Summary

### 1.1 Cargo dependency graph

Workspace members: `sanctuary-core`, `sanctuary-core-tests`, `sanctuary-wire`,
`sanctuary-store`, `sanctuary-transport`, `sanctuary-cli`,
`sanctuary-conformance`.

- No crate depends on any `haligward*` crate. Every path dependency is another
  `sanctuary-*` workspace member; all other dependencies are third-party
  crates (`tokio`, `serde`, `nix`, `rustix`, `rustls`, ...).
- The only `haligward` string in any `Cargo.toml` is the **name of the CLI
  binary**: `crates/sanctuary-cli/Cargo.toml` declares
  `[[bin]] name = "haligward-sanctuary"`. It is a file name, not a dependency.
  See [Known limitations](#known-limitations) for how to expose a neutral name.
- The workspace forbids `unsafe` (`unsafe_code = "forbid"`) and denies
  `unwrap`, `expect` and `panic` through clippy lints.

### 1.2 Runtime dependency on `haligward` or `haligward-pantheon`

The following lifecycle commands never execute or require `haligward`,
`haligward-pantheon`, or any `haligward` configuration file:

`start`, `serve`, `status`, `list`, `doctor` (without `--check-clis`), `stop`,
`wait`, `attach`, `enqueue`, `send`, `observe`, `hold`, `release`, `goal`,
`hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`.

The runtime provider (`runtime-provider/v1`) is an optional seam. It is touched
only by:

| Trigger | What happens | Without a provider installed |
|---|---|---|
| `doctor --check-clis` | Looks up the resolved provider binary on `PATH` and reports `found: true/false`. | Reports `found: false`; does not fail by itself. |
| `start`/`serve` with `--native-release` or `--codex-policy` | Installs a private provider bridge (`bootstrap.rs`: `0600` `context.json` + symlink) reading `providers.runtime_provider` from JSON config so adapters can call `driver`. | Fails with `runtime_provider_unavailable` only when one of those two flags is given. |

A plain `start --execution X --mode headless|interactive` never resolves a
provider.

`up` never calls the runtime provider: it launches every declarative seat with
the canonical `haligward run` (see section 3.6), so it needs a `haligward`
executable instead. `--runtime-provider` is still accepted by `up` as a
compatibility no-op.

### 1.3 Brand-default seams and their overrides

Every remaining brand-specific value is a default behind an override. Env keys
are listed highest precedence first, as implemented.

| Seam | Default | Override |
|---|---|---|
| Session home (`store::default_home_dir`) | `~/.haligward/sanctuary` (when nothing exists) | `--home`, then env, then directory probing; see section 2. |
| Runtime provider executable (`DEFAULT_RUNTIME_PROVIDER` in `sanctuary-transport/src/ops.rs`) | `haligward-pantheon` | `--runtime-provider <path>` > `HALIGWARD_RUNTIME_PROVIDER` > `ARCHON_RUNTIME_PROVIDER` > `CURATOR_RUNTIME_PROVIDER` (`doctor --check-clis`). The `--native-release`/`--codex-policy` driver bridge in `bootstrap.rs` additionally reads `providers.runtime_provider.executable` from JSON config. |
| Provider config file (`bootstrap.rs`, driver bridge only) | first existing of `~/.haligward/config.json`, `~/.archon/config.json`, `~/.curator/config.json` | env `HALIGWARD_CONFIG` / `ARCHON_CONFIG` / `CURATOR_CONFIG` (file), or `HALIGWARD_HOME` / `ARCHON_HOME` / `CURATOR_HOME` (directory holding `config.json`). A missing file selects the default executable name; `"enabled": false` disables the provider. |
| Shared run directory (`DEFAULT_SHARED_RUN_DIR`) | `/opt/haligward/run` | Read-only fallback when resolving an existing `host.sock` absent from the local home. Passing `--socket` or `--home` bypasses it for CLI client RPCs. Note: execution-only WakeHooks (`--notify-execution` without `--notify-socket`) and `doctor` WakeHook checks also probe `/opt/haligward/run` as read-only fallback; isolated neutral deployments should pass explicit `--notify-socket`. The host never creates `/opt/haligward/run`. |
| Self-token and execution env (`EXECUTION_ENV`, `SELF_TOKEN_ENV`) | `HALIGWARD_SESSION_*` | `ARCHON_SESSION_*` and `CURATOR_SESSION_*` are accepted; first non-blank wins in that order. `--execution` always beats the environment. |
| Detach marker | `HALIGWARD_SANCTUARY_DETACHED` | `ARCHON_` and `CURATOR_` spellings are scrubbed from the daemon environment alongside it. |
| Unstuck config | `~/.haligward/sanctuary/unstuck.toml` | `--unstuck-config`; env `HALIGWARD_UNSTUCK_CONFIG` / `ARCHON_UNSTUCK_CONFIG` / `CURATOR_UNSTUCK_CONFIG`; otherwise the first existing `unstuck.json` or `unstuck.toml` under `~/.haligward/sanctuary`, `~/.archon/sanctuary`, `~/.curator/session-host`, `~/.haligward`, `~/.archon`, or `~/.curator`. |
| Host re-exec binary for `up` | the current executable | env `HALIGWARD_SANCTUARY_BIN` (optional). |
| `haligward` executable for `up` | `haligward` on `PATH`, then `$HOME/.local/bin/haligward` (when executable), then the bare name | `--haligward-bin <path>` > `HALIGWARD_BIN`. An explicit flag or a set variable that is empty, contains a control character or starts with `-` fails with `invalid_haligward_bin` (exit `2`). |

Outbound environment given to native interactive children injects all three
`HALIGWARD_SESSION_EXECUTION`, `ARCHON_SESSION_EXECUTION`, and
`CURATOR_SESSION_EXECUTION` variables (and scrubs all three `*_DETACHED`
markers). Wake hook commands and `selection.env` emit `HALIGWARD_` and `ARCHON_`
prefixes. This is additive and requires nothing external to be installed.

### 1.4 Runtime OS dependencies

- **Linux:** Process identity verification (`doctor`, `list`, `runner_started_at`)
  reads `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/stat`, and
  `/proc/sys/kernel/random/boot_id` directly with zero `ps` dependency and
  clock-step immunity (`linux:<boot_id>:<start_ticks>`). Descendant scans
  (headless descendant gate, `stop` session-member sweep) still invoke `/bin/ps`
  or `ps` (`procps` recommended in slim container images).
- **macOS:** Process identity verification and descendant scans invoke `/bin/ps`
  with a scrubbed environment (`LC_ALL=C`, `TZ=UTC0`), a 2 s deadline, and a
  1 MiB stdout cap. If identity verification cannot run on a live dead-host PID,
  `doctor` fails closed with `runner_identity_unverifiable` (`error`, `healthy: false`).

## 2. Neutral Home and Environment Contract

### 2.1 Session home precedence

Highest precedence first:

| # | Source | Kind |
|---|---|---|
| 1 | `--home <dir>` | flag (every command that takes `--home`) |
| 2 | `HALIGWARD_SANCTUARY_HOME` | env |
| 3 | `ARCHON_SANCTUARY_HOME` | env |
| 4 | `CURATOR_SESSION_HOST_HOME` | env |
| 5 | `~/.haligward/sanctuary` | directory, used if it exists |
| 6 | `~/.archon/sanctuary` | directory, used if it exists |
| 7 | `~/.curator/session-host` | directory, used if it exists |
| 8 | `~/.haligward/sanctuary` | historical default when none of 5-7 exists |

Blank or whitespace-only env values are ignored. When `HOME` is unset or empty
the home falls back to `<tmp>/haligward-sanctuary`.

Notes:

- Rows 5-7 are a first-existing-directory probe, so an existing legacy
  installation keeps its location. Row 7 makes an existing
  `~/.curator/session-host` work with zero environment variables; it yields to
  both legacy directories when they exist.
- On a neutral host that has never had a legacy install, the probe ends at
  row 8 and would create `~/.haligward/sanctuary`. To avoid any legacy-named
  directory, pre-create `~/.curator/session-host` (mode `0700`), set
  `CURATOR_SESSION_HOST_HOME`, or pass `--home` explicitly.
- Per-session layout under the home: `sessions/<execution>/` containing
  `state.json`, `host.lock`, `host.sock`, `runner.sock`, `output.log`. The
  `<execution>` component must be a scalar without `/`, and not `.` or `..`;
  an empty execution maps to `default`. Socket paths must be absolute and at
  most 100 bytes, which is a reason to keep a custom `--home` short.

### 2.2 Other environment prefixes

| Purpose | Keys (first non-blank wins) |
|---|---|
| Current execution | `HALIGWARD_SESSION_EXECUTION`, `ARCHON_SESSION_EXECUTION`, `CURATOR_SESSION_EXECUTION` |
| Self token (never written to disk or logs) | `HALIGWARD_SESSION_SELF_TOKEN`, `ARCHON_SESSION_SELF_TOKEN`, `CURATOR_SESSION_SELF_TOKEN` |
| Runtime provider | `HALIGWARD_RUNTIME_PROVIDER`, `ARCHON_RUNTIME_PROVIDER`, `CURATOR_RUNTIME_PROVIDER` |

### 2.3 Permission invariants

- State and session directories must be mode `0700`; the host refuses with
  `state_directory_not_private` otherwise.
- `state.json`, `host.lock` and other durable files are created `0600`; a file
  with different permissions, a symlink, or a non-regular file is refused.
- `host.sock` defaults to `0600` (same UID). `--socket-mode` and
  `--socket-group` opt into a group ACL; peers are checked with kernel peer
  credentials.

## 3. Standalone `providers.session_host` CLI and Wire Contract

An orchestrator binds `providers.session_host` to an executable and invokes
`up`, `status`, `doctor`, `list`, `start`, `stop` on it. The host owns session
state; the orchestrator owns nothing inside the home directory.

### 3.1 CLI surface

| Command | Purpose | Exit codes |
|---|---|---|
| `start` / `serve` | Start a host (`--detach` for a daemon). | `0` ok; `1` runtime failure; `2` bad arguments |
| `up` | Start declarative seats from `sessions/*/launch.json` with `haligward run` (section 3.6). | `0` all ok; `1` any seat failed; `2` bad arguments |
| `status`, `observe` | Read session state. | `0`/`1`/`2` |
| `list [--active] [--timeout]` | List sessions in a home. | `0`/`1`/`2` |
| `doctor [--strict] [--check-clis] [--json]` | Diagnose a home. | `0` clean; `1` errors (or warnings with `--strict`); `2` bad arguments |
| `stop` | Stop a session. | `0`/`1`/`2` |
| `wait [--format json\|text]` | Block for a queued prompt (Tier 1). | `0` delivered; `124` timeout; `1` runtime failure; `2` bad arguments |
| `enqueue`/`send`, `hold`, `release`, `goal`, `hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`, `attach` | Session control. | `0`/`1`/`2` |

Argument validation has no side effects; unknown flags exit `2`.

### 3.2 Closed 26-op UDS contract (`SPEC-009` / `SPEC-011`)

`host.sock` speaks single-line NDJSON. The request `op` is one of exactly 26
values:

`status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`,
`goal.clear`, `goal.status`, `goal.advance`, `switch_mode`, `wait`, `attach`,
`hook.add`, `hook.list`, `hook.remove`, `hook.clear`, `reminder.add`,
`reminder.list`, `reminder.remove`, `reminder.clear`, `model.set`,
`model.revert`, `model.status`, `freeze`, `unfreeze`.

- Frame limit: 65 536 bytes per frame including the trailing newline
  (`MAX_FRAME_BYTES`). Notice payloads are capped at 32 768 bytes.
- Inbound (server-side) decoding rejects unknown fields
  (`deny_unknown_fields`). Clients decode responses tolerantly, so the server
  may add response fields without breaking old clients. Unknown ops are
  refused, not ignored.
- Concurrency: 32 non-streaming RPC slots, released immediately for streaming
  `wait`/`attach`; 16 `wait` subscribers.

### 3.3 Durability

- `host.lock` is held with an exclusive `flock` for the host's lifetime and is
  never unlinked, so a second host cannot lock a different inode.
- `state.json` is written by temp file plus atomic rename, with an epoch and
  monotonic sequence. A pending-write marker makes an interrupted write
  fail closed instead of silently reverting.
- Stale `host.sock`/`runner.sock` are reclaimed only after the lock is held.

### 3.4 Delivery tiers

- **Tier 1 (`wait`)**: out-of-band, two-phase. The host sends a delivery with a
  `delivery_id`; the waiter replies with an ack; only then is the record marked
  `applied`. No ack means the item stays queued.
- **Tier 2**: for interactive sessions without a waiting client, the prompt is
  pasted into the session's terminal. Delivery is best effort and gated on the
  observed input state.

### 3.5 `OSC 7501` Program Status Protocol (`SPEC-012`)

`haligward-sanctuary` implements bidirectional `OSC 7501` support:

- **Inbound (native PTY child -> host):** Child `OSC 7501` reports are parsed by
  a bounded streaming parser (hard `4096`-byte sequence cap; DCS/APC/PM/SOS
  isolated; oversized, malformed, or control/bidi-injected frames discarded
  fail-closed). Parsed status is exposed on `status` JSON as additive
  `program_status` (omitted from `state.json` on disk), drives `input_state`
  authoritatively with a 300 s expiry, and fires edge-triggered rate-limited
  `intervention_needed` WakeHooks on `state=blocked`. The host answers child
  capability queries (`ESC ] 7501 ; ? (ST|BEL)`) directly as sole responder.
- **Outbound (`attach` -> outer terminal):** `attach --osc7501=auto|on|off`
  (default `auto` = enabled iff stdout is a TTY) strips all child `OSC 7501`
  frames across all modes, emits deduplicated `app=sanctuary:id=<execution>`
  status badges at safe terminal Ground boundaries, and always emits
  `ESC ] 7501 ; state=clear ESC \` on detach, exit, signal, or error. Field
  limits include `app` 32, `id` 128, `title` 192, and `msg` 2048 bytes.

### 3.6 Declarative seats: `launch.json` and `up`

`up <seat> | --all | --tag <tag>` reads `sessions/<seat>/launch.json`
(`launch-spec/v1`) and an optional `sessions/<seat>/runtime.json`
(`seat-runtime/v1`).

Both files are read only from a real (non-symlink) `sessions/<seat>`
directory. Each is opened with `O_NOFOLLOW | O_NONBLOCK` and must be a
regular file of at most 262 144 bytes before any byte is read, so a symlink
cannot redirect the read and a FIFO cannot block `up`. Decoding is strict in
both implementations: unknown fields, duplicate keys, keys that differ only in
case, `null` for a string field and non-string list items are refused.

An absent `runtime.json` is treated as no snapshot. A present one must decode
and pass all of these checks, otherwise the seat fails with
`invalid_seat_launch_spec` before anything is stopped or launched:

- `version` is exactly `seat-runtime/v1`;
- `seat` equals the seat;
- no string field has a control character;
- `last_conversation_id` does not start with `-`, even after leading
  whitespace.

`launch.json` fields: `version` (exactly `launch-spec/v1`, compared before any
trimming), `seat` (must equal
the directory name), `environment`, `harness`, `model`, `effort`,
`permissions`, `cwd`, `workspaces`, `resume`, `supervisor`, `backend`, `tags`,
and two optional fields that are omitted when empty: `mode` (`interactive`,
the default, or `headless`) and `extra_args`. Validation is identical in the
Rust and Go implementations and fails closed with `invalid_seat_launch_spec`:

| Field | Rule |
|---|---|
| `seat`, `environment`, `supervisor` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no `..` |
| `harness` | required; aliases `claude`, `codex`, `agy`, `kimi` become `claude_code`, `codex_cli`, `antigravity`, `kimi_code`; result must match `^[a-z0-9][a-z0-9_-]{0,63}$` |
| `model`, `effort`, `resume` | no leading `-` |
| `permissions` | `native` or `yolo` (case-insensitive) |
| `mode` | `interactive` or `headless` (case-insensitive) |
| `backend` | `native` or `tmux` (case-insensitive); must be empty for headless seats |
| `cwd`, `workspaces` | absolute paths |
| every string and list entry | no ASCII control character (`< 0x20`, `0x7f`) |

`extra_args` may start with `-`; they are forwarded verbatim after `--`.

Every seat runs the canonical command (never a provider `up --once`):

```text
haligward run <harness> [--profile <environment>] [--model <model>]
  [--reasoning <effort>] [--workspace <cwd>] --seat <seat>
  [--permissions <permissions>] [--continue | --resume <id>] --no-save
  [-- <extra_args>...]
```

`resume`: empty or `new` adds nothing; `last` or `continue` resumes the
`last_conversation_id` of a valid `runtime.json` (same seat, current version,
safe ID) and otherwise passes `--continue`; any other value is passed as
`--resume <value>`.

Launch per mode. Every mode runs `start --detach --home <home> --execution
<seat>` and ends its seat flags with `[--workspace <cwd>] --supervisor <sup>
--auto-supervisor-hook=<bool> --resume-stopped=true`:

- interactive + `native`: `start ... --mode interactive --interactive-backend
  native ... --cmd '<haligward> run ...'`. The command line is POSIX
  single-quoted (a word stays bare only if every byte is in
  `[A-Za-z0-9._/@:+=,-]`), so no `launch.json` value is ever evaluated by a
  shell.
- interactive + `tmux`: `tmux new-session -d -s <seat> [-c <cwd>] '<haligward>
  run ...'`. The harness is passed as ONE POSIX-quoted shell command string, so
  an argument such as a trailing `;` is never read by tmux as a command
  separator. Then `start ... --mode interactive --interactive-backend tmux
  --adapter json-fixture --input-state idle --tmux-session <seat>`, which
  supervises a nop runner (no plan on stdin).
  - Ownership: a new session is tagged with the tmux user option
    `@sanctuary_home` set to the canonical (symlink-resolved) home; a session
    that cannot be tagged is removed.
  - An existing session is reused only when that tag matches. Otherwise `up`
    fails with `tmux_session_not_owned` and leaves the session alone.
  - With `--restart`, only an owned session is killed and recreated.
  - If the host start fails, a session created by this `up` call is killed.
  - Every tmux call is bounded to 5 s.
- `headless`: `start ... --mode headless --adapter json-fixture --input-state
  idle ...` with a runner plan on stdin:
  - `binary`: the absolute `haligward` path;
  - `args`: the run argv, at most 32 arguments;
  - `cwd`: `cwd`, or the caller's directory;
  - `env`: only the allowlisted variables `up` itself has (`PATH`, `HOME`,
    `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL`, `HALIGWARD_HOME`,
    `HALIGWARD_SANCTUARY_HOME`, `HALIGWARD_CONFIG_DIR`, `HALIGWARD_STATE_DIR`,
    `ARCHON_SANCTUARY_HOME`, `CURATOR_SESSION_HOST_HOME`).

  A plan whose JSON exceeds 65 536 bytes is refused while planning. On `stop`,
  the runner signals the harness's whole process group, so a wrapper's
  children stop too.

`up` never passes `--fresh`. With `--resume-stopped`, which `up` always
passes, a host starting over persisted state clears an ordinary stop latch
before it claims the new runner:

- it sets `stop_requested` to false, reopens the fence, makes the synthetic
  input state idle and rebinds to the new runner instance;
- goals, reminders, WakeHooks, records and the sequence are kept, and the
  epoch advances;
- it never overrides a security stop or an unknown fence (also one saved
  before a freeze);
- the Go host also keeps admission, notification and debug-attach bindings.

Without the flag (the default) a stopped execution stays stopped.

`--restart` sends an epoch-matched `stop`. It then waits up to 10 s until
`host.sock` is positively absent or refuses connections AND `host.lock` is
positively free (a non-blocking shared `flock` succeeds). Otherwise it fails
with `restart_stop_failed`.

The selected `haligward` comes from `--haligward-bin` (checked before the
environment is read), `HALIGWARD_BIN`, `PATH` or `~/.local/bin/haligward`.
A value from any source fails with `invalid_haligward_bin` when it:

- contains a control character (checked on the raw value, before trimming);
- is empty;
- starts with `-`;
- is not valid UTF-8.

Each `start` child is bounded to 30 s. Once it has exited, `up` drains its
pipes for at most 500 ms even if a descendant still holds them.

A detached `start` reports ready only when its own child answers `status`.
The child must still be running, and the socket peer PID (`LOCAL_PEERPID` on
macOS, `SO_PEERCRED` on Linux) must equal the child's PID, so an old host
still answering on the socket is never mistaken for the new one. On failure
the child is killed and reaped, and `daemon_start_failed` reports only the
log lines that child wrote.

Output: text by default, a JSON report with `--json`. Without `--json`, `up`
also prints the JSON report when stdin is a pipe or FIFO that delivers a JSON
object with a `launch_specs` key:

- the first bytes must arrive within 50 ms;
- a request split across writes may then take up to 500 ms in total;
- the pipe is polled, so no reader is left blocked.

A TTY, `/dev/null`, a file or a silent open pipe keeps text output and never
blocks. Each JSON seat entry carries `sanctuary_args`, `haligward_args` and,
per mode, `tmux_command` or `runner_plan`.

Request-level errors fail the command with exit 2: an invalid request,
`invalid_seat_name` or `invalid_haligward_bin`. Failures of a selected seat
are seat entries instead (`seat_launch_spec_not_found`,
`invalid_seat_launch_spec`, `tmux_session_not_owned`, `restart_stop_failed`,
`daemon_start_failed`), so a JSON caller always gets the report, with exit
1.

## 4. Running Alongside `herdr-core` (or Any Neutral Orchestrator)

Nothing is shared with the orchestrator except the socket path and exit codes.
Give the host its own home; do not point it at the orchestrator's data.

```sh
# Neutral home, no legacy directories or environment needed.
export CURATOR_SESSION_HOST_HOME="$HOME/.curator/session-host"
mkdir -p -m 0700 "$CURATOR_SESSION_HOST_HOME"

# Start a headless json-fixture session as a daemon (with an explicit runner plan).
haligward-sanctuary start --detach \
  --home "$CURATOR_SESSION_HOST_HOME" \
  --execution worker-1 \
  --mode headless \
  --adapter json-fixture \
  --plan /path/to/runner-plan.json

# Start an interactive (native PTY) session on an explicit short socket path.
haligward-sanctuary start --detach \
  --home "$CURATOR_SESSION_HOST_HOME" \
  --execution worker-2 \
  --socket /tmp/ss-worker-2.sock \
  --mode interactive \
  --interactive-backend native \
  --cmd "/bin/sh -c 'exec my-agent'"

# Observe and control.
haligward-sanctuary list   --home "$CURATOR_SESSION_HOST_HOME" --active
haligward-sanctuary status --home "$CURATOR_SESSION_HOST_HOME" --execution worker-1
haligward-sanctuary doctor --home "$CURATOR_SESSION_HOST_HOME" --strict
haligward-sanctuary stop   --home "$CURATOR_SESSION_HOST_HOME" --execution worker-1
```

Orchestrator binding (illustrative; use the orchestrator's own syntax):

```json
{ "providers": { "session_host": { "executable": "/usr/local/bin/session-host" } } }
```

Here `/usr/local/bin/session-host` is a symlink to the built binary (see below).
Pass `--home` (or export `CURATOR_SESSION_HOST_HOME`) in the orchestrator's
environment so every invocation resolves the same home.

`up` is only needed when seats are declared in `sessions/*/launch.json`. It
launches `haligward run`; pass the executable explicitly when it is not on
`PATH`, for example `up --haligward-bin /path/to/haligward --all`. Omit `up`
entirely for plain `start`/`stop` management.

Isolation checklist for a neutral deployment:

1. Build: `cargo build --release -p sanctuary-cli`. The binary is
   `target/release/haligward-sanctuary`.
2. Expose a neutral name with a symlink or copy; the binary does not depend on
   its own file name except for the internal provider bridge, which it creates
   itself.
3. No `haligward`, `haligward-pantheon`, or `~/.haligward` is required.
4. Run `doctor` against the home to confirm permissions and absence of stale
   sockets.

## Known limitations

1. **Binary name.** The built executable is named `haligward-sanctuary`
   (`[[bin]]` in `sanctuary-cli`). A neutral alias is a symlink; renaming the
   target needs a `Cargo.toml` change and is out of scope here. Help text and
   attach banners also print this name.
2. **Mixed prefixes in test fixtures and TLS certificates.** The generated
   self-signed certificate common name is `haligward-sanctuary-ed25519`. This
   is a label only and has no runtime effect.
3. **JSON provider config scope.** `providers.runtime_provider.executable` in
   `config.json` is consulted by the `--native-release`/`--codex-policy` driver
   bridge (`bootstrap.rs`), not by `up` or `doctor --check-clis` (which use
   `--runtime-provider` or `*_RUNTIME_PROVIDER` env).
4. **Tier-2 delivery** is best effort by design; use Tier 1 `wait` when
   acknowledged delivery matters.
