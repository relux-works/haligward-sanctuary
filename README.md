# Haligward Sanctuary (`haligward-sanctuary`)

Haligward Sanctuary is the session host formerly named Archon Sanctuary. The
canonical command is `haligward-sanctuary`; `archon-sanctuary`,
`curator-session-host` and `swarma-session-host` build the same CLI. Environment
variables resolve as `HALIGWARD_*`, `ARCHON_*`, then `CURATOR_*`, and an existing
`~/.archon/sanctuary` home stays in use until `~/.haligward/sanctuary` exists.
See the [operating skill](agents/skills/haligward-sanctuary/SKILL.md).

A small, pluggable host for agent sessions on macOS. The host manages input
intent, receipts and controller ownership; a separate runner owns one child
process and its stdio transport. Agent environments belong in adapters. Vendor,
model and reasoning selections are opaque strings, with no model catalog in
host core.

**Current scope: M2 Codex protocol prototype and M3-S synthetic admission.**

A [private T4 composition and tagged Linux executable](docs/t4-private-runtime.md)
now run retained T1 creation, T2 handoff and notification-manager cleanup with
explicit injected dependencies. Its runnable target uses inert Source/Core/native
fakes and does not select production caller authority, Source activation or
Host restart adoption.
A separate `curator-host-notification/1` codec validates bounded notification
requests and correlated responses. Private Host-core primitives persist matching
notification intents and exact retry correlation in state version 4, with count,
byte and input gates. Persisted correlation grants no attachment authority;
replacement keeps delivery fenced pending explicit renewed admission. These
primitives feed a private service over one supplied Unix stream. It serializes
strict frames, requires an explicit 1..60000ms call budget, closes on loss and
rejects a second attachment in the same Host lifecycle. Idle waiting consumes
no call budget; expiry or a lost response retains any accepted intent as an
unresolved obligation. A call that expires while waiting for Host admission
cannot begin a new intent. Persistence admitted before expiry may still finish
with an unresolved reply. The service has no public activation or CLI caller.
The optional [manager/broker seam](docs/notification-lifecycle.md) retains one
actual Host across requests under an explicit finite lifetime. It independently
reads the configured member record and selected Core workflow/profile, checks
launch/resume input against the published schema, and rechecks file identity,
revision, physical workspace and complete fragment digest before activation.
A configured broker prepares its actual provider before the Host claims one
socketpair; its live enrollment callback must match the full binding before
service installation. Missing broker or failed admission refuses.
The public Go entry is `manager.Open`; resource-only construction supplies no
ordinary launch/resume admission and therefore cannot activate a broker. That
admission must come from the actual selected manager handler. This is a composition API, with no new
listener or manager wire endpoint. The optional provider adapter, selected
manager wire-handler docking, designated provider child transfer and productive
native notification use still require integration and qualification.
Private ordinary-method preparation now connects complete published requests
to retained pre-child member records, a configured Launcher file/digest and
the closed environment baseline. Its consumed plan is copied data; it starts
no child and grants no production admission. Executable drift and duplicate
attempts refuse. The bounded diagnostic sink retains fixed labels only and
never infers execution phase from stderr or an exit code. The runner now owns
an optional separate stderr collector with that fixed classifier, including
joined cleanup and observations of its actual child PID, Wait and stderr EOF.
The ordinary operation can derive its fixed runner configuration once; that
data still grants no execution authority. Productive ordinary execution, native
initialization and controller ownership transfer remain integration and
qualification work.

A private [attachment lifecycle](docs/notification-lifecycle.md) now claims one
preparation per Host, freezes actual Host identity before endpoint transfer, and
serializes service installation against terminal loss. It requires admitted
manager and live broker checks. The [selected manager handler](docs/selected-manager-handler.md)
now retains ordinary admission and durable operation correlation around the
continuing manager, with an executable plugin transport and inert acceptance
adapters. No productive ordinary owner or provider default is installed.
Broker enrollment, designated child transfer and live notification delivery
remain unqualified.
The host-private part of the [debug attach contract](docs/debug-attach-contract.md)
is implemented behind unexported seams only: immutable admission, registered
manager/owner grants with independent rights, one viewer slot, a bounded
volatile tail, a private 4 MiB journal with receipts and recovery, terminal
facts that block automatic notices until explicit disposition, inert effect
admission, retirement purge and real inert-child descriptor controls. See the
[readiness note](docs/debug-attach-readiness.md); launcher schema, native
text/answer effects, alarm sinks and rollout remain separate units.
A bounded Codex 0.167.0 app-server
adapter supports synthetic no-tool notices and retained-session host replacement.
An explicit [work-reference mode](docs/work-reference.md) submits an admitted
task reference to the workspace workflow. Its source fixtures do not establish
live tool execution, effective app-server permissions or descendant cleanup.
Two synthetic adapters still exercise the same core using JSON and line protocols.
Claude/Muse have interface fixtures only. This is a fresh implementation; it does
not extract or reuse the board session daemon.

The runnable prototype covers bounded input and output, private Unix sockets,
controller epochs, durable queued/unknown/applied receipts, exact retry,
changed-intent conflict, fixture input eligibility, a latched security stop,
owned-child stop and host replacement. See the
[M1 fixture contract](docs/prototype-m1.md) and the
[M2 protocol contract and limitations](docs/prototype-m2.md), and the
[M3-S admission contract](docs/prototype-m3-synthetic.md).

The runner captures its original child's exact kernel birth before starting its
reaper on Darwin with cgo. Failed capture is retained without retry or another
spawn, and does not disable legacy controller operations. Explicit owned,
reaped and wait-unknown states keep inconsistent wait results from retaining
owned-child authority. A separate read-only [identify exchange](docs/runner-identify.md)
offers that original ownership snapshot on Darwin with cgo, using strict
one-shot frames, same-socket peer PID/UID checks and bounded try-locks.
Its unexported qualification client has no command caller. External verifier
integration and hosted-admission qualification remain pending; ownership does
not establish current liveness.

Runner control protocol 4 uses a fixed 69,633-byte retained output backlog and
4096-byte reads with absolute offsets. Successful durable checkpoint acknowledgements
free complete-frame bytes; partial bodies remain replayable. Full backlog applies
pipe backpressure, so cumulative output can exceed the bound without truncation.
See the [output custody contract](docs/prototype-m2.md).

The runner also offers opt-in `--stop-signal term` for cooperative stop of its
original child, with bounded grace/reap/drain phases and retained uncertainty.
The default `none` retains EOF-driven stop. Both receipts concern only the
direct child; [work-reference deployment](docs/work-reference.md) still requires
qualification of the actual wrapper and native cleanup route.

The next slices qualify hosted launch through Curator and the launcher, followed
by Claude Code, Muse and Linux. Hosted launch integration needs
the jointly accepted model-configuration and plan/process-proof contracts. The
fixture protocol is not a replacement for the launcher's closed plugin schema,
home leases or current admission requirements.

## Build and verify

Go 1.25.5 and Python 3 are required. The macOS process observer and race
checks also use cgo and the Apple C toolchain (Xcode Command Line Tools).
Without Darwin/cgo, the process observer explicitly reports unsupported.
Run from the repository root on macOS:

```sh
mkdir -p .temp/prototype/bin .temp/prototype/evidence
GOTOOLCHAIN=local GOWORK=off go build -p 1 -o .temp/prototype/bin/ ./cmd/...
GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go vet -p 1 ./...
GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 ./...
python3 .scripts/prototype-smoke.py \
  --bin-dir .temp/prototype/bin --report-dir .temp/prototype/evidence
```

The smoke starts only its own synthetic processes, records their PIDs, kills
one owned host per protocol, reconnects a new host to the same runner/child,
checks retry and stale-epoch rejection, and confirms owned-child exit. Both
protocol lanes run even if one fails. The Go process tests also interrupt the
host at dispatch and acknowledgement barriers and verify that uncertainty cannot
replay. Reports and bounded fixture logs go under
`.temp/prototype/evidence/`; temporary private socket/state directories under
`/tmp/session-smoke-*` are removed after the run. No credentials, profiles,
accounts or shared services are accessed.

### Verified protocol core (Rust + Lean 4)

`crates/sanctuary-core` is the `#![no_std]`, `#![forbid(unsafe_code)]`,
zero-dependency session-host state machine defined by
[FSPEC-001](.spec/specs/FSPEC-001.md). It covers mailbox sequence and applied-record
compaction, fence and delivery admission, input-state and security/locked
latches, goal chains and True Quiescence, wake hooks, reminders, and
freeze/unfreeze. `crates/sanctuary-core-tests` holds its unit tests, proptest
FSM invariants and the executable [CONF-006](docs/conformance/CONF-006-core-fsm.json)
vector runner. The crate is extracted with Charon + Aeneas
(`--no-default-features`) into `lean/SanctuaryCore/SanctuaryCore.lean`;
`lean/SanctuaryCore/{SpecModel,Refinement,Proofs}.lean` prove all 20 exported
theorems over `HS-FCORE-001`..`HS-FCORE-039`, and
`lean/SanctuaryCore/CheckAxioms.lean` fails the build unless they use only
`propext`, `Classical.choice` and `Quot.sound`.

### Rust transport shell (`sanctuary-transport`)

`crates/sanctuary-transport` is the async host runtime defined by
[SPEC-011](.spec/specs/SPEC-011.md). It provides:

- the `host.sock` control server: 64 KiB NDJSON frames, strict duplicate-key-rejecting
  request decoding, the closed 27-op dispatch (including nonblocking `drain` and
  persistent `wait --stream`), a 32-slot RPC semaphore, two-phase `wait`/`drain`
  and `attach`, `0600`/`0660` peer ACLs, and optional TLS 1.3 mutual Ed25519
  transport in `remote` access mode;
- the in-process or child runner, with monotonic `u64` write sequences and a
  256-receipt window;
- the native PTY and `tmux` backends;
- WakeHooks, reminders, goal chains, freeze/unfreeze and Auto-Unstuck. Every
  state transition branches on a `sanctuary-core` verdict and is persisted
  through `sanctuary-store`. The built-in workspace-trust rules
  (`claude-workspace-trust-confirm`, `workspace-trust-confirm`) are
  notify-only: they send no keys, fire `intervention_needed` and mark the
  session `blocked`. While such a notify-only trust rule matches anywhere on
  the visible screen, including lines above the clipped window that is
  otherwise scanned, no other rule fires on that screen (for example an
  update banner drawn above or below the trust prompt), also during the
  rule's cooldown and after it is exhausted, and `blocked` stays set until
  the prompt clears. An
  operator who wants trust prompts answered automatically must define a rule
  with the same id in `unstuck.json` or `unstuck.toml`, which replaces the
  built-in.
  Anti-terminal-spoofing guard (`HS-WAKE-009`): a rule that types into the
  agent (`keys`, `text`, `continue`, built-in or operator opt-in) fires only
  on a confirmed blocked or quiescent screen: a modal (`modal_menu`) while
  the child reports OSC 7501 `state=blocked`, or a modal or empty prompt
  (`input_empty`) that stayed identical for at least 750 ms with no PTY
  output in between (native backend; `tmux` compares the captured screen
  only), no attached-user input, no workload start, stop or switch and no
  newer OSC 7501 report. Under OSC 7501 `idle` only such an empty prompt
  qualifies.
  Supervision skips scanning entirely (no rule is evaluated, no retry is
  consumed) when the capture classifies as `agent_generating` (an active
  generation indicator such as `esc to interrupt`, `● Running (` or a
  spinner), `user_typing`, `user_typing_multiline` or `empty_pane`, also
  under OSC 7501 `blocked`, and while the child reports OSC 7501 `working`.
  It evaluates strictly notify-only (only `notify_supervisor` rules can fire
  and escalate `intervention_needed`; gated rules consume no retry) for text
  with no prompt marker and no modal chrome (`no_prompt_found`), for screens
  that are not yet quiescent (streaming output, identical redraws), for a
  modal under OSC 7501 `idle`, under OSC 7501 `done` or `error`, and for raw
  headless stdout on the tick it arrives. Headless output may inject only
  on the following tick, when no new bytes arrived, the session is idle and
  no background task or runner descendant is active.
  Nothing is evaluated or typed while the session is security-stopped,
  frozen or stop-requested, or while its fence is not `open`; these guards
  and the observation counters are checked again right before every
  keystroke, queued paste or headless notice. A queued `unstuck:*` paste is
  discarded instead of typed when attached-user input or a workload switch
  happened after it was queued, when the capture is blank or not an empty
  prompt, when a workspace-trust prompt is visible, or when its rule no
  longer matches the prompt's status window;
- `--detach` daemonization with no file-descriptor leaks, `list`, `doctor`
  and `runtime-provider/v1` delegation;
- `up`: declarative seats from `sessions/<seat>/launch.json`, each launched
  with the canonical `haligward run ... --no-save` (native PTY, tmux or
  headless runner plan), strict `launch-spec/v1` validation and POSIX
  single-quoting. The executable comes from `--haligward-bin`, `HALIGWARD_BIN`,
  `PATH` or `~/.local/bin/haligward`. Contract:
  [`docs/SESSION_HOST_PORTABILITY.md` section 3.6](docs/SESSION_HOST_PORTABILITY.md#36-declarative-seats-launchjson-and-up).

Its integration tests (`crates/sanctuary-transport/tests/`) run only inside
fresh `/tmp/sanctuary-test-*` homes. They drive real hosts in-process or
through the test-only `sanctuary-transport-fixture` binary, which is never
shipped.

### Remote TLS host pinning

`remote` access mode serves TLS 1.3 only (TLS 1.2 is refused), with mutual
Ed25519 authentication. The Rust and Go CLIs behave identically:

- The first remote start creates a persistent host identity in `<home>`:
  `host_ed25519.key` (`0600`, hex Ed25519 seed and public key) and
  `host_ed25519.pub` (`ssh-ed25519 <base64> haligward-sanctuary-host`). Each
  connection presents a short-lived (24 h) self-signed certificate for that
  key, re-issued once less than 12 h of validity remain. If re-issuing fails,
  the previous certificate is served only while it is still inside its
  validity window; otherwise the handshake fails. The server issues no TLS
  session tickets, so every connection runs a full handshake and the client
  certificate is verified each time.
- `<home>` must be owner-only (`0700`). A symlinked home is followed only when
  every hop is owned by the user and the canonical target is `0700`. The home
  is resolved to its canonical physical directory (`..` after a symlink is
  resolved on disk, not lexically), and that directory is re-checked
  immediately before every key-file read, write and publish.
  `host_ed25519.key`, `host_ed25519.pub`, `authorized_keys` and `known_hosts`
  are opened with `O_NOFOLLOW`; a symlink or unsafe permissions fail closed,
  and a `.pub` that does not match the key is never overwritten.
- `haligward-sanctuary tls-fingerprint [--home DIR] [--init]` prints
  `{"code":"ok","public_key","fingerprint","key_path","pub_path"}` (OpenSSH
  `SHA256:` fingerprint). Without `--init` a missing key is refused. While
  remote TLS is active, `status` also reports `tls_host_public_key` (the key
  of the newest listener still serving; it is withdrawn when that listener
  stops); local `status` output is unchanged.
- `--identity KEY` is a single strict `PRIVATE KEY` PEM holding an RFC 8410
  Ed25519 PKCS#8 (v1 or v2, an embedded public key must match), 64 hex
  characters (seed) or 128 hex characters (seed and matching public key), at
  most 4 KiB. Other PEM labels, headers, trailing data, non-canonical base64
  and non-minimal DER are refused. The Rust and Go parsers share the vectors
  in `testdata/tls/ed25519_identity_vectors.json`.
- Remote clients (`--remote ADDR --identity KEY`) admit a server only by a
  pinned key, with no CA and no trust-on-first-use. `--server-key` takes an
  `ssh-ed25519` line, 64 hex characters, base64, or the path of a `.pub` or
  authorized_keys-style file. Otherwise the client looks up the dialed address
  in `--known-hosts FILE` (default `<home>/known_hosts`, read only when
  `<home>` is owner-only), which accepts `host:port`, `[host]:port`, a bare
  `host` (any port), comma-separated host lists and `#` comments. A bracketed
  host that contains `:` must be a valid IPv6 address without a zone, and an
  `ssh-ed25519` key blob must have exactly its two fields. Hashed, wildcard,
  `@cert-authority`, `@revoked` and non-Ed25519 lines are malformed, and one
  malformed line refuses the whole file. With no pin the client refuses
  before dialing. An explicitly empty `--server-key=` or `--known-hosts=` is
  refused; it never falls back to `<home>/known_hosts`.

Pin and argument errors exit `2`; handshake refusals exit `1`.

| Refusal code | Cause |
| --- | --- |
| `server_key_required` | No `--server-key` and no known_hosts file |
| `unpinned_server_key` | known_hosts has no entry for the dialed address |
| `server_key_mismatch` | The server presented a key other than the pinned key(s) |
| `server_cert_expired`, `server_cert_bad_signature`, `server_key_not_ed25519`, `invalid_server_cert` | Server leaf outside its validity window, with an invalid self-signature, not Ed25519, or malformed |
| `invalid_server_key`, `server_key_unavailable`, `invalid_server_key_permissions` | `--server-key` empty or malformed, missing, or an unsafe file |
| `invalid_known_hosts`, `known_hosts_unavailable`, `invalid_known_hosts_permissions` | known_hosts empty path or malformed, missing when given explicitly, or an unsafe file or (default file) a home that is not owner-only |
| `identity_required`, `identity_unavailable`, `unsupported_ed25519_identity`, `invalid_ed25519_private_key` | `--identity` missing, unreadable, not a supported Ed25519 key, or with a public key that does not match its seed |
| `host_key_unavailable` | Home not owner-only, or host key absent without `--init` |
| `invalid_host_key`, `invalid_host_key_permissions`, `host_public_key_mismatch` | Host key corrupt, a symlink or loosely permissioned, or `.pub` disagrees with it |
| `invalid_authorized_keys_permissions` | authorized_keys is a symlink or group/other-writable |

Run the verification lanes on the configured build host with `rust-test`
0.2.4 and `rust-testing.toml`. Set `RUST_TEST_REMOTE` to the bound host alias.

```sh
make rust-lint rust-test rust-prop rust-security
make rust-proof
make verify-proof-tree
```

`rust-proof` runs the `proof` lane. `verify-proof-tree` validates
`lean/proof-attestation.json`, verifies the Commit A -> Commit B attestation-only
delta, and runs `proof-tree` at `source_rev` with `--strict-fspec --strict-shell-seam`
and `--compare-attestation`. `PROOF_TREE_REMOTE` defaults to `RUST_TEST_REMOTE`.
The Makefile independently enforces `APPROVED_RUST_TEST_SHA256` (or an explicit
`RUST_TEST_WORKER_SHA`) against `rust-test proof-tree --print-verifier-sha256`
before running any lane. `make rust-verify` verifies all six lanes against the
same immutable `source_rev`, and `make stage-release` builds and stages strictly
from that attested `source_rev`.

> **Legacy `runtime.json` permissions migration:** private seat runtime files
> (`runtime.json`, `runtime.lock`, `up.lock`) are enforced `0600` (owner-only,
> `O_NOFOLLOW`, `nlink == 1`). If upgrading a seat whose legacy `runtime.json`
> was created under umask `022` (`0644`), tighten permissions once with
> `chmod 0600 ~/.haligward/sanctuary/sessions/<seat>/runtime.json`.

## Tools

| Tool | Purpose and entry point | Outputs |
| --- | --- | --- |
| Go 1.25.5 | `go build -p 1 -o .temp/prototype/bin/ ./cmd/...`; `go vet -p 1 ./...`; `go test -p 1 -race -count=1 ./...` | Binaries in `.temp/prototype/bin/`; test results on stdout |
| gofmt | `gofmt -l cmd internal` | Paths requiring formatting on stdout |
| Python 3 | `python3 .scripts/prototype-smoke.py --bin-dir .temp/prototype/bin --report-dir .temp/prototype/evidence` | Per-lane reports and fixture logs in the explicit report directory |
| swarma-session-runner | `.temp/prototype/bin/swarma-session-runner -socket PATH -execution ID -io-timeout 1s -stop-signal none < plan.json`; opt-in `-stop-signal term` | Own child/stdin/stdout and a private control socket; bounded direct-child metadata on stdout |
| swarma-session-host | `.temp/prototype/bin/swarma-session-host serve ...`; `request -socket PATH -timeout 2s < request.json` | Private state snapshots and bounded JSON responses; [fixture flags](docs/prototype-m1.md#commands), [opt-in work-reference flags](docs/work-reference.md) |
| session-fixture | `.temp/prototype/bin/session-fixture -protocol json` or `-protocol line` | Synthetic acknowledgements on stdout |
| Codex 0.167.0 app-server | Through an admitted launch plan: `app-server --listen stdio://`; [host adapter flags](docs/prototype-m2.md#commands-and-verification) | Native stdio consumed in memory; bounded metadata/checkpoints in the private host state directory |
| Curator | `curator run codex_cli --native --profile PROFILE --model MODEL --effort EFFORT --permissions native -- app-server --listen stdio://` for an admitted disposable protocol test | Profile-managed environment and credential custody; no credential values or native transcripts in host artifacts |
| macOS process identity | `CGO_ENABLED=1 GOTOOLCHAIN=local go test -run TestOwnedKernelIdentity ./internal/admission` | Test output; reads only the owned test process in this check; no persisted native process inventory |
| macOS child birth | `CGO_ENABLED=1 GOTOOLCHAIN=local go test -run 'TestOriginal|TestChildWait|TestChildReap|TestChildClosed' ./internal/runner` | Owned-child lifecycle and kernel controls on stdout; no native session |
| Output consumption fixtures | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run 'TestConsume|TestProtocolConsume' ./internal/runner ./internal/sessionhost` | Inert child backpressure, absolute offsets, durable consumption, reply-loss and replacement evidence on stdout |
| Notification codec fixtures | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run '^TestNotification' ./internal/sessionhost` | Closed wire, bounded framing, correlation and rejection controls on stdout; no native execution |
| Notification stream fixtures | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run '^TestNotificationStream' ./internal/sessionhost` | Owned inert Unix socketpairs: serial calls, idle versus call expiry, framing rejection, retained intent and single-attachment controls; no enrollment or native runtime |
| Inert broker docking fixture | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run '^TestSourceNotificationDock' ./internal/sessionhost`; [compiled helper interface](docs/notification-docking-fixture.md) | Host-only setup, acceptance/retry, refusal and cleanup checks; external client docking requires its separately supplied fixture |
| Manager/broker fixtures | `GOMAXPROCS=2 GOWORK=off go test -p 1 -race -count=1 -run '^TestManager|^TestPublicManager' ./internal/sessionhost ./manager` | Owned inert Core subprocess and broker fixtures; correlation, refusal, callback ordering and finite cleanup; no live provider/native call |
| Debug-attach host fixtures | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run 'Skeleton$|^TestAttach|^TestGrant|^TestJournal|^TestTerminal|^TestClaimVsNotice|^TestRetry|^TestRevoke|^TestNativeAnswer|^TestText|^TestRetirement|^TestExportAndSink|^TestDisabledExecution|^TestDetachLeaves|^TestLeaseYield|^TestOrdinaryStatus|^TestReceiptKey' ./internal/sessionhost`; [readiness note](docs/debug-attach-readiness.md) | Private grants/rights, bounded tail and journal, terminal facts, inert effect receipts, recovery, retirement and real inert-child argv/env/FD controls on stdout; no launcher, native text route or alarm sink |
| Cooperative stop fixtures | `CGO_ENABLED=1 GOMAXPROCS=2 GOTOOLCHAIN=local GOWORK=off go test -p 1 -race -count=1 -run 'TestCooperativeStop|TestOriginalChildSignalGuards|TestForcedStopAndReapedHandle' ./internal/runner` | Inert owned-child TERM, legacy EOF, retry, cutoff and signal-guard evidence on stdout; no native cleanup claim |
| Runner identify qualification | `CGO_ENABLED=1 GOTOOLCHAIN=local go test -p 1 -run 'TestIdentify|TestPeerIdentity' ./internal/runner ./internal/localipc` | Strict wire, owned sockets, lifecycle/non-effect and post-reply ordering fixtures on stdout; external readers remain unqualified |
| macOS ps | `/bin/ps -p PID -o stat=` in `TestOwnedKernelChildLifecycle` | Non-reaping state observation of the explicitly owned child; no process discovery |
| Rust (Edition 2024) / cargo | `make rust-lint rust-test rust-prop` (see `rust-testing.toml`) | Clippy, nextest, doctest and proptest verdicts as JSON/compact reports; build output in the host's cargo target directory |
| Remote TLS pinning tests | `cargo test -p sanctuary-transport --test tls_pinning`; `cargo test -p sanctuary-transport tls::`; `cargo test -p sanctuary-cli --test cli_tls_pinning`; `go test -count=1 -run 'RemoteTLS\|HostIdentity\|HostPub\|HostHome\|HostKeyHome\|KnownHosts\|ServerKey\|ResolveServerPins\|RotatingHostCert\|VerifyEd25519Leaf\|Identity\|EmptyPin\|TLSHostPublicKey\|LeafIO' ./internal/sessionhost`; `go test -count=1 -run RemotePins ./internal/sanctuarycli` | Rogue-server/MITM, expiry, forged-signature, resumption, identity-vector, leaf-hygiene and known_hosts verdicts on stdout; private temporary homes only |
| Declarative `up` tests | `cargo test -p sanctuary-cli --test blackbox_up`; `cargo test -p sanctuary-wire --test contracts`; `cargo test -p sanctuary-transport ops::tests`; `cargo test -p sanctuary-transport --test ops`; `go test -race -count=1 ./internal/launchspec ./internal/sanctuarycli` (the end-to-end tests build `./cmd/haligward-sanctuary`; the tmux case needs `tmux`); `go test -race -count=1 -run 'PlanUp\|ShellQuote\|ResolveHaligward\|RunnerPlanEnv\|ResumeStopped\|StopStaysStopped' ./internal/sessionhost`; `go test -race -count=1 -run FreshRunnerAdoptsSequenceBaseOnce ./internal/runner` | Dry-run plans, validation refusals, shell-injection, restart/resume, tmux ownership and headless verdicts on stdout; private `/tmp` homes, a fake `haligward` and a private tmux server (`TMUX_TMPDIR`) only |
| Workspace-trust precedence and anti-spoofing tests (`HS-WAKE-009`) | `cargo test -p sanctuary-transport --test unstuck_trust`; `cargo test -p sanctuary-transport unstuck`; `go test -count=1 ./internal/unstuck`; `go test -count=1 -run 'WorkspaceTrust\|MixedPane\|Spoof\|WithoutPrompt\|GenerationIndicator\|HeadlessProtocolStdout\|HeadlessTicker\|SecurityStopBlocksUnstuck\|IdenticalRedraw\|FullScreenTrust\|StaticModal\|UnstuckAdmitted\|UnstuckBaseline\|SuperviseInteractive\|EvaluateUnstuck\|FlushDiscards' ./internal/sessionhost` | Notify-only and zero-keystroke verdicts on stdout, including the live supervision tick, native-PTY redraws and the headless ticker |
| Shell conformance | `cargo build -p sanctuary-cli -p sanctuary-conformance`; `target/debug/sanctuary-conformance --suite shell --rust-bin target/debug/haligward-sanctuary --go-bin GO_BIN` | Per-vector PASS/FAIL lines on stdout (`SHELL-V05` covers TLS pinning) |
| Charon + Aeneas | `make verify-proof-tree` via `rust-test` | Strict proof-tree and attestation comparison on the build host |
| Lean 4.36.0 / lake | `make rust-proof` via `rust-test` | Kernel-checked theorems and the `CheckAxioms` gate verdict; build output in `lean/.lake/` (ignored) |
| Git | `git rev-parse HEAD`; `git log --show-signature -1` | Revision and signature evidence on stdout |
| Historical SH1 tools | See [archived extraction tooling](docs/sh1-gate.md) | Historical fixture/gate reports; not a prototype dependency or acceptance proof |

Prototype verification uses module-wide `go vet` and `go test` with no private
source checkout. Historical SH1 extraction results do not establish prototype
acceptance. Outstanding integration and repository-owner actions are in
[UNRESOLVED_QUESTIONS.md](UNRESOLVED_QUESTIONS.md).

## Project tracking (Axiloom)

Specifications (`AXIOM`, `SPEC`), approved tooling (`CAT`, `TECH`, `TOOL`, `SVC`),
and delivery work (`STORY`, `CHG`, `BUG`) are tracked in Axiloom via
[`.axiloom.json`](.axiloom.json) (`session-host`, `proj_pg3qxlk52nvedglyx4mlqix3di`).
Legacy in-repo `.task-board/` state is retired. Run `axiloom guide --with-status`
and `axiloom validate --strict` before landing changes.

[Module CI](.github/workflows/module.yml) runs Go 1.25.5 module vet and race
tests on GitHub-hosted macOS (`macos-latest`) and Linux (`ubuntu-24.04`), using
only this public repository. Each check records load and waits at most 120s to
start below 20; cgo is explicit.
Both checks are attempted even if one fails or cannot start. Historical extraction workflows are retired.
The [check result contract](tools/ci/README.md) distinguishes unavailable checks
from observed product exits; admission exhaustion remains non-green.

## Design history and license

[spec/session-host.md](spec/session-host.md) distinguishes the current prototype
from the superseded extraction design. Existing [diagrams](diagrams/README.md)
and [hosted-launch notes](docs/inputs/hosted-launch-contract-r6.md) remain design
history; they do not establish implemented capabilities.

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
