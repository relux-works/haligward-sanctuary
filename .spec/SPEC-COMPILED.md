# Haligward Sanctuary — Unified Compiled Specification

- **Project ID:** `proj_pg3qxlk52nvedglyx4mlqix3di`
- **Board Sequence (`board_seq`):** `919`
- **Published Nodes:** `23` (`23` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: Independent Session Host and Runner Process Boundary](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Independent Host-Runner Core, Crash-Durable State Journal & Debug-Attach Contract](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Quiescence-Aware GoalChains, Hot-Reloadable Auto-Unstuck, Reminders, Dual-Mode Switch, Freeze/Unfreeze & 3-Mode Access Control](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Supervisor Escalation Subscriptions (WakeHooks), Modal Dialog Scanning & Refusal Auto-Reframe](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: Two-Tier Interactive Notice Delivery (Out-of-Band Wait + Atomic Tmux Paste-Buffer), Urgent Preemption, and Large-Payload Framing](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: Interactive Terminal Backend Abstraction (Native PTY Multiplexer vs Tmux), Streaming Attach/Resize/Detach, and Feature Toggle](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Post-Reboot WakeHook Resilience (Bounded Backoff Retry) and Sanctuary Doctor (HS-RES-001..005)](./specs/SPEC-007.md) (`accepted`)
  - [`SPEC-008` — SPEC-008: Cross-UID 0660 Group Socket ACL, Kernel LOCAL_PEERCRED Verification & MaxRecords Applied-Record Compaction](./specs/SPEC-008.md) (`accepted`)
  - [`SPEC-009` — SPEC-009: SessionHost CLI & UDS Wire Contract and Abstract RuntimeProvider Consumer Boundary](./specs/SPEC-009.md) (`accepted`)
  - [`SPEC-010` — SPEC-010: Verified Sanctuary Protocol Core (Rust Edition 2024 `#![no_std]` + Lean 4.36.0 Formal Proofs)](./specs/SPEC-010.md) (`accepted`)
  - [`SPEC-011` — SPEC-011: Thin Rust Shell (`sanctuary-{wire,store,transport,cli,conformance}`), Wire Parity, Zero FD-Leak `--detach` & Delivery-Liveness Safety](./specs/SPEC-011.md) (`accepted`)
  - [`SPEC-012` — SPEC-012: Bidirectional OSC 7501 Program Status Protocol (Parser, Streaming FSM, Inbound PTY Ingestion & Outbound Attach Badges)](./specs/SPEC-012.md) (`accepted`)
- **5. SSOT Registries & Schemas**
  - [`REG-001` — REG-001: Haligward Sanctuary Closed FSM, UDS Operation & Refusal Code Registry](./specs/REG-001.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: SPEC-005 Two-Tier Delivery, Preemption, Large-Payload Framing & WakeHook Conformance Suite](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: SPEC-006 InteractiveBackend, Native PTY Multiplexer, Streaming Attach & Feature Toggle Conformance Suite](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: Host-Runner Core, Debug-Attach, Supervision, Unstuck & WakeHook Conformance Suite (SPEC-001, SPEC-003, SPEC-004)](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Cross-UID 0660 Socket ACL, LOCAL_PEERCRED & MaxRecords Compaction Conformance Suite (SPEC-008)](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: SessionHost CLI/UDS Wire Contract & Abstract RuntimeProvider Replaceability Suite (SPEC-009)](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: Verified Sanctuary Core FSM & Lean 4.36.0 Kernel Axiom Conformance Suite (SPEC-010)](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Thin Rust Shell, Atomic Persistence, UDS/TLS 1.3 Wire Parity, Zero FD-Leak `--detach` & Bidirectional Go<->Rust Interop Suite (SPEC-011)](./specs/CONF-007.md) (`accepted`)
  - [`CONF-008` — CONF-008: Bidirectional OSC 7501 Program Status Protocol Conformance Vector Suite (SPEC-012)](./specs/CONF-008.md) (`accepted`)
- **8. Additional Published Knowledge**
  - [`FSPEC-001` — FSPEC-001: Formally Verified Sanctuary Pure Protocol Core (crates/sanctuary-core)](./specs/FSPEC-001.md) (`accepted`)
  - [`PROOF-001` — PROOF-001: Lean 4.36.0 Formal Proof Suite for `sanctuary-core` (`FSPEC-001`)](./specs/PROOF-001.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: Independent Session Host and Runner Process Boundary

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r3` (`rev_vznovwnt3eaiqbqotbc7ymx7ei`)
- **Supports:** `FSPEC-001`, `REG-001`, `SPEC-001`, `SPEC-003`, `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-008`, `SPEC-009`, `SPEC-010`, `SPEC-012`

# AXIOM-001: Independent Session Host and Runner Process Boundary

Haligward Sanctuary (`github.com/relux-works/haligward-sanctuary`) is an independent supervised session host and runner boundary for long-running headless and interactive agent executions.

1. **Process & Custody Separation:** A lightweight runner process holds the live child PTY/stdio handles and a bounded unread output ring (`69,633` B); the session host owns crash-durable state (`state.json` + `state.pending` fsync protocol), queuing, supervision, and control sockets so host restarts never kill running agents.
2. **Fail-Closed Verification:** Every control RPC, peer credential check, state load, fence transition, and debug-attach grant MUST fail closed with deterministic refusal codes and zero silent repair.
3. **Out-of-Scope Sibling Boundaries:** Agent runtime adapters and launch-spec compilers (e.g., an external `RuntimeProvider` such as `haligward-pantheon`), profile curators (e.g., `haligward`), OS seat managers, credential-injecting proxies, and egress firewalls are strictly **out of scope** and interact solely via closed CLI/UDS wire contracts.

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: Independent Host-Runner Core, Crash-Durable State Journal & Debug-Attach Contract

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r5` (`rev_xjk34u2rkqowzgeguhr5akezoq`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `SPEC-008`

# SPEC-001: Independent Host-Runner Core, Crash-Durable State Journal & Debug-Attach Contract

## 1. Abstract, Scope & Non-Goals
This specification defines the foundational two-process architecture of Haligward Sanctuary (`internal/runner`, `internal/sessionhost` core & `store.go`, `internal/sessionhost/debug_*.go`): survivor continuity across host restarts, bounded unread output custody, crash-durable atomic state persistence, and the bounded debug-attach inspection/writer contract.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Agent CLI flag compilation, harness capability probing, and native session-driver implementations belong to an out-of-scope `RuntimeProvider` (`SPEC-009`). OS user isolation and credential proxying belong to out-of-scope seat and proxy providers.

## 2. Terminology & Numbered Rule Inventory
- `HS-CORE-001` (`decided`): **Two-Process Boundary (NI-1):** The child process MUST be owned by a dedicated runner process exposing a private Unix socket (`runner.sock`); the runner MUST maintain a bounded `69,633`-byte unread output ring and kernel child birth identity (`child_birth`).
- `HS-CORE-002` (`decided`): **Survivor Continuity (NI-2):** Reopening or restarting the session host against a live runner MUST increment `state.epoch` (`epoch + 1`), re-claim the runner without terminating the child process, and reject stale-epoch requests with `stale_session`.
- `HS-CORE-003` (`decided`): **Bounded Arbitrary UTF-8 Payloads (NI-3):** Notice `prompt` and `reference` fields MUST accept arbitrary valid UTF-8 up to `32,768` bytes without shell escaping or control-character corruption. CLI `--prompt-stdin` ingress MUST read at most `32,769` bytes before decode, reject oversize (`payload_too_large`), NUL (`invalid_notice`), and invalid UTF-8 (`invalid_utf8_prompt`), strip at most one trailing `\r\n` or `\n`, reject empty/whitespace-only payloads (`empty_prompt`), and set omitted-by-default `preserve_prompt = true` so interactive and headless queues preserve identical normalized bytes while keeping legacy unkeyed trimming backward-compatible (see `SPEC-008` `HS-IPC-009` and `SPEC-011` `HS-RSHELL-016`..`HS-RSHELL-019`).
- `HS-CORE-004` (`decided`): **Crash-Durable Persistence (`store.go`):** Every state mutation MUST write `state.pending` (`O_CREATE|O_EXCL|O_NOFOLLOW`, `0600`) + `fsync`, write `state.json` (<= `65,536` B `localipc.MaxFrame`) + `fsync`, rename atomically, `fsync` directory, and unlink `state.pending`. A surviving `state.pending` on reopen MUST fail closed with `state_update_unknown`.
- `HS-CORE-005` (`decided`): **Private State Directory & Flock:** The session state directory MUST have mode `0700` (`state_directory_not_private`), and an exclusive `flock` on regular `0600` `O_NOFOLLOW` lockfile MUST prevent concurrent host instances (`host_already_active`).
- `HS-CORE-006` (`decided`): **In-Flight Delivery Marker & Fence:** Before writing a notice to the runner, the host MUST persist `record.State = "unknown"` while releasing the state mutex across I/O. Unacknowledged writes MUST transition `state.Fence` to `"unknown"` (`reconciliation_required`) and MUST NEVER silently replay.
- `HS-CORE-007` (`decided`): **Environment Home Precedence:** Default Sanctuary home MUST resolve strictly in order: `HALIGWARD_SANCTUARY_HOME` > `ARCHON_SANCTUARY_HOME` > `CURATOR_SESSION_HOST_HOME` > `~/.haligward/sanctuary` > `~/.archon/sanctuary`.
- `HS-DBG-001` (`decided`): **Debug-Attach Bounded Custody:** Volatile output tail MUST be capped at `8 MiB / 15m`; private debug journal MUST be `0600`, capped at `4 MiB`, and purged at session retirement. Terminal/busy deadlines MUST enforce `15m` / `30m`.
- `HS-DBG-002` (`decided`): **Debug-Attach Capability Grants & Writer Lease:** Attach grants MUST use 256-bit capabilities scoped to closed rights (`view`, `writer_control`, `text`, `native_response`, `stop`), a `60s` writer lease (`<= 20s` renew), and writer FSM states `{automatic, claimed, held, stopped}`.
- `HS-DBG-003` (`decided`): **Closed Debug Refusal Envelopes:** Public launch-status refusals (`V00`–`V08`, `urn:relux:task-board:session-launch-status` v1.0.0) and host-private refusals (`V09`–`V23`, `host-debug-attach/1`) MUST return exact deterministic codes without leaking transcript contents.

## 3. State Machine, Verdict Semantics & Data Model
### Core FSMs
- **`State.Fence`:** `open <-> held`; unacknowledged runner I/O -> `unknown` (blocks delivery until reconciliation).
- **`Record.State`:** `queued -> unknown -> applied` (or `unknown -> queued` + `Fence=held` on freeze).
- **`InputState`:** `{idle, busy, draft, approval, unknown, security_stop}` (`security-stop` REQUIRES `SecurityStopped == true`).
- **`Debug.WriterState`:** `{automatic, claimed, held, stopped}`.

### Three-Valued Verdict Semantics
- **`Admit`:** Valid lock, private `0700` dir, intact `state.json` (`Sequence` contiguous, digest verified), and valid runner claim -> host enters serving state.
- **`Refuse`:** Missing/corrupt state, leftover `state.pending`, stale epoch, unknown fence, invalid debug grant, or `<= 0` / `> 60s` server timeout fails closed with exact code.
- **`Close`:** `stop` / `SecurityStopped` closes notice admission (`session_stopped` / `security_stopped`) and terminates cleanly after draining I/O.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Store Refusals:** `invalid_state_directory`, `state_directory_not_private`, `state_lock_unavailable`, `invalid_state_lock`, `host_already_active`, `state_update_unknown`, `state_missing`, `state_unreadable`, `state_not_private`, `state_corrupt`, `state_capacity_exceeded`, `state_write_failed`, `state_sync_unknown`.
- **Host / Runner Refusals:** `stale_session`, `reconciliation_required`, `session_stopped`, `security_stopped`, `epoch_exhausted`, `runner_claim_refused`, `runner_unavailable`, `runner_closed`, `child_pipe_failed`, `child_start_failed`, `child_birth_unavailable`, `identify_conflict`.
- **Debug-Attach Public (`V00`–`V08`):** `session_generation_stale`, `attach_not_enabled`, `attach_capability_unsupported`, `attach_admission_conflict`, `attach_unauthorized`, `attach_grant_revoked`, `attach_binding_unavailable`, `attach_binding_conflict`, `attach_in_use`.
- **Debug-Attach Host-Private (`V09`–`V23`):** `input_writer_required`, `input_busy`, `input_observation_stale`, `input_fenced`, `input_stopped`, `input_invalid`, `input_conflict`, `input_capacity_exceeded`, `input_storage_unavailable`, `input_effect_unknown`, `input_operation_unsupported`, `interaction_unsupported`, `interaction_stale`, `interaction_owner_required`, `input_right_required`.

## 5. Honest Threat Model & Security Invariants
- **Symlink & Permission Substitution:** All state and lock file opens MUST pass `O_NOFOLLOW` and enforce `0700` dir / `0600` file permissions so untrusted local users cannot redirect host writes.
- **No Lock Across Blocking I/O:** `h.mu` MUST NOT be held across runner RPCs or subprocess waits, preventing control-plane deadlocks while preserving crash safety via persisted `unknown` state.
- **PID Reuse Spoofing:** Runner identity verification MUST validate kernel child birth timestamp (`child_birth`) rather than PID alone.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-CORE-001..007` | `internal/runner/*_test.go`, `internal/sessionhost/{host,crash,protocol}_test.go` | `CONF-003` |
| `HS-DBG-001..003` | `internal/sessionhost/debug_{attach,input,rights,sinks,recovery,observer}_test.go` | `CONF-003` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/runner/... ./internal/sessionhost/...`.

---

### SPEC-003: Quiescence-Aware GoalChains, Hot-Reloadable Auto-Unstuck, Reminders, Dual-Mode Switch, Freeze/Unfreeze & 3-Mode Access Control

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r13` (`rev_eoqqrggnmy2yu2wps5bogepwem`)
- **Grounded On:** `AXIOM-001`

# SPEC-003: Quiescence-Aware GoalChains, Hot-Reloadable Auto-Unstuck, Reminders, Dual-Mode Switch, Freeze/Unfreeze & 3-Mode Access Control

## 1. Abstract, Scope & Non-Goals
This specification defines the supervision control plane of Haligward Sanctuary: True Quiescence detection (`NI-4`), ordered multi-step `GoalChain` continuation and self-goal authorization, periodic/one-shot/event-triggered `Reminders` with latest-wins coalescing, hot-reloadable `Auto-Unstuck` rules, `headless` <-> `interactive` dual-mode switching, dynamic model/reasoning self-switch (`model.set`/`model.revert`), fleet `freeze`/`unfreeze`, and the 3-mode access ceiling (`locked` < `local` < `remote`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Harness-specific flag translation for `model.set` or `up` belongs to an out-of-scope `RuntimeProvider` (`SPEC-009`). Host VPN/network switching is external; `freeze`/`unfreeze` solely halts Sanctuary-managed activity cleanly during host transitions.

## 2. Terminology & Numbered Rule Inventory
- `HS-SUP-001` (`decided`): **True Quiescence (NI-4):** A session is truly quiescent iff `InputState == idle` AND `(CountDescendantProcesses(RunnerPID) + activeBackgroundTasks == 0)` continuously for `>= GraceMs` (default `500ms`). Goal continuation nudges and step transitions MUST NOT fire while descendant work is active.
- `HS-SUP-002` (`decided`): **Multi-Step `GoalChain`:** A `Goal` carries ordered `Steps[]`, `CurrentIndex`, `GraceMs` (default `500`), and `MaxNudges` (default `10`). Each step MAY attach an external predicate (`CheckCmd` or board story check). Advancing an active step MUST fail closed (`goal_predicate_unmet:<reason>`) if its predicate fails, transition to the next step on quiescence, or mark the chain `satisfied`/`completed` on the final step.
- `HS-SUP-003` (`decided`): **Self-Goal Token Auth:** Injected 128-bit hex `HALIGWARD_SESSION_SELF_TOKEN` (compat: `ARCHON_SESSION_SELF_TOKEN`, `CURATOR_SESSION_SELF_TOKEN`) MUST be compared in constant time (`subtle.ConstantTimeCompare`). When `features.agent_self_goals == true`, self-goal RPCs (`goal.set`, `goal.advance`, `goal.clear`) MUST succeed even in `access_mode = locked`.
- `HS-SUP-004` (`decided`): **Reminders & Latest-Wins Coalescing:** Reminders support periodic (`every_seconds`), one-shot (`after_seconds`, forces `once=true`), or event-triggered (`trigger_event`). Pending interactive reminders (`reminder:<id>`) and headless reminders (`rem-<id>-*`) MUST coalesce latest-wins in place without accumulating duplicate queued items.
- `HS-SUP-005` (`decided`): **Hot-Reloadable Auto-Unstuck:** Rule configs (`HALIGWARD_UNSTUCK_CONFIG` > `ARCHON_UNSTUCK_CONFIG` > `CURATOR_UNSTUCK_CONFIG` > `~/.haligward/sanctuary/unstuck.{json,toml}`) MUST hot-reload via `(mtime, size)` stat checks, enforcing per-rule cooldowns and `MaxRetries` ceilings.
- `HS-SUP-006` (`decided`): **Dual-Mode Switch:** `switch_mode` MUST transition between `headless` and `interactive` (`native` default | `tmux`) while preserving `GoalChain`, `Reminders`, `WakeHooks`, and `Selection`.
- `HS-SUP-007` (`decided`): **Dynamic Model/Reasoning Self-Switch:** `model.set` MUST validate vendor/model/reasoning, save `SavedSelection` when `--revert-on goal_step|quiescent` is armed, and automatically restore `SavedSelection` on the armed event or explicit `model.revert`.
- `HS-SUP-008` (`decided`): **Fleet Freeze & Unfreeze:** `freeze` MUST record `PreFreezeFence`, set `Frozen = true`, halt supervision tickers/GoalChain/Reminders/WakeHooks, suspend tracked process groups, and persist state; `unfreeze` MUST resume processes, restore `PreFreezeFence`, and flush deferred events.
- `HS-SUP-009` (`decided`): **3-Mode Access Control Ceiling & Pinned Mutual TLS 1.3:** Access modes form a strict rank `locked (1) < local (2) < remote (3)`. Sessions MUST NOT exceed the global `features.json` ceiling (`access_exceeds_global_ceiling`). A session started in `locked` mode MUST remain immutably locked (`locked_access_immutable`). `remote` mode MUST require TLS 1.3-only mutual Ed25519 authentication with (a) `<home>/authorized_keys` pinning client Ed25519 keys, (b) a persistent owner-only `0600` host Ed25519 identity at `<home>/host_ed25519.key` (zeroized in memory, non-symlink, inside a canonical `0700` home, with matching OpenSSH public key at `<home>/host_ed25519.pub`, surfaced via `tls-fingerprint` and active `status` `tls_host_public_key`, and server-side TLS 1.3 session resumption disabled so client certs are verified on every handshake), and (c) strict client-side constant-time pinned server public key verification (`--server-key` or `<home>/known_hosts`, verifying Ed25519 leaf self-signature, validity window, and constant-time key match; failing closed with `server_key_required` / `unpinned_server_key` / `server_key_mismatch` — unconditional server cert acceptance is FORBIDDEN).
- `HS-SUP-010` (`decided`): **Feature Flag Governance:** Global feature toggles (`auto_unstuck`, `wake_hooks`, `reminders`, `model_switch`, `agent_self_goals`, `external_prompt`, `auto_supervisor_hook`, `interactive_backend`, `interactive_scrollback_lines`, `interactive_scroll_mode`, `interactive_detach_key`) MUST fail closed on unknown keys (`unsupported_feature_key`) or out-of-range values (`invalid_feature_value`).

## 3. State Machine, Verdict Semantics & Data Model
- **`Goal.State`:** `inactive -> active -> satisfied|completed|exhausted` (`exhausted` when `nudges_sent >= MaxNudges`).
- **`GoalStep.State`:** `pending -> active -> satisfied`.
- **`AccessMode`:** `locked` (external prompts refused `access_locked`; self-goal allowed if enabled) | `local` (Unix IPC + peercred) | `remote` (TLS 1.3 mutual Ed25519 with pinned host key + pinned client `authorized_keys`).
- **`Frozen`:** `false -> true (Freeze)` -> `false (Unfreeze)`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Remote TLS CLI:** `haligward-sanctuary tls-fingerprint [--home <dir>] [--init]`; remote client commands accept `--remote <addr> --identity <key> [--server-key <key|path>] [--known-hosts <path>]`.
- **Refusal Codes:** `access_locked`, `locked_access_immutable`, `unsupported_access_mode`, `access_exceeds_global_ceiling`, `unsupported_feature_key`, `invalid_feature_value`, `invalid_goal_objective`, `goal_not_active`, `goal_predicate_unmet:<reason>`, `invalid_reminder`, `invalid_reminder_id`, `invalid_reminder_schedule`, `invalid_unstuck_rule`, `invalid_unstuck_action`, `invalid_unstuck_regex`, `invalid_unstuck_limits`, `invalid_model_selection`, `invalid_revert_event`, `unsupported_execution_mode`, `remote_access_not_enabled`, `unauthorized_ed25519_key`, `host_key_unavailable`, `invalid_host_key`, `invalid_host_key_permissions`, `host_public_key_mismatch`, `server_key_required`, `unpinned_server_key`, `server_key_mismatch`, `invalid_server_key`, `server_key_unavailable`, `invalid_server_key_permissions`, `invalid_known_hosts`, `known_hosts_unavailable`, `invalid_known_hosts_permissions`, `invalid_authorized_keys_permissions`, `invalid_server_cert`, `server_key_not_ed25519`, `server_cert_expired`, `server_cert_bad_signature`, `server_signature_not_ed25519`, `client_signature_not_ed25519`.

## 5. Honest Threat Model & Security Invariants
- **Privilege Escalation Prevention:** An agent inside a `locked` session MUST NOT lift its own access mode or bypass `external_prompt=false`. Self-goal tokens grant ONLY `goal.*` operations on the agent's own session.
- **Unbounded Nudge Loops:** `MaxNudges` caps automated continuation; hitting `MaxNudges` transitions `Goal.State = exhausted` and fires `goal_stalled` to the supervisor instead of burning tokens infinitely.
- **Remote Exposure & MITM Prevention:** `remote` mode refuses startup if `authorized_keys` is missing/empty/over-permissive (`no_authorized_keys`, `invalid_authorized_keys_permissions`), non-Ed25519 (`client_key_not_ed25519`), or if `<home>/host_ed25519.key` fails canonical `0700` home / `0600` owner-only / `O_NOFOLLOW` checks (`invalid_host_key_permissions`). Clients MUST NOT blindly accept unpinned or mismatched server certificates (`server_key_required`, `unpinned_server_key`, `server_key_mismatch`), defeating active MITM interception of prompts, keystrokes, and terminal streams.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-SUP-001..003` | `internal/goal/goal_test.go`, `internal/sessionhost/story003_test.go` | `CONF-003` |
| `HS-SUP-004..008` | `internal/unstuck/unstuck_test.go`, `internal/sessionhost/{reminders,freeze,model_switch}_test.go` | `CONF-003` |
| `HS-SUP-009..010` | `crates/sanctuary-transport/tests/tls_pinning.rs`, `crates/sanctuary-conformance/src/live/tls.rs`, `internal/sessionhost/{remote_tls_test,server,haligward_compat}_test.go` | `CONF-003` |
- Gate: `rust-test --remote work-mac lint|test|prop|security|proof` + `go vet ./... && go test -race -count=1 ./internal/goal/... ./internal/unstuck/... ./internal/sessionhost/...`.

---

### SPEC-004: Supervisor Escalation Subscriptions (WakeHooks), Modal Dialog Scanning & Refusal Auto-Reframe

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r9` (`rev_nzf5yqnitr6kyhuifsxz4jhwrm`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-003`

# SPEC-004: Supervisor Escalation Subscriptions (WakeHooks), Modal Dialog Scanning & Refusal Auto-Reframe

## 1. Abstract, Scope & Non-Goals
This specification defines Sanctuary's event-driven supervisor escalation layer (`WakeHooks`), interactive screen readiness & modal dialog scanning (`IsInputReady`, `ExtractActiveStatusWindow`, `ExtractModalTailWindow`), the 9 built-in `Auto-Unstuck` rules (including notify-only content-safety / Prohibited Use session-poisoning quarantine, notify-only workspace-trust escalation, modal navigation, and defensive security-review refusal auto-reframe), the Anti-Terminal-Spoofing Guard (`HS-WAKE-009`), and bounded exhaustion escalation.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Supervisor decision-making, task delegation, multi-agent routing policies, and workspace pre-trust provisioning for isolated managed homes live in external orchestrators/profile managers (out of scope; e.g., workspace-scoped managed-home pre-trust in an external launcher). Sanctuary guarantees deterministic detection, state-gated keystroke safety, poisoned-session resume quarantine, deduplicated notification delivery, and bounded retry without blocking host shutdown.

## 2. Terminology & Numbered Rule Inventory
- `HS-WAKE-001` (`decided`): **Closed Wake Event Set:** WakeHooks support exactly 6 events: `quiescent`, `goal_step`, `goal_completed`, `goal_stalled`, `unstuck`, and `intervention_needed` (accepted alias: `supervisor_required`). Unknown events MUST be refused with `invalid_wake_hook`.
- `HS-WAKE-002` (`decided`): **Default Repeatable Supervisor Events:** `DefaultSupervisorWakeEvents` MUST equal `["intervention_needed", "goal_stalled", "goal_completed"]`. Standing repeatable hooks (`--repeatable` / `Once: false`) and `auto_supervisor_hook` (`sup-<parent>-<self>`) MUST exclude `quiescent` by default to prevent false wakeups on routine reminders; `quiescent` MUST remain explicitly opt-in (`--on quiescent` or `--once --on quiescent`).
- `HS-WAKE-003` (`decided`): **Deduplication & Repeatable vs One-Shot:** Every WakeHook MUST deduplicate identical events via `LastTriggerKey`. One-shot hooks (`Once: true`) MUST remove themselves atomically upon successful delivery; repeatable hooks (`Once: false`) MUST remain registered across distinct occurrences.
- `HS-WAKE-004` (`decided`): **Cross-UID & Multi-Target Delivery:** WakeHooks MUST support `TargetExecution` (with optional explicit cross-UID `TargetSocket`), `TmuxSession` (preferring host UDS first and respecting frozen markers), and `Command` (`sh -c`, 5s timeout, exporting `HALIGWARD_WAKE_*` and compat `ARCHON_WAKE_*`).
- `HS-WAKE-005` (`decided`): **Empty-Input Draft Guard & Modal Detection (`IsInputReady`):** Inspecting the last 30 screen lines MUST classify active generation indicators (`esc to interrupt`, `ctrl+c to interrupt`, `running command...`, `● running (`, `(alt+m to send immediately)`, braille spinners) -> `agent_generating` BEFORE modal markers so streamed tool output containing modal strings cannot spoof `modal_menu`; modal overlays (`enter to confirm`, `enter to select`, `↑/↓ to navigate`, `enter continue · esc skip`, `safeguards flagged this session`, `☐ model switch`, or cursor-selected modal option) -> `modal_menu`; remaining `esc to cancel` -> `agent_generating`; prompt markers (`>`/`❯`/`›`) with user draft -> `user_typing` / `user_typing_multiline`; empty prompt -> `input_empty`; otherwise -> `no_prompt_found`.
- `HS-WAKE-006` (`decided`): **Dual-Window Unstuck Evaluation:** When `input_empty`, Sanctuary MUST scan `ExtractActiveStatusWindow` (up to 6 non-markdown lines above prompt). When `modal_menu`, authoritative `OSC 7501 state=blocked`, or `no_prompt_found`, Sanctuary MUST scan `ExtractModalTailWindow` (last 16 non-empty lines) in `onlyModal = true` mode matching strictly rules with `MatchWhenModal`, `ActionKeys`, or `ActionNotifySupervisor`, subject to the state gate in `HS-WAKE-009`.
- `HS-WAKE-007` (`decided`): **9 Built-In Unstuck Rules & Zero Auto-Accept for Trust/Permission Dialogs:** Implementations MUST ship built-in rules covering deterministic content-safety / Prohibited Use session poisoning (`content-safety-session-poisoned`, `HS-WAKE-010`), model-switch/update modals (`codex-stay-on-model`, `codex-update-skip`), notify-only workspace-trust escalation (`claude-workspace-trust-confirm`, `workspace-trust-confirm`), safeguard modal (`claude-safeguard-flag-stay`), transient stream drops (`transient-stream-drop-retry`), defensive audit refusal reframe (`security-review-refusal-reframe`, `MaxRetries: 1`, `NotifySupervisor: true`), and generic permission/system dialogs (`harness-system-dialog`). Built-in defaults MUST NEVER auto-accept workspace-trust, folder-trust, or RCE/permission confirmation dialogs (even in `native` mode): `claude-workspace-trust-confirm`, `workspace-trust-confirm`, and `harness-system-dialog` MUST strictly use `action = notify_supervisor`, empty payload, `notify_supervisor = true`, zero PTY keystroke injection, and workspace-trust rules MUST take precedence over competing auto-key rules when a trust prompt is visible on screen even across cooldown/exhaustion. Explicit same-ID operator opt-in overrides MAY still be configured in `unstuck.{json,toml}` for isolated OS seats, subject to `HS-WAKE-009`.
- `HS-WAKE-008` (`decided`): **Exhaustion Escalation:** When a matched rule reaches `count >= MaxRetries`, Sanctuary MUST emit a one-time `ActionNotifySupervisor` (`Exhausted: true`) firing both `unstuck` and `intervention_needed` so the supervising lead intervenes cleanly.
- `HS-WAKE-009` (`decided`): **Anti-Terminal-Spoofing Guard:** Any input-injecting unstuck rule (`action ∈ {keys, text, continue}`, whether built-in or explicit operator opt-in) MUST be strictly state-gated and eligible ONLY when the session is genuinely blocked or waiting at a quiescent harness prompt, NEVER on raw streaming stdout, file contents, `git diff`, or PR text:
  1. When authoritative child `OSC 7501` status is active (`SPEC-012`), input-injecting rules are eligible ONLY for `state = blocked` (modal-tail scan) or `state = idle` with a quiescent screen (status-window scan); `state = working | done | error` MUST refuse ALL input injection (`allow_inject = false`) regardless of screen text.
  2. When no authoritative child `OSC 7501` status is active, input-injecting rules are eligible ONLY for `modal_menu` or `input_empty` AND ONLY after the captured screen is quiescent/unchanged across consecutive supervision ticks (`screen_stable = true`). `no_prompt_found`, `agent_generating`, `user_typing`, `user_typing_multiline`, and `empty_pane` MUST strictly set `allow_inject = false`.
  3. In headless mode, raw streaming stdout chunks (`protocol` stream) MUST strictly set `allow_inject = false`; periodic headless ticks MAY allow input injection ONLY when `InputState == idle`.
  4. When `allow_inject == false`, input-injecting rules MUST be skipped without injecting keystrokes/notices and without consuming retry counters; observational `notify_supervisor` rules remain eligible so genuine trust/dialog/safety escalations still fire `intervention_needed` with zero PTY keystroke injection.
- `HS-WAKE-010` (`decided`): **Deterministic Content-Safety / Prohibited Use Classification & Session Quarantine:** Built-in rule `content-safety-session-poisoned` (`harness: "*"`, `action: notify_supervisor`, empty payload, `notify_supervisor: true`, `match_when_modal: true`, `max_retries: 1`) MUST match deterministic server content-safety / Prohibited Use prompt-rejection signals (`the prompt could not be submitted`, `prohibited use`, `content safety filter`, `prompt contains sensitive words`, `blocked by ... safety`, `safety policy violation`). Whenever a content-safety signal is visible on the scanned window or screen, `content-safety-session-poisoned` MUST take strict precedence over all other rules (including `transient-stream-drop-retry`, even when `Error ID: <uuid>` co-occurs on the same screen, and even across cooldown or exhaustion), MUST inject ZERO `continue`/text/key retries, and MUST refuse any config override that sets an input-injecting action on `content-safety-session-poisoned`. Upon firing, the host MUST emit an immediate `intervention_needed` notification recommending `haligward up <seat> --fresh --attach` (substituting the concrete seat name) AND atomically quarantine `sessions/<seat>/runtime.json` (`0600`, `O_NOFOLLOW | O_NONBLOCK`, bounded `<= 256 KiB`): move any non-empty `last_conversation_id` to `quarantined_conversation_id`, clear `last_conversation_id`, and set `quarantined_reason = "content_safety_poisoned"` and RFC 3339 `quarantined_at` (idempotently preserving an existing `quarantined_conversation_id`, or creating a minimal quarantined `seat-runtime/v1` snapshot when `runtime.json` is absent in a valid non-symlink seat directory). While `runtime.json` carries a quarantine marker and no newer non-empty `last_conversation_id` exists, `resume_args` / `ResolveResume` MUST emit `--resume new` (preventing fallback to saved `launch.json` resume while preserving explicit unquarantined `--resume <id>`) (and MUST never `--resume` a conversation ID equal to `quarantined_conversation_id`).

## 3. State Machine, Verdict Semantics & Data Model
- **Screen Readiness State:** `agent_generating` | `user_typing` | `user_typing_multiline` | `modal_menu` | `no_prompt_found` | `input_empty`.
- **Priority Gate Order:** `content-safety-session-poisoned` (`HS-WAKE-010`) > notify-only workspace-trust (`HS-WAKE-007`) > remaining eligible rules gated by `allow_inject` (`HS-WAKE-009`).
- **Injection State Gate (`HS-WAKE-009`):** `allow_inject = true` iff (`OSC 7501 state == blocked`) OR (`OSC 7501 state == idle` && `screen_stable`) OR (no authoritative `OSC 7501` && `reason ∈ {modal_menu, input_empty}` && `screen_stable`) OR (headless periodic tick && `InputState == idle`); otherwise `allow_inject = false`.
- **WakeHook Lifecycle:** `Registered -> Fired(dedup by LastTriggerKey) -> [Removed if Once | Active if !Once]`.
- **Verdict Semantics:** `Admit` (valid event + valid target + `wake_hooks` enabled); `Refuse` (`wake_hooks_disabled`, `invalid_wake_hook`, `invalid_wake_hook_target`); `Close` (one-shot hook removed after delivery or explicit `hook.remove`/`hook.clear`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **UDS Ops:** `hook.add`, `hook.list`, `hook.remove`, `hook.clear`.
- **CLI:** `haligward-sanctuary hooks add|subscribe-supervisor|list|remove|clear`, `rules list|add|test`.
- **Refusal Codes:** `wake_hooks_disabled`, `invalid_wake_hook`, `invalid_wake_hook_target`, `invalid_unstuck_rule`, `invalid_unstuck_action`, `invalid_unstuck_regex`, `invalid_unstuck_limits`.

## 5. Honest Threat Model & Security Invariants
- **Draft Preservation:** Sanctuary MUST NEVER inject reminders, nudges, or WakeHook text into an interactive terminal while a human operator is mid-draft (`user_typing*`) or while an agent is actively generating (`agent_generating`).
- **Zero Retry Storms & Zero Poisoned-Resume Loops (`HS-WAKE-010`):** Deterministic content-safety / Prohibited Use blocks MUST NEVER trigger `continue` retry loops or revive a poisoned conversation ID on the next `up`. Quarantine writes MUST use `O_NOFOLLOW | O_NONBLOCK` and atomic `0600` temp-file replacement so symlinks or FIFOs inside a seat directory cannot hijack writes or block supervision.
- **No Silent Workspace Trust or Permission Escalation:** Built-in workspace-trust and permission confirmation rules (`claude-workspace-trust-confirm`, `workspace-trust-confirm`, `harness-system-dialog`) MUST NEVER send `y\n`, `<Down>\n`, or any approval keystrokes by default (even in `native` mode), and workspace-trust prompts MUST suppress competing modal key rules whenever visible on screen.
- **Anti-Terminal-Spoofing Defense (`HS-WAKE-009`):** Untrusted repository files, PR comments, logs, or diffs printed mid-stream into a terminal MUST NOT hijack Sanctuary into typing `y\n`, `2\n`, or any other keystrokes into an active process — even when an operator has explicitly configured an opt-in keystroke rule. Enforced via `OSC 7501` state authority, active-generation precedence over modal chrome, `no_prompt_found` injection refusal, and cross-tick screen quiescence.
- **Bounded Command Execution:** Command-target WakeHooks MUST enforce a hard 5-second timeout and MUST NOT block host shutdown or freeze transitions.
- **No Unbounded Reframe Loops:** `security-review-refusal-reframe` is strictly bounded to `MaxRetries = 1`, escalating to `intervention_needed` on repeat refusal rather than looping.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-WAKE-001..004` | `internal/sessionhost/wakehooks_test.go`, `internal/sanctuarycli/hooks_defaults_test.go` | `CONF-003` |
| `HS-WAKE-005..010` | `crates/sanctuary-transport/src/unstuck.rs`, `crates/sanctuary-transport/tests/unstuck_trust.rs`, `internal/unstuck/unstuck_test.go`, `internal/sessionhost/{story003,reminders}_test.go` | `CONF-003` |
- Gate: `rust-test --remote work-mac lint|test|prop|security|proof` + `go vet ./... && go test -race -count=1 ./internal/unstuck/... ./internal/sessionhost/... ./internal/sanctuarycli/...`.

---

### SPEC-005: Two-Tier Interactive Notice Delivery (Out-of-Band Wait + Atomic Tmux Paste-Buffer), Urgent Preemption, and Large-Payload Framing

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_s5ubnqrbfmabk3kqvp4i2hpjoi`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-001`

1. Abstract, Scope & Non-Goals
This specification defines the Two-Tier Interactive Notice Delivery architecture, Priority/Urgent Preemption (--urgent, --interrupt), Large-Payload Runner Framing (16 KiB-32 KiB), and Quiescence/Repeatable WakeHook invariants for Haligward Sanctuary (swarma-session-host / haligward-sanctuary). Non-goals: replacing runner process isolation (AXIOM-001), expanding localipc.MaxFrame past 64 KiB, or mutating unmanaged sibling sessions without explicit operator targeting.

2. Terminology & Numbered Rule Inventory
- AS-DELIV-001 (state: decided): Tier 1 Out-of-Band Socket Channel. The host MUST expose a blocking Unix-socket control operation ("wait") via `haligward-sanctuary wait --execution <id> [--timeout <dur>] [--format json|text]`. While >=1 live `wait` subscriber is connected to `host.sock`, `FlushInteractiveQueue` MUST deliver queued notices exclusively over `host.sock` and MUST NOT invoke `tmux` (`CapturePane`, `SendKeys`, or `PasteMessage`).
- AS-DELIV-002 (state: decided): Two-Phase Atomic ACK & Unacked Fallback. Upon delivering a batch of `PendingInteractive` items with a unique `delivery_id` to a live `wait` subscriber, the host MUST retain those items in durable state until the subscriber transmits a matching `WaitAck{delivery_id}` on the same connection. Upon receiving a valid ACK, the host MUST atomically remove only the acknowledged item IDs and persist `state.json`; the CLI MUST print the delivered batch to stdout and exit 0. If the subscriber disconnects or times out before ACKing, the host MUST NOT dequeue the items, MUST unregister the dead subscriber, and MUST allow Tier 2 fallback once 0 live subscribers remain.
- AS-DELIV-003 (state: decided): Tier 2 Atomic Paste & Elimination of Char-by-Char Message Typing. When 0 live `wait` subscribers are connected, `OSTmuxDriver` MUST NOT use `tmux send-keys -l` for message payloads. Message payloads MUST be loaded via stdin into a uniquely named tmux buffer (`tmux load-buffer -b sanctuary-<id> -`), pasted atomically with bracketed paste and auto-delete (`tmux paste-buffer -d -p -b sanctuary-<id> -t <session>`), settled, submitted with `Enter`, and verified via `CapturePane` submission probe (re-sending `Enter` up to 2 times if the prompt still holds the tail snippet).
- AS-DELIV-004 (state: decided): Empty-Input Draft Guard. Before any Tier 2 tmux message delivery, the host MUST inspect the bottom prompt region (`>`, `❯`, `›`, stripping right-sidebars) via `CapturePane`. If the agent is generating, a modal dialog is open, or human draft text is present in the prompt box (single-line or multi-line), delivery MUST be deferred with items retained in `PendingInteractive`.
- AS-DELIV-005 (state: decided): Priority & Urgent Preemption (--urgent / --interrupt). `Notice` and `InteractiveQueueItem` MUST support `urgent` priority and `Notice` MUST support `interrupt` preemption (`interrupt: true` implies `urgent: true`). Urgent items MUST be inserted ahead of all queued normal items (FIFO among urgent items) while keeping persisted `Records` sequences strictly monotonic (`1..N`) and immutable for already-issued (`unknown`/`applied`) records. Urgent enqueue MUST wake live `wait` subscribers immediately. Explicit `--interrupt` MUST preempt runaway headless turn descendants (`goal.ListDescendantPIDs(runnerPID)`) via bounded `SIGINT` -> `SIGTERM` -> `SIGKILL` escalation WITHOUT terminating the runner loop PID itself; in interactive bare-TUI mode (0 live `wait` subscribers) `--interrupt` MUST emit `Escape` to cancel active generation before front-of-queue delivery. Both flags MUST enforce `AccessLocked`/`ExternalPrompt` and `Frozen` holds.
- AS-DELIV-006 (state: decided): Large-Payload Framing (16 KiB-32 KiB). `runner.Server.write` MUST admit valid writes up to `runner.MaxWrite = 32768` bytes (matching `host.go` notice limits and fitting base64-encoded inside `localipc.MaxFrame = 65536`). Fixture delivery and `reconcileAppliedFixtureRecords` MUST read runner output across chunk boundaries (`OutputChunk = 4096`) starting from `BaseOffset` until `AtTail` or `Applied`, and `cmd/session-fixture` MUST support lines >=32 KiB so 16 KiB+ notices apply cleanly with `fence: open` (never `fence: unknown`).
- AS-DELIV-007 (state: decided): Quiescence & Repeatable WakeHooks. `goal.AddBackgroundTask` transitioning registered tasks from >0 to 0 on an active goal MUST seed `IdleSince` to start the grace clock. `StepGoal` MUST suppress `WakeEventQuiescent` during `waiting_grace_period` and `nudge_cooldown`, and MUST fire `WakeEventQuiescent` once per `(goal_id, step_index)` upon reaching true quiescence after `GraceMs` elapses. `StepGoal` MUST also fire `WakeEventGoalCompleted` on transition into `StatusSatisfied` or `StatusCompleted`. Repeatable (`Once: false`) WakeHooks MUST fire on every distinct trigger key; one-shot (`Once: true`) hooks MUST auto-remove after firing once.
- AS-DELIV-008 (state: decided): Guide Documentation. `RenderGuide` MUST document `haligward-sanctuary wait` (Tier 1 reactive wake), Tier 2 fallback, and `--urgent`/`--interrupt` preemption.

3. State Machine, Three-Valued Verdict Semantics & Data Model
- Verdicts: Admit (valid PeerUID, non-frozen, open access/feature policy, valid schema -> deliver/enqueue), Refuse (deterministic closed codes: `stale_session`, `host_unavailable`, `access_locked`, `invalid_notice`, `invalid_request`, `write_refused`, `timeout`), Close (corrupt state, dead runner, or lost write receipt -> `fence: unknown`, fail closed).
- Wait FSM: `connecting` -> `waiting` -> (`delivering` -> `acked` [dequeue + exit 0] | `unacked_disconnect` [retain + unregister]) | `timeout` [exit 124] | `closed` [host shutdown].
- Frozen invariant: While `State.Frozen == true`, neither Tier 1 `wait` nor Tier 2 `paste-buffer` nor `--interrupt` signals may fire; urgent items remain ordered at the front of the queue until `Unfreeze`.

4. Wire / CLI / Config / Registry Contract
- Control socket ops on `host.sock` (JSON line frames bounded by `localipc.MaxFrame = 64 KiB`, `DisallowUnknownFields`):
  - `Request`: adds `wait_timeout_ms` (`int64, omitempty`), `Notice.urgent` (`bool, omitempty`), `Notice.interrupt` (`bool, omitempty`).
  - `Response`: adds `wait_delivery` (`*WaitDelivery, omitempty`), `interrupted_pids` (`[]int, omitempty`).
  - `WaitAck`: `{"delivery_id":"<id>"}` sent by `wait` client on the same Unix socket after receiving `WaitDelivery`.
  - Wait connections MUST use an independent subscriber cap so blocking waiters NEVER starve short RPC `slots`.
- CLI:
  - `haligward-sanctuary wait [--execution <id>] [--timeout <dur>] [--format json|text]` (exit 0 on delivery+ACK, exit 124 on timeout, exit 1 on host error, exit 2 on invalid args).
  - `haligward-sanctuary enqueue|send ... [--urgent] [--interrupt]`.

5. Honest Threat Model, Security & Access Control Invariants
- Kernel `PeerUID` equality (`uid == os.Getuid()`) enforced on every `host.sock` `wait` and `enqueue` connection.
- Buffer names sanitized to `[A-Za-z0-9._-]` (`sanctuary-<id>`); payloads piped strictly over stdin to `tmux load-buffer -b <buf> -` (never interpolated into a shell command string -> zero shell injection).
- `--interrupt` MUST NEVER signal PID <= 1, the host daemon PID, or `runnerPID` itself — ONLY verified descendants of `runnerPID`.
- `AccessLocked` and `Features.ExternalPrompt == false` MUST refuse external `--urgent`/`--interrupt` enqueues with `access_locked`.

6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Linked executable suite `CONF-001` (`internal/sessionhost/delivery_conformance_test.go`, `internal/runner/runner_test.go`, `internal/sessionhost/wakehooks_test.go`):
  - V1: Tier 1 `wait` blocks, wakes immediately on enqueue/WakeHook, prints JSON/text, ACKs, atomically dequeues, 0 tmux calls.
  - V2: Tier 1 `wait` disconnect without ACK retains items and allows Tier 2 fallback.
  - V3: Tier 1 `wait` timeout exits cleanly (`timeout`) without mutating queue; wait does not starve concurrent `status`/`enqueue` RPCs.
  - V4: Tier 2 Empty-Input Draft Guard defers on `>`, `❯`, `›` user drafts, multiline drafts, right-sidebar panes, generating spinners, and modals; flushes atomically on mediated native PTY backends and holds unmediated `tmux` Tier-2 fail-closed (`tmux_unmediated_ownership`, `SPEC-011` `HS-RSHELL-011`) while keeping Tier-1 `wait`/`drain` active.
  - V5: `--urgent` preempts normal backlog in both `PendingInteractive` and headless `Records` while maintaining monotonic `Sequence` and runner write sequence invariants.
  - V6: `--interrupt` terminates runaway headless descendant process without killing runner loop, delivers urgent notice immediately, and respects `AccessLocked` & `Frozen`.
  - V7: 16 KiB+ (e.g. 20 KiB) single-line JSON notice writes cleanly through runner and fixture, applies with `fence: open`, and reconciles across >4 KiB chunks.
  - V8: Quiescence grace-period suppression + post-grace `WakeEventQuiescent` firing + repeatable vs one-shot `intervention_needed` WakeHooks.
- Gates: `go vet ./...`, `go test -race -count=1 ./...` on build host, disposable tmux live E2E smoke test, `axiloom validate --strict` (0/0).

---

### SPEC-006: Interactive Terminal Backend Abstraction (Native PTY Multiplexer vs Tmux), Streaming Attach/Resize/Detach, and Feature Toggle

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r4` (`rev_lnt2y6h24sqkbtprwx5tcepdmu`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-002`

1. Abstract, Scope & Non-Goals
This specification defines the vendor-neutral `InteractiveBackend` abstraction, two swappable backend implementations (`tmux` and Sanctuary-owned `native` PTY multiplexer), bidirectional streaming `attach` (with raw-mode termios restoration, `SIGWINCH` resize, and clean detach over `host.sock` and TLS 1.3), and the declarative `interactive_backend` feature toggle (`tmux` | `native`, default `tmux`) for Haligward Sanctuary. Non-goals: removing `tmux` support before owner verification, adding third-party CGO dependencies, or weakening Tier 1 `haligward-sanctuary wait` priority or `AccessLocked` invariants.

2. Terminology & Numbered Rule Inventory
- AS-IBACK-001 (state: decided): Declarative Feature Toggle & Precedence. `Features.InteractiveBackend` MUST accept only `"tmux"` or `"native"` (empty resolves to `"native"` (matching `SPEC-003` `HS-SUP-006` and `REG-001`)); any other value MUST fail closed with `unsupported_interactive_backend`. Resolution precedence MUST be: (1) explicit CLI flag `--interactive-backend`, (2) persisted session `State.InteractiveBackend`, (3) global config `~/.haligward/sanctuary/config.json` `features.interactive_backend` (set via `haligward-sanctuary features set interactive_backend native|tmux`), (4) default `"tmux"`.
- AS-IBACK-002 (state: decided): Vendor-Neutral `InteractiveBackend` Seam. `internal/sessionhost` MUST define `InteractiveBackend` covering lifecycle (`Start`, `Stop`, `IsAlive`, `ProcessPID`), screen observation (`CaptureScreen`), Tier 2 delivery (`PasteMessage`, `SendKeys`), and resizing (`Resize`), plus optional `StreamAttachableBackend` (`AttachStream`). `dualmode.go`, `reminders.go`, `wakehooks.go`, `host.go`, and `server.go` MUST operate through `InteractiveBackend` rather than hard-wiring `tmux`. Active `interactive_backend` MUST be exposed in `status`, `inspect`, `list`, `guide`, and `SKILL.md`.
- AS-IBACK-003 (state: decided): `tmux` Backend Compatibility. `TmuxBackend` MUST wrap `TmuxDriver` (`OSTmuxDriver`) behind `InteractiveBackend`, preserving 100% of `SPEC-005` Tier 2 atomic `load-buffer`/`paste-buffer -d -p`, Empty-Input Draft Guard, and existing `TmuxDriver` test seams with zero regression.
- AS-IBACK-004 (state: decided): `native` PTY Multiplexer & Virtual Screen Tracker. `NativeBackend` MUST spawn and own interactive sessions directly on a real OS PTY master fd (`setsid` + controlling tty) with zero `tmux` dependency, surviving client disconnects cleanly. It MUST maintain a bounded raw replay buffer and an ANSI/VT virtual screen grid (`vtScreen`) so `CaptureScreen` returns clean plain text (stripping escape sequences) that accurately powers `IsInputReady` / Empty-Input Draft Guard and Auto-Unstuck supervision, and re-attach restores visible state and triggers `SIGWINCH`.
- AS-IBACK-005 (state: decided): Bidirectional Streaming Attach, Resize, Detach & Access Control. `host.sock` (kernel `PeerUID`) and TLS 1.3 (`ServeTLS`, Ed25519 `authorized_keys`) MUST support `ControlOperation("attach")` without starving short RPC `slots`. `attach` MUST enforce `AccessLocked` and `Features.ExternalAttach == false` (refusing with `access_locked`). The CLI `haligward-sanctuary attach` MUST enter raw mode on TTY stdin, stream bidirectional PTY bytes and `SIGWINCH` window-size updates, support clean detach (`Ctrl-] d` by default, configurable via `--detach-key`, plus doubled prefix for literal byte), support single-client exclusivity (`attach_in_use` on second attach) and clean re-attach after detach without terminal corruption, and strictly restore original `termios` on detach, remote EOF, child exit, or signal.
- AS-IBACK-006 (state: decided): Tier 1 Priority & Tier 2 Native Bracketed Paste. Tier 1 `haligward-sanctuary wait` MUST remain the strict primary delivery path on BOTH `native` and `tmux` backends: while >=1 live `wait` subscriber is connected, `FlushInteractiveQueue` MUST perform ZERO `CaptureScreen`, `PasteMessage`, `SendKeys`, or PTY master writes. On Tier 2 fallback (0 live `wait` subscribers) under `native`, `PasteMessage` MUST check Empty-Input Draft Guard via `CaptureScreen` and write atomic bracketed paste (`\x1b[200~...\x1b[201~`) + settle + `\r` directly to the PTY master fd with submission probe verification (zero `tmux` subprocesses).

3. State Machine, Three-Valued Verdict Semantics & Data Model
- Verdicts: Admit (valid backend name, PeerUID/Ed25519 authorized, `ExternalAttach == true` -> attach/start/deliver), Refuse (closed deterministic codes: `unsupported_interactive_backend`, `access_locked`, `stale_session`, `invalid_request`, `native_session_not_found`, `attach_unsupported`, `host_unavailable`), Close (PTY child exit or host close -> send `AttachFrame{kind:"exit"}`, restore termios, close stream cleanly).
- Attach Stream FSM: `handshake` -> `streaming` (replay snapshot -> live output + input + resize) -> `detached` (client sends `detach`, PTY stays alive) | `exited` (PTY child exited, server sends `exit`) | `disconnected` (EOF/error, PTY stays alive, client unregisters).

4. Wire / CLI / Config / Registry Contract
- `Request` adds `attach_rows`, `attach_cols` (`uint16, omitempty`) and `interactive_backend` (`string, omitempty`).
- `State` and `SessionSummary` add `interactive_backend` (`string, omitempty`).
- `Features` adds `interactive_backend` (`string, omitempty`).
- `AttachFrame` (JSON line over `host.sock` or TLS 1.3, bounded by `localipc.MaxFrame = 64 KiB`, `DisallowUnknownFields`): `{kind: "output"|"input"|"resize"|"detach"|"exit", data?: []byte, rows?: uint16, cols?: uint16}`.
- CLI:
  - `haligward-sanctuary features list|get|set [--home <dir>] [key [value]]`
  - `haligward-sanctuary inspect [--execution <id>] [--socket <path>] [--remote <addr> --identity <key>]`
  - `haligward-sanctuary start|serve ... [--interactive-backend native|tmux] [--cmd "<command>"]`
  - `haligward-sanctuary switch-mode ... [--interactive-backend native|tmux]`
  - `haligward-sanctuary attach [--execution <id>] [--interactive-backend native|tmux] [--detach-key ctrl-]] [--remote <addr> --identity <key>]`

5. Honest Threat Model, Security & Access Control Invariants
- Every `host.sock` `attach` verifies kernel `PeerUID == os.Getuid()`; every TLS 1.3 `attach` verifies mutual Ed25519 key in `authorized_keys`.
- `AccessLocked` and `Features.ExternalAttach == false` MUST refuse `attach` with `access_locked` before opening any PTY stream.
- PTY master fd MUST be opened with `O_CLOEXEC` so child processes never inherit the master fd; slave fd MUST be closed in parent immediately after spawn.
- Raw mode restoration MUST run via `defer` and signal handling so local terminals are never stranded in raw mode.
- Zero external CGO or unvetted dependencies: pure Go stdlib + OS `syscall` PTY/termios ioctls.

6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Linked executable suite `CONF-002` (`internal/sessionhost/interactive_backend_conformance_test.go`):
  - V1: Feature toggle persistence (`LoadGlobalConfig`/`SaveGlobalConfig`), precedence (CLI flag > session state > global config > `"tmux"`), and fail-closed refusal on invalid backend names.
  - V2: `TmuxBackend` parity (lifecycle, `CaptureScreen`, Tier 2 atomic `PasteMessage`, Empty-Input Draft Guard).
  - V3: `NativeBackend` PTY lifecycle (`Start` with `setsid`, `IsAlive`, `ProcessPID`, `CaptureScreen` via `vtScreen` ANSI stripping, `Stop`) with ZERO `tmux` usage.
  - V4: `NativeBackend` Tier 1 `wait` strict priority (0 PTY master writes while waiter connected) + Tier 2 Empty-Input Draft Guard deferral on draft text + atomic bracketed paste (`\x1b[200~...\x1b[201~` + `\r`) when empty.
  - V5: Streaming `attach` over `host.sock` AND remote TLS 1.3: bidirectional I/O, `SIGWINCH` `Resize` (`TIOCSWINSZ`/`TIOCGWINSZ`), clean detach (`Ctrl-] d`, doubled prefix literal), re-attach replay restoration, and `AccessLocked`/`ExternalAttach=false` refusal (`access_locked`).
  - V6: `MakeRaw` + `RestoreTerm` termios round-trip restoration against a real PTY fd.
- Gates: `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, live disposable `native` E2E smoke test without `tmux`, `axiloom validate --strict` (0/0).

---

### SPEC-007: Post-Reboot WakeHook Resilience (Bounded Backoff Retry) and Sanctuary Doctor (HS-RES-001..005)

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_4aqw3fdh4kuglpz4cwnwi2mgmm`)
- **Grounded On:** `AXIOM-001`

## 1. Abstract, Scope & Non-Goals
Governs post-reboot WakeHook delivery resilience and diagnostic auditing in `haligward-sanctuary` (CTO RETR-014).

Scope:
- Bounded backoff retry on transient target IPC transport errors in `Host.FireWakeHooks` (`internal/sessionhost/wakehooks.go`) preserving instant non-blocking shutdown on caller or host context cancellation.
- `haligward-sanctuary doctor` (`internal/sessionhost/doctor.go`, `internal/sanctuarycli/doctor.go`) auditing active `host.sock` liveness, WakeHook target reachability/delivery errors, corrupt state files, and broken symlinks across session directories.
- Public-by-default hygiene hardening (`.axiloom.json` gitignored, portable `axiloom` lookup in `internal/goal/proctree.go`).

Non-Goals:
- Infinite retry loops or retrying non-transient semantic refusals (`access_locked`, `invalid_request`, `frozen`).

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY follow RFC 2119 / RFC 8174.
- `HS-RES-001` (decided): Bounded Transient Retry — `FireWakeHooks` MUST retry `target_execution` deliveries on transient transport errors (`host_unavailable`, `ECONNREFUSED`, `ENOENT`, `EOF`, `host_request_unknown`, `host_response_unknown`, `epoch_mismatch`) using bounded exponential backoff (default `[250ms, 500ms, 1s, 2s, 4s]`, max 6 attempts).
- `HS-RES-002` (decided): Non-Blocking Shutdown & Isolation — Retry waits MUST cancel immediately on caller `ctx.Done()` or host `h.ctx.Done()`, MUST respect caller deadlines without starving sibling hooks (concurrent per-hook dispatch), and MUST NOT retry non-transient codes such as `access_locked`.
- `HS-RES-003` (decided): Recovery & Failure Observability — Retry recovery MUST clear `WakeHook.LastDeliveryError` and emit a recovery diagnostic; exhausted retries MUST record the concrete transport error and attempt count on `WakeHook.LastDeliveryError`.
- `HS-RES-004` (decided): Sanctuary Doctor Audit Surface — `haligward-sanctuary doctor [--home] [--execution] [--active-only] [--json] [--strict] [--timeout]` MUST audit `host.sock` liveness (`corrupt_state_json`, `host_unhealthy_status`, `host_dead_runner_alive`, `stale_host_socket`), `WakeHooks` (`wakehook_missing_target`, `wakehook_target_unreachable`, `wakehook_delivery_error`), and broken symlinks (`broken_symlink`, bounded non-following walk avoiding cycles).
- `HS-RES-005` (decided): Deterministic Exit Contract — `doctor` MUST exit `0` when `error_count == 0` (and `warn_count == 0` under `--strict`), `1` when findings violate the gate, and `2` on invalid flags.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Healthy sessions or transient target recovery within backoff -> exit `0` / empty `LastDeliveryError`.
- **Refuse**: Non-transient target rejection -> single attempt, record exact code; `doctor` errors (or warnings with `--strict`) -> exit `1`.
- **Close**: Context cancellation during retry aborts immediately without blocking host shutdown.

## 4. Wire / CLI / Config / Registry Contract
- CLI: `haligward-sanctuary doctor [--home <dir>] [--execution <id>] [--active-only] [--json] [--strict] [--timeout <dur>]`.
- JSON: `DoctorReport` (`home_dir`, `checked_at`, `sessions_total`, `active_sessions`, `healthy`, `error_count`, `warn_count`, `findings[]`, `sessions[]`).

## 5. Honest Threat Model, Security & Access Control Invariants
- Never follow directory symlinks during broken-symlink scans (prevents infinite cycles and escaping session directories).
- Never commit `.axiloom.json`, credentials, personal paths, or external employer/client names to public repositories.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Verified via `internal/sessionhost/wakehooks_test.go` and `internal/sessionhost/doctor_test.go` under `go test -race -count=1 ./...` on `work-mac`, cross-host binary SHA-256 parity, and live `doctor` execution.
- Maturity: `live-verified`.

---

### SPEC-008: Cross-UID 0660 Group Socket ACL, Kernel LOCAL_PEERCRED Verification & MaxRecords Applied-Record Compaction

- **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_mwm5a7cucbph7mlhwohrn34r2y`)
- **Grounded On:** `AXIOM-001`, `SPEC-001`
- **Supports:** `CONF-004`

# SPEC-008: Cross-UID 0660 Group Socket ACL, Kernel LOCAL_PEERCRED Verification & MaxRecords Applied-Record Compaction

## 1. Abstract, Scope & Non-Goals
This specification defines two production hardening contracts for multi-UID OS-isolated agent fleets: (1) opt-in cross-UID Unix domain socket ACLs (`0660`, shared group e.g. `haligward-ipc`, `/opt/haligward/run/<execution>/host.sock`) backed by kernel `LOCAL_PEERCRED` (Darwin) / `SO_PEERCRED` (Linux) mutual authentication (`internal/localipc`); and (2) monotonic `MaxRecords` applied-record compaction (`internal/sessionhost/host.go`, `store.go`) preventing long-lived supervised sessions from exhausting their 32-record ring after 32 lifetime delivered notices.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Creating OS users, managing `haligward-ipc` group membership, and provisioning `/opt/haligward/seats/<seat>` belong to an out-of-scope seat provider (e.g., `haligward-seat`). Sanctuary enforces strictly socket permissions, kernel peer credentials, and state-journal invariants.

## 2. Terminology & Numbered Rule Inventory
- `HS-IPC-001` (`decided`): **Default Private Mode (`0600`):** Without explicit opt-in group ACL, `localipc.Listen` MUST bind mode `0600` inside a `0700` directory and accept ONLY connections where kernel `peerUID == hostUID`.
- `HS-IPC-002` (`decided`): **Opt-In Cross-UID Group Mode (`0660`):** Setting socket mode `0660` MUST require a non-empty valid `SocketGroup` (`socket_group_required` / `unknown_socket_group:<name>`), MUST forbid world permission bits (`perm & 0o007 != 0`) on BOTH socket and parent directory (`socket_directory_not_private`), and MUST set `0770` + `chgrp` on the socket directory. Any mode other than `0600` or `0660` MUST be refused (`invalid_socket_mode`).
- `HS-IPC-003` (`decided`): **Server-Side Kernel Peer Auth (`PeerAllowed`):** On Darwin (`SYS_GETSOCKOPT(fd, SOL_LOCAL=0, LOCAL_PEERCRED=1)` validating `Version == 0` and `0 <= GroupsN <= 16`) and Linux (`SO_PEERCRED`), a cross-UID peer MUST be admitted iff `acl.AllowGroup == true` AND (`acl.AllowedGID` is in `peerGIDs` OR NSS `UIDInGroup(peerUID, acl.AllowedGID)` succeeds); otherwise close immediately with `peer_refused`.
- `HS-IPC-004` (`decided`): **Client-Side Anti-Confused-Deputy Verification (`VerifyClientPeer`):** Before transmitting any RPC on a cross-UID socket, the client MUST verify: target is `ModeSocket`, `perm & 0o007 == 0 && perm & 0o060 == 0o060`, parent dir `perm & 0o007 == 0`, kernel `peerUID == stat(socket).Uid` (prevents socket squatting), AND both client and peer belong to `stat(socket).Gid`; else refuse `host_peer_refused`.
- `HS-IPC-005` (`decided`): **Socket Path Bounds:** Socket paths MUST be absolute and `<= 100` bytes (`invalid_socket_path`) to prevent silent `sun_path` truncation on macOS/Linux.
- `HS-IPC-006` (`decided`): **`MaxRecords` Applied-Record Compaction:** `MaxRecords = 32` bounds `len(state.Records)` and keeps `state.json <= 64 KiB`. On `Enqueue`, when `len(records) >= MaxRecords` and `state.Notification == nil`, Sanctuary MUST compact ONLY leading records whose `State == "applied"` (`needDrop = len(records) - MaxRecords + 1`). If `len(records) >= MaxRecords` remains (all slots occupied by `queued`/`unknown` records, or `Notification != nil`), `Enqueue` MUST fail closed with `queue_capacity_exceeded`.
- `HS-IPC-007` (`decided`): **Monotonic Contiguous Sequence Invariant:** Compaction MUST NOT reset or decrement `Record.Sequence` or `State.Sequence` (the runner rejects repeated sequence numbers). Remaining records MUST retain contiguous monotonically increasing sequences (`records[0].Sequence >= 1` and `records[i].Sequence == records[i-1].Sequence + 1` with `State.Sequence == records[len-1].Sequence`), verified strictly by `store.read()`.
- `HS-IPC-008` (`decided`): **ID-Keyed In-Flight Settlement:** After releasing `h.mu` across runner I/O during `deliver()`, the host MUST re-locate the in-flight record by `record.Notice.ID` rather than a cached slice index so concurrent compaction or urgent insertion can never corrupt an adjacent record.
- `HS-IPC-009` (`decided`): **Sequence-Preserving In-Place Queued Replacement:** Replacing a strictly `Queued` headless record (for reminder replacement or keyed `coalesce_key` coalescing) MUST invoke `sanctuary_core::replace_queued_record` with explicit `CandidateState::Queued` and `notification_active == false`, MUST preserve BOTH `Record.Sequence` and `State.Sequence` (preserving `HS-IPC-007` contiguous sequence integrity), MUST NEVER replace `Unknown` or `Applied` records, MUST keep `record.notice` and `record.digest` equal to the canonical digest of the replacing original request while maintaining OR-merged `Record.effective_urgent`/`Record.effective_interrupt` separately for delivery and SIGINT preemption, and MUST preflight the final encoded adapter envelope on append, replacement, selection switches, and BEFORE committing `Record.State = Unknown`.

## 3. State Machine, Verdict Semantics & Data Model
- **Peer Verification Verdict:** `Admit` (same-UID OR verified group member + `st.Uid == peerUID`); `Refuse` (`peer_refused`, `host_peer_refused`, `invalid_peer_identity`, `socket_directory_not_private`, `socket_group_required`).
- **Queue Compaction State:** `len < 32` -> append `Sequence++`; `len == 32 && records[0].State == "applied" && Notification == nil` -> evict leading `applied`, append `Sequence++`; `len == 32 && records[0].State != "applied"` -> refuse `queue_capacity_exceeded`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Flags:** `--socket <path>`, `--socket-group <group>`, `--socket-mode 0600|0660`, `--supervisor-socket <path>` (cross-UID WakeHook delivery).
- **Refusal Codes:** `invalid_socket_path`, `invalid_socket_mode`, `socket_group_required`, `invalid_socket_group`, `unknown_socket_group:<name>`, `socket_directory_not_private`, `peer_refused`, `host_peer_refused`, `invalid_peer_identity`, `invalid_peer_socket`, `unsupported_platform`, `queue_capacity_exceeded`, `state_corrupt`.

## 5. Honest Threat Model & Security Invariants
- **Socket Squatting / Confused Deputy:** In a group-writable `2770` directory (`/opt/haligward/run`), a rogue member of `haligward-ipc` might attempt to impersonate another seat's socket. Mitigation: `VerifyClientPeer` enforces `st.Uid == peerUID`, and per-seat subdirectories (`/opt/haligward/run/<seat>`) isolate ownership.
- **macOS 16-Group `xucred` Truncation:** macOS `LOCAL_PEERCRED` returns at most 16 supplementary groups; `PeerAllowed` and `VerifyClientPeer` fall back to OS NSS group lookup (`UIDInGroup`) so legitimate users in >16 groups are not spuriously rejected while non-members remain hard-refused.
- **Runner Sequence Replay Protection:** Keeping compacted sequences strictly monotonic preserves runner deduplication and crash-recovery guarantees without loosening `store.go` integrity checks.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-IPC-001..005` | `internal/localipc/{acl,transport,identity_darwin,identity_linux}_test.go` | `CONF-004` |
| `HS-IPC-006..008` | `internal/sessionhost/host_test.go` (`TestQueueFenceAndCapacity`, `TestAppliedRecordsCompactBeyondMaxRecords`) | `CONF-004` |
| `HS-IPC-009` | `crates/sanctuary-transport/tests/compaction.rs`, `crates/sanctuary-transport/tests/coalesce_exec_loop.rs` | `CONF-004` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/localipc/... ./internal/sessionhost/...`.

---

### SPEC-009: SessionHost CLI & UDS Wire Contract and Abstract RuntimeProvider Consumer Boundary

- **Key:** `SPEC-009` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r7` (`rev_dlcl5p5py3vememmikea44zhdi`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-005`

# SPEC-009: SessionHost CLI & UDS Wire Contract and Abstract RuntimeProvider Consumer Boundary

## 1. Abstract, Scope & Non-Goals
This specification defines: (1) the closed **SessionHost CLI & UDS NDJSON Wire Contract** (`session-host/v1`) exposed by `haligward-sanctuary` so external orchestrators, profile managers, and seat tools can manage supervised sessions without Go module coupling; (2) the abstract **out-of-scope `RuntimeProvider` Consumer Boundary** (`runtime-provider/v1`) invoked by `haligward-sanctuary` (`doctor`, `start`, and native protocol drivers) via subprocess CLI rather than importing any external runtime Go module; (3) the declarative `haligward-sanctuary up` launch contract (`launch-spec/v1` -> `haligward run`, including `--fresh` / `--reset-resume` and strict `--dry-run --json`); and (4) the abstract **out-of-scope `attachment-provider/v1` Observability Contract** (`LaunchSpec.attachments`, `State.startup_attachments`, `startup.log` tail sync, and degraded banners).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Implementing harness adapters, model catalogs, or CLI flag compilation (e.g., an external `RuntimeProvider` such as `haligward-pantheon` or mock `figantheon`), executing concrete attachment providers or hardcoding product names/paths/binaries for attachment slots, profile composition and workspace pre-trust (`haligward`), OS seat provisioning (`haligward-seat`), and credential proxies are strictly **out of scope**.

## 2. Terminology & Numbered Rule Inventory
- `HS-WIRE-001` (`decided`): **UDS Frame & Codec Contract:** Every control RPC over `host.sock` MUST use single-line NDJSON (`<= 65,536` B `localipc.MaxFrame`). Server inbound decoding MUST reject unknown JSON fields (`DisallowUnknownFields`); client response decoding MUST be additive-tolerant (`ReadCompat`).
- `HS-WIRE-002` (`decided`): **Closed 27-Op UDS Surface:** The server MUST dispatch exactly 27 operations (including `drain`): `status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`, `goal.clear`, `goal.status`, `goal.advance`, `switch_mode`, `wait`, `drain`, `attach`, `hook.add`, `hook.list`, `hook.remove`, `hook.clear`, `reminder.add`, `reminder.list`, `reminder.remove`, `reminder.clear`, `model.set`, `model.revert`, `model.status`, `freeze`, `unfreeze`. Any other `op` MUST return `unsupported_operation`.
- `HS-WIRE-003` (`decided`): **Epoch-Guarded Mutations:** Read-only ops (`status`, `observe`, `goal.status`, `hook.list`, `reminder.list`) MAY omit epoch; all state-mutating ops MUST match `request.Execution == state.Execution && request.Epoch == state.Epoch` or fail closed with `stale_session`.
- `HS-WIRE-004` (`decided`): **Streaming Slot Release:** Blocking streaming ops (`wait`, `attach`) MUST release their concurrency slot (cap `32` concurrent non-streaming RPCs) before entering streaming loops so control RPCs (`status`, `enqueue`, `stop`) never starve.
- `HS-WIRE-005` (`decided`): **Closed CLI Surface (`haligward-sanctuary`):** The CLI MUST expose `start`, `serve`, `up`, `list`, `doctor`, `guide`, `status`, `inspect`, `features`, `wait`, `drain`, `observe`, `enqueue`/`send`, `stop`, `request`, `rules`, `goal`, `hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`, `attach`, and `tls-fingerprint`, supporting `--json` structured stdout where applicable.
- `HS-WIRE-006` (`decided`): **Abstract `RuntimeProvider` Subprocess Boundary:** `haligward-sanctuary` MUST NOT import any external runtime-adapter module. Whenever `doctor` or a protocol-driven session requires capability-drift inspection or a native session driver, Sanctuary MUST resolve the configured `runtime_provider` executable (`--runtime-provider` > `HALIGWARD_RUNTIME_PROVIDER` > machine config `providers.runtime_provider` > PATH `haligward-pantheon`) and invoke the closed `runtime-provider/v1` CLI wire contract (`launch-compile`, `drift`, `driver`).
- `HS-WIRE-007` (`decided`): **Local Schema Ownership for `launch.json` / `runtime.json`:** `haligward-sanctuary` MUST parse and validate `launch-spec/v1` (`launch.json`, bounded `<= 256 KiB`, `version == "launch-spec/v1"`, strict `DisallowUnknownFields`) and `seat-runtime/v1` (`runtime.json`) via its own closed local schema codec. Canonical 13-field `haligward` specs (`version`, `seat`, `environment`, `harness`, `model`, `effort`, `permissions`, `cwd`, `workspaces`, `resume`, `supervisor`, `backend`, `tags`) MUST be accepted verbatim; optional Sanctuary additive fields `mode` (`"" | "interactive" | "headless"`), `extra_args` (`string[]`), and `attachments` (`{slot, required?, params?}[]`) MUST be omitted on serialization when empty. Each `attachments` entry MUST use strict `deny_unknown_fields`: `slot` is required matching `^[a-z][a-z0-9_-]{0,31}$` and unique across at most `16` slots; `required` is an optional boolean (default `false`); `params` is an optional `string -> string` map of at most `16` entries whose keys match `^[a-z][a-z0-9_-]{0,31}$` and whose values are `<= 512` bytes with zero ASCII control characters. `seat-runtime/v1` (`runtime.json`) MUST accept optional additive quarantine fields `quarantined_conversation_id`, `quarantined_reason`, and `quarantined_at` (omitted when empty; rejecting control characters and leading `-` on `quarantined_conversation_id`). Invalid versions, seat/directory mismatches, control characters (`< 0x20` or `0x7f`), leading-`-` option smuggling on value fields (`model`, `effort`, `resume`, `environment`, `last_conversation_id`, `quarantined_conversation_id`), relative `cwd`, or `mode == "headless"` with a non-empty `backend` MUST fail closed with `invalid_seat_launch_spec`.
- `HS-WIRE-008` (`decided`): **Builtin Fixture Adapter Independence:** The deterministic `json-fixture` notice/protocol adapter used for self-tests and headless fixture supervision MUST remain self-contained inside `haligward-sanctuary` with zero external runtime module dependencies.
- `HS-WIRE-009` (`decided`): **Provider Fail-Closed & Drop-In Replaceability:** If the configured `runtime_provider` binary is missing, exits non-zero, or emits malformed JSON, `doctor`/`start` MUST fail closed with a structured provider error (`runtime_provider_unavailable` / `runtime_provider_failed`). Any compliant mock binary (e.g., `figantheon`) MUST work identically as a drop-in replacement.
- `HS-WIRE-010` (`decided`): **Declarative `up` Launch Boundary (`haligward run`), `--fresh` & Strict `--dry-run --json`:** `haligward-sanctuary up` MUST launch seats via the resolved profile runner (`--haligward-bin` > `HALIGWARD_BIN` > `PATH` `haligward` > `$HOME/.local/bin/haligward` > `"haligward"`, rejecting control characters or leading `-` with `invalid_haligward_bin`) invoking `haligward run <harness> [--profile <env>] [--model <m>] [--reasoning <r>] [--workspace <cwd>] --seat <seat> [--permissions <p>] [--continue | --resume <id>] --no-save [-- <extra_args...>]`. `up` MUST NEVER invoke `<runtime_provider> up` or `haligward up` (avoiding unsupported subcommands and infinite recursion). Interactive `native` PTY seats MUST shell-quote every non-allowlisted argv token with POSIX single-quoting (zero shell evaluation); `tmux` seats MUST pass direct argv to `tmux new-session`; `headless` seats MUST pass direct `RunnerPlan` JSON over piped stdin to `start --detach --mode headless`. `up --restart` MUST issue an epoch-matched `stop`, confirm host exit (or fail closed with `restart_stop_failed`), and relaunch WITHOUT `start --fresh` so persisted `GoalChain`, `Reminders`, and `WakeHooks` survive. `up --fresh` (alias `--reset-resume`) MUST bypass conversation resume (emitting neither `--continue` nor `--resume`), still omitting `start --fresh` so supervision state survives: in `--dry-run` it MUST NOT mutate `runtime.json`; in live mode it MUST stop any live host cleanly under `up.lock` (recovering a running poisoned seat in one command) and atomically clear active `last_conversation_id` in `runtime.json` (`0600`, `O_NOFOLLOW`) before launching. When `--json` is set or piped `{"launch_specs":[...]}` JSON is supplied on FIFO stdin (e.g., from `haligward up`), `up` (including `up --dry-run --json`) MUST emit exactly one strictly valid JSON document on stdout with zero interleaved `[WARN]` or text lines.
- `HS-WIRE-011` (`decided`): **Abstract `attachment-provider/v1` Observability & Degraded Banners:** `haligward-sanctuary` MUST treat attachment slots strictly as abstract identifiers (NEVER hardcoding concrete attachment product names, paths, or binaries). `State` (`state.json`) MUST support optional additive `startup_attachments` (`{ts, seat?, overall_status, attachments: [{slot, provider, required, status, env_keys, warnings?, error?, duration_ms}]}`, omitted when absent), storing ONLY non-secret `env_keys` (never raw `env` values), bounded to `<= 16` slots and sanitized diagnostic text so `state.json` stays safely below its 64 KiB cap. Hosts MUST ingest `startup_attachments` both via explicit `--startup-attachments <path-or-json>` / `HALIGWARD_STARTUP_ATTACHMENTS` on `start`/`serve` AND via bounded `O_NOFOLLOW | O_NONBLOCK` tail sync of `sessions/<seat>/startup.log` JSONL records, persisting the latest validated snapshot into `state.json`. Whenever `overall_status != "ok"` or any attachment has `status ∈ {"degraded", "unavailable"}`, Sanctuary MUST surface the degraded state in `status`, `guide`, `inspect`, and `doctor` (emitting a `degraded_attachment` `warn` finding per affected slot), AND MUST print an unmistakable control-char-sanitized `[WARN] DEGRADED` banner to stderr on `up` (human text mode; structured JSON in `--json` mode) and `attach` (stderr before entering raw PTY or tmux stream).

## 3. State Machine, Verdict Semantics & Data Model
- **RPC Lifecycle:** `Accept -> PeerAllowed -> ReadLine(<=64KiB) -> EpochCheck -> Dispatch -> WriteResponseLine -> Close` (or upgrade to `wait`/`attach` stream).
- **RuntimeProvider Subprocess Lifecycle:** `ResolveProviderBinary -> Exec(argv, stdin JSON, timeout) -> DecodeEnvelope("runtime-provider/v1") -> ApplyResult | FailClosed`.
- **Declarative `up` Lifecycle:** `DiscoverSeats -> ValidateLaunchSpec -> ProbeHostSock -> [AlreadyRunning (unless --restart|--fresh) | DryRun | ((Restart|Fresh) -> EpochStop -> ConfirmExit -> [Fresh: ClearLastConvID]) -> Launch(NativePTY | Tmux | HeadlessRunnerPlan) -> SurfaceDegradedBanner]`.
- **Attachment Observability Lifecycle:** `(--startup-attachments | startup.log tail sync) -> ValidateAndSanitize(env_keys only) -> Persist(state.json) -> Surface(status, guide, inspect, doctor, up, attach)`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Provider Resolution Order:** `--runtime-provider` flag > `HALIGWARD_RUNTIME_PROVIDER` env > machine config `providers.runtime_provider` > default `"haligward-pantheon"`.
- **Profile Runner Resolution Order (`up`):** `--haligward-bin` flag > `HALIGWARD_BIN` env > `PATH` `haligward` > `$HOME/.local/bin/haligward` > default `"haligward"`.
- **Attachment Snapshot Ingestion:** `--startup-attachments <path-or-json>` > `HALIGWARD_STARTUP_ATTACHMENTS` env > bounded tail of `sessions/<seat>/startup.log` (`O_NOFOLLOW | O_NONBLOCK`).
- **Refusal Codes:** `unsupported_operation`, `stale_session`, `frame_too_large`, `invalid_frame`, `peer_refused`, `host_unavailable`, `wait_capacity_exceeded`, `attach_use_tmux`, `runtime_provider_unavailable`, `runtime_provider_failed`, `runtime_provider_invalid_response`, `invalid_haligward_bin`, `invalid_seat_launch_spec`, `seat_launch_spec_not_found`, `restart_stop_failed`, `invalid_startup_attachments`.

## 5. Honest Threat Model & Security Invariants
- **Zero Compile-Time Lock-In & Abstract Slot Isolation:** Decoupling `haligward-sanctuary` from external runtime modules and concrete attachment products eliminates transitive dependency bloat and prevents product-specific logic or credentials from entering the session-host TCB.
- **Zero Secret Persistence & Terminal Escape Neutralization:** `startup_attachments` stores ONLY `env_keys` (never raw environment variable values), strips/sanitizes all ASCII control characters from diagnostic fields before emitting `[WARN] DEGRADED` banners to operator terminals, and bounds `startup.log` reads with `O_NOFOLLOW | O_NONBLOCK`.
- **No Shell Injection:** Invoking `providers.runtime_provider`, `tmux new-session`, and headless `RunnerPlan` MUST use explicit argv exec with zero shell interpolation. Native PTY `--cmd` formatting MUST use allowlist-only bare tokens (`[A-Za-z0-9._/@:+=,-]`) and POSIX single-quoting (`'...'` with `'` -> `'''`) for all other tokens so shell metacharacters (`$(...)`, `;`, `|`, backticks, quotes) execute zero unintended commands.
- **No Spec Clobbering or State Wipe:** Passing `--no-save` prevents `haligward run --seat` from overwriting Sanctuary seat metadata (`supervisor`, `tags`, `backend`, `mode`, `extra_args`, `attachments`), and omitting `start --fresh` (even during `up --fresh` conversation-resume resets) preserves persisted supervision state across restarts.
- **Bounded Subprocess & Spec Input:** External provider responses and `launch.json`/`runtime.json` reads MUST be bounded (`<= 256 KiB`) to prevent memory exhaustion.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-WIRE-001..005` | `internal/sessionhost/{server,delivery_conformance,interactive_backend_conformance}_test.go`, `crates/sanctuary-transport/tests/control.rs` | `CONF-005` |
| `HS-WIRE-006..009` | `internal/sessionhost/{doctor,runtime_provider}_test.go`, `crates/sanctuary-transport/tests/ops.rs`, `crates/sanctuary-wire/tests/contracts.rs`, `internal/launchspec/launchspec_test.go` | `CONF-005` |
| `HS-WIRE-010..011` | `crates/sanctuary-cli/tests/blackbox_up.rs`, `crates/sanctuary-transport/tests/ops.rs`, `internal/sessionhost/{up,doctor}_test.go`, `internal/sanctuarycli/up_test.go` | `CONF-005` |
- Gate: `rust-test` (`lint`, `test`, `prop`, `security`, `proof` Lean 4 `0 sorry`) + `go vet ./... && go test -race -count=1 ./...` with ZERO `haligward-pantheon` entry in `go.mod`/`Cargo.toml` and ZERO hardcoded concrete attachment product names.

---

### SPEC-010: Verified Sanctuary Protocol Core (Rust Edition 2024 `#![no_std]` + Lean 4.36.0 Formal Proofs)

- **Key:** `SPEC-010` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r4` (`rev_rya7embbzcpvebrosgsd62d74i`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-006`

# SPEC-010: Verified Sanctuary Protocol Core (Rust Edition 2024 `#![no_std]` + Lean 4.36.0 Formal Proofs)

## 1. Abstract, Scope & Non-Goals

This specification defines the formally verified deterministic protocol core (`crates/sanctuary-core`) and its machine-checked Lean 4.36.0 proof corpus (`lean/SanctuaryCore/`) for Haligward Sanctuary. The core isolates all safety-critical session-host state transitions inside a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-I/O, zero-dependency Rust crate extracted cleanly via `Charon` -> `Aeneas` -> `Lean 4.36.0` with zero `sorry`, zero `admit`, zero `bv_decide`, and kernel axiom hygiene restricted strictly to `{propext, Classical.choice, Quot.sound}`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Scope:**
- Unbounded monotonic `u64` mailbox sequence progression and zero-loss applied-record compaction (permanently eliminating both the legacy 32-record lifetime ceiling and the 128-write runner ceiling, as well as headless reminder coalescing sequence renumbering).
- Deterministic fence state machine (`open`, `held`, `unknown`) and explicit delivery admission guards.
- `input_state` lifecycle (`idle`, `busy`, `draft`, `approval`, `unknown`, `security-stop`), irreversible `security_stopped` / `locked` access latches, and safe recovery from transient `unknown` stalls without re-opening a security stop.
- Multi-step `GoalChain` transition engine (`inactive`, `active`, `satisfied`, `completed`, `exhausted`), True Quiescence soundness (`idle` + `background_work == 0` + `!frozen` + `elapsed_idle_ms >= grace_ms`), and bounded `max_nudges` termination.
- `WakeHook` firing predicates, trigger-key deduplication, frozen suppression, and exact one-shot (`once == true`, removed strictly on confirmed delivery) vs. repeatable (`once == false`) retention semantics.
- `Reminder` due calculation (periodic `every_secs`, one-shot `after_secs`, event-triggered `trigger_event`), checked timestamp arithmetic, and repeatable event-triggered reminder retention.
- `Freeze` / `Unfreeze` round-trip semantics preserving `pre_freeze_fence`, `stop_requested`, and `security_stopped`.

**Non-Goals & Out-of-Scope Boundaries:**
- OS I/O, Unix domain sockets, TLS 1.3 transport, PTY allocation, filesystem persistence, and subprocess execution belong to the thin shell crates governed by `SPEC-011`.
- Agent harness CLI flag compilation, model catalogs, and native session drivers belong to an out-of-scope `RuntimeProvider` (`SPEC-009`, e.g., `haligward-pantheon`).
- OS user/group seat provisioning and credential proxying belong to out-of-scope seat and proxy subsystems.

## 2. Terminology & Numbered Rule Inventory

- `HS-VCORE-001` (`decided`): **Pure `#![no_std]` Zero-Unsafe Extraction Boundary:** `crates/sanctuary-core` MUST declare `#![no_std]` and `#![forbid(unsafe_code)]`, MUST carry zero runtime dependencies, MUST gate `#[derive(Debug, PartialEq, Eq)]` behind `#[cfg_attr(feature = "debug", derive(...))]` (default `debug` feature enabled for Rust callers; extracted via `charon cargo --preset=aeneas -- --no-default-features`), and MUST express bitmask/limit constants as precomputed integer/hex literals (zero `1 << k` shifts in `pub const`).
- `HS-VCORE-002` (`decided`): **Unbounded Monotonic `u64` Mailbox Sequence:** `next_sequence` MUST advance strictly by `+1` on every admitted enqueue (`1..=u64::MAX`) without wrapping or decrementing. When `current_sequence == u64::MAX`, enqueue MUST fail closed with `CoreError::SequenceExhausted` (`sequence_exhausted`). Sequence numbers MUST NEVER be reset or renumbered during compaction or reminder coalescing.
- `HS-VCORE-003` (`decided`): **Zero-Loss Applied-Record Compaction:** A bounded active window (`max_records`, default `32`) MAY retain at most `max_records` records in `state.json`. When `record_count >= max_records` OR serialized `state.json` would exceed `65,536` B, compaction (`compact_one_applied` / `compact_applied_batch`) MAY evict ONLY leading records whose `RecordState == Applied` (and ONLY when `notification_active == false`); it MUST NEVER evict `Queued` or `Unknown` records and MUST NEVER alter `sequence`. If no sufficient `Applied` prefix exists (`drop > applied_count` or `notification_active == true`), admission MUST fail closed with `CoreError::QueueCapacityExceeded` (`queue_capacity_exceeded`) or `state_capacity_exceeded`.
- `HS-VCORE-004` (`decided`): **Fence & Delivery Admission Safety:** Notice delivery admission (`admit_delivery`) MUST return `Ok` iff `fence == Open`, `frozen == false`, `stop_requested == false`, `security_stopped == false`, and `input_state == Idle`. Any other state MUST fail closed with the exact deterministic refusal code in precedence order: `security_stopped` > `session_stopped` > `session_frozen` > `reconciliation_required` (`Fence::Unknown`) > `fence_held` (`Fence::Held`) > `input_ineligible` (`input_state != Idle`).
- `HS-VCORE-005` (`decided`): **Irreversible Security-Stop & Locked-Access Latches:** Setting `security_stopped = true` or `input_state = SecurityStop` MUST latch both fields irreversibly; no subsequent `reconcile_input_state`, `set_input_state`, `release_fence`, or `unfreeze` call MAY clear `security_stopped`. Once `access_mode == Locked`, any attempt to raise access mode (`set_access_mode`) MUST fail closed with `CoreError::LockedAccessImmutable` (`locked_access_immutable`), and any attempt to exceed `global_max_access` MUST fail closed with `CoreError::AccessExceedsGlobalCeiling` (`access_exceeds_global_ceiling`).
- `HS-VCORE-006` (`decided`): **No `input_state == Unknown` Stall Trap:** `reconcile_input_state` MUST permit transitioning `InputState::Unknown` -> `InputState::Idle` (and `Fence::Unknown` -> `Fence::Open` via `reconcile_fence`) ONLY when `security_stopped == false`, `stop_requested == false`, and the shell supplies an explicit verified healthy-runner signal (`runner_healthy == true`, `in_flight_unknown == 0`). When `security_stopped == true`, reconciliation MUST fail closed with `security_stopped`.
- `HS-VCORE-007` (`decided`): **Multi-Step `GoalChain` Progress & Bounded Termination:** `goal_set` MUST require `step_count >= 1`, `grace_ms >= 1`, and `max_nudges >= 1`. `goal_advance` MUST fail closed (`goal_not_active`) unless `goal_state == Active`, and MUST fail closed (`goal_predicate_unmet`) if `predicate_ok == false`. When `current_index + 1 < step_count`, advancing MUST increment `current_index` by `1` and reset `nudges_sent = 0`; on the final step, it MUST transition `goal_state = Satisfied` (`completed = true`). `goal_nudge` MUST require True Quiescence (`HS-VCORE-008`); when `nudges_sent + 1 < max_nudges`, it MUST increment `nudges_sent`; when `nudges_sent + 1 >= max_nudges`, it MUST transition `goal_state = Exhausted` and emit `GoalAction::EmitStalled`.
- `HS-VCORE-008` (`decided`): **True Quiescence Soundness:** `is_truly_quiescent` MUST return `true` iff `input_state == InputState::Idle` AND `background_work == 0` AND `frozen == false` AND `elapsed_idle_ms >= grace_ms`. Any non-idle input state, non-zero descendant/background work count, frozen flag, or sub-grace elapsed duration MUST evaluate `false`.
- `HS-VCORE-009` (`decided`): **`WakeHook` Firing, Deduplication & One-Shot Delivery Safety:** `evaluate_wake_hook` MUST return `WakeDecision::Skip` when `frozen == true`, `wake_hooks_enabled == false`, the event bitmask does not match, or `last_trigger_key == trigger_key`. Otherwise it MUST return `WakeDecision::Fire`. Hook settlement (`settle_wake_hook`) MUST record `last_trigger_key` and increment `fired_count` ONLY on `DeliveryOutcome::Delivered`, MUST mark `once == true` hooks for removal ONLY on `Delivered` (preserving them on `Failed` for retry or observable error recording), and MUST preserve `once == false` hooks unconditionally across distinct trigger keys.
- `HS-VCORE-010` (`decided`): **`Reminder` Due Calculation & Event-Triggered Retention:** `evaluate_reminder` MUST return `ReminderDecision::Skip` when `disabled`, `frozen == true`, or `reminders_enabled == false`. Periodic/one-shot timed reminders (`every_secs > 0` or `after_secs > 0`) MUST fire iff `now_ms >= next_fire_ms`. Event-triggered reminders (`trigger_event != None`) MUST fire on matching event. On confirmed `Delivered`: (1) if `once == true`, mark for removal; (2) if `!once && every_secs > 0`, compute `next_fire_ms = checked_add(now_ms, checked_mul(every_secs, 1000))` (failing closed with `timestamp_overflow` on overflow); (3) if `!once && trigger_event != None && every_secs == 0`, RETAIN the reminder active (`Retain`, fixing the legacy disappearing event-reminder defect). On `Failed`, ALWAYS retain regardless of `once`.
- `HS-VCORE-011` (`decided`): **Freeze / Unfreeze Fence Round-Trip:** `freeze` MUST fail closed (`already_frozen`) if `frozen == true`, MUST save `pre_freeze_fence = fence`, set `frozen = true`, and preserve `security_stopped` and `stop_requested`. `unfreeze` MUST fail closed (`not_frozen`) if `frozen == false`, clear `frozen = false`, and restore `fence = pre_freeze_fence` without weakening `security_stopped` or `stop_requested`.
- `HS-VCORE-012` (`decided`): **Mandatory Lean 4.36.0 Theorem Corpus & Axiom Gate:** Every build of `lean/SanctuaryCore/` MUST pass `lake build` with `0 sorry`, `0 admit`, `0 bv_decide`, `0 native_decide`, `0 noncomputable`, `0` custom `axiom`, and `CheckAxioms.lean` confirming all 21 theorems (`FSPEC-001` / `PROOF-001`, including `mailbox_replace_queued_preserves_counters`) use strictly a subset of `{propext, Classical.choice, Quot.sound}`.

## 3. State Machine, Verdict Semantics & Data Model

### Core Types (`crates/sanctuary-core/src/types.rs`)
- `Fence`: `Open | Held | Unknown`
- `InputState`: `Idle | Busy | Draft | Approval | Unknown | SecurityStop`
- `RecordState` / `CandidateState`: `Queued | Unknown | Applied`
- `AccessMode`: `Locked (1) | Local (2) | Remote (3)`
- `GoalState`: `Inactive | Active | Satisfied | Completed | Exhausted`
- `WakeEventBit` (precomputed hex literals, zero shifts): `QUIESCENT = 0x0001`, `GOAL_STEP = 0x0002`, `GOAL_COMPLETED = 0x0004`, `GOAL_STALLED = 0x0008`, `UNSTUCK = 0x0010`, `INTERVENTION_NEEDED = 0x0020`, `DEFAULT_SUPERVISOR_MASK = 0x002C` (`0x0020 | 0x0008 | 0x0004`, excluding `QUIESCENT`).
- `DeliveryOutcome`: `Delivered | Failed`
- `CoreError` (closed enum): `SequenceExhausted`, `QueueCapacityExceeded`, `SecurityStopped`, `SessionStopped`, `SessionFrozen`, `ReconciliationRequired`, `FenceHeld`, `InputIneligible`, `LockedAccessImmutable`, `AccessExceedsGlobalCeiling`, `InvalidGoalSpec`, `GoalNotActive`, `GoalPredicateUnmet`, `NotQuiescent`, `AlreadyFrozen`, `NotFrozen`, `InvalidReminderSchedule`, `TimestampOverflow`, `InvalidCompaction`, `RunnerUnhealthy`, `RecordNotQueued`.

### Three-Valued Verdict Semantics
- **`Admit` (`Ok(next_state)`):** Guard checks pass; pure deterministic transition produces the next state value.
- **`Refuse` (`Err(CoreError)`):** Precondition violated; zero mutation; deterministic refusal code returned.
- **`Close` (`SecurityStop` / `StopRequested` / `Satisfied` / `Exhausted` / `Remove`):** Irreversible terminal latches or one-shot resource retirement.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes

All `CoreError` variants map 1-to-1 to closed `REG-001` / `SPEC-011` wire refusal codes:
- `SequenceExhausted` -> `sequence_exhausted`
- `QueueCapacityExceeded` -> `queue_capacity_exceeded`
- `SecurityStopped` -> `security_stopped`
- `SessionStopped` -> `session_stopped`
- `SessionFrozen` -> `session_frozen`
- `ReconciliationRequired` -> `reconciliation_required`
- `FenceHeld` -> `fence_held`
- `InputIneligible` -> `input_ineligible`
- `LockedAccessImmutable` -> `locked_access_immutable`
- `AccessExceedsGlobalCeiling` -> `access_exceeds_global_ceiling`
- `InvalidGoalSpec` -> `invalid_goal_objective`
- `GoalNotActive` -> `goal_not_active`
- `GoalPredicateUnmet` -> `goal_predicate_unmet`
- `NotQuiescent` -> `not_quiescent`
- `AlreadyFrozen` / `NotFrozen` -> `already_frozen` / `not_frozen`
- `InvalidReminderSchedule` -> `invalid_reminder_schedule`
- `TimestampOverflow` -> `timestamp_overflow`
- `RunnerUnhealthy` -> `runner_unavailable`
- `RecordNotQueued` -> `record_not_queued`

## 5. Honest Threat Model & Security Invariants

- **Formal TCB Minimization:** Extraction runs strictly with `--no-default-features` so `core::fmt` never injects opaque axioms. No `unsafe`, no panics, no unchecked arithmetic (`checked_add` / explicit bounds only).
- **No Unbounded Loops or Resource Exhaustion:** Every mailbox compaction checks non-applied retention bounds; `GoalChain` nudges terminate deterministically at `max_nudges`; `u64::MAX` sequence saturation fails closed rather than wrapping to `0` (which would break runner replay detection).
- **No Privilege Escalation or Latch Bypass:** `Locked` access and `SecurityStopped` are mathematically proven irreversible in Lean 4 across all core state transition functions.
- **Residual Boundary Risks:** The Lean 4 proofs establish soundness of the extracted pure FSM; OS syscall fidelity, filesystem durability, and network/TLS framing remain verified empirically via `CONF-007`, property tests, and adversarial review.

## 6. Conformance Matrix & Verification Gates

| Rule / Theorem | Lean 4 Theorem (`SanctuaryCore.Proofs`) | Verification Suite |
|---|---|---|
| `HS-VCORE-002` / `HS-THM-001` | `mailbox_seq_strictly_monotonic` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-003` / `HS-THM-002` | `mailbox_compaction_zero_loss` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-004` / `HS-THM-003` | `fence_delivery_safety` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-005` / `HS-THM-004` | `security_stop_and_locked_irreversible` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-006` / `HS-THM-005` | `input_state_reconcile_soundness` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-007` / `HS-THM-006` | `goal_chain_progress_and_termination` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-008` / `HS-THM-007` | `quiescence_guard_soundness` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-009` / `HS-THM-008` | `wakehook_dedup_and_once_safety` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-010` / `HS-THM-009` | `reminder_due_and_retention_soundness` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-011` / `HS-THM-010` | `freeze_unfreeze_fence_roundtrip` | `CONF-006`, `rust-test proof` |
| `HS-VCORE-003` / `HS-THM-011` | `mailbox_batch_compaction_zero_loss` | `CONF-006`, `rust-test proof` |

- **Mandatory Gates (offloaded to `work-mac` via `rust-test --remote work-mac`):** `lint` (`clippy -D warnings`), `test` (nextest + doctests), `prop` (proptest FSM invariants), `security` (`cargo audit` + `cargo deny --locked check`), `proof` (`rust-test --remote <build-host> proof-tree --strict-fspec --strict-shell-seam` + `lake build` + `CheckAxioms.lean`).

---

### SPEC-011: Thin Rust Shell (`sanctuary-{wire,store,transport,cli,conformance}`), Wire Parity, Zero FD-Leak `--detach` & Delivery-Liveness Safety

- **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r8` (`rev_ypjsmef2by7sm2chtjabsaieq4`)
- **Grounded On:** `FSPEC-001`
- **Supports:** `CONF-007`

# SPEC-011: Thin Rust Shell (`sanctuary-{wire,store,transport,cli,conformance}`), Wire Parity, Zero FD-Leak `--detach` & Delivery-Liveness Safety

## 1. Abstract, Scope & Non-Goals

This specification defines the thin, panic-free, `#![forbid(unsafe_code)]` Rust shell crates wrapping the formally verified `sanctuary-core` (`FSPEC-001` / `PROOF-001`) to deliver a drop-in production `haligward-sanctuary` binary (`darwin/arm64` and `linux`) that preserves CLI, UDS (`host.sock` / `runner.sock`), TLS 1.3, `state.json`, WakeHook, and `runtime-provider/v1` compatibility while guaranteeing interactive delivery liveness, paste-before-Enter safety, duplicate-JSON-key rejection, descriptor-anchored private custody, and durable queue-starvation visibility.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Scope:**
- Workspace shell crates: `crates/sanctuary-wire` (shared closed/compat wire & `state.json` DTOs, recursive duplicate-JSON-key pre-validation, refined `ExecutionId`/`PendingSubmitPhase`, exhaustive 21-variant `RefusalCode::from(CoreError)`, Go-exact notice digest), `crates/sanctuary-store` (descriptor-anchored `PrivateDirHandle` `O_DIRECTORY|O_NOFOLLOW` `0700`/`0600` `flock` + `state.pending` persistence), `crates/sanctuary-transport` (UDS `LOCAL_PEERCRED`/`SO_PEERCRED` ACLs, closed 31-op NDJSON RPC server/client, TLS 1.3 `rustls` mutual Ed25519, zero FD-leak `--detach`, native PTY multiplexer + fail-closed `tmux` driver, revocable delivery claims, burst coalescing, starvation watchdog, async WakeHooks & Reminders), `crates/sanctuary-cli` (drop-in `haligward-sanctuary` CLI including `drain`, `exec-loop`, `tls-fingerprint`, `wait --stream`, `--coalesce-key`, and `--prompt-stdin`), and `crates/sanctuary-conformance`.
- Live safety invariant: all tests, soak runs, and staged release builds MUST execute strictly inside isolated `/tmp` homes and MUST NEVER disrupt live Sanctuary sessions or overwrite `~/.local/bin/haligward-sanctuary`.

**Non-Goals & Out-of-Scope Boundaries:**
- Pure zero-I/O protocol FSMs in `crates/sanctuary-core` (governed by `FSPEC-001` and machine-proven in `PROOF-001`).
- Replacing live operator binaries in `~/.local/bin` (staged arm64 artifact + SHA-256 handed off for controlled cutover).
- Implementing external harness flag compilers, model catalogs, or native protocol drivers (delegated via `runtime-provider/v1` CLI boundary to an out-of-scope `RuntimeProvider`).

## 2. Terminology & Numbered Rule Inventory

- `HS-RSHELL-001` (`decided`): **Workspace Safety & Zero-Panic Discipline:** All workspace crates MUST compile under Rust Edition 2024 with `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`. Library crates MUST use `thiserror` v2 typed errors; `anyhow` is permitted solely in binary entrypoints. Every state mutation in the shell MUST branch strictly on `sanctuary-core` verdicts and map every `CoreError` variant exhaustively via `sanctuary_wire::RefusalCode::from`.
- `HS-RSHELL-002` (`decided`): **Exact Go `state.json` & Notice Digest Parity:** `sanctuary-wire` MUST deserialize and emit `state.json` schemas compatible with legacy persisted snapshots (`version` 1..4, `security-stop`, RFC 3339 timestamps including Go zero time) and compute SHA-256 `digest_notice_mode` over exact Go HTML-escaped JSON.
- `HS-RSHELL-003` (`decided`): **Atomic Durable `state.json` Persistence (`sanctuary-store`):** Session state directories MUST strip trailing slashes and open a descriptor-anchored `PrivateDirHandle` (`O_DIRECTORY|O_NOFOLLOW`, exact `0700`, `uid == euid`) with exclusive `flock(LOCK_EX|LOCK_NB)` on regular `0600` `nlink == 1` `host.lock`. Writes MUST follow `state.pending` -> exclusive `openat` temp `0600` + `sync_all` -> atomic `renameat` -> dirfd `sync_all` -> `unlinkat(state.pending)`, compacting terminal `Applied` records via `sanctuary_core::compact_applied_batch` when needed and failing closed at `65,536` B with `state_capacity_exceeded`.
- `HS-RSHELL-004` (`decided`): **Closed 31-Op UDS & TLS 1.3 Wire Contract (`sanctuary-transport`):** `host.sock` MUST enforce `MAX_FRAME_BYTES = 65,536` B NDJSON, recursive duplicate-JSON-key rejection (`invalid_frame`), `#[serde(deny_unknown_fields)]` inbound decoding, additive-tolerant client decoding, `32`-slot RPC concurrency releasing slots on streaming `wait`/`drain`/`attach`, `16`-slot `wait` cap with two-phase `WaitDelivery`/`WaitAck`, exact 31 `ControlOp` dispatch (`status`..`unfreeze`, `drain`, `consumer.{acquire,reconcile,complete,release}`, returning `stale_session` on non-zero stale epoch), default `0700`/`0600` vs opt-in `0770`/`0660` PeerCred ACLs via `AuthenticatedIo`, and TLS 1.3 (`rustls`) mutual Ed25519 authentication for `access_mode == "remote"` with `PinnedServerKeys` and `0600` secret key checks.
- `HS-RSHELL-005` (`decided`): **Zero FD-Leak & Nested-Safe `--detach` Daemonization:** `haligward-sanctuary start --detach` MUST mark inherited FDs `>= 3` `FD_CLOEXEC`, redirect stdin/stdout/stderr, call `setsid()`, scrub `HALIGWARD_SANCTUARY_DETACHED`/`ARCHON_SANCTUARY_DETACHED`/`CURATOR_SANCTUARY_DETACHED` last (after applying caller `extra_env`), preserve `ARCHON_`/`CURATOR_` ingress denylists, and verify both child liveness and live `status` RPC before returning exit `0`.
- `HS-RSHELL-006` (`decided`): **Safe Stale Socket Reclaim & Survivor Continuity:** Exclusive `host.lock` MUST precede unlinking stale sockets; `--fresh` MUST NOT unlink an actively `flock`-held `host.lock`; dead-runner reclaim MUST preserve `GoalChain`, `WakeHooks`, `Reminders`, and monotonic `sequence`.
- `HS-RSHELL-007` (`decided`): **Elimination of Legacy Control-Plane Scars:** Headless delivery MUST compact applied writes/records with strictly monotonic `u64` sequences; read-only `status`/`goal.status` MUST remain nonblocking; WakeHook retries MUST run asynchronously with bounded backoff and remove `once` hooks solely after confirmed delivery; `stop` MUST terminate native PTY children and exit cleanly; `goal.advance` MUST route next step notices and fire `goal_step`/`goal_completed`.
- `HS-RSHELL-008` (`decided`): **Drop-In CLI & Compat Environment Surface (`sanctuary-cli`):** `haligward-sanctuary` MUST expose the complete CLI command tree (`start`, `serve`, `up`, `list`, `doctor`, `guide`, `status`, `inspect`, `features`, `wait`, `drain`, `enqueue`, `send`, `observe`, `stop`, `request`, `rules`, `goal`, `hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`, `attach`, `exec-loop`, `tls-fingerprint`, `__nop-runner`) with `HALIGWARD_*` > `ARCHON_*` > `CURATOR_*` precedence and `runtime-provider/v1` delegation.
- `HS-RSHELL-009` (`decided`): **Bidirectional Interop & Live Safety:** Conformance harnesses MUST run strictly inside isolated `/tmp` session homes, tag every output line `[backend=live]` or `[backend=mock]`, and fail closed when live binaries are required and missing.
- `HS-RSHELL-010` (`decided`): **Staged Release Artifact & Cutover Safety:** Release `aarch64-apple-darwin` builds MUST be built `--locked` from the verified commit, ad-hoc codesigned, and staged to a dedicated staging path with verified SHA-256 without overwriting live `~/.local/bin/haligward-sanctuary` or signaling live operator sessions.
- `HS-RSHELL-011` (`decided`): **Revocable Paste-Before-Enter Guard, Fail-Closed Unmediated Tmux & Atomic Native Screen/Seq Capture:** Native PTY reader updates MUST feed the virtual screen and increment `output_seq` atomically under one mutex (`capture_screen_with_seq`) so `StableReady` never observes a bumped sequence paired with stale text. PTY writer writes used by Tier-2 MUST return writer-thread completion confirmation (`pty_write_uncertain` on partial/timed-out write). Tier-2 delivery MUST sanitize per item, persist a fixed-width `"pasted"` marker before Phase-1 paste, execute `paste_text` -> settle -> revalidate revocable owner claim, core guards, zero waiters, attach-input sequence, and workload epoch RIGHT BEFORE swapping to `"submit"` and sending `submit_enter`; if revoked before Enter, Enter MUST NOT be sent and claimed items remain suppressed from blind Tier-2 replay. On `tmux` backends where direct client input cannot be serialized under a revocable owner token, automatic Tier-2 paste/Enter, tmux hook paste, and tmux preemption MUST hold fail-closed (`tmux_unmediated_ownership`) while Tier-1 `wait`/`drain` remains fully available.
- `HS-RSHELL-012` (`decided`): **Unified Owner-Token Claim Across Tier-1 & Tier-2:** Tier-1 `wait`, `drain`, and Tier-2 `flush_interactive` MUST share a single host-lock delivery claim bound to a monotonic linear `DeliveryClaimToken` and immutable `(item_id, item_rev)` pairs so no queued item can be claimed concurrently by two tiers and ACK/timeout/disconnect/paste settlement releases ONLY its own matching token inside a single lock boundary.
- `HS-RSHELL-013` (`decided`): **Persisted `--interrupt` Identity & Admission-Before-Preemption Hard Guards:** `InteractiveQueueItem` MUST persist `interrupt: bool` (defaulting `false` for legacy snapshots). `op_enqueue` MUST admit the notice into the queue BEFORE attempting any `<Esc>` or `SIGINT` preemption, MUST enforce live core guards (`!security_stopped`, `!stop_requested`, `!frozen`, `fence == Open`), zero waiters, `pty_delivery_allowed`, and no active delivery claim before sending `<Esc>`, MUST preserve native `Preempt` writer epochs across unrelated `Busy -> Busy` commits, and MUST allow `interrupt` to bypass ONLY the burst-coalescing timer.
- `HS-RSHELL-014` (`decided`): **Shared Monotonic Burst-Coalescing Window & Durable `QUEUE_STARVATION` Watchdog:** Tier-1 `wait` and Tier-2 `flush_interactive` MUST share a host-owned monotonic burst deadline `min(last_arrival + 300 ms, first_arrival + 1000 ms)` (bypassed on `interrupt`), waking automatically at deadline without another arrival. Every supervision tick (with tick period `Delta` and bounded persistence latency `W`, including while frozen or `wait_only`) MUST compute `oldest_pending_age_ms` across the entire queue preserving `first_pending_at` across reminder replacements, urgent reorderings, and host restarts, invoke `sanctuary_core::classify_queue_health` and `sanctuary_core::step_starvation_episode`, persist a durable `QUEUE_STARVATION` finding surfaced by `doctor` within `t + 180_000 + Delta + W`, persist rendered per-destination outbound prompts before first send, and emit at most one idempotent out-of-band escalation per episode.
- `HS-RSHELL-015` (`decided`): **Nonblocking `drain` & Persistent `wait --stream` Subscription:** Legacy one-shot `wait` MUST remain 100% backward-compatible. `ControlOp::Drain` (`haligward-sanctuary drain`) MUST execute a nonblocking two-phase claim (returning `"empty"` immediately when nothing is queued and flushing CLI output before sending `WaitAck`). Persistent `wait --stream` / `--subscribe` (`Request.wait_stream = true`) MUST register the waiter BEFORE inspecting backlog, immediately emit an explicit `"armed"` frame, flush each batch before sending `WaitAck`, and stay registered across ACKs until timeout, EOF, or orderly host shutdown.
- `HS-RSHELL-016` (`decided`): **Closed Keyed Ingress, `--prompt-stdin`, Normalization & Separated Effective Flags:** `strict::notice` MUST accept `coalesce_key`, `coalesced_count`, and `preserve_prompt` while rejecting unknown fields (`invalid_frame`) and omitting empty/zero/false fields so legacy unkeyed wire & Go reference fixtures remain 100% byte-exact. Keyed notices MUST satisfy `CoalesceKey` (`1..=128` ASCII `[A-Za-z0-9._:-]+`, `invalid_coalesce_key`), MUST supply empty caller `id` (`conflicting_id_and_coalesce_key`, host allocates a unique monotonic scalar ID before validation), MUST NOT supply both `prompt` and `reference` (`conflicting_prompt_input`), and MUST carry inbound `coalesced_count == 0` (`invalid_notice`). `--prompt-stdin` MUST be mutually exclusive with `--prompt` and `--ref` (`conflicting_prompt_input`), read at most `32,769` bytes (`payload_too_large`), reject NUL (`invalid_notice`) and invalid UTF-8 (`invalid_utf8_prompt`), strip at most one trailing `\r\n`/`\n`, reject empty/whitespace-only text (`empty_prompt`), and set `preserve_prompt = true` so interactive and headless store identical verbatim bytes while legacy unkeyed interactive callers retain legacy trimming. Input guards MUST inspect the exact routed payload (and both fields on unkeyed dual-payload). Keyed `digest_notice_mode` MUST hash original unmutated request flags + `coalesce_key`/`preserve_prompt`, keeping OR-merged `Record.effective_urgent`/`Record.effective_interrupt` separate and validated on reload; headless delivery MUST preflight the final encoded record on append, replacement, selection switches, and BEFORE committing `Unknown`.
- `HS-RSHELL-017` (`decided`): **Coalesce-to-Latest on Interactive & Headless Queues:** `pending_interactive` MUST enforce global pending-ID uniqueness (on admission and `validate_state` reload), persist nonzero `item.rev` (migrating legacy `rev == 0` items atomically with both `PendingPtySubmit` collections before offering), settle exact persisted `(id, rev)` pairs, separate keyed matching from legacy unkeyed dedupe, exclude active claims across all `ClaimKind`s, legacy+current `PendingPtySubmit`, and uncertain items, allow at most one unprotected replaceable queued entry per key (atomically reconciling duplicates on claim release and startup restore with exact `sum(counts) + m - 1` accounting), transfer `first_pending_at` + `first_pending_origin` + `starvation.oldest_item_id` atomically, preserve the `300 ms / 1,000 ms` burst anchor, OR-merge `urgent`/`interrupt`, bump `rev`, and increment `coalesced_count`/`coalesced_total`. Headless `records` MUST replace strictly `Queued` keyed records via `sanctuary_core::replace_queued_record` preserving `record.sequence` and `state.sequence`, consuming `effective_urgent`/`effective_interrupt` on delivery & SIGINT, and surfacing `coalesce_key`/`coalesced_count`/`coalesced_total` in `wait --format json`, `drain --format json`, keyed `json-fixture` envelopes, and `status`.
- `HS-RSHELL-018` (`decided`): **`wait_max_items` Pre-Claim Cap & Opt-In Exclusive Consumer Lease:** `Request.wait_max_items` (`None` = legacy batching, `Some(0)` -> `invalid_request`, `Some(n)` truncating before claim and bounded frame construction) MUST constrain single-item offers (`wait_max_items = 1`) on `wait` and `drain`. Opt-in same-UID `ExclusiveConsumer` operations (`consumer.acquire`, `consumer.reconcile`, `consumer.complete`, `consumer.release`) MUST serialize against active claims and existing waiters, generate durable `State.session_id` strictly on opt-in (0 bytes added to legacy snapshots), enforce same-UID kernel peer PID + `Interactive + Native + WaitOnly`, block competing `wait`/`drain` and competing state dirs (`exclusive_consumer_active` / `consumer_conflict` / `consumer_turn_in_progress`), require `wait_max_items == Some(1)` and revision-bound `WaitAck.{delivery_id, item_id, item_rev}` + live guard & epoch recheck inside `ack_wait`, atomically commit `last_acked_delivery` + `active_turn` alongside queue removal, and provide atomic `consumer.reconcile` revoking any outstanding consumer offer before reporting definitive `acked` vs `unacked`.
- `HS-RSHELL-019` (`decided`): **Stateless Durable `exec-loop` Consumer:** `haligward-sanctuary exec-loop --execution <id> --state-dir <dir> [--turn-timeout 90s] [--wait-timeout 30s] [--supervisor <exec>] [--supervisor-socket <path>] [--pass-env NAME]... [--flush-dead-letters] -- <cmd> [args...]` MUST operate strictly over same-UID local UDS (`connect_unix_same_uid`) against a `wait_only` native interactive session, hold `0700` `PrivateDirHandle` + exclusive `O_CLOEXEC|O_NOFOLLOW` `exec-loop.lock`, bind durable state to `(execution, session_id)` (failing closed on mismatch), flush pending dead-letter escalations independently at startup and idle ticks, enforce live delivery guards (`Interactive + Native + WaitOnly`, `!security_stopped`, `!stop_requested`, `!frozen`, `fence == Open`) at recovery, offer settlement, every retry, and every timeout/EOF (allowing guarded same-`session_id` recovery across host restarts), write `0600` atomic `inflight-notice.json` BEFORE `WaitAck` and resolve ambiguous ACK strictly via `consumer.reconcile` (retaining `inflight` on uncertain failures), spawn ONE fresh non-resuming child (`env_clear()` + minimal trusted allowlist + validated `--pass-env`, `process_group(0)`, zero `sh -c`) after persisting `(active_child_pid, active_child_started_at)` BEFORE writing `sanctuary-exec-item/v1\n` + EOF under one absolute `--turn-timeout` deadline, require BOTH complete stdin feed and `exit 0` for success, sweep `killpg` strictly BEFORE `child.wait()` reap on every exit/timeout/signal path, persist terminal `attempt_outcome` atomically with `attempt_state = "exited"`, fail closed (`exec_loop_uncertain_child` + durable escalation) without retrying if abrupt parent death occurred during `spawning`/`running`, and apply identical bounded retries across nonzero exit, timeout, and clean restart (keyed max 1 retry -> drop + `dropped_failed_frames`; unkeyed max 3 retries -> `0600` dead-letter with durable independently-retried deterministic-ID `intervention_needed` supervisor escalation; at-least-once / idempotent child side-effect contract).

## 3. State Machine, Verdict Semantics & Data Model

Shell crates translate wire/OS observations into `sanctuary-core` inputs (`SessionGuardState`, `MailboxState`, `GoalChainState`, `InteractiveProbe`, `StarvationEpisode`), branch strictly on core verdicts (`Result<_, CoreError>`, `InteractiveDecision`, `StarvationStepOutcome`, `GoalStepOutcome`, `WakeDecision`, `ReminderDecision`), enforce refined trust-boundary types (`ExecutionId`, `PendingSubmitPhase`, `SocketPath`, `AuthenticatedIo`, `PinnedServerKeys`, `GoalAuthority`, `DeliveryClaimToken`), and persist state atomically via `sanctuary-store`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes

- Closed `ControlOp` set (`31` ops): `status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`, `goal.clear`, `goal.status`, `goal.advance`, `switch_mode`, `wait`, `drain`, `attach`, `hook.{add,list,remove,clear}`, `reminder.{add,list,remove,clear}`, `model.{set,revert,status}`, `freeze`, `unfreeze`, `consumer.{acquire,reconcile,complete,release}`.
- Additive wire fields (omitted when zero/empty/none for full backward compatibility): `Notice.{coalesce_key, coalesced_count, preserve_prompt}`, `Record.{effective_urgent, effective_interrupt}`, `InteractiveQueueItem.{interrupt, first_pending_at, rev, coalesce_key, coalesced_count}`, `State.{starvation_episode_seq, starvation, item_rev_seq, pending_pty_submits, session_id, coalesced_total, exclusive_consumer}`, `QueueStarvationFinding.escalation_rendered`, `PendingPtySubmit.phase`, `Request.{wait_stream, wait_max_items, consumer_id, expected_session_id, delivery_id, item_id, item_rev}`, `WaitAck.{item_id, item_rev}`.
- Closed refusal & response codes: `empty`, `armed`, `acked`, `unacked`, `timeout`, `stale_session`, `invalid_frame`, `invalid_request`, `claim_not_owned`, `pty_write_uncertain`, `empty_sanitized_payload`, `tmux_unmediated_ownership`, `record_not_queued`, `invalid_coalesce_key`, `conflicting_id_and_coalesce_key`, `conflicting_prompt_input`, `invalid_utf8_prompt`, `payload_too_large`, `empty_prompt`, `invalid_exec_loop_session`, `exec_loop_already_active`, `exclusive_consumer_active`, `exclusive_consumer_conflict`, `consumer_conflict`, `consumer_turn_in_progress`, `exec_loop_state_mismatch`, `exec_loop_session_mismatch`, `exec_loop_uncertain_child`, `host_unsupported_single_item_offer`, `QUEUE_STARVATION` (doctor finding), plus all existing `REG-001` codes.

## 5. Honest Threat Model & Security Invariants

- Zero `unsafe` in workspace (`unsafe_code = "forbid"`), zero `.unwrap()`/`.expect()`/`panic!()`, descriptor-anchored `PrivateDirHandle` (`O_DIRECTORY|O_NOFOLLOW` + `0700`/`0600` + `uid == euid` + `nlink == 1` on regular private leaves), `LOCAL_PEERCRED`/`SO_PEERCRED` `AuthenticatedIo`, pure-Rust `rustls` TLS 1.3 mutual Ed25519 with `PinnedServerKeys`, `subtle::ConstantTimeEq` + `zeroize::Zeroizing` for tokens, and `ARCHON_`/`CURATOR_` ingress denylists.
- Paste-before-Enter revalidation defeats TOCTOU user-edit submission and freeze/waiter races; fixed-width `"pasted"`/`"submit"` markers reserve durable capacity before paste and suppress blind replay while keeping items visible to explicit `drain`/`wait` and `QUEUE_STARVATION` watchdog.

## 6. Conformance Matrix & Verification Gates

| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-RSHELL-001..003` | `sanctuary-wire` Go digest/schema/exhaustive-code/dup-key contracts, `sanctuary-store` `PrivateDirHandle`/atomic/flock/`state.pending` tests | `CONF-007` |
| `HS-RSHELL-004..006` | UDS 27-op dispatch (`stale_session`), PeerCred/TLS 1.3, zero FD-leak `--detach` & env scrub, stale-socket reclaim | `CONF-007` |
| `HS-RSHELL-007..010` | Unbounded lifetime delivery, CLI surface, live `/tmp` interop, staged `--locked` arm64 release smoke | `CONF-007` |
| `HS-RSHELL-011..013` | Paste-before-Enter abort on attach/freeze, fail-closed tmux, unified Tier-1/Tier-2 linear claim, `--interrupt` hard guards, `SelfHealIdleAndDeliver` | `CONF-007` |
| `HS-RSHELL-014..015` | 300ms/1000ms burst coalescing, durable `QUEUE_STARVATION` deadline `t+180000+Delta+W` + persisted rendered prompt + `doctor`, nonblocking `drain`, persistent `wait --stream` `armed` frame | `CONF-007` |
| `HS-RSHELL-016..019` | Keyed/`--prompt-stdin` ingress, interactive & headless coalesce-to-latest, `wait_max_items=1`, opt-in `ExclusiveConsumer`, durable crash-recovering `exec-loop` | `CONF-007` |

- **Mandatory Gates:** Pure-Rust offloaded `rust-test` v0.2.4+ (`lint`, `test`, `prop`, `security`, `proof`, and `proof-tree --strict-fspec --strict-shell-seam` with pinned `--worker-sha256` and two-commit schema v3 attestation `Commit A -> Commit B`), `axiloom validate --strict` (`0/0`), `make spec-sync`.

---

### SPEC-012: Bidirectional OSC 7501 Program Status Protocol (Parser, Streaming FSM, Inbound PTY Ingestion & Outbound Attach Badges)

- **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_tvith45aqmfpbexmd3syasa4cy`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-008`

# SPEC-012: Bidirectional OSC 7501 Program Status Protocol (Parser, Streaming FSM, Inbound PTY Ingestion & Outbound Attach Badges)

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

This specification defines bidirectional support for the open **OSC 7501 Program Status Protocol** in the Rust Haligward Sanctuary implementation (`sanctuary-wire`, `sanctuary-transport`, `sanctuary-cli`):

1. **Pure Wire Codec & Bounded Streaming Parser (`sanctuary-wire::osc7501`):** Byte-exact parsing, validation, sanitization, and canonical encoding of `OSC 7501` status reports and capability queries (`OSC 7501 ; ?`), enforcing all upstream size and charset limits fail-closed with zero `unsafe` code and zero panics.
2. **Inbound PTY Ingestion (`sanctuary-transport`):** Zero-latency streaming ingestion of `OSC 7501` sequences emitted by interactive child processes inside the native PTY multiplexer (`SPEC-006`) to populate additive `State.program_status`, drive `input_state` (`Busy`/`Idle`) authoritatively without screen-scraping heuristics, trigger `intervention_needed` WakeHooks on `state=blocked` (subject to existing dedupe/freeze rules), and answer detached `OSC 7501 ; ?` capability queries without double-replying when an attach client is connected.
3. **Outbound Attach Emission (`sanctuary-cli`):** Opt-in/auto-detected `--osc7501=auto|on|off` status badge emission from `haligward-sanctuary attach` to the outer terminal, mapping Sanctuary execution state (`input_state`, `GoalChain` progress/satisfaction/stall, `program_status`, `security_stopped`) to canonical `OSC 7501` sequences with deduplication and guaranteed `state=clear` emission on detach, exit, error, or unwind.

### Out-of-Scope Abstract Interfaces
- **Outer Terminal Emulators & Multiplexers** (e.g., Ghostty, Superlogical Rex, Otty, SoloTerm, Contour): modeled strictly as an abstract byte sink on `stdout` (TTY vs non-TTY) consuming 7-bit `OSC 7501` sequences terminated by `ST` (`ESC \`).
- **Supervised Child Workloads / Coding Agents** (e.g., Claude Code, Codex CLI, OpenCode, Antigravity): modeled strictly as an abstract PTY slave byte producer emitting arbitrary terminal output interspersed with optional `OSC 7501` sequences across arbitrary chunk boundaries.
- **Non-Goals:** Replacing `OSC 133` shell integration, mutating persisted `state.json` on every progress tick, scraping tmux pane output for OSC 7501, or relaxing `[workspace.lints.rust] unsafe_code = "forbid"`.

## 2. Terminology & Numbered Rule Inventory

- **`HS-OSC7501-001` (state: decided) — Framing & Hard 4096-Byte Cap:** An `OSC 7501` sequence MUST begin with 7-bit `ESC ] 7501 ;` (`0x1B 0x5D 0x37 0x35 0x30 0x31 0x3B`) and terminate with `ST` (`ESC \` = `0x1B 0x5C`) or `BEL` (`0x07`). The total sequence length from `ESC` through the terminator inclusive MUST NOT exceed `4096` bytes (`MAX_SEQUENCE_BYTES = 4096`). Any sequence exceeding `4096` bytes MUST be discarded whole without allocating beyond `4096` bytes.
- **`HS-OSC7501-002` (state: decided) — Feature Detection Query:** Payload `"?"` (`ESC ] 7501 ; ? (ST|BEL)`) MUST parse as `Osc7501Event::Query`. In detached native PTY sessions (`attach_active == false`), the host SHOULD write canonical capability reply `ESC ] 7501 ; ?:states=idle,working,done,blocked,error:kinds=permission,question,auth ESC \` to the PTY master. When an attach client is connected (`attach_active == true`), the host MUST NOT reply so the outer terminal answers without duplicate replies.
- **`HS-OSC7501-003` (state: decided) — Key-Value Grammar & Required `state`:** Report payloads MUST consist of colon-separated (`:`) `key=value` pairs containing strictly printable ASCII (`0x20..=0x7E`, zero C0/DEL/non-ASCII). Empty pairs, missing `=`, empty keys, or empty values MUST discard the entire sequence. Key `state` is REQUIRED and MUST be one of `idle`, `working`, `blocked`, `done`, `error`, or `clear`; missing or unrecognized `state` MUST discard the entire sequence. Unknown keys with valid ASCII identifier names (`[A-Za-z0-9_-]`, `1..=32` B) and printable ASCII values MUST be ignored for forward compatibility. On duplicate valid keys, the last valid value wins; any invalid value for a known key MUST discard the entire sequence.
- **`HS-OSC7501-004` (state: decided) — Closed Field Limits & Strict Base64/UTF-8 Validation:**
  - `kind`: valid ONLY when `state=blocked`; recognized values `permission`, `question`, `auth` (unknown ASCII identifier kinds ignored -> `None`; when `state != blocked`, `kind` MUST be `None`).
  - `progress`: valid ONLY when `state=working` or `state=blocked`; ASCII unsigned decimal integer `0..=100` (`1..=3` ASCII digits, no sign/whitespace). Values `> 100` or non-digits MUST discard the entire sequence.
  - `app`: `1..=32` bytes (`MAX_APP_BYTES = 32`), printable non-whitespace ASCII (`ASCII `[A-Za-z0-9_.+-/,]` (subset of `0x21..=0x7E`)`) excluding `:` and `=`.
  - `id`: `1..=128` bytes total (`MAX_ID_BYTES = 128`), `1..=8` `/`-separated segments (`MAX_ID_SEGMENTS = 8`), each segment `1..=32` bytes (`MAX_ID_SEGMENT_BYTES = 32`) matching `[A-Za-z0-9_.+-]` (no empty segments, no leading/trailing `/`).
  - `title`: Standard Base64 (RFC 4648, `=` padding optional) decoding to valid UTF-8 of `<= 192` bytes (`MAX_TITLE_BYTES = 192`) with ZERO control characters (no C0 `U+0000..=U+001F`, DEL `U+007F`, or C1 `U+0080..=U+009F`).
  - `msg`: Standard Base64 (RFC 4648, `=` padding optional) decoding to valid UTF-8 of `<= 2048` bytes (`MAX_MSG_BYTES = 2048`) with ZERO control characters (no C0, DEL, or C1).
  - `state=clear`: removes tracked status (`kind`, `progress`, `app`, `title`, `msg` cleared; optional `id` scopes clear).
- **`HS-OSC7501-005` (state: decided) — Bounded Streaming PTY Parser:** `Osc7501StreamParser` MUST handle arbitrary chunk splits (including 1-byte chunks), ignore non-7501 OSC sequences cleanly, abort on `CAN` (`0x18`), `SUB` (`0x1A`), or non-ST `ESC`, discard `> 4096 B` sequences in `Overflow` mode with zero heap growth, and NEVER block or alter normal PTY byte forwarding.
- **`HS-OSC7501-006` (state: decided) — Canonical Encoder & Sanitizers:** `encode(&ProgramStatus)` MUST emit 7-bit `ESC ] 7501 ; ... ESC \` (`ST` terminator), standard Base64 for `title`/`msg`, valid sanitized `app`/`id`, total length `<= 4096 B`, and satisfy exact round-trip parity under `parse_sequence`. `CLEAR_SEQUENCE` MUST be `ESC ] 7501 ; state=clear ESC \`.
- **`HS-OSC7501-007` (state: decided) — Additive `State.program_status` Compatibility:** `State` MUST expose `program_status: Option<ProgramStatus>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`. Runtime status updates MUST live in memory (`Inner`) and project on `Host::snapshot()` so disk `state.json` remains byte-compatible with Go and high-frequency progress updates never trigger fsync storms.
- **`HS-OSC7501-008` (state: decided) — Inbound State & WakeHook Integration:** Inbound reports MUST drive Sanctuary state immediately: `working` -> `InputState::Busy`; `idle`/`done`/`error` -> `InputState::Idle` (unless `security_stopped`); `blocked` -> `InputState::Busy` + `intervention_needed` WakeHook (using deterministic trigger key `osc7501:blocked:<kind>:<app>:<id>:<fp>` subject to core dedupe/freeze rules); `clear` -> clears `program_status` and returns `input_state` detection to screen heuristics. While an authoritative inbound `program_status` is active, periodic `tick()` screen-scraping MUST NOT overwrite `input_state`. On child process exit, transient states (`working`, `blocked`) MUST be cleared while terminal states (`done`, `error`, `idle`) persist.
- **`HS-OSC7501-009` (state: decided) — Outbound CLI Flag `--osc7501=auto|on|off`:** `haligward-sanctuary attach` MUST accept `--osc7501=auto|on|off` (default `auto`). Invalid values MUST fail closed with exit code `2` and code `invalid_osc7501_mode`. `auto` MUST enable emission if and only if `stdout` is a TTY (`IsTerminal`); `off` MUST disable emission completely; `on` MUST enable emission unconditionally. When disabled, ZERO `OSC 7501` bytes MUST be written to `stdout`.
- **`HS-OSC7501-010` (state: decided) — Outbound State Mapping, Deduplication & Guaranteed Clear:** Enabled `attach` MUST map Sanctuary `State` deterministically (`app=sanctuary`, `id=sanitize_id(execution)`): Rank 1 `security_stopped` / child `error` -> `error`; Rank 2 child `blocked` (preserving `kind`, default `question`) / `goal.state == stalled` -> `blocked:kind=question`; Rank 3 child `done` / (`idle` + goal `satisfied`) -> `done`; Rank 4 child `working` / `busy` -> `working` (with child or GoalChain step `progress`); Rank 5 -> `idle`. Consecutive identical encoded sequences MUST be deduplicated. An RAII guard MUST emit `ESC ] 7501 ; state=clear ESC \` on detach, remote exit, signal termination, transport error, or unwind whenever enabled.
- **`HS-OSC7501-011` (state: decided) — Zero Regression on `BUG-003`/`BUG-004`/`BUG-005`:** Outbound `attach` status refresh (when enabled) MUST NOT reintroduce idle CPU spin (`< 1%` idle CPU; 0 background polls when disabled), MUST preserve `pty-process` controlling-TTY resize, and MUST preserve `wait` `Duration::ZERO` I/O timeout separation.
- **`HS-OSC7501-012` (state: decided) — Zero `unsafe` & Zero Panics:** All `osc7501` parser/encoder/runtime code MUST compile under `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

### Verdict Semantics
- **Admit:** Sequence `<= 4096 B`, valid framing, valid `state`, all present known fields within length/charset/Base64/UTF-8/non-control invariants -> emit `Osc7501Event::{Query, Report(ProgramStatus)}`.
- **Refuse (Discard Whole):** Sequence `> 4096 B`, malformed framing/pairs, missing/invalid `state`, invalid `progress`/`app`/`id`/`title`/`msg`, or embedded C0/DEL/C1 control characters -> silently discard entire sequence without mutating `program_status` or `input_state` (for CLI `--osc7501=<invalid>`, refuse with `invalid_osc7501_mode`, exit `2`).
- **Close:** PTY EOF / child exit purges transient `working`/`blocked` status; `attach` exit/drop emits `state=clear`.

### Streaming Parser FSM (`Osc7501StreamParser`)
- `Ground` -> (`0x1B`) `Esc`
- `Esc` -> (`']'`) `OscPrefix(0)` | (`0x1B`) `Esc` | (`_`) `Ground`
- `OscPrefix(i)` -> matches `"7501;"[i]` -> `OscPrefix(i+1)` (at `i==4` -> `Payload`, `total_len=7`); on mismatch -> (`0x1B`) `Esc`, (`0x07|0x18|0x1A`) `Ground`, else `IgnoreOsc`
- `IgnoreOsc` -> (`0x07|0x18|0x1A`) `Ground`, (`0x1B`) `IgnoreOscEsc`, else `IgnoreOsc`
- `IgnoreOscEsc` -> (`'\\'`) `Ground`, (`']'`) `OscPrefix(0)`, (`0x1B`) `Esc`, else `Ground`
- `Payload` -> (`0x07`) finalize(`+1`) -> `Ground`; (`0x1B`) `PayloadEsc`; (`0x18|0x1A`) abort -> `Ground`; other byte: if `total_len + 1 >= 4096` -> clear buf + `Overflow`, else push & `total_len += 1`
- `PayloadEsc` -> (`'\\'`) finalize(`+2`) -> `Ground`; (`']'`) clear + `OscPrefix(0)`; (`0x1B`) clear + `Esc`; else clear + `Ground`
- `Overflow` / `OverflowEsc` -> drain with `0 B` stored until `BEL`/`CAN`/`SUB`/`ST` -> `Ground`, or `ESC ]` -> `OscPrefix(0)`.

## 4. Closed Wire / CLI / JSON Contract & Deterministic Refusal Codes

- **Wire format (outbound canonical):**
  `ESC ] 7501 ; state=<state>[:kind=<kind>][:progress=<0..100>][:app=<app>][:id=<id>][:title=<b64>][:msg=<b64>] ESC \`
- **Clear sequence:** `ESC ] 7501 ; state=clear ESC \`
- **Capability reply:** `ESC ] 7501 ; ?:states=idle,working,done,blocked,error:kinds=permission,question,auth ESC \`
- **CLI flag:** `haligward-sanctuary attach ... [--osc7501=auto|on|off]` (default `auto`). Refusal code: `invalid_osc7501_mode` (exit `2`).
- **Status JSON additive field (`State.program_status`, omitted when `None`):**
  `{"state":"working|idle|blocked|done|error|clear","kind":"permission|question|auth","progress":0,"app":"...","id":"...","title":"...","msg":"...","updated_at":"RFC3339"}`

## 5. Honest Threat Model & Security Invariants

1. **Unbounded-Memory DoS via Unterminated OSC:** A malicious or buggy child emitting `ESC ] 7501 ;` followed by 100 MiB without `ST`/`BEL` is bounded at `4096` bytes (`Overflow` state stores `0` bytes).
2. **Terminal Escape / Control Injection via `title`/`msg`/`app`/`id`:** Raw payloads reject all non-printable bytes; decoded UTF-8 `title` and `msg` reject all C0 (`0x00..=0x1F`), DEL (`0x7F`), and C1 (`U+0080..=U+009F`) code points; `app` and `id` enforce strict printable/segment allowlists.
3. **Spoofed WakeHook Flood:** Bounded event queue (drop oldest, cap 32) prevents PTY reader stalls/OOM; `intervention_needed` WakeHooks pass through core `evaluate_wake_hook` dedupe fingerprints, freeze gates, and access policy.
4. **Non-TTY Output Corruption:** `--osc7501=auto` inspects `stdout.is_terminal()`, emitting zero escape bytes into pipes, files, or JSON capture scripts.
5. **Stuck Outer Terminal Tab Badge:** RAII `Osc7501Guard` guarantees `state=clear` emission on every exit path when enabled.

## 6. Conformance Matrix & Executable Verification Gates (`CONF-008`)

| Vector | Invariant | Verification Target |
|---|---|---|
| `OSC-V01` | Valid reports (all 6 states, `kind`, `progress`, `app`, `id`, Base64 `title`/`msg` with & without padding, `ST` & `BEL`, unknown keys ignored) | `sanctuary-wire::osc7501::tests` |
| `OSC-V02` | Hard 4096 B sequence cap (4096 B passes, 4097 B discarded whole, multi-MB unterminated stream bounded) | `sanctuary-wire::osc7501::tests` |
| `OSC-V03` | Rejects missing/invalid `state`, `progress > 100`, `app > 32 B`, `id > 128 B` / `> 8` segments / bad chars, invalid Base64, invalid UTF-8, `title > 192 B`, `msg > 2048 B`, C0/DEL/C1 control chars | `sanctuary-wire::osc7501::tests` |
| `OSC-V04` | Streaming 1-byte and arbitrary chunk splits, interleaved non-7501 OSC, `CAN`/`SUB` aborts, `OSC 7501 ; ?` query parsing | `sanctuary-wire::osc7501::tests` |
| `OSC-V05` | Canonical encoder round-trip parity & `map_state_to_osc7501` precedence (error > blocked > done > working > idle, GoalChain progress, `id` sanitization) | `sanctuary-wire::osc7501::tests` |
| `OSC-V06` | Inbound PTY child emitting `OSC 7501` (`working`, `blocked:kind=permission`, `done`, `clear`) drives `status.program_status`, `input_state`, and `intervention_needed` WakeHook (with dedupe) without screen-scraping clobber | `crates/sanctuary-transport/tests/osc7501.rs` |
| `OSC-V07` | Inbound PTY malformed / `> 4096 B` / control-char frames discarded silently without mutating state or corrupting normal PTY output | `crates/sanctuary-transport/tests/osc7501.rs` |
| `OSC-V08` | Detached PTY replies to `OSC 7501 ; ?`, while attached PTY suppresses duplicate reply | `crates/sanctuary-transport/tests/osc7501.rs` |
| `OSC-V09` | CLI `--osc7501=auto` emits zero escapes on piped stdout, `--osc7501=off` emits zero escapes on TTY, `--osc7501=bogus` fails closed with exit `2` (`invalid_osc7501_mode`) | `crates/sanctuary-cli/tests/cli.rs` |
| `OSC-V10` | CLI `attach --osc7501=on` emits deduplicated `OSC 7501` state transitions and guaranteed `ESC ] 7501 ; state=clear ESC \` on detach and exit | `crates/sanctuary-cli/tests/cli.rs` |
| `OSC-V11` | Zero regression on `BUG-003` (nested resize), `BUG-004` (idle attach CPU near 0%), `BUG-005` (`wait` default `--timeout 0`), `rust-test` (`lint`, `test`, `security`, `proof`) | `rust-test --remote work-mac` |

---

## 5. SSOT Registries & Schemas

### REG-001: Haligward Sanctuary Closed FSM, UDS Operation & Refusal Code Registry

- **Key:** `REG-001` · **Type:** `registry` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r7` (`rev_3mbqelozapyfkxxcu3tmgbbi74`)
- **Grounded On:** `AXIOM-001`

# REG-001: Haligward Sanctuary Closed FSM, UDS Operation & Refusal Code Registry

## 1. Abstract & Registry Governance
This closed registry is the authoritative SSOT for all FSM enums, wire bounds, UDS operations, and deterministic refusal codes in Haligward Sanctuary (`SPEC-001`, `SPEC-003`..`SPEC-009`). Implementations MUST fail closed on unlisted values.

## 2. Closed Enums & Bounds
- **Protocol Bounds:** `localipc.MaxFrame = 65536` B, `RunnerUnreadRing = 69633` B, `MaxNoticePayload = 32768` B, `MaxRecords = 32`, `MaxSocketPathBytes = 100`, `MaxConcurrentRPC = 32`, `ScrollbackLines = 100..500000` (default `50000`), `NativeRing = 64 KiB..16 MiB`, `DebugTail = 8 MiB / 15m`, `DebugJournal = 4 MiB`, `WriterLease = 60s`, `MaxAttachments = 16`, `MaxAttachmentParams = 16`, `MaxAttachmentParamValueBytes = 512`.
- **`InputState`:** `idle`, `busy`, `draft`, `approval`, `unknown`, `security-stop`.
- **`Fence`:** `open`, `held`, `unknown`.
- **`Record.State`:** `queued`, `unknown`, `applied`.
- **`Mode` / `InteractiveBackend`:** `headless` | `interactive`; `native` (default) | `tmux`.
- **`AccessMode`:** `locked` (1) < `local` (2) < `remote` (3).
- **`Goal.State` / `GoalStep.State`:** `inactive`, `active`, `satisfied`, `completed`, `exhausted`; `pending`, `active`, `satisfied`.
- **`WakeEvent`:** `quiescent`, `goal_step`, `goal_completed`, `goal_stalled`, `unstuck`, `intervention_needed` (alias `supervisor_required`). Default supervisor set: `["intervention_needed", "goal_stalled", "goal_completed"]`.
- **`AttachmentStatus`:** `ok`, `degraded`, `unavailable`.
- **31 Closed UDS `Request.Op` Values:** `status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`, `goal.clear`, `goal.status`, `goal.advance`, `switch_mode`, `wait`, `drain`, `attach`, `hook.add`, `hook.list`, `hook.remove`, `hook.clear`, `reminder.add`, `reminder.list`, `reminder.remove`, `reminder.clear`, `model.set`, `model.revert`, `model.status`, `freeze`, `unfreeze`, `consumer.acquire`, `consumer.reconcile`, `consumer.complete`, `consumer.release`.

## 3. Closed Refusal Code Families
- **IPC & Peer Auth:** `frame_too_large`, `invalid_frame`, `invalid_socket_path`, `invalid_socket_mode`, `socket_group_required`, `invalid_socket_group`, `unknown_socket_group:<name>`, `socket_directory_not_private`, `peer_refused`, `host_peer_refused`, `invalid_peer_identity`, `invalid_peer_socket`, `unsupported_platform`.
- **Store & Host:** `invalid_state_directory`, `state_directory_not_private`, `state_lock_unavailable`, `invalid_state_lock`, `host_already_active`, `state_update_unknown`, `state_missing`, `state_unreadable`, `state_not_private`, `state_corrupt`, `state_capacity_exceeded`, `state_write_failed`, `state_sync_unknown`, `stale_session`, `unsupported_operation`, `queue_capacity_exceeded`, `request_conflict`, `reconciliation_required`, `session_stopped`, `security_stopped`, `locked_access_immutable`, `access_locked`, `access_exceeds_global_ceiling`, `record_not_queued`, `invalid_request`, `invalid_coalesce_key`, `conflicting_id_and_coalesce_key`, `conflicting_prompt_input`, `invalid_utf8_prompt`, `payload_too_large`, `empty_prompt`, `invalid_exec_loop_session`, `exec_loop_already_active`, `exclusive_consumer_active`, `exclusive_consumer_conflict`, `consumer_conflict`, `consumer_turn_in_progress`, `exec_loop_state_mismatch`, `exec_loop_session_mismatch`, `exec_loop_uncertain_child`, `host_unsupported_single_item_offer`.
- **Debug-Attach:** `V00..V08` (`session_generation_stale`..`attach_in_use`) and `V09..V23` (`input_writer_required`..`input_right_required`).
- **External `RuntimeProvider`, Declarative `up` & Attachments Consumer:** `runtime_provider_unavailable`, `runtime_provider_failed`, `runtime_provider_invalid_response`, `invalid_haligward_bin`, `invalid_seat_launch_spec`, `seat_launch_spec_not_found`, `restart_stop_failed`, `invalid_startup_attachments`.

---

## 7. Executable Conformance Suites

### CONF-001: SPEC-005 Two-Tier Delivery, Preemption, Large-Payload Framing & WakeHook Conformance Suite

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_2oegcqq33d6bgkmjpeg37a23sm`)
- **Grounded On:** `SPEC-005`

Executable Conformance Vector Suite for SPEC-005 (Two-Tier Interactive Notice Delivery, Urgent Preemption, Large-Payload Framing, and Quiescence/WakeHooks).

Vector Matrix (internal/sessionhost/delivery_conformance_test.go, internal/runner/runner_test.go, internal/sessionhost/wakehooks_test.go):
- V1 (AS-DELIV-001/002 Positive): Live `wait` subscriber receives queued & newly enqueued notices over `host.sock`, ACKs with `delivery_id`, atomically dequeues items, invokes tmux 0 times.
- V2 (AS-DELIV-002 Negative): `wait` subscriber disconnects before sending `WaitAck` -> items remain in `PendingInteractive`, subscriber count drops to 0, Tier 2 fallback flushes cleanly.
- V3 (AS-DELIV-001/002 Boundary): `wait` timeout returns deterministic `timeout` code without mutating queue; >=1 concurrent `wait` connections do not starve `status`/`enqueue` RPCs.
- V4 (AS-DELIV-003/004 Positive/Negative): Tier 2 Empty-Input Draft Guard defers on `>`, `❯`, `›` user text, multiline text, generating spinners, modal dialogs; flushes via `PasteMessage` (`tmux load-buffer -b sanctuary-<id> -` + `mediated native PTY paste (tmux Tier-2 held fail-closed with `tmux_unmediated_ownership`) -d -p`) when empty, never char-by-char `send-keys -l`.
- V5 (AS-DELIV-005 Positive): `--urgent` places item ahead of queued normal backlog in both `PendingInteractive` and headless `Records` while preserving monotonic `Sequence` (`1..N`) and runner sequential write invariant; wakes live `wait` subscriber immediately.
- V6 (AS-DELIV-005 Positive/Negative): `--interrupt` preempts runaway headless descendant processes via bounded signal escalation without killing runner loop PID, delivers urgent notice cleanly, emits `Escape` on bare interactive TUI, and refuses under `AccessLocked` / defers under `Frozen`.
- V7 (AS-DELIV-006 Positive/Boundary): 16 KiB-24 KiB single-line JSON notice writes cleanly through runner (`MaxWrite = 32768`), applies with `fence: open`, and reconciles across >4 KiB chunks.
- V8 (AS-DELIV-007 Positive/Negative): `StepGoal` suppresses `WakeEventQuiescent` during `waiting_grace_period`, fires once per step after grace elapses (including when background tasks drop to 0), and distinguishes repeatable vs one-shot `intervention_needed` WakeHooks.

---

### CONF-002: SPEC-006 InteractiveBackend, Native PTY Multiplexer, Streaming Attach & Feature Toggle Conformance Suite

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r5` (`rev_djoklvm4m6etseylx2slnloju4`)
- **Grounded On:** `SPEC-006`

Executable Conformance Vector Suite for SPEC-006 (InteractiveBackend Abstraction, Native PTY Multiplexer, Streaming Attach/Resize/Detach, and interactive_backend Feature Toggle).

Vector Matrix (internal/sessionhost/interactive_backend_conformance_test.go):
- V1 (AS-IBACK-001 Positive/Negative): Feature toggle `interactive_backend` persistence in config.json, resolution precedence (CLI flag > persisted state > global config > default "tmux"), and fail-closed `unsupported_interactive_backend` on invalid values.
- V2 (AS-IBACK-002/003 Positive): `TmuxBackend` wraps `TmuxDriver` cleanly with zero regression on Tier 2 atomic paste and Empty-Input Draft Guard.
- V3 (AS-IBACK-004 Positive): `NativeBackend` spawns child on real OS PTY master fd (`setsid`, zero tmux), updates bounded raw replay buffer + ANSI/VT virtual screen (`vtScreen`) stripping SGR/CSI/OSC escapes for clean `CaptureScreen()`, survives client disconnect, and stops cleanly.
- V4 (AS-IBACK-006 Positive/Negative): On `native` backend, Tier 1 `haligward-sanctuary wait` takes strict priority (0 PTY master writes while waiter connected); on Tier 2 fallback, Empty-Input Draft Guard defers when prompt holds unsent draft text, and writes atomic bracketed paste (`\x1b[200~...\x1b[201~` + `\r`) when empty.
- V5 (AS-IBACK-005 Positive/Negative): Streaming `attach` over both `host.sock` (PeerUID) and remote TLS 1.3 (Ed25519): bidirectional input/output, `SIGWINCH` `Resize` updating PTY `TIOCGWINSZ`, detach filter (`Ctrl-] d` + doubled prefix literal), re-attach replay restoration without terminal corruption, and `AccessLocked` / `ExternalAttach=false` refusal (`access_locked`).
- V6 (AS-IBACK-005 Positive): `MakeRaw` + `RestoreTerm` termios round-trip restoration verified against a real PTY fd.

---

### CONF-003: Host-Runner Core, Debug-Attach, Supervision, Unstuck & WakeHook Conformance Suite (SPEC-001, SPEC-003, SPEC-004)

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r6` (`rev_ffifpwatdb7j3sxvf3wyws27ni`)
- **Grounded On:** `SPEC-004`

# CONF-003: Host-Runner Core, Debug-Attach, Supervision, Unstuck & WakeHook Conformance Suite (SPEC-001, SPEC-003, SPEC-004)

- **Governing SPECs:** `SPEC-001`, `SPEC-003`, `SPEC-004`, `REG-001`
- **Vector Paths (`props.vector_path`):** `crates/sanctuary-transport/tests/tls_pinning.rs,crates/sanctuary-transport/tests/unstuck_trust.rs,internal/runner/runner_test.go,internal/goal/goal_test.go,internal/unstuck/unstuck_test.go,internal/sessionhost/host_test.go,internal/sessionhost/crash_test.go,internal/sessionhost/debug_attach_test.go,internal/sessionhost/reminders_test.go,internal/sessionhost/wakehooks_test.go,internal/sessionhost/freeze_test.go,internal/sessionhost/story003_test.go,internal/sessionhost/remote_tls_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-003` (`rust-test --remote work-mac lint|test|prop|security|proof` + `go test -race -count=1 ./internal/runner/... ./internal/goal/... ./internal/unstuck/... ./internal/sessionhost/...`)

## Positive & Negative Test Vectors
1. **Crash Durability & Survivor Continuity (`SPEC-001`):** Verify `state.pending` fail-closed (`state_update_unknown`), epoch increment on host reopen, 69,633B unread ring custody, and `child_birth` identity validation.
2. **Debug-Attach V00–V23 (`SPEC-001`):** Verify 256-bit capability grants, `60s` writer lease enforcement, 4 MiB journal bounds, and all V00–V23 refusal envelopes.
3. **Pinned Mutual TLS 1.3 & Host Identity (`SPEC-003` `HS-SUP-009`):** Verify persistent `0600` `<home>/host_ed25519.key` + `host_ed25519.pub` inside canonical `0700` home, `O_NOFOLLOW`, disabled server TLS 1.3 resumption, strict RFC 8410 PKCS#8 DER (42 shared cross-language vectors), and fail-closed rejection of unpinned or mismatched server keys.
4. **GoalChain, Reminders, Freeze & WakeHooks (`SPEC-003`, `SPEC-004` `HS-WAKE-001..004`):** Verify True Quiescence (`GraceMs`), self-goal token in `locked` mode, latest-wins reminder coalescing, `DefaultSupervisorWakeEvents` excluding `quiescent`, and freeze/unfreeze restoration.
5. **Notify-Only Workspace Trust & Mixed-Pane Precedence (`SPEC-004` `HS-WAKE-007`):** Verify `claude-workspace-trust-confirm`, `workspace-trust-confirm`, and `harness-system-dialog` NEVER send `y\n` or `<Down>\n` by default (even in `native` mode), fire `intervention_needed`, retain `Blocked` across cooldown/exhaustion, suppress competing auto-key rules in mixed panes, and preserve explicit same-ID operator opt-in overrides in `unstuck.{json,toml}`.
6. **Anti-Terminal-Spoofing Guard (`SPEC-004` `HS-WAKE-009`):** Verify terminal-spoofing payloads printed mid-stream (active stdout streaming, `no_prompt_found` raw file/PR output, active generation indicators `● Running (` / `Esc to interrupt` / spinner, `OSC 7501 state=working`, and headless raw streaming stdout) NEVER inject `y\n`, `2\n`, or any keystroke/notice even when an explicit opt-in keystroke rule is configured; positive control confirms genuine quiescent `modal_menu` and authoritative `OSC 7501 state=blocked` remain eligible.
7. **Content-Safety / Prohibited Use Classification & Session Quarantine (`SPEC-004` `HS-WAKE-010`):** Verify content-safety / Prohibited Use / `The prompt could not be submitted` screens — including when co-occurring with `Error ID: <uuid>` or `stream disconnected` — NEVER trigger `transient-stream-drop-retry` (`continue`) or any input injection (even across cooldown/exhaustion), immediately emit `intervention_needed` recommending `haligward up <seat> --fresh --attach`, atomically quarantine `last_conversation_id` -> `quarantined_conversation_id` in `runtime.json` (`0600`, `O_NOFOLLOW`), and suppress both `--resume` and `--continue` on subsequent `up`; negative controls verify genuine transient stream drops without content-safety text still fire `transient-stream-drop-retry`, and input-injecting overrides on `content-safety-session-poisoned` are refused.

---

### CONF-004: Cross-UID 0660 Socket ACL, LOCAL_PEERCRED & MaxRecords Compaction Conformance Suite (SPEC-008)

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r5` (`rev_bbxsrzjif4a3elh6xhm77kt3me`)
- **Grounded On:** `SPEC-008`

# CONF-004: Cross-UID 0660 Socket ACL, LOCAL_PEERCRED & MaxRecords Compaction Conformance Suite (SPEC-008)

- **Governing SPEC:** `SPEC-008` (`HS-IPC-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/localipc/acl_test.go,internal/localipc/identity_darwin_test.go,internal/localipc/identity_linux_test.go,internal/sessionhost/host_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-003` (`go test -race -count=1 ./internal/localipc/... ./internal/sessionhost/...`)

## Positive & Negative Test Vectors
1. **0660 ACL & Kernel Peer Auth:** Verify `socket_group_required` when 0660 lacks group, world-bit rejection (`socket_directory_not_private`), same-UID + group-member admission, non-member refusal (`peer_refused`), and client `st.Uid == peerUID` anti-squatting (`host_peer_refused`).
2. **`MaxRecords` Compaction:** Verify 32 queued notices refuse #33 with `queue_capacity_exceeded` (`TestQueueFenceAndCapacity`), while 42 lifetime applied notices compact cleanly with contiguous monotonic sequences (`11..42`) and reload cleanly across restart (`TestAppliedRecordsCompactBeyondMaxRecords`).

3. **Sequence-Preserving In-Place Queued Replacement (`HS-IPC-009`):** Verify keyed and reminder replacement calls `sanctuary_core::replace_queued_record`, preserves `Record.Sequence` and `State.Sequence`, refuses `Unknown`/`Applied` and active `notification`, separates original digest from OR-merged effective flags, and preflights encoded adapter size across append, replacement, selection switch, and pre-`Unknown` delivery.

---

### CONF-005: SessionHost CLI/UDS Wire Contract & Abstract RuntimeProvider Replaceability Suite (SPEC-009)

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r5` (`rev_lns53qkrcra3mieztblwdgjlsa`)
- **Grounded On:** `SPEC-009`

# CONF-005: SessionHost CLI/UDS Wire Contract, Abstract Attachments Observability & RuntimeProvider Suite (SPEC-009)

- **Governing SPEC:** `SPEC-009` (`HS-WIRE-001..011`), `REG-001`
- **Vector Paths (`props.vector_path`):** `crates/sanctuary-wire/tests/contracts.rs,crates/sanctuary-cli/tests/blackbox_up.rs,crates/sanctuary-transport/tests/ops.rs,internal/sessionhost/server_test.go,internal/sessionhost/up_test.go,internal/sessionhost/doctor_test.go,internal/sessionhost/runtime_provider_test.go,internal/launchspec/launchspec_test.go,internal/sanctuarycli/up_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-002` (`rust-test test` + `go test -race -count=1 ./internal/launchspec/... ./internal/sessionhost/... ./internal/sanctuarycli/...`)

## Positive & Negative Test Vectors
1. **26-Op UDS Wire Contract:** Verify strict `DisallowUnknownFields`, 64 KiB frame bound, epoch guard (`stale_session`), `unsupported_operation`, and non-starving `wait`/`attach` slot release.
2. **Zero Module Coupling & Mock Provider (`figantheon`):** Verify `doctor` and protocol driver invocation work identically against mock `figantheon` binary implementing `runtime-provider/v1` and fail closed (`runtime_provider_unavailable`/`runtime_provider_failed`) when missing or malformed.
3. **Declarative `up` -> `haligward run`, `--fresh` & Strict `--dry-run --json` (`HS-WIRE-010`):** Verify `up --dry-run` plans canonical `haligward run <harness> ... --seat <seat> ... --no-save [-- <extra_args...>]` for interactive (`native` PTY & `tmux`) and headless (`RunnerPlan`) seats, resolves `resume` against `runtime.json`, auto-emits structured JSON when piped `{"launch_specs":[...]}` on FIFO stdin (`haligward up` interop), and NEVER emits `<provider> up` or `haligward up`. Verify `up --fresh` and `--reset-resume` bypass `--continue`/`--resume` with zero disk mutation in `--dry-run`, clear active `last_conversation_id` and restart live seats cleanly while preserving supervision state in live mode, and emit strictly valid pure JSON on stdout for `up --dry-run --json` even when degraded attachments are present.
4. **Negative Validation, Shell-Injection Safety & Live Restart (`HS-WIRE-007`, `HS-WIRE-010`):** Verify unknown fields, non-`launch-spec/v1` versions, seat/dir mismatch, control chars, leading-`-` flag smuggling, relative `cwd`, headless+backend, and invalid `--haligward-bin` fail closed; verify shell metacharacters (`$(touch ...)`, `;`, `|`, `'`, spaces) in `cwd`/`extra_args` execute zero shell commands; verify live `up`, duplicate `up` (`already_running`), and `up --restart` stop old hosts cleanly and preserve persisted state without `start --fresh`.
5. **Abstract `attachments[]` Schema & `startup_attachments` Observability (`HS-WIRE-007`, `HS-WIRE-011`):** Verify optional `attachments[]` on `LaunchSpec` preserves exact 13-field JSON when omitted, accepts valid abstract slots (`^[a-z][a-z0-9_-]{0,31}$`) + bounded `params`, and rejects unknown fields, invalid slot/param keys, duplicates, `>16` slots/params, `>512 B` values, and control bytes. Verify `startup_attachments` ingestion via `--startup-attachments` and `startup.log` (`O_NOFOLLOW`), persistence in `state.json` (non-secret `env_keys` only), surfacing in `status`, `guide`, `inspect`, and `doctor` (`degraded_attachment` warn finding), and unmistakable sanitized `[WARN] DEGRADED` banner on `up` (text mode) and `attach` (stderr) — with negative control confirming zero banner/finding when all attachments are `ok`.

---

### CONF-006: Verified Sanctuary Core FSM & Lean 4.36.0 Kernel Axiom Conformance Suite (SPEC-010)

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r7` (`rev_cl26hsgkseawz3z5if26nevtaq`)
- **Grounded On:** `SPEC-010`

# CONF-006: Verified Sanctuary Core FSM & Lean 4.36.0 Kernel Axiom Conformance Suite (SPEC-010)

- **Governing SPEC:** `SPEC-010`
- **Vector Path (`props.vector_path`):** `docs/conformance/CONF-006-core-fsm.json`
- **Runner Tool (`props.runner_tool`):** `TOOL-005` (`rust-test --remote <build-host>` `test` + `prop` + `proof`)

## Executable Positive & Negative Test Vectors (`CORE-V01`..`CORE-V27`)
1. **Unbounded Monotonic Mailbox & Zero-Loss Compaction (`CORE-V01`..`CORE-V05`):** Verifies `seq=31 -> 32` and `seq=128 -> 129` compaction beyond legacy 32-record and 128-write ceilings, fail-closed `sequence_exhausted` at `u64::MAX`, fail-closed `queue_capacity_exceeded` when zero `applied` slots exist or when `notification_active == true`, plus `compact_applied_batch` multi-record byte-budget compaction zero-loss and fail-closed vectors.
2. **Fence & Delivery Admission Safety (`CORE-V06`..`CORE-V09`):** Verifies `Open + Idle + !Frozen + !Stopped + !SecurityStopped` admits, while `Held` (`fence_held`), `Unknown` (`reconciliation_required`), and `Frozen` (`session_frozen`) refuse deterministically.
3. **Irreversible Latches & No `Unknown` Stall Trap (`CORE-V10`..`CORE-V12`):** Verifies `security-stop` cannot be cleared by reconciliation (`security_stopped`), transient `InputState::Unknown` reconciles safely to `Idle` when runner is healthy, and `AccessMode::Locked` is strictly immutable (`locked_access_immutable`).
4. **GoalChain, Quiescence, WakeHooks, Reminders, Interactive Delivery & Queued Replacement (`CORE-V13`..`CORE-V27`):** Verifies step advance & `nudges_sent` reset, bounded `max_nudges -> Exhausted` (`emit_stalled`), True Quiescence rejection when `background_work > 0`, one-shot WakeHook retention on `Failed` delivery, repeatable event-triggered Reminder retention on `Delivered`, and `Freeze`/`Unfreeze` fence round-trip.

## Mandatory Lean 4.36.0 Formal Proof Gate (`CheckAxioms.lean`)
All 21 exported theorems (`SanctuaryCore.Proofs.*` in `lean/SanctuaryCore/CheckAxioms.lean` covering `HS-FCORE-001`..`HS-FCORE-040`) MUST compile cleanly via `rust-test` v0.2.4+ (`rust-test --remote <build-host> proof` and `proof-tree --strict-fspec --strict-shell-seam`) with `0` warnings, `0 sorry`, `0 admit`, `0 bv_decide`, `0 noncomputable`, `0` custom `axiom`, and transitive kernel axioms strictly within `{propext, Classical.choice, Quot.sound}`.

---

### CONF-007: Thin Rust Shell, Atomic Persistence, UDS/TLS 1.3 Wire Parity, Zero FD-Leak `--detach` & Bidirectional Go<->Rust Interop Suite (SPEC-011)

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r7` (`rev_hqnfrgxvxwlydsppk7c6b34vgy`)
- **Grounded On:** `SPEC-011`

# CONF-007: Thin Rust Shell, Atomic Persistence, UDS/TLS 1.3 Wire Parity, Zero FD-Leak `--detach` & Bidirectional Go<->Rust Interop Suite (SPEC-011)

- **Governing SPEC:** `SPEC-011`
- **Vector Path (`props.vector_path`):** `docs/conformance/CONF-007-rust-shell-interop.json`
- **Runner Tool (`props.runner_tool`):** `TOOL-005` (`crates/sanctuary-conformance` + `rust-test --remote <build-host>`)

## Executable Conformance & Interop Vectors (`SHELL-V01`..`SHELL-V10`)
1. **Go-Exact Wire & Notice Digest Parity (`SHELL-V01`):** Verifies `sanctuary-wire` SHA-256 `digest_notice_mode` matches Go `digestNoticeMode` byte-for-byte across synthetic (with `<`, `>`, `&` HTML escaping) and `work-reference` payloads, plus `state.json` round-trips including PascalCase `Protocol` fields and `"0001-01-01T00:00:00Z"` timestamps.
2. **Atomic Durable Store (`SHELL-V02`):** Verifies `0700` dir enforcement (`state_directory_not_private`), `0600` `flock` (`host_already_active`), and fail-closed `state.pending` detection (`state_update_unknown`).
3. **31-Op UDS & TLS 1.3 mTLS (`SHELL-V03`..`SHELL-V05`):** Verifies `deny_unknown_fields` (`invalid_frame`), `> 64 KiB` rejection (`frame_too_large`), stale epoch (`stale_session`), Tier-1 `wait` 2-phase ACK without starving concurrent RPCs, `0600`/`0660` PeerCred ACL, and TLS 1.3 mutual Ed25519 `authorized_keys` admit/reject.
4. **Zero FD-Leak `--detach` & Stale Socket Reclaim (`SHELL-V06`..`SHELL-V07`):** Verifies pipe write-end FDs `>= 3` receive immediate EOF on `start --detach`, nested `start --detach` succeeds without hanging, early-exit child returns non-zero `daemon_start_failed`, stale sockets reclaim safely while preserving `GoalChain`/`WakeHooks`/`Reminders`, and `--fresh` refuses when a live `host.lock` is held.
5. **Unbounded Seq Soak & Scar Elimination (`SHELL-V08`..`SHELL-V09`):** Runs `> 200` sequential notices past legacy `32`/`128` ceilings and `100` consecutive large (`4 KiB`) applied notices past the `64 KiB` `state.json` byte cap (verifying minimal leading-`applied` compaction, sub-32 byte pressure, empty-compacted reload, non-poisoning `state_capacity_exceeded` on live queued overflow, and `queue_capacity_exceeded` on 32 live queued notices), coalesces reminders without sequence corruption, retries WakeHooks asynchronously on `stale_session`, preserves repeatable event reminders, and cleanly stops native PTY sessions.
6. **Live Bidirectional Go<->Rust Interop (`SHELL-V10`):** Executes live `/tmp`-isolated Go daemon <-> Rust CLI, Rust daemon <-> Go CLI, and cross-engine `state.json` restart parity with mandatory `[backend=live]` tags and `SANCTUARY_REQUIRE_LIVE=1`.

7. **Keyed Ingress, Coalesce-to-Latest, Exclusive Consumer & Stateless `exec-loop` (`HS-RSHELL-016`..`HS-RSHELL-019`):** Verify strict keyed/`--prompt-stdin` ingress & Go byte-exact unkeyed parity, interactive & headless coalesce-to-latest with starvation-floor preservation & duplicate reconciliation, `wait_max_items=1` pre-claim cap & opt-in same-UID `ExclusiveConsumer` (`consumer.{acquire,reconcile,complete,release}`), and durable `exec-loop` crash/restart recovery, ambiguous-ACK reconciliation, unreaped `killpg` timeout containment, fail-closed `exec_loop_uncertain_child`, keyed 1-retry anti-starvation drop, and unkeyed 3-retry dead-letter with independently-retried supervisor escalation.

- `SHELL-V11` (`HS-RSHELL-016`..`HS-RSHELL-019`): 31-op live binary keyed coalesce-to-latest preserving headless sequence, negative keyed ingress refusals, `wait_max_items=1`, and same-UID `consumer.{acquire,reconcile,complete,release}`.

---

### CONF-008: Bidirectional OSC 7501 Program Status Protocol Conformance Vector Suite (SPEC-012)

- **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_om5xq5k532dpxip7sqwpfsm77u`)
- **Grounded On:** `SPEC-012`

# CONF-008: Bidirectional OSC 7501 Program Status Protocol Conformance Vector Suite (SPEC-012)

Executable conformance suite verifying `SPEC-012` (`HS-OSC7501-001`..`HS-OSC7501-012`) across pure wire parsing/encoding, streaming chunk splits, inbound native PTY ingestion, WakeHook dispatch, and outbound CLI `attach` emission.

## Vector Inventory
- `OSC-V01` (`crates/sanctuary-wire/src/osc7501.rs`): Positive parse & encode vectors for `idle`, `working` (`progress=0..=100`), `blocked` (`kind=permission|question|auth`), `done`, `error`, `clear`, `app` (`<= 32 B`), `id` (`<= 8` segments, `<= 32 B`/seg, `<= 128 B`), RFC 4648 Base64 `title` (`<= 192 B` decoded) & `msg` (`<= 2048 B` decoded, padded and unpadded), `ST` and `BEL` terminators, unknown-key forward-compat ignore.
- `OSC-V02` (`crates/sanctuary-wire/src/osc7501.rs`): Boundary & DoS cap tests — exact `4096 B` sequence admitted; `4097 B` sequence discarded whole; multi-megabyte unterminated stream stays strictly bounded in `Overflow` state and cleanly parses subsequent valid frames.
- `OSC-V03` (`crates/sanctuary-wire/src/osc7501.rs`): Negative fail-closed rejection vectors — missing/unknown `state`, malformed pairs, `progress=101`/`-1`/`abc`, `app` `> 32 B` or with `:`/`=`/space, `id` `> 128 B` / `> 8` segments / empty segment / bad chars, invalid Base64, invalid UTF-8, `title > 192 B`, `msg > 2048 B`, C0 (`0x00..=0x1F`), DEL (`0x7F`), and C1 (`U+0080..=U+009F`) control bytes in decoded text.
- `OSC-V04` (`crates/sanctuary-wire/src/osc7501.rs`): Streaming chunk-split tests (1-byte splits, split inside `ESC ] 7501 ;` and `ESC \`, interleaved non-7501 OSC `OSC 0 ; ...`, `CAN`/`SUB` aborts, `OSC 7501 ; ?` capability query).
- `OSC-V05` (`crates/sanctuary-wire/src/osc7501.rs`): Round-trip encode/parse parity, `sanitize_id`/`sanitize_text`, and `map_state_to_osc7501` precedence matrix (`security_stopped`/`error` > `blocked`/`goal_stalled` > `done` > `working`+GoalChain `progress` > `idle`).
- `OSC-V06` (`crates/sanctuary-transport/tests/osc7501.rs`): Live native PTY child emitting `OSC 7501` drives `status.program_status`, `input_state` (`Busy`/`Idle`, overriding screen heuristics), `intervention_needed` WakeHook on `blocked` (respecting dedupe), and `clear` reset.
- `OSC-V07` (`crates/sanctuary-transport/tests/osc7501.rs`): Malformed / `> 4096 B` / control-byte child `OSC 7501` frames are silently dropped while normal PTY output passes through intact.
- `OSC-V08` (`crates/sanctuary-transport/tests/osc7501.rs`): Detached native PTY replies to `OSC 7501 ; ?` with canonical `CAPABILITY_REPLY`; attached native PTY suppresses host duplicate reply.
- `OSC-V09` (`crates/sanctuary-cli/tests/cli.rs`): `--osc7501=auto` on piped stdout emits zero OSC 7501 escapes; `--osc7501=off` on PTY suppresses all OSC 7501 escapes; invalid `--osc7501=bogus` fails closed with exit code `2` (`invalid_osc7501_mode`).
- `OSC-V10` (`crates/sanctuary-cli/tests/cli.rs`): Live `attach --osc7501=on` emits deduplicated `OSC 7501` sequences (`app=sanctuary`, `id=<execution>`) reflecting state changes and ALWAYS emits `ESC ] 7501 ; state=clear ESC \` on detach and child exit.
- `OSC-V11` (`rust-test --remote work-mac`): Full workspace `lint` (`clippy -D warnings`, 0 `unsafe`/`unwrap`/`expect`/`panic`), `test`, `security` (`cargo audit`/`deny` 0/0), and `proof` (Lean 4.36.0 20/20 theorems, `0 sorry`).

---

## 8. Additional Published Knowledge

### FSPEC-001: Formally Verified Sanctuary Pure Protocol Core (crates/sanctuary-core)

- **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r9` (`rev_pdd4opqipyni46fump4bvcybqq`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `PROOF-001`, `SPEC-011`

# FSPEC-001: Formally Verified Sanctuary Pure Protocol Core (`crates/sanctuary-core`)

## 1. Abstract, Scope & Non-Goals

This formal specification (`FSPEC-001`) defines the zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]`, panic-free Rust protocol core in `crates/sanctuary-core`. Every normative rule in this specification MUST be machine-verified in Lean 4 (`PROOF-001`) over the Charon + Aeneas extraction (`lean/SanctuaryCore/SanctuaryCore.lean`) using modular `SpecModel.lean` + `Refinement.lean` + `Proofs.lean` (`0` Aeneas byte drift, `0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, and kernel `aeneas_def` MetaM verification via pure-Rust `rust-test` v0.2.4+).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Scope:**
- Pure protocol state machines in `crates/sanctuary-core/src/`: `mailbox`, `fence`, `goal`, `hooks`, `reminders`, `interactive`, and closed `types`.
- Exact `Ok`/`Err` transition contracts, refusal-code precedence, inductive reachability invariants, monotonic counters, quiescence guards, WakeHook/Reminder settlement, interactive Tier-2 delivery & `Busy -> Idle` self-heal admission, orthogonal queue-health thresholds, and pure starvation-episode deduplication.

**Non-Goals & Out-of-Scope Boundaries:**
- All OS I/O, wall-clock/ticker scheduling bounds (`t + 180_000 + Delta + W`), Unix domain sockets, TLS 1.3 transport, PTY/tmux drivers, filesystem persistence, CLI argument parsing, and external runtime providers are strictly out of scope and governed by `SPEC-011` (`--support FSPEC-001`).

## 2. Terminology & Numbered Rule Inventory

Every rule below MUST be 100% machine-proven in `PROOF-001` with `0 conformance_only` and `0 gap`:

| Rule ID | Symbol | Requirement |
|---|---|---|
| `HS-FCORE-001` | `mailbox::enqueue_record` | Enqueue MUST enforce precedence `SequenceExhausted` (`sequence == MAX_U64`) > `InvalidCompaction` (`applied_count > record_count` or `record_count > max_records`) > `QueueCapacityExceeded` (full window with `notification_active` or `applied_count == 0`), increment `sequence` strictly by `+1`, preserve `ValidMailbox`, and admit whenever well-formed with free slot or evictable `Applied` record. |
| `HS-FCORE-002` | `mailbox::compact_one_applied` | Single-record compaction MUST enforce `InvalidCompaction` > `QueueCapacityExceeded` (`notification_active` or `applied_count == 0`), succeed whenever valid and compactable, evict strictly one `Applied` record while preserving `sequence`, non-applied (`Queued`/`Unknown`) count, `max_records`, and `notification_active`, and satisfy unrestricted equivalence `compact_applied_batch(s, 1) == compact_one_applied(s)`. |
| `HS-FCORE-003` | `mailbox::compact_applied_batch` | Batch compaction MUST enforce `InvalidCompaction` > `drop == 0` identity > `QueueCapacityExceeded` (`notification_active` or `drop > applied_count`), preserve `sequence`, non-applied count, `ValidMailbox`, and frame fields atomically, and equal `k`-fold `compact_one_applied` on valid windows. |
| `HS-FCORE-004` | `mailbox::mark_applied` | Marking one retained record `Applied` MUST increment `applied_count` by `1` while preserving `sequence`, `record_count`, `ValidMailbox`, and frame fields, and refuse `InvalidCompaction` when inconsistent or `applied_count == record_count`. |
| `HS-FCORE-005` | `fence::admit_delivery` | Delivery admission MUST succeed iff `fence == Open`, `!frozen`, `!stop_requested`, `!security_stopped`, and `input_state == Idle`, with strict precedence `SecurityStopped > SessionStopped > SessionFrozen > ReconciliationRequired > FenceHeld > InputIneligible`. |
| `HS-FCORE-006` | `fence::hold_fence` | Holding the fence MUST refuse `ReconciliationRequired` whenever the active fence (or saved `pre_freeze_fence` while frozen) is `Unknown`, and otherwise set `fence = Held` (also updating `pre_freeze_fence = Held` when frozen) preserving all other fields. |
| `HS-FCORE-007` | `fence::release_fence` | Releasing the fence MUST enforce `SecurityStopped > SessionFrozen > ReconciliationRequired` (`Unknown`), MUST NOT be blocked by `stop_requested` alone, and MUST transition `Held`/`Open` to `Open` preserving all other guard fields. |
| `HS-FCORE-008` | `fence::mark_fence_unknown` | Marking the fence `Unknown` MUST always succeed, set `fence = Unknown`, update `pre_freeze_fence = Unknown` when frozen so unfreeze cannot bypass reconciliation, and preserve every other guard field verbatim. |
| `HS-FCORE-009` | `fence::request_stop` | Requesting stop MUST always succeed, latch `stop_requested = true`, and preserve every other guard field. |
| `HS-FCORE-010` | `fence::check_not_security_stopped` | Security-stop predicate MUST succeed iff `security_stopped == false` and `input_state != SecurityStop`, otherwise refusing `SecurityStopped`. |
| `HS-FCORE-011` | `fence::check_not_stop_requested` | Stop-request predicate MUST succeed iff `stop_requested == false`, otherwise refusing `SessionStopped`. |
| `HS-FCORE-012` | `fence::check_not_frozen` | Freeze predicate MUST succeed iff `frozen == false`, otherwise refusing `SessionFrozen`. |
| `HS-FCORE-013` | `fence::check_fence_open` | Open-fence predicate MUST succeed iff `fence == Open`, returning `FenceHeld` on `Held` and `ReconciliationRequired` on `Unknown`. |
| `HS-FCORE-014` | `fence::trigger_security_stop` | Triggering security stop MUST always succeed, latch both `security_stopped = true` and `input_state = SecurityStop`, preserve all other fields, and remain irreversible across all guard commands. |
| `HS-FCORE-015` | `fence::set_access_mode` | Access mode transitions MUST enforce `LockedAccessImmutable` (`Locked` -> non-`Locked`) > `AccessExceedsGlobalCeiling` (`access_rank(requested) > access_rank(global_max)`), admit `Locked -> Locked` no-op and all within-ceiling non-`Locked` transitions, and preserve all other guard fields. |
| `HS-FCORE-016` | `fence::apply_guard_command` | Every guard command MUST match its individual transition op and preserve `ValidGuard` (`input_state == SecurityStop -> security_stopped`, `frozen && fence == Unknown -> pre_freeze_fence == Unknown`) plus `security_stopped`, `SecurityStop`, `stop_requested` (within epoch), and `AccessMode::Locked` irreversibility inductively across multi-step reachable traces. |
| `HS-FCORE-017` | `types::access_rank` | Access ranks MUST form the strict total order `Locked (1) < Local (2) < Remote (3)`. |
| `HS-FCORE-018` | `fence::set_input_state` | Direct input-state updates MUST enforce `SecurityStopped` > `ReconciliationRequired` (`Unknown -> Idle`), latch both `security_stopped = true` and `input_state = SecurityStop` when setting `SecurityStop`, and otherwise update `input_state` preserving all other fields. |
| `HS-FCORE-019` | `fence::reconcile_input_state` | Input reconciliation MUST enforce `SecurityStopped > SessionStopped > RunnerUnhealthy` (`!runner_healthy` or `in_flight_unknown != 0`), recover `Unknown -> Idle`, and leave all other input states unchanged. |
| `HS-FCORE-020` | `fence::reconcile_fence` | Fence reconciliation MUST enforce `SecurityStopped > SessionStopped > RunnerUnhealthy > SessionFrozen`, recover `Unknown -> Open` (proven reachable `Ok` progress), leave `Open`/`Held` unchanged, and be the sole reachable exit from `Fence::Unknown`. |
| `HS-FCORE-021` | `fence::freeze_session` | Freezing MUST refuse `AlreadyFrozen` when `frozen`, otherwise set `frozen = true`, snapshot `pre_freeze_fence = fence`, and preserve all other fields. |
| `HS-FCORE-022` | `fence::unfreeze_session` | Unfreezing MUST refuse `NotFrozen` when `!frozen`, and for EVERY arbitrary frozen state MUST clear `frozen = false`, restore `fence = pre_freeze_fence` losslessly, and preserve all other fields. |
| `HS-FCORE-023` | `goal::goal_set` | Starting a goal chain MUST require `step_count >= 1`, `max_nudges >= 1`, `grace_ms >= 1` (else `InvalidGoalSpec`) and initialize `Active` at index `0` with `nudges_sent = 0`. |
| `HS-FCORE-024` | `goal::goal_advance` | Advancing a goal chain MUST enforce `GoalNotActive` > `GoalPredicateUnmet` > `InvalidGoalSpec` (`current_index >= step_count`), reset `nudges_sent = 0`, advance `current_index` (`AdvanceStep`) or transition to `Satisfied` (`CompleteGoal`) on the final step, and strictly decrease active termination rank. |
| `HS-FCORE-025` | `goal::goal_nudge` | Nudging a goal chain MUST enforce `GoalNotActive` > `NotQuiescent` > `InvalidGoalSpec` (`nudges_sent >= max_nudges`), increment `nudges_sent` (`SendNudge`) or exhaust to `Exhausted` (`EmitStalled`) at `max_nudges`, and strictly decrease active termination rank guaranteeing termination from `goal_set`. |
| `HS-FCORE-026` | `goal::check_goal_active` | Active-goal predicate MUST succeed iff `state == GoalState::Active`, otherwise refusing `GoalNotActive`. |
| `HS-FCORE-027` | `goal::is_truly_quiescent` | True Quiescence MUST be total and hold iff `input_state == Idle`, `background_work == 0`, `!frozen`, and `elapsed_idle_ms >= grace_ms`. |
| `HS-FCORE-028` | `hooks::evaluate_wake_hook` | WakeHook evaluation MUST be total, skip while frozen, disabled, on non-matching event bit, or when `last_trigger_key == Some(trigger_key)` (distinguishing `None` from `Some(0)`), and fire otherwise. |
| `HS-FCORE-029` | `hooks::settle_wake_hook` | WakeHook settlement MUST keep hooks unchanged with `remove = false` on `Failed`, saturating-increment `fired_count` (clamped at `MAX_U32`) and record `last_trigger_key = Some(trigger_key)` on `Delivered`, and retire `once` hooks solely on `Delivered`. |
| `HS-FCORE-030` | `reminders::evaluate_reminder_time` | Time-driven reminder evaluation MUST be total and fire iff enabled, not frozen, reminders enabled, timed, and `next_fire_ms <= now_ms`. |
| `HS-FCORE-031` | `reminders::evaluate_reminder_event` | Event-driven reminder evaluation MUST be total and fire iff enabled, not frozen, reminders enabled, and `(trigger_event_bit & event_bit) != 0`. |
| `HS-FCORE-032` | `reminders::settle_reminder` | Reminder settlement MUST retain state unchanged (`remove = false`) on `Failed` (dominating overflow), saturating-increment `fired_count` on every `Delivered` branch, apply `once` retirement (`remove = true`, dominating overflow) > periodic `every_secs > 0` re-arm (`now_ms + every_secs * 1000` or `TimestampOverflow`) > event retention (`remove = false`) / delay-only retirement (`remove = true`). |
| `HS-FCORE-033` | `reminders::is_timed_reminder` | Timed-reminder classification MUST be total and hold iff `every_secs > 0` or `after_secs > 0`. |
| `HS-FCORE-034` | `reminders::validate_reminder_schedule` | Schedule validation MUST succeed iff both durations `<= MAX_REMINDER_SECS`, exclusive timed-or-event kind, and zero undefined event bits, and refuse `InvalidReminderSchedule` on every violation. |
| `HS-FCORE-035` | `reminders::arm_reminder` | Arming a reminder MUST enforce `InvalidReminderSchedule` > `TimestampOverflow`, preserve event reminders unchanged, and compute `now_ms + delay_secs * 1000` (`after_secs` preferred over `every_secs`) preserving all non-due fields. |
| `HS-FCORE-036` | `interactive::decide_interactive` | Interactive decision MUST be total, satisfy exact `iff` admission specs with concrete positive delivery witnesses for BOTH `DeliverNow` and `SelfHealIdleAndDeliver` under `DeliveryPolicy::Auto` and explicit `Hold` witnesses under `DeliveryPolicy::WaitOnly`, and compute `health` orthogonally to `action`. |
| `HS-FCORE-037` | `interactive::heal_busy_to_idle` | Self-heal MUST enforce `SecurityStopped` first (matching `HS-FCORE-005` on either security latch), then refuse non-`Busy` input states (`Draft`, `Approval`, `Unknown`, `Idle`) with `InputIneligible`, then enforce `SessionStopped > SessionFrozen > ReconciliationRequired > FenceHeld` via `set_input_state` + `admit_delivery`, preserving every non-input field. |
| `HS-FCORE-038` | `interactive::classify_queue_health` | Queue health MUST be total and monotonic, classifying `None` or `< 60_000 ms` as `Clear`, `[60_000, 180_000) ms` as `Warning`, and `>= 180_000 ms` as `Starved`, orthogonal to `DeliverNow`, `SelfHealIdleAndDeliver`, and `Hold`. |
| `HS-FCORE-039` | `interactive::step_starvation_episode` | Pure starvation-episode FSM over `StarvationEpisode::{Inactive, ActiveUnescalated, ActiveEscalated}` MUST be total: `Inactive` + `Starved` allocates `episode_id = min(last_episode_id + 1, MAX_U64)` and emits `PersistAndEscalate` (saturating at `MAX_U64`); `ActiveUnescalated` + `Starved` preserves `episode_id` and emits `PersistAndEscalate`; `ActiveEscalated` + `Starved` preserves `episode_id` and emits `PersistFinding`; `Clear`/`Warning` clears active episodes to `Inactive` (`ClearFinding`) and leaves `Inactive` unchanged (`None`); multi-step `List QueueHealth` traces guarantee monotonic `episode_id`, at-most-once escalation per contiguous `Starved` run, and strictly new `episode_id` after recovery whenever `< MAX_U64`. (Wall-clock visibility deadline `t + 180_000 + Delta + W` is a shell scheduling obligation governed by `SPEC-011` `HS-RSHELL-014`.) |
| `HS-FCORE-040` | `mailbox::replace_queued_record` | In-place queued-record replacement verdict taking `(state: MailboxState, candidate: CandidateState)` MUST keep `HS-FCORE-001`..`HS-FCORE-004` unchanged, enforce exact refusal precedence `InvalidCompaction` (inconsistent counters) > `QueueCapacityExceeded` (`notification_active`) > `RecordNotQueued` (`candidate != CandidateState::Queued`) > `InvalidCompaction` (`applied_count == record_count`), succeed iff `ValidMailbox`, `!notification_active`, `candidate == CandidateState::Queued`, and `applied_count < record_count`, preserve every mailbox counter (`sequence`, `record_count`, `applied_count`, `max_records`, `notification_active`) identically, and preserve `ValidMailbox` across multi-step mailbox traces including replacement. |

## 3. State Machine & Data Model

All state and outcome types (`MailboxState`, `CandidateState`, `EnqueueOutcome`, `RoomOutcome`, `SessionGuardState`, `GuardCommand`, `GoalChainState`, `GoalStepOutcome`, `QuiescenceProbe`, `WakeHookState`, `WakeSettleOutcome`, `ReminderState`, `ReminderSettleOutcome`, `DeliveryPolicy`, `InteractiveProbe`, `InteractiveDecision`, `StarvationEpisode`, `StarvationStepOutcome`) are unconditional `Copy`, zero-allocation, fixed-width value types using precomputed decimal/hex constants (zero `#[cfg(feature = "debug")]` logic; `feature = "debug"` gates built-in `Debug`/`PartialEq`/`Eq` derives only).

## 4. Closed Error Surface & Determinism

`CoreError` enumerates all 21 closed refusal variants (`SequenceExhausted`, `QueueCapacityExceeded`, `SecurityStopped`, `SessionStopped`, `SessionFrozen`, `ReconciliationRequired`, `FenceHeld`, `InputIneligible`, `LockedAccessImmutable`, `AccessExceedsGlobalCeiling`, `InvalidGoalSpec`, `GoalNotActive`, `GoalPredicateUnmet`, `NotQuiescent`, `AlreadyFrozen`, `NotFrozen`, `InvalidReminderSchedule`, `TimestampOverflow`, `InvalidCompaction`, `RunnerUnhealthy`, `RecordNotQueued`). Wire string mapping lives exclusively in `sanctuary_wire::RefusalCode::from(CoreError)` (with non-literal remappings `InvalidGoalSpec -> "invalid_goal_objective"`, `InvalidCompaction -> "state_corrupt"`, `RunnerUnhealthy -> "runner_unavailable"`, plus `RecordNotQueued -> "record_not_queued"`, verified exhaustively across all 21 variants). Every core function is deterministic and total.

## 5. Honest Threat Model & TCB

The formal guarantee covers strictly `sanctuary-core == Lean theorem`. Trusted Computing Base: `rustc`, `Charon`, `Aeneas`, and the Lean 4.36.0 kernel. Shell bypasses, discarded verdicts, `feature = "debug"` honesty, and I/O seams are audited outside Lean by pure-Rust `rust-test` v0.2.4+ `proof-tree --strict-fspec --strict-shell-seam` and `SPEC-011`/`CONF-007`.

## 6. Verification Matrix

- **Proof Artifact:** `PROOF-001` (`lean/SanctuaryCore/{SanctuaryCore,SpecModel,Refinement,Proofs,CheckAxioms}.lean`, `lean/proof-manifest.json`).
- **Proof Engine:** `TOOL-004` (`rust-test --project . --remote <build-host> --rev <oid> --worker-sha256 <sha256> --timeout 300 proof-tree --strict-fspec --strict-shell-seam`).
- **Seam Tests (`model_only`):** `seam_apply_guard_command_matches_host_guard_ops` and `seam_compact_one_applied_matches_host_mailbox_eviction` in `crates/sanctuary-transport/tests/delivery_liveness.rs`.

---

### PROOF-001: Lean 4.36.0 Formal Proof Suite for `sanctuary-core` (`FSPEC-001`)

- **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r5` (`rev_ekvu2f5kji74mqerjw6df3l4t4`)
- **Grounded On:** `FSPEC-001`

# PROOF-001: Lean 4.36.0 Formal Proof Suite for `sanctuary-core` (`FSPEC-001`)

## 1. Scope & Grounding

`PROOF-001` binds the Charon + Aeneas extraction of `crates/sanctuary-core` (`lean/SanctuaryCore/SanctuaryCore.lean`) to 21 machine-checked Lean 4.36.0 theorems exported in `lean/SanctuaryCore/Proofs.lean`, backed by modular `lean/SanctuaryCore/SpecModel.lean` + `lean/SanctuaryCore/Refinement.lean` (`<= 1,500 LOC` per authored module) for multi-obligation state machines (`Guard`, `Interactive`, `Mailbox`, `GoalChain`) and direct Aeneas proofs for single-obligation guards/hooks/reminders, gated by `lean/SanctuaryCore/CheckAxioms.lean` and `lean/proof-manifest.json` (`schema_version: 2`, producing `schema_version: 3` attestations).

## 2. Verified Theorem Inventory (21 Theorems, 0 `sorry`, Standard Axioms Only)

1. `SanctuaryCore.Proofs.mailbox_seq_strictly_monotonic` (`HS-FCORE-001`)
2. `SanctuaryCore.Proofs.mailbox_compaction_zero_loss` (`HS-FCORE-002`)
3. `SanctuaryCore.Proofs.mailbox_batch_compaction_zero_loss` (`HS-FCORE-003`)
4. `SanctuaryCore.Proofs.mailbox_mark_applied_and_enqueue_progress` (`HS-FCORE-004`, plus existential admission progress witness for `enqueue_record`)
5. `SanctuaryCore.Proofs.fence_delivery_safety` (`HS-FCORE-005`)
6. `SanctuaryCore.Proofs.fence_guard_predicates_and_transitions_soundness` (`HS-FCORE-006`..`HS-FCORE-013`)
7. `SanctuaryCore.Proofs.security_stop_and_locked_irreversible` (`HS-FCORE-014`..`HS-FCORE-016`)
8. `SanctuaryCore.Proofs.access_rank_total_order_soundness` (`HS-FCORE-017`)
9. `SanctuaryCore.Proofs.input_state_reconcile_soundness` (`HS-FCORE-018`..`HS-FCORE-020`)
10. `SanctuaryCore.Proofs.freeze_unfreeze_fence_roundtrip` (`HS-FCORE-021`, `HS-FCORE-022`)
11. `SanctuaryCore.Proofs.goal_chain_progress_and_termination` (`HS-FCORE-023`..`HS-FCORE-025`)
12. `SanctuaryCore.Proofs.goal_active_guard_soundness` (`HS-FCORE-026`)
13. `SanctuaryCore.Proofs.quiescence_guard_soundness` (`HS-FCORE-027`)
14. `SanctuaryCore.Proofs.wakehook_dedup_and_once_safety` (`HS-FCORE-028`, `HS-FCORE-029`)
15. `SanctuaryCore.Proofs.reminder_due_and_retention_soundness` (`HS-FCORE-030`..`HS-FCORE-032`)
16. `SanctuaryCore.Proofs.reminder_schedule_validation_and_arm_soundness` (`HS-FCORE-033`..`HS-FCORE-035`)
17. `SanctuaryCore.Proofs.interactive_decision_totality_and_exact_admission` (`HS-FCORE-036`)
18. `SanctuaryCore.Proofs.interactive_guard_refusal_and_non_heal_safety` (`HS-FCORE-037`)
19. `SanctuaryCore.Proofs.queue_health_exact_thresholds_and_starvation_orthogonality` (`HS-FCORE-038`)
20. `SanctuaryCore.Proofs.starvation_episode_dedup_and_bounded_visibility` (`HS-FCORE-039`)
21. `SanctuaryCore.Proofs.mailbox_replace_queued_preserves_counters` (`HS-FCORE-040`)

## 3. Anti-Vacuity, Axiom Allowlist & Shell-Seam Coverage

- **Axiom Allowlist:** Strictly `{propext, Classical.choice, Quot.sound}` enforced by `#eval` kernel axiom inspection in `lean/SanctuaryCore/CheckAxioms.lean` and `rust-test 0.2.4` Step C MetaM probe. Zero `sorry`, `admit`, `bv_decide`, `native_decide`, `noncomputable`, `axiom`, `opaque`, `unsafe`, `extern`, or `implemented_by` anywhere in `lean/SanctuaryCore/*.lean`, and zero `lake build` warnings.
- **Anti-Vacuity & SpecModel Transport:** Every exported theorem in `SanctuaryCore.Proofs` names its exact extracted `sanctuary_core.*` call in its elaborated type, proves full-domain `Ok`/`Err` partitions + overlapping-fault witnesses + inductive `Reachable` preservation (`ValidGuard`, `ValidMailbox`, `ValidGoalChain`, `stepStarvationTrace`) + differential refinement (`compact_applied_batch s 1 = compact_one_applied s`), and removes all tautological free-variable arithmetic clauses.
- **Shell-Seam Binding Audit:** `38` `direct_call` entries cover 100% of prod-called `sanctuary-core` functions across `["sanctuary-cli", "sanctuary-store", "sanctuary-transport", "sanctuary-wire"]` (`0` unproven callers, `0` unaudited dependent crates, `0` seam waivers); `2` `model_only` entries (`compact_one_applied`, `apply_guard_command`) bind to executable shell equivalence tests in `crates/sanctuary-transport/tests/delivery_liveness.rs`.

## 4. Reproducible Verification Gate

Verified via `TOOL-004` (`rust-test --project . --remote <build-host> --rev <oid> --worker-sha256 <sha256> --timeout 300 proof-tree --strict-fspec --strict-shell-seam`) with two-commit schema v3 attestation (`Commit A` source -> `Commit B` `lean/proof-attestation.json`) and non-cyclic operational attestations (`PATT-*`).

---

