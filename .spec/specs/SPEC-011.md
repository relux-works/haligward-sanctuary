<!-- axiloom-spec-sync: key=SPEC-011 type=spec state=accepted rev_no=4 rev_id=rev_roiqcvpea6uhgsm6uk7tu5wrdu -->

> **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_roiqcvpea6uhgsm6uk7tu5wrdu`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [FSPEC-001](./FSPEC-001.md)
> **Supports:** [CONF-007](./CONF-007.md)

# SPEC-011: Thin Rust Shell (`sanctuary-{wire,store,transport,cli,conformance}`), Wire Parity, Zero FD-Leak `--detach` & Delivery-Liveness Safety

## 1. Abstract, Scope & Non-Goals

This specification defines the thin, panic-free, `#![forbid(unsafe_code)]` Rust shell crates wrapping the formally verified `sanctuary-core` (`FSPEC-001` / `PROOF-001`) to deliver a drop-in production `haligward-sanctuary` binary (`darwin/arm64` and `linux`) that preserves CLI, UDS (`host.sock` / `runner.sock`), TLS 1.3, `state.json`, WakeHook, and `runtime-provider/v1` compatibility while guaranteeing interactive delivery liveness, paste-before-Enter safety, and durable queue-starvation visibility.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Scope:**
- Workspace shell crates: `crates/sanctuary-wire` (shared closed/compat wire & `state.json` DTOs + Go-exact notice digest), `crates/sanctuary-store` (atomic `0600`/`0700` `flock` + `state.pending` persistence), `crates/sanctuary-transport` (UDS `LOCAL_PEERCRED`/`SO_PEERCRED` ACLs, closed 27-op NDJSON RPC server/client, TLS 1.3 `rustls` mutual Ed25519, zero FD-leak `--detach`, native PTY multiplexer + `tmux` driver, revocable delivery claims, burst coalescing, starvation watchdog, async WakeHooks & Reminders), `crates/sanctuary-cli` (drop-in `haligward-sanctuary` CLI including `drain` and `wait --stream`), and `crates/sanctuary-conformance`.
- Live safety invariant: all tests, soak runs, and staged release builds MUST execute strictly inside isolated `/tmp` homes and MUST NEVER disrupt live Sanctuary sessions or overwrite `~/.local/bin/haligward-sanctuary`.

**Non-Goals & Out-of-Scope Boundaries:**
- Pure zero-I/O protocol FSMs in `crates/sanctuary-core` (governed by `FSPEC-001` and machine-proven in `PROOF-001`).
- Replacing live operator binaries in `~/.local/bin` (staged arm64 artifact + SHA-256 handed off for controlled cutover).
- Implementing external harness flag compilers, model catalogs, or native protocol drivers (delegated via `runtime-provider/v1` CLI boundary to an out-of-scope `RuntimeProvider`).

## 2. Terminology & Numbered Rule Inventory

- `HS-RSHELL-001` (`decided`): **Workspace Safety & Zero-Panic Discipline:** All workspace crates MUST compile under Rust Edition 2024 with `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`. Library crates MUST use `thiserror` v2 typed errors; `anyhow` is permitted solely in binary entrypoints. Every state mutation in the shell MUST branch strictly on `sanctuary-core` verdicts.
- `HS-RSHELL-002` (`decided`): **Exact Go `state.json` & Notice Digest Parity:** `sanctuary-wire` MUST deserialize and emit `state.json` schemas compatible with legacy persisted snapshots (`version` 1..4, `security-stop`, RFC 3339 timestamps including Go zero time) and compute SHA-256 `digest_notice_mode` over exact Go HTML-escaped JSON.
- `HS-RSHELL-003` (`decided`): **Atomic Durable `state.json` Persistence (`sanctuary-store`):** Session state directories MUST enforce `0700` permissions and exclusive `flock(LOCK_EX|LOCK_NB)` on regular `0600` `O_NOFOLLOW` `host.lock`. Writes MUST follow `state.pending` -> temp `0600` + `sync_all` -> atomic `rename` -> parent dir `sync_all` -> unlink `state.pending`, compacting terminal `Applied` records via `sanctuary_core::compact_applied_batch` when needed and failing closed at `65,536` B with `state_capacity_exceeded`.
- `HS-RSHELL-004` (`decided`): **Closed 27-Op UDS & TLS 1.3 Wire Contract (`sanctuary-transport`):** `host.sock` MUST enforce `MAX_FRAME_BYTES = 65,536` B NDJSON, `#[serde(deny_unknown_fields)]` inbound decoding, additive-tolerant client decoding, `32`-slot RPC concurrency releasing slots on streaming `wait`/`drain`/`attach`, `16`-slot `wait` cap with two-phase `WaitDelivery`/`WaitAck`, exact 27 `ControlOp` dispatch (`status`..`unfreeze` + `drain`), default `0600` / opt-in `0660` PeerCred ACLs, and TLS 1.3 (`rustls`) mutual Ed25519 authentication for `access_mode == "remote"`.
- `HS-RSHELL-005` (`decided`): **Zero FD-Leak & Nested-Safe `--detach` Daemonization:** `haligward-sanctuary start --detach` MUST mark inherited FDs `>= 3` `FD_CLOEXEC`, redirect stdin/stdout/stderr, call `setsid()`, scrub `HALIGWARD_SANCTUARY_DETACHED`/`ARCHON_SANCTUARY_DETACHED` before spawning children, and verify both child liveness and live `status` RPC before returning exit `0`.
- `HS-RSHELL-006` (`decided`): **Safe Stale Socket Reclaim & Survivor Continuity:** Exclusive `host.lock` MUST precede unlinking stale sockets; `--fresh` MUST NOT unlink an actively `flock`-held `host.lock`; dead-runner reclaim MUST preserve `GoalChain`, `WakeHooks`, `Reminders`, and monotonic `sequence`.
- `HS-RSHELL-007` (`decided`): **Elimination of Legacy Control-Plane Scars:** Headless delivery MUST compact applied writes/records with strictly monotonic `u64` sequences; read-only `status`/`goal.status` MUST remain nonblocking; WakeHook retries MUST run asynchronously with bounded backoff and remove `once` hooks solely after confirmed delivery; `stop` MUST terminate native PTY children and exit cleanly; `goal.advance` MUST route next step notices and fire `goal_step`/`goal_completed`.
- `HS-RSHELL-008` (`decided`): **Drop-In CLI & Compat Environment Surface (`sanctuary-cli`):** `haligward-sanctuary` MUST expose the complete CLI command tree (`start`, `serve`, `up`, `list`, `doctor`, `guide`, `status`, `inspect`, `features`, `wait`, `drain`, `enqueue`, `send`, `observe`, `stop`, `request`, `rules`, `goal`, `hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`, `attach`, `__nop-runner`) with `HALIGWARD_*` > `ARCHON_*` > `CURATOR_*` precedence and `runtime-provider/v1` delegation.
- `HS-RSHELL-009` (`decided`): **Bidirectional Interop & Live Safety:** Conformance harnesses MUST run strictly inside isolated `/tmp` session homes, tag every output line `[backend=live]` or `[backend=mock]`, and fail closed when live binaries are required and missing.
- `HS-RSHELL-010` (`decided`): **Staged Release Artifact & Cutover Safety:** Release `aarch64-apple-darwin` builds MUST be ad-hoc codesigned and staged to a dedicated staging path with verified SHA-256 without overwriting live `~/.local/bin/haligward-sanctuary` or signaling live operator sessions.
- `HS-RSHELL-011` (`decided`): **Revocable Paste-Before-Enter Guard & Atomic Native Screen/Seq Capture:** Native PTY reader updates MUST feed the virtual screen and increment `output_seq` atomically under one mutex (`capture_screen_with_seq`) so `StableReady` never observes a bumped sequence paired with stale text. PTY writer writes used by Tier-2 MUST return writer-thread completion confirmation (`pty_write_uncertain` on partial/timed-out write). Tier-2 delivery MUST execute two-phase `paste_text` -> settle -> revalidate revocable owner claim, core guards, zero waiters, attach-input sequence, and workload epoch RIGHT BEFORE `submit_enter`; if revoked before Enter, Enter MUST NOT be sent, claimed items MUST be recorded as uncertain (suppressing blind automatic Tier-2 replay), and the claim MUST be released cleanly.
- `HS-RSHELL-012` (`decided`): **Unified Owner-Token Claim Across Tier-1 & Tier-2:** Tier-1 `wait`, `drain`, and Tier-2 `flush_interactive` MUST share a single host-lock delivery claim bound to a monotonic owner token and immutable `(item_id, item_rev)` pairs so no queued item can be claimed concurrently by two tiers and ACK/timeout/disconnect/paste settlement releases ONLY its own matching token inside a single lock boundary.
- `HS-RSHELL-013` (`decided`): **Persisted `--interrupt` Identity & Admission-Before-Preemption Hard Guards:** `InteractiveQueueItem` MUST persist `interrupt: bool` (defaulting `false` for legacy snapshots). `op_enqueue` MUST admit the notice into the queue BEFORE attempting any `<Esc>` or `SIGINT` preemption, MUST enforce live core guards (`!security_stopped`, `!stop_requested`, `!frozen`, `fence == Open`), zero waiters, `pty_delivery_allowed`, and no active delivery claim before sending `<Esc>`, and MUST allow `interrupt` to bypass ONLY the burst-coalescing timer.
- `HS-RSHELL-014` (`decided`): **Shared Monotonic Burst-Coalescing Window & Durable `QUEUE_STARVATION` Watchdog:** Tier-1 `wait` and Tier-2 `flush_interactive` MUST share a host-owned monotonic burst deadline `min(last_arrival + 300 ms, first_arrival + 1000 ms)` (bypassed on `interrupt`), waking automatically at deadline without another arrival. Every supervision tick (including while frozen or `wait_only`) MUST compute `oldest_pending_age_ms` across the entire queue preserving `first_pending_at` across reminder replacements, urgent reorderings, and host restarts, invoke `sanctuary_core::classify_queue_health` and `sanctuary_core::step_starvation_episode`, persist a durable `QUEUE_STARVATION` finding surfaced by `doctor`, and emit at most one idempotent out-of-band escalation per episode.
- `HS-RSHELL-015` (`decided`): **Nonblocking `drain` & Persistent `wait --stream` Subscription:** Legacy one-shot `wait` MUST remain 100% backward-compatible. `ControlOp::Drain` (`haligward-sanctuary drain`) MUST execute a nonblocking two-phase claim (returning `"empty"` immediately when nothing is queued and flushing CLI output before sending `WaitAck`). Persistent `wait --stream` / `--subscribe` (`Request.wait_stream = true`) MUST register the waiter BEFORE inspecting backlog, immediately emit an explicit `"armed"` frame, flush each batch before sending `WaitAck`, and stay registered across ACKs until timeout, EOF, or shutdown.

## 3. State Machine, Verdict Semantics & Data Model

Shell crates translate wire/OS observations into `sanctuary-core` inputs (`SessionGuardState`, `MailboxState`, `GoalChainState`, `InteractiveProbe`, `StarvationEpisodeState`), branch strictly on core verdicts (`Admit` / `Refuse` / `Close`), and persist state atomically via `sanctuary-store`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes

- Closed `ControlOp` set (`27` ops): `status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`, `goal.clear`, `goal.status`, `goal.advance`, `switch_mode`, `wait`, `drain`, `attach`, `hook.{add,list,remove,clear}`, `reminder.{add,list,remove,clear}`, `model.{set,revert,status}`, `freeze`, `unfreeze`.
- Additive wire fields (omitted when zero/empty/none for full backward compatibility): `InteractiveQueueItem.{interrupt, first_pending_at}`, `State.{starvation_episode_seq, starvation}`, `Request.wait_stream`.
- Closed refusal & response codes: `empty`, `armed`, `acked`, `timeout`, `claim_not_owned`, `pty_write_uncertain`, `QUEUE_STARVATION` (doctor finding), plus all existing `REG-001` codes.

## 5. Honest Threat Model & Security Invariants

- Zero `unsafe` in workspace (`unsafe_code = "forbid"`), zero `.unwrap()`/`.expect()`/`panic!()`, `O_NOFOLLOW` + `0600`/`0700` file boundaries, `LOCAL_PEERCRED`/`SO_PEERCRED`, pure-Rust `rustls` TLS 1.3 mutual Ed25519, `subtle::ConstantTimeEq` + `zeroize::Zeroizing` for tokens.
- Paste-before-Enter revalidation defeats TOCTOU user-edit submission and freeze/waiter races; uncertain outcomes suppress blind replay while keeping items visible to explicit `drain`/`wait` and `QUEUE_STARVATION` watchdog.

## 6. Conformance Matrix & Verification Gates

| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-RSHELL-001..003` | `sanctuary-wire` Go digest/schema contracts, `sanctuary-store` atomic/flock/`state.pending` tests | `CONF-007` |
| `HS-RSHELL-004..006` | UDS 27-op dispatch, PeerCred/TLS 1.3, zero FD-leak `--detach`, stale-socket reclaim | `CONF-007` |
| `HS-RSHELL-007..010` | Unbounded lifetime delivery, CLI surface, live `/tmp` interop, staged arm64 release smoke | `CONF-007` |
| `HS-RSHELL-011..013` | Paste-before-Enter abort on attach/freeze, unified Tier-1/Tier-2 claim, `--interrupt` hard guards, `SelfHealIdleAndDeliver` | `CONF-007` |
| `HS-RSHELL-014..015` | 300ms/1000ms burst coalescing, durable `QUEUE_STARVATION` dedup + `doctor`, nonblocking `drain`, persistent `wait --stream` `armed` frame | `CONF-007` |

- **Mandatory Gates:** Offloaded `rust-test` (`lint`, `test`, `security`, `proof`), pinned `./scripts/verify-proof-tree.sh --remote <build-host> --strict-fspec --strict-shell-seam --compare-attestation lean/proof-attestation.json`, `./scripts/test-verify-proof-tree.sh --remote <build-host>`, `axiloom validate --strict` (`0/0`), `make spec-sync`.
