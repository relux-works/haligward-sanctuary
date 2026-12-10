<!-- axiloom-spec-sync: key=FSPEC-001 type=fspec state=accepted rev_no=2 rev_id=rev_rl4anataipfwoblwriijl77hne -->

> **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_rl4anataipfwoblwriijl77hne`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [PROOF-001](./PROOF-001.md), [SPEC-011](./SPEC-011.md)

# FSPEC-001: Formally Verified Sanctuary Pure Protocol Core (`crates/sanctuary-core`)

## 1. Abstract, Scope & Non-Goals

This formal specification (`FSPEC-001`) defines the zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]`, panic-free Rust protocol core in `crates/sanctuary-core`. Every normative rule in this specification MUST be machine-verified in Lean 4 (`PROOF-001`) directly over the Charon + Aeneas extraction (`lean/SanctuaryCore/SanctuaryCore.lean`) with `0` Aeneas byte drift, `0 sorry`, standard axioms only (`{propext, Classical.choice, Quot.sound}`), and kernel `aeneas_def` binding audits.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Scope:**
- Pure protocol state machines in `crates/sanctuary-core/src/`: `mailbox`, `fence`, `goal`, `hooks`, `reminders`, `interactive`, and closed `types`.
- Exact `Ok`/`Err` transition contracts, hard safety latches, monotonic counters, quiescence guards, WakeHook/Reminder settlement, interactive Tier-2 delivery & `Busy -> Idle` self-heal admission, orthogonal queue-health thresholds, and starvation-episode deduplication.

**Non-Goals & Out-of-Scope Boundaries:**
- All OS I/O, Unix domain sockets, TLS 1.3 transport, PTY/tmux drivers, filesystem persistence, CLI argument parsing, and external runtime providers are strictly out of scope and governed by `SPEC-011` (`--support FSPEC-001`).

## 2. Terminology & Numbered Rule Inventory

Every rule below MUST be 100% machine-proven in `PROOF-001` with `0 conformance_only` and `0 gap`:

| Rule ID | Symbol | Requirement |
|---|---|---|
| `HS-FCORE-001` | `mailbox::enqueue_record` | Enqueue MUST increment `sequence` strictly monotonically (`+1`), refuse `SequenceExhausted` at `MAX_U64`, refuse inconsistent windows, and admit whenever well-formed with free slot or evictable `Applied` record. |
| `HS-FCORE-002` | `mailbox::compact_one_applied` | Single-record compaction MUST evict strictly one `Applied` record while preserving `sequence` and non-applied (`Queued`/`Unknown`) count; forbidden during active notifications or when `applied_count == 0`. |
| `HS-FCORE-003` | `mailbox::compact_applied_batch` | Batch compaction MUST preserve `sequence` and non-applied count, treat `drop == 0` as no-op, and refuse `QueueCapacityExceeded` during active notifications or when `drop > applied_count`. |
| `HS-FCORE-004` | `mailbox::mark_applied` | Marking one retained record `Applied` MUST increment `applied_count` by `1` while preserving `sequence` and `record_count`, and refuse `InvalidCompaction` when inconsistent or `applied_count == record_count`. |
| `HS-FCORE-005` | `fence::admit_delivery` | Delivery admission MUST succeed iff `fence == Open`, `!frozen`, `!stop_requested`, `!security_stopped`, and `input_state == Idle`, with strict precedence `SecurityStopped > SessionStopped > SessionFrozen > ReconciliationRequired > FenceHeld > InputIneligible`. |
| `HS-FCORE-006` | `fence::hold_fence` | Holding the fence MUST refuse `ReconciliationRequired` whenever the active fence (or saved `pre_freeze_fence` while frozen) is `Unknown`. |
| `HS-FCORE-007` | `fence::release_fence` | Releasing the fence MUST refuse `SecurityStopped`, `SessionFrozen`, or `ReconciliationRequired` (`Unknown`), and transition `Held`/`Open` to `Open` preserving all other guard fields. |
| `HS-FCORE-008` | `fence::mark_fence_unknown` | Marking the fence `Unknown` MUST always succeed, set `fence = Unknown`, and update `pre_freeze_fence = Unknown` when frozen so unfreeze cannot bypass reconciliation. |
| `HS-FCORE-009` | `fence::request_stop` | Requesting stop MUST always succeed, latch `stop_requested = true`, and preserve every other guard field. |
| `HS-FCORE-010` | `fence::check_not_security_stopped` | Security-stop predicate MUST succeed iff `security_stopped == false` and `input_state != SecurityStop`. |
| `HS-FCORE-011` | `fence::check_not_stop_requested` | Stop-request predicate MUST succeed iff `stop_requested == false`. |
| `HS-FCORE-012` | `fence::check_not_frozen` | Freeze predicate MUST succeed iff `frozen == false`. |
| `HS-FCORE-013` | `fence::check_fence_open` | Open-fence predicate MUST succeed iff `fence == Open`, returning `FenceHeld` on `Held` and `ReconciliationRequired` on `Unknown`. |
| `HS-FCORE-014` | `fence::trigger_security_stop` | Triggering security stop MUST latch both `security_stopped = true` and `input_state = SecurityStop`, and MUST be irreversible across all guard commands. |
| `HS-FCORE-015` | `fence::set_access_mode` | Access mode transitions MUST enforce immutability of `AccessMode::Locked` and refuse any mode ranking above `global_max`. |
| `HS-FCORE-016` | `fence::apply_guard_command` | Every guard command MUST preserve the `security_stopped` and `AccessMode::Locked` irreversibility invariants inductively across traces. |
| `HS-FCORE-017` | `types::access_rank` | Access ranks MUST form the strict total order `Locked (1) < Local (2) < Remote (3)`. |
| `HS-FCORE-018` | `fence::set_input_state` | Direct input-state updates MUST refuse `SecurityStopped` once latched, refuse `Unknown -> Idle` (`ReconciliationRequired`), and latch both fields on `SecurityStop`. |
| `HS-FCORE-019` | `fence::reconcile_input_state` | Input reconciliation MUST recover `Unknown -> Idle` iff not security-stopped, not stop-requested, `runner_healthy == true`, and `in_flight_unknown == 0`. |
| `HS-FCORE-020` | `fence::reconcile_fence` | Fence reconciliation MUST recover `Unknown -> Open` iff not security-stopped, not stop-requested, not frozen, `runner_healthy == true`, and `in_flight_unknown == 0`. |
| `HS-FCORE-021` | `fence::freeze_session` | Freezing MUST refuse `AlreadyFrozen`, set `frozen = true`, and snapshot `pre_freeze_fence = fence`. |
| `HS-FCORE-022` | `fence::unfreeze_session` | Unfreezing MUST refuse `NotFrozen`, clear `frozen = false`, and restore `fence = pre_freeze_fence` losslessly. |
| `HS-FCORE-023` | `goal::goal_set` | Starting a goal chain MUST require `step_count >= 1`, `max_nudges >= 1`, `grace_ms >= 1`, and initialize `Active` at index `0` with `nudges_sent = 0`. |
| `HS-FCORE-024` | `goal::goal_advance` | Advancing an active step MUST require `predicate_ok == true` and `current_index < step_count`, advancing index or completing to `Satisfied` on the final step. |
| `HS-FCORE-025` | `goal::goal_nudge` | Nudging MUST require an active chain, true quiescence, and `nudges_sent < max_nudges`, exhausting to `Exhausted`/`EmitStalled` at `max_nudges`. |
| `HS-FCORE-026` | `goal::check_goal_active` | Active-goal predicate MUST succeed iff `state == GoalState::Active`, otherwise refusing `GoalNotActive`. |
| `HS-FCORE-027` | `goal::is_truly_quiescent` | True Quiescence MUST hold iff `input_state == Idle`, `background_work == 0`, `!frozen`, and `elapsed_idle_ms >= grace_ms`. |
| `HS-FCORE-028` | `hooks::evaluate_wake_hook` | WakeHook evaluation MUST skip while frozen, disabled, on non-matching event bit, or on duplicate `last_trigger_fp`, and fire otherwise. |
| `HS-FCORE-029` | `hooks::settle_wake_hook` | WakeHook settlement MUST keep hooks unchanged on `Failed`, saturating-increment `fired_count` and record `trigger_fp` on `Delivered`, and retire `once` hooks solely on `Delivered`. |
| `HS-FCORE-030` | `reminders::evaluate_reminder_time` | Time-driven reminder evaluation MUST fire iff enabled, not frozen, reminders enabled, timed, and `next_fire_ms <= now_ms`. |
| `HS-FCORE-031` | `reminders::evaluate_reminder_event` | Event-driven reminder evaluation MUST fire iff enabled, not frozen, reminders enabled, and `(trigger_event_bit & event_bit) != 0`. |
| `HS-FCORE-032` | `reminders::settle_reminder` | Reminder settlement MUST retain state unchanged on `Failed`, retire `once` reminders on `Delivered`, re-arm periodic reminders at `now_ms + every_secs * 1000` (or fail closed `TimestampOverflow`), and retain repeatable event reminders. |
| `HS-FCORE-033` | `reminders::is_timed_reminder` | Timed-reminder classification MUST hold iff `every_secs > 0` or `after_secs > 0`. |
| `HS-FCORE-034` | `reminders::validate_reminder_schedule` | Schedule validation MUST require both durations `<= MAX_REMINDER_SECS`, exclusive timed-or-event kind, and zero undefined event bits. |
| `HS-FCORE-035` | `reminders::arm_reminder` | Arming a valid reminder MUST preserve event reminders unchanged and compute `now_ms + delay_secs * 1000` (`after_secs` preferred over `every_secs`) with overflow refusal. |
| `HS-FCORE-036` | `interactive::decide_interactive` | Interactive decision MUST be total, satisfy exact `iff` admission specs with non-vacuous witnesses for BOTH `DeliverNow` and `SelfHealIdleAndDeliver`, and compute `health` orthogonally to `action`. |
| `HS-FCORE-037` | `interactive::heal_busy_to_idle` | Self-heal MUST accept strictly `InputState::Busy` when `set_input_state(..., Idle)` and `admit_delivery(healed)` succeed (preserving every non-input field), refusing `Draft`, `Approval`, `Unknown`, `SecurityStop`, `Idle`, and any closed hard guard. |
| `HS-FCORE-038` | `interactive::classify_queue_health` | Queue health MUST classify `None` or `< 60_000 ms` as `Clear`, `[60_000, 180_000) ms` as `Warning`, and `>= 180_000 ms` as `Starved`, independent of delivery action, waiters, or guards. |
| `HS-FCORE-039` | `interactive::step_starvation_episode` | Starvation episode FSM MUST be total, allocate a new `episode_id` and emit `PersistAndEscalate` once on entering `Starved`, retain the identical `episode_id` with `PersistFinding` across repeated ticks/restarts, clear on recovery (`Clear`/`Warning`), and emit a strictly new `episode_id` on a later independent episode within `t + 180_000 + Delta + W`. |

## 3. State Machine & Data Model

All state structs (`MailboxState`, `SessionGuardState`, `GoalChainState`, `QuiescenceProbe`, `WakeHookState`, `ReminderState`, `InteractiveProbe`, `InteractiveDecision`, `StarvationEpisodeState`) are `Copy`, zero-allocation, fixed-width value types using precomputed decimal/hex constants (no runtime bit shifts in constants).

## 4. Closed Error Surface & Determinism

`CoreError` enumerates all 20 closed refusal variants (`SequenceExhausted`, `QueueCapacityExceeded`, `SecurityStopped`, `SessionStopped`, `SessionFrozen`, `ReconciliationRequired`, `FenceHeld`, `InputIneligible`, `LockedAccessImmutable`, `AccessExceedsGlobalCeiling`, `InvalidGoalSpec`, `GoalNotActive`, `GoalPredicateUnmet`, `NotQuiescent`, `AlreadyFrozen`, `NotFrozen`, `InvalidReminderSchedule`, `TimestampOverflow`, `InvalidCompaction`, `RunnerUnhealthy`). Every core function is deterministic and total (zero panics, zero arithmetic wrap-around).

## 5. Honest Threat Model & TCB

The formal guarantee covers strictly `sanctuary-core == Lean theorem`. Trusted Computing Base: `rustc`, `Charon`, `Aeneas`, and the Lean 4.36.0 kernel. Shell bypasses, discarded verdicts, and I/O seams are audited outside Lean by `verify-proof-tree.sh --strict-fspec --strict-shell-seam` and `SPEC-011`/`CONF-007`.

## 6. Verification Matrix

- **Proof Artifact:** `PROOF-001` (`lean/SanctuaryCore/{SanctuaryCore,Proofs,CheckAxioms}.lean`, `lean/proof-manifest.json`).
- **Proof Engine:** `TOOL-004` (`~/.axiloom/scripts/verify-proof-tree.sh --root . --remote <build-host> --strict-fspec --strict-shell-seam`).
- **Seam Tests (`model_only`):** `seam_apply_guard_command_matches_host_guard_ops` and `seam_compact_one_applied_matches_host_mailbox_eviction` in `crates/sanctuary-transport/tests/delivery_liveness.rs`.
