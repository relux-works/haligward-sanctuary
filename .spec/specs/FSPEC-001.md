<!-- axiloom-spec-sync: key=FSPEC-001 type=fspec state=accepted rev_no=9 rev_id=rev_pdd4opqipyni46fump4bvcybqq -->

> **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r9` (`rev_pdd4opqipyni46fump4bvcybqq`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [PROOF-001](./PROOF-001.md), [SPEC-011](./SPEC-011.md)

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
