# Unresolved questions

- **First real-work use:** qualify the explicitly admitted Curator/Codex
  app-server route, including effective thread/turn permissions from the explicit
  policy transport, actual task output,
  retained runner/native identity across host replacement and owned descendant
  cleanup. The current runner's stop receipt proves its original direct child
  was reaped; it does not prove every wrapper descendant exited. A native
  interactive launch or a completed synthetic turn does not establish these
  properties. This manual route calls no managed lease/observer API and makes
  no automatic hosted-admission claim. See [work-reference mode](docs/work-reference.md).
- **Launcher/model contract:** publish the jointly accepted string configuration
  and launcher-to-host/runner plan ownership, including where current manager
  admission is enforced. No second registry or unilateral payload extension.
- **Continuing manager integration:** connect the a2a-independent public manager
  seam to the actual selected manager launch/resume handler, retaining its
  runtime-operation/controller correlation before Core or provider effects.
  The current resource-only constructor intentionally supplies no ordinary
  operation admission. Dock the optional provider adapter and qualify its
  designated child, complete enrollment and productive real task.
- **Process proof/home lease:** qualify the session-record revision and kernel
  process-incarnation evidence required to complete hosted admission. The M3-S
  internal synthetic seam checks owned macOS process tuples and injected
  bound-lease metadata; it implements no external launcher schema or real lease.
  Real admission still requires the launcher record/observation revision, the
  Curator lease API release and a production observer accepting bind. The M1
  public runner instance identifier is not that proof. Exact-plan compatibility
  and successful real lease binding remain unimplemented.
- **Runner ownership verification:** the read-only identify exchange, original
  birth/wait-state snapshot and Darwin same-socket peer-PID binding are
  implemented. The internal qualification client has no command caller.
  Actual launcher and observer record-bound acceptance remains unimplemented:
  both need the authoritative immutable runner.execution member, independent
  full runner incarnation checks, and a NEW live child check begun after the
  complete valid reply, all within the original deadline. Existing closed
  records are not extended here. Legacy status is not ownership proof; an
  ownership snapshot does not prove liveness. Linux peer proof remains
  explicitly unsupported and has compilation-only coverage.
- **Remaining harness qualification:** Codex 0.164.0 synthetic no-tool turns and
  retained-session host replacement pass the disposable native protocol slice.
  Claude headless stream-json and Muse MSP still need native qualification;
  their current interface examples are schematic. Steering, interruption,
  native resume/fork, usage and PTY modes remain unqualified.
- **Authority notification:** M2 persists typed owner-only authority-required
  observations without raw questions and never answers them. Notification
  routing, question retrieval under existing custody and approval grants remain
  unimplemented; a durable observation alone is not a delivered escalation.
- **Debug attach beyond the host:** the host-private part B of the debug attach
  contract is implemented with inert fixture effects only. The launcher
  schema/capability and public V01–V08 receiver (C), a qualified native
  text/answer adapter and the required in-task deletion approval (D), live
  terminal/busy alarm sinks and escalation (E), real process/home-lease bind
  (F) and the integrated Mac rollout gate (G) remain unimplemented; the default
  native text and answer routes stay unsupported until D qualifies them. The
  manager/owner registration seam has no production caller yet.
- **Production control security:** kernel UID checks in M1 authenticate an OS
  user, not agents sharing that user. Admit session/caller-scoped capabilities
  and cross-UID qualification before real deployment. No credential provisioning
  is part of M1.
- **Repository settings:** existing credentials remain under repository-owner
  custody. Any change requires the owner's separate decision; product
  development does not read, export or modify their values.
- **Later features:** goal.set/goal.clear and the session-scoped goal-provider
  capability name are reserved and unsupported; only a future grant holder may
  set/clear and an agent never sets its own goal. Self-request namespace/authority,
  optional goals, migration,
  detector automation, process-tree confinement, service installation and other
  platform backends remain separate work; none is activated by M1.
- **SPEC-010 core interpretations awaiting confirmation:** `crates/sanctuary-core`
  resolves points the spec leaves open as follows (all covered by tests; the
  Lean theorems state the resulting behaviour):
  - Admission and every guard treat `input_state == SecurityStop` as
    security-stopped even if `security_stopped` is still `false`.
  - Only `reconcile_input_state` performs `Unknown -> Idle` (`set_input_state`
    refuses `reconciliation_required`); only `reconcile_fence` opens an
    `Unknown` fence (`release_fence` refuses), and it refuses while frozen.
  - `hold_fence` / `mark_fence_unknown` while frozen also replace the saved
    fence, so `unfreeze` restores the newest fence.
  - A mailbox window with `applied_count > record_count` or
    `record_count > max_records` is refused as `state_corrupt`.
  - A reminder schedule must be exactly one of timed or event-triggered and use
    defined `WAKE_*` bits; a repeatable delay-only reminder (`after_secs > 0`,
    `every_secs == 0`) is retired after delivery; `fired_count` saturates at
    `u32::MAX` for hooks and reminders.
  - The core never produces `GoalState::Completed`; the final `goal_advance`
    yields `Satisfied` with `GoalAction::CompleteGoal`.
- **`sanctuary-transport` choices awaiting confirmation:**
  - TLS uses the rustls `ring` provider. rustls 0.23.48 deprecates that
    provider only because it lacks hybrid post-quantum key exchange. The
    alternative, `aws-lc-rs`, would add a C toolchain dependency.
  - The runner answers `runner-identify-request-v1` with `unavailable`
    (`birth_unavailable` / `child_reaped`). Safe Rust has no kernel
    child-birth capture, so the runner fails closed rather than fabricate an
    identity proof.
  - Without `TIOCSCTTY` in safe Rust, the native PTY slave is not the child's
    controlling terminal. Resize therefore also sends an explicit `SIGWINCH`
    to the child's process group.
  - Automatic goal continuation nudges are spaced at least 30 s apart.
    `stop_requested` survives a restart, matching Go, so a stopped session
    needs `--fresh`.
  - The `tmux` backend's fail-closed path is tested. Live `tmux` delivery is
    not exercised in automated tests, so that they never touch an operator's
    tmux server.
- **Unstuck stability choices awaiting confirmation (Rust and Go hosts):**
  - Injection requires an identical observation held for at least 750 ms,
    not just two equal adjacent ticks. A program that redraws less often than
    the scan tick could otherwise look stable between two redraws.
  - Only the native PTY backend exposes an output sequence. Under `tmux`,
    stability compares the captured screen and the observation counters only,
    so the host cannot see an identical redraw that a program repeats there.
  - While the session is stopped, frozen, security-stopped or fenced, the
    guard also skips notify-only rules. Supervisor notices are not sent and
    retry budgets are not charged until delivery is admitted again.
- **Re-`up` after an unstopped exit:** `up` (Rust and Go) passes
  `--resume-stopped=true`, so a host starting over a seat stopped by `stop`
  rebinds to its new runner while keeping goals, reminders and WakeHooks. A
  seat whose host died without `stop` keeps `stop_requested` false and its old
  `runner_instance`. The Go host still refuses that rebind
  (`runner_claim_refused`), while the Rust host does not check the instance.
  Open decision: whether such a crash-only seat may be rebound automatically or
  needs an explicit `stop` (or `--fresh`) first.
- **Go headless stop scope:** the Rust runner spawns the harness in its own
  process group and signals the group on stop, so a wrapper's children stop
  too. The Go runner still signals only its direct child; a non-`exec` wrapper
  harness under a Go host can leave children behind. Not changed here.
- **`haligward up` request payload:** `up` detects a piped JSON object with a
  `launch_specs` key only to switch its output to the JSON report; the seats
  still come from `sessions/*/launch.json`. Whether `up` should also accept or
  reconcile the piped `launch_specs` is not decided.
