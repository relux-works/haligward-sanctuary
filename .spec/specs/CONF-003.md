<!-- axiloom-spec-sync: key=CONF-003 type=conformance state=accepted rev_no=4 rev_id=rev_fb2hbsy4rwekfuh4h547acgj4y -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r4` (`rev_fb2hbsy4rwekfuh4h547acgj4y`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md)

# CONF-003: Host-Runner Core, Debug-Attach, Supervision, Unstuck & WakeHook Conformance Suite (SPEC-001, SPEC-003, SPEC-004)

- **Governing SPECs:** `SPEC-001`, `SPEC-003`, `SPEC-004`, `REG-001`
- **Vector Paths (`props.vector_path`):** `crates/sanctuary-transport/tests/tls_pinning.rs,crates/sanctuary-transport/tests/unstuck_trust.rs,internal/runner/runner_test.go,internal/goal/goal_test.go,internal/unstuck/unstuck_test.go,internal/sessionhost/host_test.go,internal/sessionhost/crash_test.go,internal/sessionhost/debug_attach_test.go,internal/sessionhost/reminders_test.go,internal/sessionhost/wakehooks_test.go,internal/sessionhost/freeze_test.go,internal/sessionhost/story003_test.go,internal/sessionhost/remote_tls_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-003` (`rust-test --remote work-mac lint|test|prop|security|proof` + `go test -race -count=1 ./internal/runner/... ./internal/goal/... ./internal/unstuck/... ./internal/sessionhost/...`)

## Positive & Negative Test Vectors
1. **Crash Durability & Survivor Continuity (`SPEC-001`):** Verify `state.pending` fail-closed (`state_update_unknown`), epoch increment on host reopen, 69,633B unread ring custody, and `child_birth` identity validation.
2. **Debug-Attach V00–V23 (`SPEC-001`):** Verify 256-bit capability grants, `60s` writer lease enforcement, 4 MiB journal bounds, and all V00–V23 refusal envelopes.
3. **Pinned Mutual TLS 1.3 & Host Identity (`SPEC-003` `HS-SUP-009`):** Verify persistent `0600` `<home>/host_ed25519.key` + `host_ed25519.pub` inside canonical `0700` home, `O_NOFOLLOW`, disabled server TLS 1.3 resumption, strict RFC 8410 PKCS#8 DER (42 shared cross-language vectors), and fail-closed rejection of unpinned or mismatched server keys (MITM).
4. **GoalChain, Reminders, Freeze & WakeHooks (`SPEC-003`, `SPEC-004` `HS-WAKE-001..004`):** Verify True Quiescence (`GraceMs`), self-goal token in `locked` mode, latest-wins reminder coalescing, `DefaultSupervisorWakeEvents` excluding `quiescent`, and freeze/unfreeze restoration.
5. **Notify-Only Workspace Trust & Mixed-Pane Precedence (`SPEC-004` `HS-WAKE-007`):** Verify `claude-workspace-trust-confirm`, `workspace-trust-confirm`, and `harness-system-dialog` NEVER send `y\n` or `<Down>\n` by default (even in `native` mode), fire `intervention_needed`, retain `Blocked` across cooldown/exhaustion, suppress competing auto-key rules in mixed panes, and preserve explicit same-ID operator opt-in overrides in `unstuck.{json,toml}`.
6. **Anti-Terminal-Spoofing Guard (`SPEC-004` `HS-WAKE-009`):** Verify terminal-spoofing payloads printed mid-stream (active stdout streaming, `no_prompt_found` raw file/PR output, active generation indicators `● Running (` / `Esc to interrupt` / spinner, `OSC 7501 state=working`, and headless raw streaming stdout) NEVER inject `y\n`, `2\n`, or any keystroke/notice even when an explicit opt-in keystroke rule is configured; positive control confirms genuine quiescent `modal_menu` and authoritative `OSC 7501 state=blocked` remain eligible.
