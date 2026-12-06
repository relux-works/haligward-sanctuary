<!-- axiloom-spec-sync: key=CONF-005 type=conformance state=accepted rev_no=3 rev_id=rev_qop3eokfecnj5txrwghw5zehly -->

> **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_qop3eokfecnj5txrwghw5zehly`)
> **Grounded On:** [SPEC-009](./SPEC-009.md)

# CONF-005: SessionHost CLI/UDS Wire Contract & Abstract RuntimeProvider Replaceability Suite (SPEC-009)

- **Governing SPEC:** `SPEC-009` (`HS-WIRE-001..010`), `REG-001`
- **Vector Paths (`props.vector_path`):** `crates/sanctuary-cli/tests/blackbox_up.rs,crates/sanctuary-transport/tests/ops.rs,internal/sessionhost/server_test.go,internal/sessionhost/up_test.go,internal/sessionhost/doctor_test.go,internal/sessionhost/runtime_provider_test.go,internal/launchspec/launchspec_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-002` (`rust-test test` + `go test -race -count=1 ./internal/launchspec/... ./internal/sessionhost/... ./internal/sanctuarycli/...`)

## Positive & Negative Test Vectors
1. **26-Op UDS Wire Contract:** Verify strict `DisallowUnknownFields`, 64 KiB frame bound, epoch guard (`stale_session`), `unsupported_operation`, and non-starving `wait`/`attach` slot release.
2. **Zero Module Coupling & Mock Provider (`figantheon`):** Verify `doctor` and protocol driver invocation work identically against mock `figantheon` binary implementing `runtime-provider/v1` and fail closed (`runtime_provider_unavailable`/`runtime_provider_failed`) when missing or malformed.
3. **Declarative `up` -> `haligward run` Contract (`HS-WIRE-010`):** Verify `up --dry-run` plans canonical `haligward run <harness> ... --seat <seat> ... --no-save [-- <extra_args...>]` for interactive (`native` PTY & `tmux`) and headless (`RunnerPlan`) seats, resolves `resume` against `runtime.json`, auto-emits structured JSON when piped `{"launch_specs":[...]}` on FIFO stdin (`haligward up` interop), and NEVER emits `<provider> up` or `haligward up`.
4. **Negative Validation, Shell-Injection Safety & Live Restart (`HS-WIRE-007`, `HS-WIRE-010`):** Verify unknown fields, non-`launch-spec/v1` versions, seat/dir mismatch, control chars, leading-`-` flag smuggling, relative `cwd`, headless+backend, and invalid `--haligward-bin` fail closed; verify shell metacharacters (`$(touch ...)`, `;`, `|`, `'`, spaces) in `cwd`/`extra_args` execute zero shell commands; verify live `up`, duplicate `up` (`already_running`), and `up --restart` stop old hosts cleanly and preserve persisted state without `--fresh`.
