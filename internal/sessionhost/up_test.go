package sessionhost_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

func writeTestSeat(t *testing.T, homeDir string, spec launchspec.LaunchSpec, rt *launchspec.RuntimeSnapshot) {
	t.Helper()
	sessDir := filepath.Join(homeDir, "sessions", spec.Seat)
	if err := os.MkdirAll(sessDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.SaveSpec(filepath.Join(sessDir, launchspec.SpecFilename), spec); err != nil {
		t.Fatal(err)
	}
	if rt != nil {
		if err := launchspec.SaveRuntime(filepath.Join(sessDir, launchspec.RuntimeFilename), *rt); err != nil {
			t.Fatal(err)
		}
	}
}

// Claim: PlanUp discovers seats, skips live ones unless --restart, honours
// --tag/--backend, plans the canonical `haligward run ... --no-save` (native
// `start --cmd`; tmux `start` plus a bootstrap carrying the harness as ONE
// shell string) with runtime-resolved resume and --resume-stopped=true,
// never --fresh; ambiguous requests are errors while missing or mismatched
// selected seats are report entries.
func TestPlanUpDiscoversSeatsDefaultsNativeAndFiltersTags(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "up-plan-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })
	_ = os.Chmod(homeDir, 0700)

	writeTestSeat(t, homeDir, launchspec.LaunchSpec{
		Version:     launchspec.CurrentVersion,
		Seat:        "lead-a",
		Environment: "tech-lead",
		Harness:     "agy",
		Model:       "gemini-4-neon-xhigh",
		Effort:      "xhigh",
		Permissions: "yolo",
		Resume:      launchspec.ResumeLast,
		Cwd:         "/tmp/work-a",
		Supervisor:  "cto",
		Tags:        []string{"lead", "core"},
	}, &launchspec.RuntimeSnapshot{
		Version:            launchspec.CurrentRuntimeVersion,
		Seat:               "lead-a",
		LastConversationID: "conv-123",
	})

	writeTestSeat(t, homeDir, launchspec.LaunchSpec{
		Version:     launchspec.CurrentVersion,
		Seat:        "worker-b",
		Environment: "worker",
		Harness:     "codex",
		Model:       "gpt-6.2-sol",
		Effort:      "high",
		Permissions: "yolo",
		Backend:     launchspec.BackendTmux,
		Tags:        []string{"worker"},
	}, nil)

	// Mark lead-a as already live via mock host.sock.
	startMockDoctorHost(t, homeDir, "lead-a", sessionhost.State{})

	// 1. --all discovers both seats, skips live lead-a, plans worker-b with explicit tmux.
	rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
		HomeDir:      homeDir,
		All:          true,
		DryRun:       true,
		HaligwardBin: "/usr/local/bin/haligward",
	})
	if err != nil {
		t.Fatalf("PlanUp(--all) err = %v", err)
	}
	if len(rep.Seats) != 2 {
		t.Fatalf("len(Seats) = %d, want 2: %+v", len(rep.Seats), rep.Seats)
	}

	lead := rep.Seats[0]
	if lead.Seat != "lead-a" || lead.Backend != sessionhost.BackendNative || lead.Status != sessionhost.UpStatusAlreadyRunning {
		t.Fatalf("unexpected lead-a plan: %+v", lead)
	}
	if !strings.Contains(lead.Banner, "backend=native") || !strings.Contains(lead.Banner, "seat=lead-a") {
		t.Fatalf("unexpected lead banner: %q", lead.Banner)
	}
	if slices.Contains(lead.SanctuaryArg, "--fresh") {
		t.Fatalf("up must never pass --fresh (would wipe GoalChain/Reminders/WakeHooks): %v", lead.SanctuaryArg)
	}
	wantLeadRun := []string{"run", "antigravity", "--profile", "tech-lead", "--model", "gemini-4-neon-xhigh", "--reasoning", "xhigh",
		"--workspace", "/tmp/work-a", "--seat", "lead-a", "--permissions", "yolo", "--resume", "conv-123", "--no-save"}
	if !slices.Equal(lead.HaligwardArgs, wantLeadRun) {
		t.Fatalf("haligward args = %v, want %v", lead.HaligwardArgs, wantLeadRun)
	}
	wantLeadArgs := []string{"start", "--detach", "--home", homeDir, "--execution", "lead-a", "--mode", "interactive",
		"--interactive-backend", "native", "--workspace", "/tmp/work-a", "--supervisor", "cto", "--auto-supervisor-hook=true",
		"--resume-stopped=true", "--cmd", "/usr/local/bin/haligward " + strings.Join(wantLeadRun, " ")}
	if !slices.Equal(lead.SanctuaryArg, wantLeadArgs) {
		t.Fatalf("native sanctuary args = %v, want %v", lead.SanctuaryArg, wantLeadArgs)
	}
	for _, a := range lead.SanctuaryArg {
		if strings.Contains(a, " up ") || strings.Contains(a, "--once") || strings.HasPrefix(a, "exec ") {
			t.Fatalf("legacy launch leaked into %v", lead.SanctuaryArg)
		}
	}

	worker := rep.Seats[1]
	if worker.Seat != "worker-b" || worker.Backend != sessionhost.BackendTmux || worker.Status != sessionhost.UpStatusDryRun {
		t.Fatalf("unexpected worker-b plan: %+v", worker)
	}
	wantWorkerArgs := []string{"start", "--detach", "--home", homeDir, "--execution", "worker-b", "--mode", "interactive",
		"--interactive-backend", "tmux", "--adapter", "json-fixture", "--input-state", "idle", "--tmux-session", "worker-b",
		"--supervisor", "", "--auto-supervisor-hook=false", "--resume-stopped=true"}
	if !slices.Equal(worker.SanctuaryArg, wantWorkerArgs) {
		t.Fatalf("tmux sanctuary args = %v, want %v", worker.SanctuaryArg, wantWorkerArgs)
	}
	wantTmux := []string{"tmux", "new-session", "-d", "-P", "-F", "#{session_id}", "-s", "worker-b",
		"/usr/local/bin/haligward run codex_cli --profile worker --model gpt-6.2-sol --reasoning high --seat worker-b --permissions yolo --no-save"}
	if !slices.Equal(worker.TmuxCommand, wantTmux) {
		t.Fatalf("tmux bootstrap = %q, want %q", worker.TmuxCommand, wantTmux)
	}

	// 2. --restart forces relaunch of already-running seat.
	restartRep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
		HomeDir:      homeDir,
		Seat:         "lead-a",
		Restart:      true,
		DryRun:       true,
		HaligwardBin: "/usr/local/bin/haligward",
	})
	if err != nil {
		t.Fatalf("PlanUp(--restart) err = %v", err)
	}
	if len(restartRep.Seats) != 1 || restartRep.Seats[0].Status != sessionhost.UpStatusDryRun {
		t.Fatalf("expected --restart to plan dry_run launch, got %+v", restartRep.Seats)
	}

	// 3. --tag filter selects only matching seats; --backend overrides launch.json.
	tagRep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
		HomeDir:         homeDir,
		Tag:             "worker",
		BackendOverride: sessionhost.BackendNative,
		DryRun:          true,
		HaligwardBin:    "/usr/local/bin/haligward",
	})
	if err != nil {
		t.Fatalf("PlanUp(--tag) err = %v", err)
	}
	if len(tagRep.Seats) != 1 || tagRep.Seats[0].Seat != "worker-b" || tagRep.Seats[0].Backend != sessionhost.BackendNative {
		t.Fatalf("unexpected tag/override report: %+v", tagRep.Seats)
	}

	// 4. Request-level refusals stay errors: seat + --all, unknown backend.
	if _, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: "lead-a", All: true}); err == nil {
		t.Fatalf("expected conflict error for seat + --all")
	}
	if _, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, All: true, BackendOverride: "screen"}); err == nil {
		t.Fatalf("expected invalid backend error")
	}
	// 5. Selected-seat failures are report entries (Rust run_up parity).
	mismatchDir := filepath.Join(homeDir, "sessions", "wrong-dir")
	if err := os.MkdirAll(mismatchDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.SaveSpec(filepath.Join(mismatchDir, launchspec.SpecFilename), launchspec.LaunchSpec{
		Version: launchspec.CurrentVersion,
		Seat:    "other-seat",
		Harness: "codex",
	}); err != nil {
		t.Fatal(err)
	}
	for seat, code := range map[string]string{"missing-seat": "seat_launch_spec_not_found", "wrong-dir": "invalid_seat_launch_spec"} {
		rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: seat, DryRun: true, HaligwardBin: "/opt/hw"})
		if err != nil || len(rep.Seats) != 1 || rep.Seats[0].Status != sessionhost.UpStatusError || !strings.HasPrefix(rep.Seats[0].Error, code+": ") {
			t.Fatalf("%s: report=%+v err=%v, want one %s entry", seat, rep.Seats, err, code)
		}
	}
}

// Claim: headless seats get a runner plan (absolute binary, run argv,
// allowlisted env only: HOME/PATH forwarded, SECRET_TOKEN not; cwd fallback
// to the working directory), `start --input-state idle --resume-stopped=true`
// and no interactive backend even under --backend; a non-absolute haligward
// binary fails the seat closed.
func TestPlanUpHeadlessRunnerPlan(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "up-hl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })
	writeTestSeat(t, homeDir, launchspec.LaunchSpec{
		Version:    launchspec.CurrentVersion,
		Seat:       "hl",
		Harness:    "codex",
		Mode:       "Headless",
		Supervisor: "cto",
		ExtraArgs:  []string{"--flag", "$(touch m)"},
	}, nil)
	t.Setenv("HOME", "/sandbox/home")
	t.Setenv("PATH", "/sandbox/bin")
	t.Setenv("SECRET_TOKEN", "leak")
	rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
		HomeDir: homeDir, Seat: "hl", DryRun: true, HaligwardBin: "/opt/hw", BackendOverride: "tmux",
	})
	if err != nil {
		t.Fatalf("PlanUp: %v", err)
	}
	hl := rep.Seats[0]
	wantRun := []string{"run", "codex_cli", "--seat", "hl", "--no-save", "--", "--flag", "$(touch m)"}
	cwd, _ := os.Getwd()
	if hl.Mode != "headless" || hl.Backend != "" || hl.Status != sessionhost.UpStatusDryRun || hl.RunnerPlan == nil {
		t.Fatalf("unexpected headless plan: %+v", hl)
	}
	if hl.RunnerPlan.Binary != "/opt/hw" || !slices.Equal(hl.RunnerPlan.Args, wantRun) || hl.RunnerPlan.Cwd != cwd {
		t.Fatalf("runner plan = %+v", hl.RunnerPlan)
	}
	if !slices.Contains(hl.RunnerPlan.Env, "HOME=/sandbox/home") || !slices.Contains(hl.RunnerPlan.Env, "PATH=/sandbox/bin") ||
		slices.ContainsFunc(hl.RunnerPlan.Env, func(kv string) bool { return strings.HasPrefix(kv, "SECRET_TOKEN=") }) {
		t.Fatalf("runner plan env not allowlisted: %v", hl.RunnerPlan.Env)
	}
	wantHL := []string{"start", "--detach", "--home", homeDir, "--execution", "hl", "--mode", "headless", "--adapter", "json-fixture",
		"--input-state", "idle", "--supervisor", "cto", "--auto-supervisor-hook=true", "--resume-stopped=true"}
	if !slices.Equal(hl.SanctuaryArg, wantHL) {
		t.Fatalf("headless sanctuary args = %v, want %v", hl.SanctuaryArg, wantHL)
	}
	if !slices.Contains(hl.SanctuaryArg, "headless") || slices.Contains(hl.SanctuaryArg, "--cmd") || slices.Contains(hl.SanctuaryArg, "--interactive-backend") || len(hl.TmuxCommand) != 0 {
		t.Fatalf("headless sanctuary args = %v tmux=%v", hl.SanctuaryArg, hl.TmuxCommand)
	}
	rel, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: "hl", DryRun: true, HaligwardBin: "haligward"})
	if err != nil {
		t.Fatalf("PlanUp(relative): %v", err)
	}
	if rel.Seats[0].Status != sessionhost.UpStatusError || !strings.HasPrefix(rel.Seats[0].Error, "invalid_haligward_bin") {
		t.Fatalf("relative headless binary must fail closed: %+v", rel.Seats[0])
	}
}

// Claim: an absent runtime.json falls back to --continue and a valid one
// drives `last` resume (positive controls); a present but foreign,
// legacy-version, versionless, option-like, control-bearing, oversized,
// symlinked or FIFO snapshot fails the seat closed with
// invalid_seat_launch_spec (no launch argv) instead of being ignored.
func TestPlanUpRuntimeSnapshotValidity(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "up-rt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })
	writeTestSeat(t, homeDir, launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s1", Harness: "codex", Resume: "continue"}, nil)
	rtPath := filepath.Join(homeDir, "sessions", "s1", launchspec.RuntimeFilename)
	plan := func() sessionhost.UpSeatPlan {
		t.Helper()
		rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: "s1", DryRun: true, HaligwardBin: "/opt/hw"})
		if err != nil || len(rep.Seats) != 1 {
			t.Fatalf("PlanUp: %+v %v", rep.Seats, err)
		}
		return rep.Seats[0]
	}
	run := func(resume ...string) []string {
		return append(append([]string{"run", "codex_cli", "--seat", "s1"}, resume...), "--no-save")
	}
	if got := plan(); got.Status != sessionhost.UpStatusDryRun || !slices.Equal(got.HaligwardArgs, run("--continue")) {
		t.Fatalf("absent runtime: %+v", got)
	}
	if err := os.WriteFile(rtPath, []byte(`{"version":"seat-runtime/v1","seat":"s1","last_conversation_id":"conv-1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := plan(); got.Status != sessionhost.UpStatusDryRun || !slices.Equal(got.HaligwardArgs, run("--resume", "conv-1")) {
		t.Fatalf("valid runtime: %+v", got)
	}
	for name, body := range map[string]string{
		"foreign seat":    `{"version":"seat-runtime/v1","seat":"other","last_conversation_id":"conv-1"}`,
		"legacy version":  `{"version":"1","seat":"s1","last_conversation_id":"conv-1"}`,
		"padded version":  `{"version":" seat-runtime/v1","seat":"s1"}`,
		"missing version": `{"seat":"s1","last_conversation_id":"conv-1"}`,
		"option-like id":  `{"version":"seat-runtime/v1","seat":"s1","last_conversation_id":" --evil"}`,
		"control char":    `{"version":"seat-runtime/v1","seat":"s1","started_at":"t\u001b"}`,
		"duplicate key":   `{"version":"seat-runtime/v1","seat":"s1","seat":"s1"}`,
		"corrupt":         `{"version":`,
		"oversized":       `{"version":"seat-runtime/v1","seat":"s1","profile_rev":"` + strings.Repeat("x", launchspec.MaxFileBytes) + `"}`,
	} {
		if err := os.WriteFile(rtPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if got := plan(); got.Status != sessionhost.UpStatusError || !strings.HasPrefix(got.Error, "invalid_seat_launch_spec: runtime.json") || len(got.HaligwardArgs) != 0 {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	_ = os.Remove(rtPath)
	target := filepath.Join(homeDir, "rt-target.json")
	if err := os.WriteFile(target, []byte(`{"version":"seat-runtime/v1","seat":"s1","last_conversation_id":"conv-1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, rtPath); err != nil {
		t.Fatal(err)
	}
	if got := plan(); got.Status != sessionhost.UpStatusError || !strings.Contains(got.Error, "symlink") {
		t.Fatalf("symlinked runtime: %+v", got)
	}
	_ = os.Remove(rtPath)
	if err := syscall.Mkfifo(rtPath, 0600); err != nil {
		t.Fatal(err)
	}
	if got := plan(); got.Status != sessionhost.UpStatusError || !strings.Contains(got.Error, "not a regular file") {
		t.Fatalf("FIFO runtime: %+v", got)
	}
}

// Claim: launch.json is read only from a real seat directory as a bounded
// regular file: a symlinked or FIFO launch.json (without blocking), a
// symlinked seat directory and a padded version each fail the selected seat
// with invalid_seat_launch_spec, while the untouched seat plans (positive
// control); an unreadable sessions directory is sessions_unreadable, and a
// headless plan whose encoded JSON exceeds one IPC frame is refused before
// anything is probed.
func TestPlanUpRefusesUnsafeSeatFilesAndOversizedPlans(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "up-unsafe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })
	base := launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Harness: "codex"}
	for _, seat := range []string{"ok", "linkspec", "fifospec", "padded"} {
		spec := base
		spec.Seat = seat
		writeTestSeat(t, homeDir, spec, nil)
	}
	sessions := filepath.Join(homeDir, "sessions")
	target := filepath.Join(homeDir, "target.json")
	if err := os.Rename(filepath.Join(sessions, "linkspec", launchspec.SpecFilename), target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(sessions, "linkspec", launchspec.SpecFilename)); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(sessions, "fifospec", launchspec.SpecFilename)
	_ = os.Remove(fifo)
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessions, "padded", launchspec.SpecFilename),
		[]byte(`{"version":"launch-spec/v1 ","seat":"padded","harness":"codex"}`), 0600); err != nil {
		t.Fatal(err)
	}
	realSeat := filepath.Join(homeDir, "real-seat")
	if err := os.MkdirAll(realSeat, 0700); err != nil {
		t.Fatal(err)
	}
	spec := base
	spec.Seat = "linkdir"
	if err := launchspec.SaveSpec(filepath.Join(realSeat, launchspec.SpecFilename), spec); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realSeat, filepath.Join(sessions, "linkdir")); err != nil {
		t.Fatal(err)
	}
	plan := func(seat string) sessionhost.UpSeatPlan {
		t.Helper()
		rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: seat, DryRun: true, HaligwardBin: "/opt/hw"})
		if err != nil || len(rep.Seats) != 1 {
			t.Fatalf("PlanUp(%s): %+v %v", seat, rep.Seats, err)
		}
		return rep.Seats[0]
	}
	if got := plan("ok"); got.Status != sessionhost.UpStatusDryRun {
		t.Fatalf("positive control: %+v", got)
	}
	for seat, needle := range map[string]string{"linkspec": "symlink", "fifospec": "not a regular file", "linkdir": "symlink", "padded": "version"} {
		done := make(chan sessionhost.UpSeatPlan, 1)
		go func() { done <- plan(seat) }()
		select {
		case got := <-done:
			if got.Status != sessionhost.UpStatusError || !strings.HasPrefix(got.Error, "invalid_seat_launch_spec: ") || !strings.Contains(got.Error, needle) {
				t.Fatalf("%s: %+v, want invalid_seat_launch_spec mentioning %q", seat, got, needle)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: PlanUp blocked", seat)
		}
	}

	big := base
	big.Seat = "big"
	big.Mode = launchspec.ModeHeadless
	for range 25 {
		big.ExtraArgs = append(big.ExtraArgs, strings.Repeat("x", 3000))
	}
	writeTestSeat(t, homeDir, big, nil)
	if got := plan("big"); got.Status != sessionhost.UpStatusError || !strings.Contains(got.Error, "headless runner plan is") || got.HostAlive {
		t.Fatalf("oversized plan: %+v", got)
	}

	fileHome, err := os.MkdirTemp("/tmp", "up-unreadable-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fileHome) })
	if err := os.WriteFile(filepath.Join(fileHome, "sessions"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: fileHome, All: true, DryRun: true, HaligwardBin: "/opt/hw"}); err == nil || !strings.HasPrefix(err.Error(), "sessions_unreadable") {
		t.Fatalf("unreadable sessions dir: %v", err)
	}
	if rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: filepath.Join(fileHome, "none"), All: true, DryRun: true, HaligwardBin: "/opt/hw"}); err != nil || len(rep.Seats) != 0 {
		t.Fatalf("missing sessions dir must be empty: %+v %v", rep.Seats, err)
	}
}

// Claim: RunnerPlanEnvWith forwards exactly the allowlisted variables the
// lookup reports, in allowlist order, and nothing else.
func TestRunnerPlanEnvIsAllowlisted(t *testing.T) {
	vars := map[string]string{"HOME": "/h", "PATH": "/p", "SECRET_TOKEN": "leak", "HALIGWARD_HOME": "/hh", "LD_PRELOAD": "/x.so"}
	got := sessionhost.RunnerPlanEnvWith(func(k string) (string, bool) { v, ok := vars[k]; return v, ok })
	if want := []string{"PATH=/p", "HOME=/h", "HALIGWARD_HOME=/hh"}; !slices.Equal(got, want) {
		t.Fatalf("env = %v, want %v", got, want)
	}
	if got := sessionhost.RunnerPlanEnvWith(func(string) (string, bool) { return "", false }); got == nil || len(got) != 0 {
		t.Fatalf("empty env must be a non-nil empty list: %#v", got)
	}
}

// Claim: ShellQuoteArg leaves only non-empty [A-Za-z0-9._/@:+=,-] words bare
// and POSIX single-quotes the rest; /bin/sh -c reads ShellJoin(argv) back as
// exactly argv without evaluating metacharacters (no marker file appears).
// Limit: one fixed adversarial corpus.
func TestShellQuoteArgPOSIX(t *testing.T) {
	for _, bare := range []string{"run", "claude_code", "/usr/bin/x", "a.b-c_d", "x@y:z+1=2,3", "--no-save"} {
		if got := sessionhost.ShellQuoteArg(bare); got != bare {
			t.Fatalf("ShellQuoteArg(%q) = %q", bare, got)
		}
	}
	for raw, want := range map[string]string{
		"": "''", "a b": "'a b'", "it's": `'it'\''s'`, "$(x)": "'$(x)'", "; x": "'; x'", "`x`": "'`x`'", `a\b`: `'a\b'`, "~": "'~'", "é": "'é'",
	} {
		if got := sessionhost.ShellQuoteArg(raw); got != want {
			t.Fatalf("ShellQuoteArg(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := sessionhost.ShellJoin([]string{"A=b", "A=b"}); got != "'A=b' A=b" {
		t.Fatalf("assignment-like command word not quoted: %q", got)
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	argv := []string{"/usr/bin/printf", `%s\0`, "$(touch " + marker + ")", "; touch " + marker, "`touch " + marker + "`",
		"it's 'q' \"d\"", "a  b\tc", "", "$HOME", `\`}
	out, err := exec.Command("/bin/sh", "-c", sessionhost.ShellJoin(argv)).Output()
	if err != nil {
		t.Fatalf("sh: %v", err)
	}
	fields := strings.Split(string(out), "\x00")
	if got := fields[:len(fields)-1]; !slices.Equal(got, argv[2:]) {
		t.Fatalf("sh round trip = %q, want %q", got, argv[2:])
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("shell evaluated a quoted value")
	}
}

// Claim: haligward binary precedence is explicit > HALIGWARD_BIN > PATH >
// executable ~/.local/bin/haligward > bare name; the explicit flag wins even
// over a bad env value; an explicit or env value that is empty, blank,
// control-bearing (checked raw, before trimming), option-like or not UTF-8
// fails closed, and so does a control-bearing PATH candidate.
func TestResolveHaligwardBin(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(sessionhost.HaligwardBinEnv, "") // registers restore of any outer value
	os.Unsetenv(sessionhost.HaligwardBinEnv)
	got, err := sessionhost.ResolveHaligwardBin("", false)
	if err != nil || got != "haligward" {
		t.Fatalf("fallback = %q, %v", got, err)
	}
	local := filepath.Join(home, ".local", "bin", "haligward")
	if err := os.MkdirAll(filepath.Dir(local), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, _ := sessionhost.ResolveHaligwardBin("", false); got != "haligward" {
		t.Fatalf("non-executable ~/.local/bin/haligward used: %q", got)
	}
	if err := os.Chmod(local, 0700); err != nil {
		t.Fatal(err)
	}
	if got, _ := sessionhost.ResolveHaligwardBin("", false); got != local {
		t.Fatalf("~/.local/bin fallback = %q", got)
	}
	pathDir := t.TempDir()
	onPath := filepath.Join(pathDir, "haligward")
	if err := os.WriteFile(onPath, []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir)
	if got, _ := sessionhost.ResolveHaligwardBin("", false); got != onPath {
		t.Fatalf("PATH lookup = %q", got)
	}
	t.Setenv(sessionhost.HaligwardBinEnv, "/env/hw")
	if got, _ := sessionhost.ResolveHaligwardBin("", false); got != "/env/hw" {
		t.Fatalf("env = %q", got)
	}
	if got, _ := sessionhost.ResolveHaligwardBin(" /x/hw ", true); got != "/x/hw" {
		t.Fatalf("explicit = %q", got)
	}
	// The explicit flag is checked before the environment is read.
	t.Setenv(sessionhost.HaligwardBinEnv, "-bad")
	if got, err := sessionhost.ResolveHaligwardBin("/x/hw", true); err != nil || got != "/x/hw" {
		t.Fatalf("explicit with bad env = %q, %v", got, err)
	}
	for _, bad := range []string{"", "   ", "-x", "--hw", "/x/a\nb", "/x/\x7f", "/x/hw\n", "\t/x/hw", "/x/\xffhw"} {
		if _, err := sessionhost.ResolveHaligwardBin(bad, true); err == nil || !strings.HasPrefix(err.Error(), "invalid_haligward_bin") {
			t.Fatalf("explicit %q accepted: %v", bad, err)
		}
		t.Setenv(sessionhost.HaligwardBinEnv, bad)
		if _, err := sessionhost.ResolveHaligwardBin("", false); err == nil || !strings.HasPrefix(err.Error(), "invalid_haligward_bin") {
			t.Fatalf("env %q accepted: %v", bad, err)
		}
	}
	// Discovered candidates get the same checks: a PATH directory whose name
	// carries a control character fails closed instead of being launched.
	os.Unsetenv(sessionhost.HaligwardBinEnv)
	evilDir := filepath.Join(t.TempDir(), "a\nb")
	if err := os.MkdirAll(evilDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilDir, "haligward"), []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evilDir)
	if _, err := sessionhost.ResolveHaligwardBin("", false); err == nil || !strings.HasPrefix(err.Error(), "invalid_haligward_bin: PATH") {
		t.Fatalf("control-bearing PATH candidate accepted: %v", err)
	}
}

// Claim: the tmux bootstrap never passes tmux -c: a cwd holding `;` and
// `#{session_name}` travels as a quoted `cd` inside the ONE shell command
// (which /bin/sh reads back as exactly that directory), the command prints
// the new $session_id, and a dotted seat is created, looked up and
// supervised under the name tmux gives it (team.one -> team_one).
func TestTmuxLaunchQuotesCwdAndNamesDottedSeats(t *testing.T) {
	work := filepath.Join(t.TempDir(), "w;#{session_name} 'q'")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "team.one", Harness: "codex_cli", Cwd: work}
	launch := sessionhost.BuildUpLaunch("/h", "/bin/hw", spec, sessionhost.BackendTmux, nil, "/cur", nil)
	if got := launch.TmuxCommand[:8]; !slices.Equal(got, []string{"tmux", "new-session", "-d", "-P", "-F", "#{session_id}", "-s", "team_one"}) {
		t.Fatalf("tmux argv = %q", launch.TmuxCommand)
	}
	if len(launch.TmuxCommand) != 9 || slices.Contains(launch.TmuxCommand, "-c") {
		t.Fatalf("tmux argv must be one shell command without -c: %q", launch.TmuxCommand)
	}
	shell := launch.TmuxCommand[8]
	if shell != sessionhost.TmuxShellCommand(work, append([]string{"/bin/hw"}, launch.HaligwardArgs...)) ||
		!strings.HasPrefix(shell, "cd "+sessionhost.ShellQuoteArg(work)+" && /bin/hw run ") || strings.HasSuffix(shell, ";") {
		t.Fatalf("shell command = %q", shell)
	}
	// The same quoted `cd` prefix in front of /bin/pwd prints the directory
	// sh entered.
	out, err := exec.Command("/bin/sh", "-c", sessionhost.TmuxShellCommand(work, []string{"/bin/pwd"})).Output()
	if err != nil {
		t.Fatalf("sh: %v", err)
	}
	real, _ := filepath.EvalSymlinks(work)
	if got := strings.TrimSuffix(string(out), "\n"); got != work && got != real {
		t.Fatalf("pwd = %q, want %q", got, work)
	}
	if i := slices.Index(launch.SanctuaryArgs, "--tmux-session"); i < 0 || i+1 >= len(launch.SanctuaryArgs) || launch.SanctuaryArgs[i+1] != "team_one" {
		t.Fatalf("--tmux-session not the tmux name: %q", launch.SanctuaryArgs)
	}
	noCwd := sessionhost.BuildUpLaunch("/h", "/bin/hw", launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s", Harness: "codex_cli"}, sessionhost.BackendTmux, nil, "/cur", nil)
	if last := noCwd.TmuxCommand[len(noCwd.TmuxCommand)-1]; strings.HasPrefix(last, "cd ") {
		t.Fatalf("cd added without a cwd: %q", last)
	}
}

// statusListener serves host.sock with a fixed status answer (answer false:
// accept and never reply) until the test ends.
func statusListener(t *testing.T, socket string, answer bool) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req sessionhost.Request
				if localipc.Read(bufio.NewReader(conn), &req) != nil {
					return
				}
				if answer {
					_ = localipc.Write(conn, sessionhost.Response{Code: "ok", State: sessionhost.State{Execution: "p"}})
					return
				}
				time.Sleep(2 * time.Second)
			}()
		}
	}()
}

// Claim: PlanUp cold-starts a seat only when its host is positively gone
// (no socket, or a refusing socket inode, AND a free host.lock: positive
// controls plan dry_run); a live host is already_running. An indeterminate
// host fails the seat closed with host_unavailable (restart_stop_failed
// under --restart) and is never planned as a start: a regular file at
// host.sock, a refusing socket while host.lock is held, and a socket that
// accepts but never answers status.
func TestPlanUpThreeStateHostProbe(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "up-3p-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })
	writeTestSeat(t, homeDir, launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "p", Harness: "codex"}, nil)
	dir := filepath.Join(homeDir, "sessions", "p")
	socket := filepath.Join(dir, "host.sock")
	plan := func(restart bool) sessionhost.UpSeatPlan {
		t.Helper()
		rep, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{HomeDir: homeDir, Seat: "p", DryRun: true, Restart: restart,
			HaligwardBin: "/opt/hw", ProbeTimeout: 300 * time.Millisecond})
		if err != nil || len(rep.Seats) != 1 {
			t.Fatalf("PlanUp: %+v %v", rep.Seats, err)
		}
		return rep.Seats[0]
	}
	wantIndeterminate := func(label, needle string) {
		t.Helper()
		for restart, code := range map[bool]string{false: "host_unavailable", true: "restart_stop_failed"} {
			got := plan(restart)
			if got.Status != sessionhost.UpStatusError || !strings.HasPrefix(got.Error, code+": ") || !strings.Contains(got.Error, needle) || got.HostAlive {
				t.Fatalf("%s (restart=%v): %+v, want %s mentioning %q", label, restart, got, code, needle)
			}
		}
	}
	if got := plan(false); got.Status != sessionhost.UpStatusDryRun || got.HostAlive {
		t.Fatalf("absent socket: %+v", got)
	}

	if err := os.WriteFile(socket, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantIndeterminate("regular file", "not a socket")
	_ = os.Remove(socket)

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if got := plan(false); got.Status != sessionhost.UpStatusDryRun {
		t.Fatalf("stale refusing socket with a free lock: %+v", got)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "host.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	wantIndeterminate("held lock", "host.lock is held")
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = os.Remove(socket)

	statusListener(t, socket, false)
	wantIndeterminate("silent listener", "still accepts")
	_ = os.Remove(socket)

	live := filepath.Join(dir, "host.sock")
	statusListener(t, live, true)
	if got := plan(false); got.Status != sessionhost.UpStatusAlreadyRunning || !got.HostAlive {
		t.Fatalf("live host: %+v", got)
	}
	if got := plan(true); got.Status != sessionhost.UpStatusDryRun || !got.HostAlive {
		t.Fatalf("live host under --restart: %+v", got)
	}
}

func TestPlanUpDryRunUsesSelectorFreeHookList(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "up-hook-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	const seat = "worker"
	writeTestSeat(t, home, launchspec.LaunchSpec{Seat: seat, Harness: "codex"}, nil)
	socket := sessionhost.ResolveSessionPaths(home, seat, "", "", "").HostSocket
	ln, err := localipc.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan sessionhost.Request, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req sessionhost.Request
			if localipc.Read(bufio.NewReader(conn), &req) == nil {
				received <- req
				code := "unsupported_operation"
				if req.Op == sessionhost.HookListOp && req.Execution == "" && req.Epoch == 0 {
					code = "ok"
				}
				_ = localipc.Write(conn, sessionhost.Response{Code: code, State: sessionhost.State{
					Execution: seat, StartupAttachments: &sessionhost.StartupAttachments{OverallStatus: "degraded"},
				}})
			}
			_ = conn.Close()
		}
	}()
	opts := sessionhost.UpOptions{HomeDir: home, Seat: seat, HaligwardBin: "/bin/true", DryRun: true}
	report, err := sessionhost.PlanUp(context.Background(), opts)
	if err != nil || len(report.Seats) != 1 || report.Seats[0].Status != sessionhost.UpStatusAlreadyRunning ||
		!sessionhost.IsDegradedAttachments(report.Seats[0].StartupAttachments) {
		t.Fatalf("dry-run probe: %+v, %v", report, err)
	}
	if req := <-received; req.Op != sessionhost.HookListOp || req.Execution != "" || req.Epoch != 0 {
		t.Fatalf("dry-run sent %+v", req)
	}
	opts.DryRun = false
	report, err = sessionhost.PlanUp(context.Background(), opts)
	if err != nil || len(report.Seats) != 1 || report.Seats[0].Status != sessionhost.UpStatusError {
		t.Fatalf("live status refusal: %+v, %v", report, err)
	}
	if req := <-received; req.Op != "status" {
		t.Fatalf("live probe sent %+v", req)
	}
}

func TestPlanUpFreshPlansAllBackendsWithoutTouchingRuntime(t *testing.T) {
	home := t.TempDir()
	for _, spec := range []launchspec.LaunchSpec{
		{Seat: "native-seat", Harness: "codex_cli", Resume: launchspec.ResumeLast},
		{Seat: "tmux-seat", Harness: "codex_cli", Backend: launchspec.BackendTmux, Resume: "explicit-id"},
		{Seat: "headless-seat", Harness: "codex_cli", Mode: launchspec.ModeHeadless, Resume: launchspec.ResumeContinue},
	} {
		t.Run(spec.Seat, func(t *testing.T) {
			writeTestSeat(t, home, spec, &launchspec.RuntimeSnapshot{Seat: spec.Seat, LastConversationID: "recorded-id"})
			paths := sessionhost.ResolveSessionPaths(home, spec.Seat, "", "", "")
			runtimePath := filepath.Join(paths.SessionDir, launchspec.RuntimeFilename)
			before, err := os.ReadFile(runtimePath)
			if err != nil {
				t.Fatal(err)
			}
			log := `{"overall_status":"degraded","attachments":[{"slot":"board","status":"unavailable"}]}`
			if err := os.WriteFile(filepath.Join(paths.SessionDir, "startup.log"), []byte(log+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
				HomeDir: home, Seat: spec.Seat, HaligwardBin: "/bin/true", DryRun: true, Fresh: true,
			})
			if err != nil || !report.Fresh || len(report.Seats) != 1 {
				t.Fatalf("report = %+v, err = %v", report, err)
			}
			plan := report.Seats[0]
			if plan.Status != sessionhost.UpStatusDryRun || plan.Spec.Resume != "" || plan.Runtime != nil ||
				slices.Contains(plan.HaligwardArgs, "--resume") || slices.Contains(plan.HaligwardArgs, "--continue") ||
				slices.Contains(plan.SanctuaryArg, "--fresh") || !slices.Contains(plan.SanctuaryArg, sessionhost.ResumeStoppedArg) {
				t.Fatalf("invalid fresh launch: %+v", plan)
			}
			if plan.StartupAttachments == nil || plan.StartupAttachments.Attachments[0].Slot != "board" {
				t.Fatalf("startup.log fallback missing: %+v", plan.StartupAttachments)
			}
			if got, err := os.ReadFile(runtimePath); err != nil || string(got) != string(before) {
				t.Fatalf("dry-run changed runtime: %q %v", got, err)
			}
			if _, err := os.Stat(filepath.Join(paths.SessionDir, "up.lock")); !os.IsNotExist(err) {
				t.Fatalf("dry-run created up.lock: %v", err)
			}
			if err := os.WriteFile(runtimePath, []byte("malformed runtime"), 0600); err != nil {
				t.Fatal(err)
			}
			var refusal string
			for _, dryRun := range []bool{false, true} {
				report, err := sessionhost.PlanUp(context.Background(), sessionhost.UpOptions{
					HomeDir: home, Seat: spec.Seat, HaligwardBin: "/bin/true", Fresh: true, DryRun: dryRun,
				})
				if err != nil || len(report.Seats) != 1 || report.Seats[0].Status != sessionhost.UpStatusError ||
					!strings.HasPrefix(report.Seats[0].Error, "invalid_seat_launch_spec: runtime.json:") {
					t.Fatalf("fresh dry-run=%t with malformed runtime: %+v, err = %v", dryRun, report, err)
				}
				if dryRun && report.Seats[0].Error != refusal {
					t.Fatalf("fresh dry-run refusal %q differs from %q", report.Seats[0].Error, refusal)
				}
				refusal = report.Seats[0].Error
			}
		})
	}
}
