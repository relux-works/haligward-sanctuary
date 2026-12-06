package sessionhost_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/runner"
	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

// replacementRunner starts a NEW fixture runner instance on the socket of a
// runner created by setup (which must already be closed).
func replacementRunner(t *testing.T, cfg sessionhost.Config) *runner.Server {
	t.Helper()
	return replacementRunnerFor(t, cfg, cfg.Execution)
}

// replacementRunnerFor is replacementRunner serving execution, which may
// differ from cfg.Execution so that its claim is refused.
func replacementRunnerFor(t *testing.T, cfg sessionhost.Config, execution string) *runner.Server {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(cfg.Socket)
	s, err := runner.Start(runner.Config{Socket: cfg.Socket, Execution: execution, IOTimeout: 100 * time.Millisecond,
		Plan: runner.Plan{Binary: binary, Args: []string{"-test.run=^TestFixtureProcess$"}, Cwd: dir,
			Env: []string{"SESSION_HOST_PROTOCOL=json", "GORACE=atexit_sleep_ms=0"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// stoppedHostKeepRunner opens a host, applies one notice, adds a WakeHook,
// stops it and closes the host. The original runner (whose child exited on
// stop) is returned still serving its socket.
func stoppedHostKeepRunner(t *testing.T) (sessionhost.Config, sessionhost.State, *runner.Server) {
	t.Helper()
	cfg, first := setup(t, fixtureadapters.JSON{}, false)
	host, err := sessionhost.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.AddWakeHook(sessionhost.WakeHook{ID: "keep", Events: []string{sessionhost.WakeEventQuiescent}, Command: "true"}); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Enqueue(sessionhost.Notice{ID: "before", Reference: "fixture"}); err != nil {
		t.Fatal(err)
	}
	await(t, host, "before", "applied")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := host.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	before := host.Snapshot()
	host.Close()
	return cfg, before, first
}

// stoppedHost is stoppedHostKeepRunner with the original runner closed and
// a replacement runner instance serving the socket.
func stoppedHost(t *testing.T) (sessionhost.Config, sessionhost.State) {
	t.Helper()
	cfg, before, first := stoppedHostKeepRunner(t)
	first.Close()
	replacementRunner(t, cfg)
	return cfg, before
}

func persistedState(t *testing.T, cfg sessionhost.Config) sessionhost.State {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s sessionhost.State
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Claim: with ResumeStopped a start over an ordinarily stopped execution
// clears the stop latch, rebinds to a NEW runner instance, reopens the
// fence, advances the epoch and keeps WakeHooks, records and the sequence,
// and a new notice is then applied. The same start without ResumeStopped
// (the default) is refused with runner_claim_refused and keeps the latch.
func TestResumeStoppedRebindsOnlyWhenOptedIn(t *testing.T) {
	cfg, before := stoppedHost(t)
	if !before.StopRequested || before.Fence != "held" {
		t.Fatalf("precondition: %+v", before)
	}
	if _, err := sessionhost.Open(cfg); err == nil || err.Error() != "runner_claim_refused" {
		t.Fatalf("default start over a stopped execution = %v, want runner_claim_refused", err)
	}
	if !persistedState(t, cfg).StopRequested {
		t.Fatal("refused default start cleared the stop latch")
	}

	cfg.ResumeStopped = true
	host := openHost(t, cfg)
	snap := host.Snapshot()
	if snap.StopRequested || snap.Fence != "open" || snap.InputState != sessionhost.InputIdle {
		t.Fatalf("resumed state: stop=%v fence=%s input=%s", snap.StopRequested, snap.Fence, snap.InputState)
	}
	if snap.Epoch <= before.Epoch || snap.RunnerInstance == before.RunnerInstance || snap.Sequence != before.Sequence || len(snap.Records) != len(before.Records) {
		t.Fatalf("resume lost continuity: before=%+v after=%+v", before, snap)
	}
	if !slices.ContainsFunc(snap.WakeHooks, func(h sessionhost.WakeHook) bool { return h.ID == "keep" }) {
		t.Fatalf("WakeHook lost: %+v", snap.WakeHooks)
	}
	if _, err := host.Enqueue(sessionhost.Notice{ID: "after", Reference: "fixture"}); err != nil {
		t.Fatalf("resumed host refused a notice: %v", err)
	}
	await(t, host, "after", "applied")
}

// Claim: ResumeStopped never overrides a security stop or an unknown fence:
// such an execution keeps its latch and the new runner is still refused
// (runner_claim_refused). Limit: the security/unknown states are written
// directly into state.json, not produced by a live security event.
func TestResumeStoppedKeepsSecurityStopAndUnknownFence(t *testing.T) {
	for name, patch := range map[string]func(map[string]any){
		"security_stopped": func(s map[string]any) { s["security_stopped"] = true },
		"unknown_fence":    func(s map[string]any) { s["fence"] = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := stoppedHost(t)
			path := filepath.Join(cfg.StateDir, "state.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			patch(doc)
			raw, _ = json.Marshal(doc)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg.ResumeStopped = true
			if _, err := sessionhost.Open(cfg); err == nil || err.Error() != "runner_claim_refused" {
				t.Fatalf("resume over %s = %v, want runner_claim_refused", name, err)
			}
			if after := persistedState(t, cfg); !after.StopRequested {
				t.Fatalf("%s latch cleared: %+v", name, after)
			}
		})
	}
}

// Claim: a --resume-stopped start whose runner handoff fails keeps the stop
// latch persisted: with no runner on the socket (runner_unavailable, after
// the preliminary epoch write) and with a runner whose claim is refused
// (another execution: runner_claim_refused) state.json still carries
// StopRequested, a fence that is not open and the old RunnerInstance. The
// same start against a valid replacement runner (positive control) then
// clears the latch, reopens the fence and binds the new instance together.
func TestResumeStoppedFailedHandoffKeepsLatch(t *testing.T) {
	cfg, before, first := stoppedHostKeepRunner(t)
	if !before.StopRequested || before.RunnerInstance == "" {
		t.Fatalf("precondition: %+v", before)
	}
	first.Close()
	cfg.ResumeStopped = true
	assertLatched := func(label string) {
		t.Helper()
		after := persistedState(t, cfg)
		if !after.StopRequested || after.Fence == "open" || after.RunnerInstance != before.RunnerInstance {
			t.Fatalf("%s: latch lost: stop=%v fence=%s instance=%q (was %q)", label, after.StopRequested, after.Fence, after.RunnerInstance, before.RunnerInstance)
		}
	}
	if _, err := sessionhost.Open(cfg); err == nil || err.Error() != "runner_unavailable" {
		t.Fatalf("resume without a runner = %v, want runner_unavailable", err)
	}
	assertLatched("no runner")

	wrong := replacementRunnerFor(t, cfg, cfg.Execution+"-other")
	if _, err := sessionhost.Open(cfg); err == nil || err.Error() != "runner_claim_refused" {
		t.Fatalf("resume onto a refusing runner = %v, want runner_claim_refused", err)
	}
	assertLatched("refused claim")
	wrong.Close()

	replacementRunner(t, cfg)
	host := openHost(t, cfg)
	snap := host.Snapshot()
	if snap.StopRequested || snap.Fence != "open" || snap.RunnerInstance == before.RunnerInstance || snap.RunnerInstance == "" {
		t.Fatalf("positive control did not resume: stop=%v fence=%s instance=%q", snap.StopRequested, snap.Fence, snap.RunnerInstance)
	}
	if p := persistedState(t, cfg); p.StopRequested || p.Fence != "open" || p.RunnerInstance != snap.RunnerInstance {
		t.Fatalf("resume not persisted together: %+v", p)
	}
}

// Claim: a stop latch never downgrades an unknown fence. Reopening a stopped
// execution against its ORIGINAL runner (whose child exited on stop) records
// fence unknown while keeping the latch, and a following --resume-stopped
// start onto a REPLACEMENT runner is refused (runner_claim_refused) with the
// fence still unknown and the latch persisted. Limit: unknown is produced by
// the exited-runner rule, not by unknown delivery records.
func TestStopLatchNeverDowngradesUnknownFence(t *testing.T) {
	cfg, _, first := stoppedHostKeepRunner(t)
	host := openHost(t, cfg)
	snap := host.Snapshot()
	host.Close()
	if !snap.StopRequested || snap.Fence != "unknown" {
		t.Fatalf("reopen over an exited runner: stop=%v fence=%s, want latched unknown", snap.StopRequested, snap.Fence)
	}
	if p := persistedState(t, cfg); !p.StopRequested || p.Fence != "unknown" {
		t.Fatalf("persisted after reopen: stop=%v fence=%s", p.StopRequested, p.Fence)
	}
	first.Close()
	replacementRunner(t, cfg)
	cfg.ResumeStopped = true
	if _, err := sessionhost.Open(cfg); err == nil || err.Error() != "runner_claim_refused" {
		t.Fatalf("resume over a laundered unknown fence = %v, want runner_claim_refused", err)
	}
	if p := persistedState(t, cfg); !p.StopRequested || p.Fence != "unknown" {
		t.Fatalf("unknown fence or latch lost: stop=%v fence=%s", p.StopRequested, p.Fence)
	}
}
