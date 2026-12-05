package sessionhost_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
	"github.com/relux-works/haligward-sanctuary/internal/goal"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
	"github.com/relux-works/haligward-sanctuary/internal/unstuck"
)

type fakeTmux struct {
	startedCmd []string
	stopped    bool
	sentKeys   []string
}

func (f *fakeTmux) StartSession(_ context.Context, _, _ string, cmd []string) error {
	f.startedCmd = append([]string(nil), cmd...)
	return nil
}
func (f *fakeTmux) StopSession(_ context.Context, _ string) error {
	f.stopped = true
	return nil
}
func (f *fakeTmux) HasSession(_ context.Context, _ string) bool        { return len(f.startedCmd) > 0 && !f.stopped }
func (f *fakeTmux) CapturePane(_ context.Context, _ string) (string, error) { return "", nil }
func (f *fakeTmux) SendKeys(_ context.Context, _, k string) error {
	f.sentKeys = append(f.sentKeys, k)
	return nil
}

// Claim: a multi-line prompt is delivered, SwitchMode resumes the native
// session in tmux and back, and in interactive mode the workspace-trust
// built-in is recorded but types zero keys into tmux.
func TestRealMultiLinePromptSubmissionAndSwitchMode(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	mockTmux := &fakeTmux{}
	cfg.Tmux = mockTmux
	h := openHost(t, cfg)

	longPrompt := "Please implement the hot-reloadable Auto-Unstuck engine:\n1. Support ~/.curator/unstuck.toml\n2. Support Quiescence-Aware GoalChains\n" + strings.Repeat("detail ", 30)
	rec, err := h.Enqueue(sessionhost.Notice{
		ID:     "prompt-1",
		Prompt: longPrompt,
	})
	if err != nil || rec.Notice.Prompt != longPrompt {
		t.Fatalf("multi-line arbitrary prompt rejected: rec=%+v err=%v", rec, err)
	}
	await(t, h, "prompt-1", "applied")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stInteractive, err := h.SwitchMode(ctx, sessionhost.ModeInteractive)
	if err != nil || stInteractive.Mode != sessionhost.ModeInteractive || stInteractive.NativeSession == "" {
		t.Fatalf("SwitchMode to interactive failed: st=%+v err=%v", stInteractive, err)
	}
	if len(mockTmux.startedCmd) < 2 || mockTmux.startedCmd[len(mockTmux.startedCmd)-1] != stInteractive.NativeSession {
		t.Fatalf("expected tmux resume command with NativeSession %q, got %v", stInteractive.NativeSession, mockTmux.startedCmd)
	}

	// Auto-Unstuck in interactive mode records the workspace-trust match but,
	// being notify-only, never sends keys to tmux
	res, matched := h.EvaluateUnstuck("Do you trust the files in this folder?")
	if !matched || res.RuleID != "workspace-trust-confirm" || res.Action != unstuck.ActionNotifySupervisor || res.Payload != "" || len(mockTmux.sentKeys) != 0 {
		t.Fatalf("expected notify-only workspace-trust-confirm with zero tmux keys, got matched=%v res=%+v keys=%v", matched, res, mockTmux.sentKeys)
	}
	if evs := h.Snapshot().UnstuckEvents; len(evs) == 0 || evs[len(evs)-1].RuleID != "workspace-trust-confirm" || evs[len(evs)-1].Payload != "" {
		t.Fatalf("expected recorded notify-only unstuck event, got %+v", evs)
	}

	stHeadless, err := h.SwitchMode(ctx, sessionhost.ModeHeadless)
	if err != nil || stHeadless.Mode != sessionhost.ModeHeadless || stHeadless.NativeSession != stInteractive.NativeSession || !mockTmux.stopped {
		t.Fatalf("SwitchMode back to headless failed: st=%+v err=%v", stHeadless, err)
	}
}

func TestLockedAccessModeAndSelfTokenGoals(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.AccessMode = sessionhost.AccessLocked
	h := openHost(t, cfg)

	// External prompt, mode switch, and external goal mutation MUST be refused in locked mode
	if _, err := h.Enqueue(sessionhost.Notice{ID: "ext-1", Prompt: "intrude"}); err != sessionhost.ErrAccessLocked {
		t.Fatalf("expected ErrAccessLocked on external Enqueue, got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := h.SwitchMode(ctx, sessionhost.ModeInteractive); err != sessionhost.ErrAccessLocked {
		t.Fatalf("expected ErrAccessLocked on SwitchMode, got %v", err)
	}
	if _, err := h.SetGoalWithAuth(goal.Spec{Objective: "external goal"}, false); err != sessionhost.ErrAccessLocked {
		t.Fatalf("expected ErrAccessLocked on external SetGoal, got %v", err)
	}

	// Agent inside session using valid SelfToken CAN create and advance its own GoalChain!
	if !h.VerifySelfToken(h.SelfToken()) {
		t.Fatal("expected SelfToken verification to succeed")
	}
	st, err := h.SetGoalWithAuth(goal.Spec{
		Steps: []goal.GoalStep{
			{ID: "s1", Objective: "Self step 1"},
			{ID: "s2", Objective: "Self step 2"},
		},
	}, true)
	if err != nil || len(st.Steps) != 2 || st.CurrentIndex != 0 {
		t.Fatalf("self-goal creation failed in locked mode: st=%+v err=%v", st, err)
	}
	st, err = h.AdvanceGoalWithAuth(ctx, true)
	if err != nil || st.CurrentIndex != 1 {
		t.Fatalf("self-goal advance failed in locked mode: st=%+v err=%v", st, err)
	}

	// Immutable locked mode: reopening with AccessLocal must fail with locked_access_immutable
	h.Close()
	unlockedCfg := cfg
	unlockedCfg.AccessMode = sessionhost.AccessLocal
	if other, err := sessionhost.Open(unlockedCfg); err == nil || err.Error() != "locked_access_immutable" {
		if other != nil {
			other.Close()
		}
		t.Fatalf("expected locked_access_immutable on reopen, got %v", err)
	}
}

func TestRemoteTLS13AuthorizedKeysAndRegistry(t *testing.T) {
	homeDir := t.TempDir()
	if err := os.Chmod(homeDir, 0700); err != nil {
		t.Fatal(err)
	}
	paths := sessionhost.ResolveSessionPaths(homeDir, "remote-exec", "", "", "")
	if err := os.MkdirAll(paths.SessionDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.StateDir = paths.StateDir
	cfg.AccessMode = sessionhost.AccessRemote
	h := openHost(t, cfg)

	hostID, err := sessionhost.LoadOrCreateHostIdentity(homeDir)
	if err != nil {
		t.Fatal(err)
	}
	serverKeys := []ed25519.PublicKey{hostID.Public}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(homeDir, "authorized_keys")
	authLine := sessionhost.FormatOpenSSHEd25519AuthorizedKey(pub, "cto@relux.works") + "\n"
	if err := os.WriteFile(authPath, []byte(authLine), 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = sessionhost.ServeTLSWithHome(ctx, ln, h, homeDir, authPath, 2*time.Second)
	}()

	// Unpinned CallTLS must fail closed with server_key_required
	cctx, ccancel := context.WithTimeout(ctx, 2*time.Second)
	defer ccancel()
	if _, err := sessionhost.CallTLS(cctx, ln.Addr().String(), priv, sessionhost.Request{Op: "status"}); err == nil || !strings.Contains(err.Error(), "server_key_required") {
		t.Fatalf("expected unpinned CallTLS to refuse with server_key_required, got err=%v", err)
	}

	// Authorized Ed25519 key with pinned host key succeeds over TLS 1.3
	resp, err := sessionhost.CallTLSPinned(cctx, ln.Addr().String(), priv, serverKeys, sessionhost.Request{Op: "status"})
	if err != nil || resp.Code != "ok" || resp.State.AccessMode != sessionhost.AccessRemote {
		t.Fatalf("authorized pinned TLS 1.3 call failed: resp=%+v err=%v", resp, err)
	}

	// Unauthorized Ed25519 client key is rejected by TLS 1.3 VerifyPeerCertificate
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := sessionhost.CallTLSPinned(cctx, ln.Addr().String(), wrongPriv, serverKeys, sessionhost.Request{Op: "status"}); err == nil {
		t.Fatal("unauthorized Ed25519 client key was accepted over TLS 1.3")
	}

	// Mismatched server key (MITM simulation) is rejected fail-closed
	wrongServerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := sessionhost.CallTLSPinned(cctx, ln.Addr().String(), priv, []ed25519.PublicKey{wrongServerPub}, sessionhost.Request{Op: "status"}); err == nil {
		t.Fatal("mismatched server key was accepted over TLS 1.3")
	}

	// Verify ListSessions discovers the session from <home>/sessions/<id>/state.json
	list, err := sessionhost.ListSessions(homeDir)
	if err != nil || len(list) != 1 || list[0].Execution != cfg.Execution {
		t.Fatalf("ListSessions unexpected result: %+v err=%v", list, err)
	}

	// Verify context-aware RenderGuide for enabled vs disabled AgentSelfGoals
	guideEnabled := sessionhost.RenderGuide(h.Snapshot())
	if !strings.Contains(guideEnabled, "Agent Self-Goals (`ENABLED`)") || !strings.Contains(guideEnabled, "goal set --step") {
		t.Fatalf("expected enabled self-goal instructions in guide:\n%s", guideEnabled)
	}
	disabledState := h.Snapshot()
	disabledFeat := sessionhost.DefaultFeaturesForAccess(sessionhost.AccessLocal)
	disabledFeat.AgentSelfGoals = false
	disabledState.Features = &disabledFeat
	guideDisabled := sessionhost.RenderGuide(disabledState)
	if !strings.Contains(guideDisabled, "Agent Self-Goals (`DISABLED`)") {
		t.Fatalf("expected disabled self-goal directive in guide:\n%s", guideDisabled)
	}
}

// trustFakeTmux is a concurrency-safe tmux driver whose pane is a fixed screen
// and which records every SendKeys payload.
type trustFakeTmux struct {
	mu       sync.Mutex
	pane     string
	started  bool
	sentKeys []string
	// animate appends a capture counter, like a TUI redrawing its footer, so
	// every supervision tick sees a changed window and re-evaluates the rules.
	animate  bool
	captures int
}

func (f *trustFakeTmux) StartSession(_ context.Context, _, _ string, _ []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
	return nil
}
func (f *trustFakeTmux) StopSession(_ context.Context, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = false
	return nil
}
func (f *trustFakeTmux) HasSession(_ context.Context, _ string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started
}
func (f *trustFakeTmux) CapturePane(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.animate {
		f.captures++
		return fmt.Sprintf("%s\nEsc to cancel · redraw %d", f.pane, f.captures), nil
	}
	return f.pane, nil
}
func (f *trustFakeTmux) SendKeys(_ context.Context, _, k string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentKeys = append(f.sentKeys, k)
	return nil
}
func (f *trustFakeTmux) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sentKeys...)
}

// startTrustLiveTick opens an interactive host over a fake tmux pane showing
// pane, registers an intervention_needed WakeHook writing to the returned file,
// and serves the host so its 1 s supervision ticker captures and evaluates the
// pane. rulesJSON, when non-empty, is the operator unstuck.json.
func startTrustLiveTick(t *testing.T, vendor, pane, rulesJSON string) (*sessionhost.Host, *trustFakeTmux, string) {
	t.Helper()
	fake := &trustFakeTmux{pane: pane}
	h, hookFile := startTrustLiveTickWith(t, vendor, fake, rulesJSON)
	return h, fake, hookFile
}

func startTrustLiveTickWith(t *testing.T, vendor string, fake *trustFakeTmux, rulesJSON string) (*sessionhost.Host, string) {
	t.Helper()
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.Selection.Vendor = vendor
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	if rulesJSON != "" {
		if err := os.WriteFile(cfg.UnstuckRulesPath, []byte(rulesJSON), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Tmux = fake
	h := openHost(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := h.SwitchMode(ctx, sessionhost.ModeInteractive); err != nil {
		t.Fatalf("SwitchMode: %v", err)
	}
	hookFile := filepath.Join(t.TempDir(), "intervention.log")
	if _, err := h.AddWakeHook(sessionhost.WakeHook{
		ID:      "trust-supervisor",
		Events:  []string{sessionhost.WakeEventInterventionNeeded},
		Command: "printf '%s|%s\\n' \"$HALIGWARD_WAKE_EVENT\" \"$HALIGWARD_WAKE_MESSAGE\" >> '" + hookFile + "'",
	}); err != nil {
		t.Fatalf("AddWakeHook: %v", err)
	}
	endpoint := filepath.Join(filepath.Dir(cfg.StateDir), "trust.sock")
	listener, err := localipc.Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	sctx, scancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sessionhost.ServeListener(sctx, listener, h, time.Second) }()
	t.Cleanup(func() {
		scancel()
		listener.Close()
		<-done
	})
	return h, hookFile
}

func awaitUnstuckEvent(t *testing.T, h *sessionhost.Host, ruleID string) sessionhost.UnstuckEvent {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range h.Snapshot().UnstuckEvents {
			if ev.RuleID == ruleID {
				return ev
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("live tick never matched %s: %+v", ruleID, h.Snapshot().UnstuckEvents)
	return sessionhost.UnstuckEvent{}
}

// awaitFileContent polls until path exists with content (WakeHook delivery runs
// after the unstuck event is persisted).
func awaitFileContent(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			return string(raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("intervention_needed WakeHook did not write %s", path)
	return ""
}

// Claim (negative, security): on the live supervision tick, every
// workspace-trust modal (Claude layout under the claude harness, generic
// prompts under a non-specific harness) matches its notify-only built-in,
// fires intervention_needed with the rule and explicit-approval guidance, and
// sends zero keys to tmux — also after a further tick.
// Limit: the Go host has no OSC 7501 program status; that is asserted in Rust.
func TestWorkspaceTrustModalNotifyOnlyLiveTick(t *testing.T) {
	cases := []struct{ name, vendor, pane, ruleID string }{
		{"claude", "anthropic", "Quick safety check: is this a folder you created or one you trust?\n\n❯ No, exit\n  Yes, I trust this folder\n\nEnter to confirm · Esc to cancel", "claude-workspace-trust-confirm"},
		{"trust-files", "future-vendor", "Do you trust the files in this folder?\n\n❯ 1. Yes, proceed\n  2. No, exit\n\nEnter to confirm", "workspace-trust-confirm"},
		{"trust-folder", "future-vendor", "Workspace access\n\n❯ 1. Yes, I trust this folder\n  2. No, exit\n\nEnter to confirm", "workspace-trust-confirm"},
		{"trust-workspace", "future-vendor", "Trust this workspace?\n\n❯ 1. Trust this workspace\n  2. Cancel\n\nEnter to select", "workspace-trust-confirm"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if ready, reason := sessionhost.IsInputReady(c.pane); ready || (reason != "modal_menu" && reason != "no_prompt_found") {
				t.Fatalf("fixture pane must be a modal, got ready=%v reason=%q", ready, reason)
			}
			h, fake, hookFile := startTrustLiveTick(t, c.vendor, c.pane, "")
			ev := awaitUnstuckEvent(t, h, c.ruleID)
			if ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
				t.Fatalf("expected notify-only event, got %+v", ev)
			}
			msg := awaitFileContent(t, hookFile)
			for _, want := range []string{"intervention_needed|", "rule=" + c.ruleID, "action=notify_supervisor", "explicit operator/supervisor approval"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("WakeHook message lacks %q: %s", want, msg)
				}
			}
			time.Sleep(1200 * time.Millisecond)
			if keys := fake.keys(); len(keys) != 0 {
				t.Fatalf("Sanctuary typed into the trust prompt: %q", keys)
			}
			for _, ev := range h.Snapshot().UnstuckEvents {
				if ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
					t.Fatalf("unexpected non-notify unstuck event: %+v", ev)
				}
			}
		})
	}
}

// Claim (positive): an explicit operator same-id rule in unstuck.json makes the
// live tick type exactly the configured answer; and (positive control) an
// unrelated modal built-in (codex-update-skip) still types "2\n", proving the
// fake's key recorder observes delivered keys.
func TestWorkspaceTrustOptInAndCodexControlLiveTick(t *testing.T) {
	optIn := `{"rules":[{"id":"workspace-trust-confirm","harness":"*","match":"(?i)(do you trust the files in this folder|yes, i trust this folder|trust this workspace)","action":"keys","payload":"y\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true}]}`
	cases := []struct{ name, vendor, pane, rules, ruleID, keys string }{
		{"opt-in", "future-vendor", "Do you trust the files in this folder?\n\n❯ 1. Yes, proceed\n  2. No, exit\n\nEnter to confirm", optIn, "workspace-trust-confirm", "y\n"},
		{"codex-control", "openai", "Update available\n\n1. Update now\n2. Skip\n\nEnter to confirm", "", "codex-update-skip", "2\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, fake, _ := startTrustLiveTick(t, c.vendor, c.pane, c.rules)
			ev := awaitUnstuckEvent(t, h, c.ruleID)
			if ev.Action != unstuck.ActionKeys || ev.Payload != c.keys {
				t.Fatalf("expected keys %q event, got %+v", c.keys, ev)
			}
			deadline := time.Now().Add(5 * time.Second)
			for len(fake.keys()) == 0 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if keys := fake.keys(); len(keys) != 1 || keys[0] != c.keys {
				t.Fatalf("expected exactly %q sent to tmux, got %q", c.keys, keys)
			}
		})
	}
}

func (f *trustFakeTmux) setPane(pane string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pane = pane
}

// Claim (negative, security, regression): on the live codex supervision tick
// a pane showing the `Update available 1. Update now 2. Skip` banner above a
// workspace-trust prompt yields only notify-only `workspace-trust-confirm`
// events — 3 attempts plus the exhaustion escalation — and ZERO keystrokes
// across the initial match, every cooldown tick and two further ticks after
// exhaustion; the competing `codex-update-skip` keys rule never fires. The
// fake pane redraws its footer every capture so each 1 s tick re-evaluates
// (an unchanged window is deliberately evaluated only once).
// Positive control: once the trust prompt clears and only the banner remains,
// the same live tick types `codex-update-skip`'s "2\n", so the gate is
// scoped to the visible trust prompt rather than silencing keys rules.
func TestMixedPaneWorkspaceTrustPrecedenceLiveTick(t *testing.T) {
	const banner = "Update available\n\n1. Update now\n2. Skip\n"
	pane := banner + "\nDo you trust the files in this folder?\n\n❯ 1. Yes, proceed\n  2. No, exit\n\nEnter to confirm"
	fake := &trustFakeTmux{pane: pane, animate: true}
	for _, p := range []string{pane, banner + "\nEnter to confirm"} {
		frame := p + "\nEsc to cancel · redraw 7"
		if ready, reason := sessionhost.IsInputReady(frame); ready || (reason != "modal_menu" && reason != "no_prompt_found") {
			t.Fatalf("fixture frame must be a modal, got ready=%v reason=%q", ready, reason)
		}
	}
	h, _ := startTrustLiveTickWith(t, "openai", fake, "")
	trustEvents := func() int {
		n := 0
		for _, ev := range h.Snapshot().UnstuckEvents {
			if ev.RuleID != "workspace-trust-confirm" || ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
				t.Fatalf("non-trust or non-notify event on the mixed pane: %+v", ev)
			}
			n++
		}
		return n
	}
	deadline := time.Now().Add(15 * time.Second)
	for trustEvents() < 4 && time.Now().Before(deadline) {
		if keys := fake.keys(); len(keys) != 0 {
			t.Fatalf("Sanctuary typed into the mixed trust pane: %q", keys)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := trustEvents(); n != 4 {
		t.Fatalf("expected 3 attempts + 1 exhaustion escalation, got %d events", n)
	}
	time.Sleep(2200 * time.Millisecond)
	if n := trustEvents(); n != 4 {
		t.Fatalf("engine kept firing after exhaustion: %d events", n)
	}
	if keys := fake.keys(); len(keys) != 0 {
		t.Fatalf("Sanctuary typed into the mixed trust pane: %q", keys)
	}

	fake.setPane(banner + "\nEnter to confirm")
	ev := awaitUnstuckEvent(t, h, "codex-update-skip")
	if ev.Action != unstuck.ActionKeys || ev.Payload != "2\n" {
		t.Fatalf("control: expected codex-update-skip keys, got %+v", ev)
	}
	deadline = time.Now().Add(5 * time.Second)
	for len(fake.keys()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if keys := fake.keys(); len(keys) != 1 || keys[0] != "2\n" {
		t.Fatalf("control: expected exactly \"2\\n\" once the trust prompt cleared, got %q", keys)
	}
}
