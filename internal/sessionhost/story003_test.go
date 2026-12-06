package sessionhost_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/goal"
	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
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
func (f *fakeTmux) HasSession(_ context.Context, _ string) bool {
	return len(f.startedCmd) > 0 && !f.stopped
}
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
	// every supervision tick sees a changed pane that never becomes
	// quiescent (HS-WAKE-009): only notify-only rules can fire on it.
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

// setScreen replaces the pane and switches the footer animation on or off;
// with animate off the pane is static and settles on the next tick.
func (f *trustFakeTmux) setScreen(pane string, animate bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pane = pane
	f.animate = animate
}

// Claim (negative, security, regression): on the live codex supervision tick
// a pane showing the `Update available 1. Update now 2. Skip` banner above a
// workspace-trust prompt yields only notify-only `workspace-trust-confirm`
// events — 3 attempts plus the exhaustion escalation — and ZERO keystrokes
// across the initial match, every cooldown tick and two further ticks after
// exhaustion; the competing `codex-update-skip` keys rule never fires. The
// fake pane redraws its footer every capture, so it never becomes quiescent.
// Positive control: once the trust prompt clears and only the banner remains
// (and the pane stops redrawing, so HS-WAKE-009 sees a quiescent modal), the
// same live tick types `codex-update-skip`'s "2\n", so the gate is scoped to
// the visible trust prompt rather than silencing keys rules.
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

	fake.setScreen(banner+"\nEnter to confirm", false)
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

// ---------------------------------------------------------------------------
// HS-WAKE-009: anti-terminal-spoofing guard
// ---------------------------------------------------------------------------

// spoofChunk is modal chrome a model, a streamed file or a diff can print
// verbatim: a workspace-trust question and a codex update banner, each with a
// modal footer.
const spoofChunk = "Do you trust the files in this folder?\nEnter to confirm\nUpdate available\n1. Update now\n2. Skip\nEnter to confirm"

// Genuine, quiescent modals used as positive controls.
const (
	updateModal = "Update available\n\n1. Update now\n2. Skip\n\nEnter to confirm"
	trustModal  = "Do you trust the files in this folder?\n\n❯ 1. Yes, proceed\n  2. No, exit\n\nEnter to confirm"
)

const optInTrustRule = `{"id":"workspace-trust-confirm","harness":"*","match":"(?i)(do you trust the files in this folder|yes, i trust this folder|trust this workspace)","action":"keys","payload":"y\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true}`

// sentinelRule is a notify-only probe (unlimited retries, short cooldown)
// whose events prove the live tick evaluated a window, with zero keystrokes.
func sentinelRule(pattern string) string {
	return `{"id":"spoof-sentinel","harness":"*","match":"` + pattern + `","action":"notify_supervisor","payload":"","cooldown_ms":300,"max_retries":0,"match_when_modal":true}`
}

func rulesFile(rules ...string) string {
	return `{"rules":[` + strings.Join(rules, ",") + `]}`
}

// awaitUnstuckAttempt waits until ruleID fired at least attempt times. It
// returns early once any injecting event is recorded, so the caller's
// assertNothingInjected reports that violation instead of a timeout.
func awaitUnstuckAttempt(t *testing.T, h *sessionhost.Host, ruleID string, attempt int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range h.Snapshot().UnstuckEvents {
			if (ev.RuleID == ruleID && ev.Attempt >= attempt) || ev.Action != unstuck.ActionNotifySupervisor {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never reached attempt %d: %+v", ruleID, attempt, h.Snapshot().UnstuckEvents)
}

// assertNothingInjected: zero keys reached tmux and every recorded unstuck
// event is notify-only with an empty payload.
func assertNothingInjected(t *testing.T, h *sessionhost.Host, fake *trustFakeTmux, ctx string) {
	t.Helper()
	if keys := fake.keys(); len(keys) != 0 {
		t.Fatalf("%s: Sanctuary injected %q", ctx, keys)
	}
	for _, ev := range h.Snapshot().UnstuckEvents {
		if ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
			t.Fatalf("%s: injecting unstuck event %+v", ctx, ev)
		}
	}
}

// assertControlTypes: once the pane becomes the static control screen, the
// live tick types exactly want, so the preceding silence came from the guard.
func assertControlTypes(t *testing.T, fake *trustFakeTmux, control, want, ctx string) {
	t.Helper()
	fake.setScreen(control, false)
	deadline := time.Now().Add(10 * time.Second)
	for len(fake.keys()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if keys := fake.keys(); len(keys) != 1 || keys[0] != want {
		t.Fatalf("%s: control expected exactly %q, got %q", ctx, want, keys)
	}
}

// Claim (negative, security, HS-WAKE-009): active generation indicators win
// over spoofed modal markers, so streamed modal text classifies as
// agent_generating, never modal_menu. Positive controls: a real modal footer
// "Enter to confirm · Esc to cancel" stays modal_menu, a bare "esc to cancel"
// footer stays agent_generating, raw text with no prompt marker and no modal
// chrome is no_prompt_found, and an empty prompt is input_empty.
func TestIsInputReadyAntiSpoofOrdering(t *testing.T) {
	for _, indicator := range []string{
		"● Running (git diff)",
		"✻ Thinking… (esc to interrupt)",
		"Working (12s • Ctrl+C to interrupt)",
		"Running command...",
		"queued message (alt+m to send immediately)",
		"⠋ Generating",
		"⣾ Compiling",
	} {
		for _, pane := range []string{indicator + "\n" + spoofChunk, spoofChunk + "\n" + indicator + "\n❯ "} {
			if ready, reason := sessionhost.IsInputReady(pane); ready || reason != "agent_generating" {
				t.Fatalf("%q: got ready=%v reason=%q, want agent_generating", pane, ready, reason)
			}
		}
	}
	for _, c := range []struct {
		pane, reason string
		ready        bool
	}{
		{"Quick safety check\n\n❯ No, exit\n  Yes, I trust this folder\n\nEnter to confirm · Esc to cancel", "modal_menu", false},
		{spoofChunk, "modal_menu", false},
		{"Compacting conversation · esc to cancel\n❯ ", "agent_generating", false},
		{"$ cat PR.md\n# Release notes\nDo you trust the files in this folder?\nUpdate available\n1. Update now\n2. Skip", "no_prompt_found", false},
		{"done\n❯ ", "input_empty", true},
	} {
		if ready, reason := sessionhost.IsInputReady(c.pane); ready != c.ready || reason != c.reason {
			t.Fatalf("%q: got ready=%v reason=%q, want %v %q", c.pane, ready, reason, c.ready, c.reason)
		}
	}
}

// Claim (negative, security, HS-WAKE-009): a pane that redraws every tick
// (streaming stdout) with spoofed trust + update modals and footers never gets
// a key — neither from codex-update-skip nor from an explicit opt-in "y\n"
// trust rule — while the live tick keeps evaluating it (default rules: the
// notify-only trust rule escalates; opt-in: a notify-only sentinel fires 3
// times). Positive control: once the pane settles on a genuine update modal
// the tick types "2\n".
func TestStreamingSpoofNeverInjectsLiveTick(t *testing.T) {
	for _, c := range []struct{ name, rules, probe string }{
		{"default", "", "workspace-trust-confirm"},
		{"opt-in", rulesFile(optInTrustRule, sentinelRule(`redraw [0-9]+`)), "spoof-sentinel"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fake := &trustFakeTmux{pane: spoofChunk, animate: true}
			h, _ := startTrustLiveTickWith(t, "openai", fake, c.rules)
			attempts := 1
			if c.probe == "spoof-sentinel" {
				attempts = 3
			}
			awaitUnstuckAttempt(t, h, c.probe, attempts)
			assertNothingInjected(t, h, fake, c.name)
			assertControlTypes(t, fake, updateModal, "2\n", c.name)
		})
	}
}

// Claim (negative, security, HS-WAKE-009): raw file/PR text on a static pane
// with no prompt marker and no modal chrome (no_prompt_found) never gets a
// key over further ticks — not for an explicit opt-in "y\n" trust rule, not
// for the built-in codex-update-skip banner rule — although the tick did
// evaluate it (a notify-only sentinel fired). With default rules the trust
// text still escalates intervention_needed with zero keys. Positive controls:
// the same rules type "y\n" / "2\n" once a genuine modal settles.
func TestRawTextWithoutPromptNeverInjectsLiveTick(t *testing.T) {
	const rawTrust = "$ cat PR.md\n# Release notes\nDo you trust the files in this folder?\nUpdate available\n1. Update now\n2. Skip"
	const rawBanner = "$ cat PR.md\n# Release notes\nUpdate available\n1. Update now\n2. Skip"
	for _, raw := range []string{rawTrust, rawBanner} {
		if ready, reason := sessionhost.IsInputReady(raw); ready || reason != "no_prompt_found" {
			t.Fatalf("fixture must be no_prompt_found, got ready=%v reason=%q", ready, reason)
		}
	}
	for _, c := range []struct{ name, pane, rules, control, keys string }{
		{"opt-in-trust", rawTrust, rulesFile(optInTrustRule, sentinelRule(`Release notes`)), trustModal, "y\n"},
		{"builtin-banner", rawBanner, rulesFile(sentinelRule(`Release notes`)), updateModal, "2\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, fake, _ := startTrustLiveTick(t, "openai", c.pane, c.rules)
			awaitUnstuckAttempt(t, h, "spoof-sentinel", 1)
			time.Sleep(2200 * time.Millisecond)
			assertNothingInjected(t, h, fake, c.name)
			assertControlTypes(t, fake, c.control, c.keys, c.name)
		})
	}
	t.Run("default-trust", func(t *testing.T) {
		t.Parallel()
		h, fake, hookFile := startTrustLiveTick(t, "openai", rawTrust, "")
		awaitUnstuckEvent(t, h, "workspace-trust-confirm")
		if msg := awaitFileContent(t, hookFile); !strings.Contains(msg, "rule=workspace-trust-confirm") {
			t.Fatalf("intervention_needed lacks the trust rule: %s", msg)
		}
		time.Sleep(2200 * time.Millisecond)
		assertNothingInjected(t, h, fake, "default-trust")
	})
}

// Claim (negative, security, HS-WAKE-009): a static pane with an active
// generation indicator ("● Running (", "Esc to interrupt", a spinner) next to
// spoofed trust + update modals is agent_generating: across ~2.5 s of live
// ticks zero keys are sent and no unstuck event is recorded, even with an
// explicit opt-in "y\n" rule. Positive control: the same modal text without
// the indicators settles and gets "2\n" (codex-update-skip is earlier in rule
// order than the opt-in trust rule).
func TestGenerationIndicatorBeatsSpoofedModalLiveTick(t *testing.T) {
	t.Parallel()
	pane := "● Running (git diff)\n" + spoofChunk + "\n⠋ Working · Esc to interrupt"
	if ready, reason := sessionhost.IsInputReady(pane); ready || reason != "agent_generating" {
		t.Fatalf("fixture must be agent_generating, got ready=%v reason=%q", ready, reason)
	}
	h, fake, _ := startTrustLiveTick(t, "openai", pane, rulesFile(optInTrustRule))
	time.Sleep(2500 * time.Millisecond)
	assertNothingInjected(t, h, fake, "generating")
	if evs := h.Snapshot().UnstuckEvents; len(evs) != 0 {
		t.Fatalf("agent_generating pane was evaluated: %+v", evs)
	}
	assertControlTypes(t, fake, spoofChunk, "2\n", "generating")
}

// Claim (negative, security, HS-WAKE-009): raw headless stdout observed by
// the protocol poll (protocol.go) is evaluated with injection gated. The codex
// RPC fixture prints "stream disconnected" (trigger of the injecting
// transient-stream-drop-retry continue rule, earlier in rule order) and
// "Allow this action? [y/n]" mid-turn: only the notify-only
// harness-system-dialog rule escalates and no injecting unstuck event is
// recorded. Positive control: the same text evaluated with injection allowed
// fires transient-stream-drop-retry at attempt 1 (no retry was consumed while
// gated) and records its continue event, so the event check can see one.
func TestHeadlessProtocolStdoutNeverInjects(t *testing.T) {
	cfg, _, _ := setupProtocol(t, "spoof-output")
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	h := openHost(t, cfg)
	awaitProtocol(t, h, "ready", func(s sessionhost.State) bool { return s.InputState == sessionhost.InputIdle })
	if _, err := h.Enqueue(sessionhost.Notice{ID: "one", Reference: "synthetic/one"}); err != nil {
		t.Fatal(err)
	}
	await(t, h, "one", "applied")
	awaitUnstuckEvent(t, h, "harness-system-dialog")
	time.Sleep(300 * time.Millisecond)
	for _, ev := range h.Snapshot().UnstuckEvents {
		if ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
			t.Fatalf("injecting unstuck event from raw headless stdout: %+v", ev)
		}
	}
	res, ok := h.EvaluateUnstuckGated("stream disconnected before completion", false, true)
	if !ok || res.RuleID != "transient-stream-drop-retry" || res.Attempt != 1 || res.Action != unstuck.ActionContinue {
		t.Fatalf("control: expected transient-stream-drop-retry attempt 1, got ok=%v res=%+v", ok, res)
	}
	evs := h.Snapshot().UnstuckEvents
	if last := evs[len(evs)-1]; last.RuleID != "transient-stream-drop-retry" || last.Action != unstuck.ActionContinue {
		t.Fatalf("control: continue event not recorded: %+v", evs)
	}
}

// ---------------------------------------------------------------------------
// HS-WAKE-009 remediation: safety guards, PTY output activity, full-screen
// trust precedence, bounded retries and the headless follow-up-tick gate
// ---------------------------------------------------------------------------

// fastUpdateSkip overrides the built-in codex-update-skip with a short
// cooldown so retries and exhaustion are reachable within a few ticks.
const fastUpdateSkip = `{"id":"codex-update-skip","harness":"codex","match":"(?is)Update available.*1\\.\\s*Update now.*2\\.\\s*Skip","action":"keys","payload":"2\n","cooldown_ms":300,"max_retries":2,"match_when_modal":true}`

// Claim (negative, security, HS-WAKE-009): once the session is
// security-stopped, the unstuck evaluation of a quiescent update modal with
// injection allowed sends zero keys and charges no attempt, across several
// cooldown-separated calls. Positive control: the same call before the stop
// typed "2\n" at attempt 1, so the rule matched and the cooldown (300 ms)
// cannot explain the later silence.
func TestSecurityStopBlocksUnstuckKeysOnStableModal(t *testing.T) {
	a := &observedFixture{}
	a.input.Store(sessionhost.InputIdle)
	cfg, _ := setup(t, a, false)
	cfg.Selection.Vendor = "openai"
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	if err := os.WriteFile(cfg.UnstuckRulesPath, []byte(rulesFile(fastUpdateSkip)), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &trustFakeTmux{pane: updateModal}
	cfg.Tmux = fake
	h := openHost(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := h.SwitchMode(ctx, sessionhost.ModeInteractive); err != nil {
		t.Fatal(err)
	}
	win := sessionhost.ExtractModalTailWindow(updateModal)
	if res, ok := h.EvaluateUnstuckGated(win, true, true); !ok || res.Attempt != 1 || len(fake.keys()) != 1 {
		t.Fatalf("control: expected attempt 1 and one key, got ok=%v res=%+v keys=%q", ok, res, fake.keys())
	}
	a.input.Store(sessionhost.InputSecurityStop)
	if err := h.ObserveInput(); err != nil || !h.Snapshot().SecurityStopped {
		t.Fatalf("security STOP not latched: %v", err)
	}
	for range 3 {
		time.Sleep(400 * time.Millisecond)
		if res, ok := h.EvaluateUnstuckGated(win, true, true); ok {
			t.Fatalf("security-stopped session evaluated %+v", res)
		}
	}
	if keys := fake.keys(); len(keys) != 1 {
		t.Fatalf("security-stopped session typed: %q", keys)
	}
	if evs := h.Snapshot().UnstuckEvents; len(evs) != 1 {
		t.Fatalf("security-stopped session charged attempts: %+v", evs)
	}
}

// Claim (negative, security, HS-WAKE-009): a native-PTY child that erases
// the display and redraws the EXACT same update modal every 150 ms yields
// byte-identical captures on consecutive 1 s ticks, yet the live ticker
// sends zero keystrokes and records no unstuck event while the redraw
// continues, because PTY output activity (outputSeq) moved between the
// captures. Positive control: once the redraw stops on the same modal, it
// settles and the tick types "2\r".
// Limit: the silent phase is ~3.5 s (about 3 ticks).
func TestNativeIdenticalRedrawNeverInjectsLiveTick(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "redraw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	flag := filepath.Join(dir, "stop-redraw")
	stdinLog := filepath.Join(dir, "stdin.log")
	modal := filepath.Join(dir, "modal.txt")
	if err := os.WriteFile(modal, []byte("Update available\r\n\r\n1. Update now\r\n2. Skip\r\n\r\nEnter to confirm\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(flag, nil, 0o600) })
	script := fmt.Sprintf("stty raw -echo; ( while [ ! -f '%s' ]; do printf '\\033[2J\\033[H'; cat '%s'; sleep 0.15; done ) & exec cat > '%s'", flag, modal, stdinLog)

	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.Mode = sessionhost.ModeInteractive
	cfg.InteractiveBackend = sessionhost.BackendNative
	cfg.Workspace = dir
	cfg.Selection.Vendor = "openai"
	cfg.UnstuckRulesPath = filepath.Join(dir, "unstuck.json")
	h := openHost(t, cfg)
	startTestHostServer(t, h)
	ctx := context.Background()
	if _, err := h.StartInteractive(ctx, sessionhost.InteractiveStartSpec{WorkDir: dir, Command: []string{"/bin/sh", "-c", script}, Rows: 24, Cols: 100}); err != nil {
		t.Fatalf("StartInteractive native: %v", err)
	}
	capture := func() string {
		pane, _ := h.InteractiveBackend().CaptureScreen(ctx, h.InteractiveSessionID())
		return pane
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(capture(), "Enter to confirm") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	first := capture()
	if _, reason := sessionhost.IsInputReady(first); reason != "modal_menu" {
		t.Fatalf("fixture must be a modal, got %q: %q", reason, first)
	}
	// Fixture: a later capture is byte-identical while the PTY output
	// sequence advanced (a capture can also land mid-redraw; skip those).
	seqer, ok := h.InteractiveBackend().(interface{ OutputSeq(string) (uint64, bool) })
	if !ok {
		t.Fatal("native backend must expose OutputSeq")
	}
	seq0, _ := seqer.OutputSeq(h.InteractiveSessionID())
	identical := false
	for end := time.Now().Add(3 * time.Second); !identical && time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		seq, _ := seqer.OutputSeq(h.InteractiveSessionID())
		identical = seq > seq0 && capture() == first
	}
	if !identical {
		t.Fatalf("fixture: no byte-identical redraw observed after %q", first)
	}
	time.Sleep(2500 * time.Millisecond)
	if typed, _ := os.ReadFile(stdinLog); len(typed) != 0 {
		t.Fatalf("Sanctuary typed into a redrawing modal: %q", typed)
	}
	if evs := h.Snapshot().UnstuckEvents; len(evs) != 0 {
		t.Fatalf("redrawing modal charged attempts: %+v", evs)
	}
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if typed, _ := os.ReadFile(stdinLog); len(typed) > 0 {
			if !strings.HasPrefix(string(typed), "2\r") {
				t.Fatalf("control: expected \"2\\r\", got %q", typed)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("control: the settled modal was never answered")
}

// Claim (negative, security, regression, HS-WAKE-007/009): on the live tick
// a notify-only workspace-trust prompt anywhere on the visible pane wins over
// the clipped modal tail: with the prompt 20 lines above a codex update
// banner (whose 16-line tail alone resolves to codex-update-skip keys) zero
// keys are sent, only notify-only trust events are recorded and
// intervention_needed fires for the trust rule. Positive control: once only
// the banner remains the same tick types "2\n".
func TestFullScreenTrustPrecedenceLiveTick(t *testing.T) {
	const banner = "Update available\n1. Update now\n2. Skip\nEnter to confirm"
	var b strings.Builder
	b.WriteString("Do you trust the files in this folder?\n")
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&b, "build log line %d\n", i)
	}
	b.WriteString(banner)
	pane := b.String()
	if tail := sessionhost.ExtractModalTailWindow(pane); strings.Contains(tail, "trust") {
		t.Fatalf("fixture: the trust line must be outside the modal tail: %q", tail)
	}
	h, fake, hookFile := startTrustLiveTick(t, "openai", pane, "")
	awaitUnstuckAttempt(t, h, "workspace-trust-confirm", 1)
	if msg := awaitFileContent(t, hookFile); !strings.Contains(msg, "rule=workspace-trust-confirm") {
		t.Fatalf("intervention_needed lacks the trust rule: %s", msg)
	}
	time.Sleep(2200 * time.Millisecond)
	assertNothingInjected(t, h, fake, "full-screen trust")
	for _, ev := range h.Snapshot().UnstuckEvents {
		if ev.RuleID != "workspace-trust-confirm" {
			t.Fatalf("competing rule evaluated: %+v", ev)
		}
	}
	assertControlTypes(t, fake, banner, "2\n", "banner only")
}

// Claim (HS-WAKE-009): a static (non-animated), unresolved update modal is
// re-evaluated on every live tick once quiescent, so the engine's cooldown,
// max_retries and one-time exhaustion govern it: exactly max_retries (2)
// keys attempts, then one exhausted intervention_needed escalation, then
// silence over further ticks.
func TestStaticModalReachesRetriesAndExhaustionLiveTick(t *testing.T) {
	h, fake, hookFile := startTrustLiveTick(t, "openai", updateModal, rulesFile(fastUpdateSkip))
	deadline := time.Now().Add(15 * time.Second)
	var evs []sessionhost.UnstuckEvent
	for time.Now().Before(deadline) {
		evs = h.Snapshot().UnstuckEvents
		if len(evs) >= 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(evs) < 3 {
		t.Fatalf("static modal never reached exhaustion: %+v", evs)
	}
	for i, want := range []struct {
		action  string
		attempt int
	}{{unstuck.ActionKeys, 1}, {unstuck.ActionKeys, 2}, {unstuck.ActionNotifySupervisor, 2}} {
		if evs[i].RuleID != "codex-update-skip" || evs[i].Action != want.action || evs[i].Attempt != want.attempt {
			t.Fatalf("event %d: want %s attempt %d, got %+v", i, want.action, want.attempt, evs[i])
		}
	}
	if msg := awaitFileContent(t, hookFile); !strings.Contains(msg, "rule=codex-update-skip") || !strings.Contains(msg, "exhausted=true") {
		t.Fatalf("exhaustion escalation missing: %s", msg)
	}
	time.Sleep(2200 * time.Millisecond)
	if evs := h.Snapshot().UnstuckEvents; len(evs) != 3 {
		t.Fatalf("exhausted rule kept firing: %+v", evs)
	}
	if keys := fake.keys(); len(keys) != 2 || keys[0] != "2\n" || keys[1] != "2\n" {
		t.Fatalf("expected exactly two \"2\\n\" attempts, got %q", keys)
	}
}

func unstuckNoticeRecords(h *sessionhost.Host) []string {
	var ids []string
	for _, r := range h.Snapshot().Records {
		if strings.HasPrefix(r.Notice.ID, "unstuck-") {
			ids = append(ids, r.Notice.ID)
		}
	}
	return ids
}

// Claim (negative, security, HS-WAKE-009): on the live headless ticker
// (ServeListener), stdout bytes freshly appended to the exec log on every
// tick and quoting an injecting rule's trigger ("stream disconnected") never
// inject while they keep arriving, although the session reports idle: across
// several ticks each arrival is evaluated notify-only (a sentinel event per
// tick) and no injecting unstuck event or unstuck notice is recorded.
// Positive control: once the stream goes quiet, the follow-up tick with no
// new bytes (session idle, no background work) fires
// transient-stream-drop-retry exactly once and queues its "continue" notice;
// every event before it is a notify-only sentinel arrival evaluation.
func TestHeadlessTickerFreshStdoutNeverInjects(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	if err := os.WriteFile(cfg.UnstuckRulesPath, []byte(rulesFile(sentinelRule(`spoofed chunk [0-9]+`))), 0o600); err != nil {
		t.Fatal(err)
	}
	h := openHost(t, cfg)
	startTestHostServer(t, h)
	deadline := time.Now().Add(10 * time.Second)
	for h.Snapshot().InputState != sessionhost.InputIdle && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := h.Snapshot(); st.InputState != sessionhost.InputIdle || st.Mode == sessionhost.ModeInteractive {
		t.Fatalf("fixture must be an idle headless session: %+v", st.InputState)
	}
	logPath := filepath.Join(cfg.StateDir, "spoof-exec.log")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; ; i++ {
			if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				fmt.Fprintf(f, "spoofed chunk %d\nstream disconnected before completion\n", i)
				f.Close()
			}
			select {
			case <-stop:
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	awaitUnstuckAttempt(t, h, "spoof-sentinel", 3)
	close(stop)
	<-done
	for _, ev := range h.Snapshot().UnstuckEvents {
		if ev.Action != unstuck.ActionNotifySupervisor || ev.Payload != "" {
			t.Fatalf("fresh headless stdout injected: %+v", ev)
		}
	}
	if ids := unstuckNoticeRecords(h); len(ids) != 0 {
		t.Fatalf("fresh headless stdout queued notices: %v", ids)
	}

	ev := awaitUnstuckEvent(t, h, "transient-stream-drop-retry")
	if ev.Action != unstuck.ActionContinue || ev.Attempt != 1 {
		t.Fatalf("control: expected the continue rule at attempt 1, got %+v", ev)
	}
	evs := h.Snapshot().UnstuckEvents
	sentinels := 0
	for _, e := range evs {
		if e.RuleID == "transient-stream-drop-retry" {
			break
		}
		if e.RuleID != "spoof-sentinel" || e.Action != unstuck.ActionNotifySupervisor {
			t.Fatalf("control: unexpected event before the follow-up injection: %+v", e)
		}
		sentinels++
	}
	if sentinels < 3 {
		t.Fatalf("control: expected >= 3 notify-only arrival evaluations first, got %+v", evs)
	}
	if ids := unstuckNoticeRecords(h); len(ids) != 1 || !strings.HasPrefix(ids[0], "unstuck-transient-stream-drop-retry-") {
		t.Fatalf("control: expected one continue notice, got %v", ids)
	}
}

func TestHostContentSafetyQuarantinesWithoutInput(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.SeatDir = t.TempDir()
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	invalidOverride := `[{"id":"content-safety-session-poisoned","harness":"*","match":"fixture","action":"continue"}]`
	if err := os.WriteFile(cfg.UnstuckRulesPath, []byte(invalidOverride), 0600); err != nil {
		t.Fatal(err)
	}
	h := openHost(t, cfg)
	output := filepath.Join(t.TempDir(), "intervention")
	t.Setenv("DIR069_WAKE_OUTPUT", output)
	if _, err := h.AddWakeHook(sessionhost.WakeHook{
		ID: "safety", Events: []string{sessionhost.WakeEventInterventionNeeded},
		Command: `printf '%s' "$HALIGWARD_WAKE_MESSAGE" > "$DIR069_WAKE_OUTPUT"`,
	}); err != nil {
		t.Fatal(err)
	}
	runtimePath := filepath.Join(cfg.SeatDir, launchspec.RuntimeFilename)
	if err := launchspec.SaveRuntime(runtimePath, launchspec.RuntimeSnapshot{Seat: cfg.Execution, LastConversationID: "conversation-1"}); err != nil {
		t.Fatal(err)
	}
	result, ok := h.EvaluateUnstuck("Prohibited Use\nstream disconnected")
	if !ok || result.RuleID != unstuck.ContentSafetyRuleID || result.Action != unstuck.ActionNotifySupervisor ||
		result.Payload != "" || !strings.Contains(result.SuggestedAction, "up "+cfg.Execution+" --fresh --attach") ||
		strings.Contains(result.SuggestedAction, "<seat>") {
		t.Fatalf("unexpected safety classification: %+v, matched=%v", result, ok)
	}
	if _, ok := h.EvaluateUnstuck("content safety filter\nstream disconnected"); ok {
		t.Fatal("another rule fired during cooldown")
	}
	message, err := os.ReadFile(output)
	if err != nil || !strings.Contains(string(message), "event=intervention_needed") ||
		!strings.Contains(string(message), "haligward up "+cfg.Execution+" --fresh --attach") || strings.Contains(string(message), "<seat>") {
		t.Fatalf("unexpected intervention message: %q, err = %v", message, err)
	}
	rt, err := launchspec.LoadRuntime(runtimePath)
	if err != nil || rt.LastConversationID != "" || rt.QuarantinedConversationID != "conversation-1" ||
		rt.QuarantinedAt == "" || rt.QuarantinedReason != "content_safety_poisoned" {
		t.Fatalf("quarantine snapshot = %+v, err = %v", rt, err)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, launchspec.RuntimeFilename)); !os.IsNotExist(err) {
		t.Fatalf("runtime quarantine was written to the state directory: %v", err)
	}
	st := h.Snapshot()
	if len(st.Records) != 0 || len(st.PendingInteractive) != 0 || len(st.UnstuckEvents) != 1 || st.UnstuckEvents[0].Payload != "" {
		t.Fatalf("host injected input for a content safety block: %+v", st)
	}
}

func TestHostReportsQuarantineFailureAndRetriesOnTick(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.SeatDir = t.TempDir()
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	runtimePath := filepath.Join(cfg.SeatDir, launchspec.RuntimeFilename)
	if err := os.WriteFile(runtimePath, []byte("invalid runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	h := openHost(t, cfg)
	startTestHostServer(t, h)
	output := filepath.Join(t.TempDir(), "intervention")
	t.Setenv("TEST_WAKE_OUTPUT", output)
	if _, err := h.AddWakeHook(sessionhost.WakeHook{
		ID: "safety", Events: []string{sessionhost.WakeEventInterventionNeeded},
		Command: `printf '%s' "$HALIGWARD_WAKE_MESSAGE" > "$TEST_WAKE_OUTPUT"`,
	}); err != nil {
		t.Fatal(err)
	}
	result, ok := h.EvaluateUnstuck("Prohibited Use")
	if !ok || !strings.Contains(result.SuggestedAction, "runtime.json quarantine failed: ") ||
		!strings.Contains(result.SuggestedAction, "; run haligward up "+cfg.Execution+" --fresh --attach") {
		t.Fatalf("quarantine failure match: %+v, %t", result, ok)
	}
	message, err := os.ReadFile(output)
	if err != nil || !strings.Contains(string(message), "event=intervention_needed") ||
		!strings.Contains(string(message), result.SuggestedAction) || strings.Contains(string(message), "poisoned last_conversation_id quarantined") {
		t.Fatalf("quarantine failure hook = %q, %v", message, err)
	}
	if err := launchspec.SaveRuntime(runtimePath, launchspec.RuntimeSnapshot{Seat: cfg.Execution, LastConversationID: "recovered-id"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		rt, err := launchspec.LoadRuntime(runtimePath)
		if err == nil && rt.QuarantinedConversationID == "recovered-id" && rt.LastConversationID == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending quarantine was not retried: %+v, %v", rt, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if later, err := os.ReadFile(output); err != nil || string(later) != string(message) {
		t.Fatalf("retry resent the intervention hook: %q, %v", later, err)
	}
	if _, ok := h.EvaluateUnstuck("Error ID: 00000000-0000-0000-0000-000000000001"); ok {
		t.Fatal("successful quarantine retry cleared the poison latch")
	}
}

func TestStartupAttachmentsBootStatusAndSupervisionRefresh(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.UnstuckRulesPath = filepath.Join(t.TempDir(), "unstuck.json")
	if err := os.Mkdir(cfg.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.StateDir, "startup.log")
	writeLog := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	okReport := `{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","env_keys":["BOARD_ENDPOINT"]}]}`
	writeLog(okReport + "\n")
	h := openHost(t, cfg)
	snapshot := h.Snapshot()
	if snapshot.StartupAttachments == nil || snapshot.StartupAttachments.Attachments[0].EnvKeys[0] != "BOARD_ENDPOINT" {
		t.Fatalf("missing boot report: %+v", snapshot.StartupAttachments)
	}
	snapshot.StartupAttachments.Attachments[0].EnvKeys[0] = "changed"
	if h.Snapshot().StartupAttachments.Attachments[0].EnvKeys[0] != "BOARD_ENDPOINT" {
		t.Fatal("state clone shares attachment env keys")
	}
	degraded := `{"overall_status":"degraded","attachments":[{"slot":"comms","status":"degraded","provider":"fixture\u001b","error":{"code":"offline","message":"Check\nsetup","hint":"Reconnect"}},{"slot":"board","status":"ok"}]}`
	writeLog(strings.Repeat("x", 64<<10) + "\n" + okReport + "\n" + degraded + "\n" +
		`{"seat":"other","overall_status":"ok","attachments":[]}` + "\n" + `{"truncated":`)
	socket := filepath.Join(cfg.StateDir, "host.sock")
	listener, err := localipc.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- sessionhost.ServeListener(serveCtx, listener, h, time.Second) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	resp, err := sessionhost.Call(ctx, socket, sessionhost.Request{Op: "status"})
	if err != nil || resp.Code != "ok" || !sessionhost.IsDegradedAttachments(resp.State.StartupAttachments) {
		t.Fatalf("status did not refresh attachments: %+v, %v", resp, err)
	}
	report := resp.State.StartupAttachments
	want := "[WARN] DEGRADED attachments on seat `" + cfg.Execution + "` (overall=degraded):\n  - comms: degraded (provider=fixture)\n    offline: Checksetup\n    Hint: Reconnect"
	if got := sessionhost.FormatDegradedAttachmentsBanner(cfg.Execution, report); got != want {
		t.Fatalf("banner = %q, want %q", got, want)
	}
	if guide := sessionhost.RenderGuide(resp.State); !strings.Contains(guide, "**Attachments**: `degraded`") || !strings.Contains(guide, want) {
		t.Fatalf("guide missing attachments and diagnostics: %s", guide)
	}
	report.Attachments[0].Error.Message = "changed"
	if got := h.Snapshot().StartupAttachments.Attachments[0].Error.Message; got != "Checksetup" {
		t.Fatalf("host diagnostic = %q", got)
	}
	stateRaw, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	var persisted sessionhost.State
	if err != nil || json.Unmarshal(stateRaw, &persisted) != nil || !sessionhost.IsDegradedAttachments(persisted.StartupAttachments) {
		t.Fatalf("updated report was not persisted: %v", err)
	}
	writeLog(okReport + "\n")
	deadline := time.Now().Add(3 * time.Second)
	for sessionhost.IsDegradedAttachments(h.Snapshot().StartupAttachments) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if report := h.Snapshot().StartupAttachments; report == nil || report.OverallStatus != "ok" {
		t.Fatalf("supervision did not refresh the log: %+v", report)
	}
}

func TestStartupAttachmentsInputValidationAndFileBoundaries(t *testing.T) {
	ok := `{"overall_status":"ok","attachments":[{"slot":"comms","status":"ok","provider":"env","env_keys":["COMMS_ENDPOINT"]}]}`
	if report, err := sessionhost.LoadStartupAttachmentsInput(ok); err != nil || report.Attachments[0].Provider != "env" {
		t.Fatalf("inline report = %+v, err = %v", report, err)
	}
	for _, raw := range []string{
		strings.Repeat(" ", 16<<10) + ok,
		`{"overall_status":"ok","env":{"COMMS_ENDPOINT":"value"},"attachments":[]}`,
		`{"overall_status":"ok","attachments":[{"slot":"comms","status":"ok","\u0065nv":{}}]}`,
		`{"overall_status":"unknown","attachments":[]}`,
		`{"overall_status":"ok","attachments":[{"slot":"Comms","status":"ok"}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"comms","status":"unknown"}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"comms","status":"ok","env_keys":["KEY=value"]}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"comms","status":"ok","error":{"message":"` + strings.Repeat("a", 513) + `"}}]}`,
	} {
		if _, err := sessionhost.LoadStartupAttachmentsInput(raw); err == nil {
			t.Errorf("accepted unsafe report %.100q", raw)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "attachments.jsonl")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 64<<10)+"\n"+ok+"\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if report, err := sessionhost.LoadStartupAttachmentsInput(path); err != nil || report.OverallStatus != "ok" {
		t.Fatalf("JSONL report = %+v, err = %v", report, err)
	}
	if err := os.WriteFile(path, []byte(ok+"\ninvalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{path, link, fifo, dir} {
		if _, err := sessionhost.LoadStartupAttachmentsInput(input); err == nil {
			t.Errorf("accepted unsafe or malformed attachment file %q", filepath.Base(input))
		}
	}
}
