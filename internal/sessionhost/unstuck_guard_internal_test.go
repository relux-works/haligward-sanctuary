package sessionhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
	"github.com/relux-works/haligward-sanctuary/internal/unstuck"
)

// HS-WAKE-009 internal regression tests: the unstuck safety guard, the
// observation counters, the quiescence baseline and the revalidation of
// queued unstuck pastes. The host is assembled directly over a fake tmux
// backend so a counter can be moved exactly during a capture.

// guardBackend is a fake interactive backend: CaptureScreen runs onCapture
// (to move a counter mid-capture) and returns pane; keys and pastes are
// recorded.
type guardBackend struct {
	mu        sync.Mutex
	pane      string
	onCapture func()
	keys      []string
	pastes    []string
}

func (*guardBackend) Name() string                                         { return BackendTmux }
func (*guardBackend) Start(context.Context, InteractiveStartSpec) error    { return nil }
func (*guardBackend) Stop(context.Context, string) error                   { return nil }
func (*guardBackend) IsAlive(context.Context, string) bool                 { return true }
func (*guardBackend) ProcessPID(context.Context, string) int               { return 0 }
func (*guardBackend) Resize(context.Context, string, uint16, uint16) error { return nil }
func (b *guardBackend) CaptureScreen(context.Context, string) (string, error) {
	b.mu.Lock()
	hook, pane := b.onCapture, b.pane
	b.mu.Unlock()
	if hook != nil {
		hook()
	}
	return pane, nil
}
func (b *guardBackend) PasteMessage(_ context.Context, _, _, payload string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pastes = append(b.pastes, payload)
	return nil
}
func (b *guardBackend) SendKeys(_ context.Context, _, payload string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys = append(b.keys, payload)
	return nil
}
func (b *guardBackend) set(pane string, onCapture func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pane, b.onCapture = pane, onCapture
}
func (b *guardBackend) sent() (keys, pastes []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.keys...), append([]string(nil), b.pastes...)
}

// guardHost is an open, idle, interactive codex host over backend with an
// explicit (absent unless rulesJSON is set) unstuck config.
func guardHost(t *testing.T, backend InteractiveBackend, rulesJSON string) *Host {
	t.Helper()
	dir := t.TempDir()
	s, err := openStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "unstuck.json")
	if rulesJSON != "" {
		if err := os.WriteFile(rules, []byte(rulesJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	eng, err := unstuck.NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Host{store: s, ctx: ctx, cancel: cancel, kick: make(chan struct{}, 1), backend: backend, unstuckEngine: eng,
		state: State{Version: 3, Execution: "guard-exec", Adapter: "json-fixture", Epoch: 1, Mode: ModeInteractive,
			InteractiveBackend: BackendTmux, TmuxSession: "guard", Fence: "open", InputState: InputIdle,
			Selection: Selection{Vendor: "openai", Model: "model", Reasoning: "effort"}}}
	h.cfg = Config{Execution: h.state.Execution, IOTimeout: time.Second, StateDir: filepath.Join(dir, "state")}
	if err := s.write(h.state); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.close() })
	return h
}

const guardUpdateModal = "Update available\n\n1. Update now\n2. Skip\n\nEnter to confirm"

func (h *Host) editState(edit func(*State)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	edit(&h.state)
}

func TestHeadlessSplitDiagnosticKeepsPoisonLatch(t *testing.T) {
	const errorID = "Error ID: 00000000-0000-0000-0000-000000000001"
	for _, poisoned := range []bool{false, true} {
		prefix := "agent status update"
		if poisoned {
			prefix = "The prompt could not be submitted"
		}
		t.Run(prefix, func(t *testing.T) {
			h := guardHost(t, &guardBackend{}, "")
			h.state.Mode = ModeHeadless
			h.cfg.Adapter = fixtureadapters.JSON{}
			h.cfg.SeatDir = t.TempDir()
			path := filepath.Join(h.cfg.StateDir, "fixture-exec.log")
			if err := os.WriteFile(path, []byte(prefix+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			var hs headlessUnstuck
			h.superviseHeadless(ctx, &hs)
			if h.safetyPoisoned != poisoned || h.quarantinePending {
				t.Fatalf("first read latched=%t pending=%t", h.safetyPoisoned, h.quarantinePending)
			}
			if err := os.WriteFile(path, []byte(prefix+"\n"+errorID+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			h.superviseHeadless(ctx, &hs)
			if hs.pending != errorID || len(h.Snapshot().Records) != 0 {
				t.Fatalf("fresh read did not isolate the error ID: %q", hs.pending)
			}
			h.superviseHeadless(ctx, &hs)
			state := h.Snapshot()
			if !poisoned {
				if len(state.Records) != 1 || state.Records[0].Notice.Prompt != "continue" {
					t.Fatalf("unpoisoned follow-up did not enqueue continue: %+v", state.Records)
				}
				return
			}
			if len(state.Records) != 0 || len(state.UnstuckEvents) != 1 || state.UnstuckEvents[0].RuleID != unstuck.ContentSafetyRuleID {
				t.Fatalf("poisoned follow-up dispatched input: %+v, %+v", state.Records, state.UnstuckEvents)
			}
			for _, action := range []string{unstuck.ActionKeys, unstuck.ActionText, unstuck.ActionContinue} {
				res := unstuck.MatchResult{RuleID: "fixture", Action: action, Payload: "continue"}
				if h.dispatchUnstuck(ctx, res, false, nil, "", h.unstuckCountersNow()) {
					t.Errorf("poisoned host admitted direct %q dispatch", action)
				}
			}
			got, err := launchspec.LoadRuntime(filepath.Join(h.cfg.SeatDir, launchspec.RuntimeFilename))
			if err != nil || !got.IsQuarantined() {
				t.Fatalf("poisoned runtime: %+v, %v", got, err)
			}
		})
	}
}

// Claim (negative, security, HS-WAKE-009): the unstuck guard admits an open,
// running host whose counters did not move (positive control) and refuses
// each unsafe guard on its own (security stop, frozen, stop requested, a
// held, unknown or missing fence, a cancelled host, a storage error) and
// each single counter move (attach input, workload switch).
func TestUnstuckAdmittedLockedTruthTable(t *testing.T) {
	h := guardHost(t, &guardBackend{}, "")
	c := h.unstuckCountersNow()
	if !h.unstuckAdmitted(c) {
		t.Fatal("positive control: open host refused")
	}
	for _, tc := range []struct {
		name string
		edit func(h *Host)
	}{
		{"security_stopped", func(h *Host) { h.state.SecurityStopped = true }},
		{"frozen", func(h *Host) { h.state.Frozen = true }},
		{"stop_requested", func(h *Host) { h.state.StopRequested = true }},
		{"fence held", func(h *Host) { h.state.Fence = "held" }},
		{"fence unknown", func(h *Host) { h.state.Fence = "unknown" }},
		{"fence missing", func(h *Host) { h.state.Fence = "" }},
		{"storage error", func(h *Host) { h.err = os.ErrClosed }},
		{"cancelled", func(h *Host) { h.cancel() }},
		{"attach input", func(h *Host) { h.noteAttachInput() }},
		{"workload switch", func(h *Host) { h.workloadEpoch.Add(1) }},
	} {
		h := guardHost(t, &guardBackend{}, "")
		c := h.unstuckCountersNow()
		h.mu.Lock()
		tc.edit(h)
		h.mu.Unlock()
		if h.unstuckAdmitted(c) {
			t.Fatalf("%s must block unstuck evaluation and dispatch", tc.name)
		}
	}
}

// Claim (HS-WAKE-009): the quiescence baseline is stable only for an
// identical pane, PTY output sequence and counters held for at least
// unstuckQuietMin; new output (an identical redraw) restarts the window, and
// a different pane or counters are never stable.
func TestUnstuckBaselineQuietWindow(t *testing.T) {
	var b unstuckBaseline
	c := unstuckCounters{workload: 1, attachInput: 2}
	t0 := time.Now()
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	steps := []struct {
		pane   string
		seq    uint64
		c      unstuckCounters
		ms     int
		stable bool
		why    string
	}{
		{"A", 1, c, 0, false, "first capture"},
		{"A", 1, c, 100, false, "identical but not quiet long enough"},
		{"A", 1, c, 760, true, "identical for the quiet window"},
		{"A", 2, c, 800, false, "identical redraw advanced the output sequence"},
		{"A", 2, c, 1500, false, "quiet window restarts at the new output"},
		{"A", 2, c, 1560, true, "settled again"},
		{"B", 2, c, 3000, false, "pane changed"},
		{"B", 2, unstuckCounters{workload: 2, attachInput: 2}, 5000, false, "counter moved"},
	}
	for _, s := range steps {
		if got := b.observe(s.pane, s.seq, true, s.c, at(s.ms)); got != s.stable {
			t.Fatalf("%s: stable=%v, want %v", s.why, got, s.stable)
		}
	}
}

// settledBaseline is a baseline that already observed pane quiescent for
// h's current counters (no output sequence: the fake is tmux-like).
func settledBaseline(h *Host, pane string) unstuckBaseline {
	return unstuckBaseline{valid: true, pane: pane, counters: h.unstuckCountersNow(), since: time.Now().Add(-2 * unstuckQuietMin)}
}

// Claim (negative, security, HS-WAKE-009): when attach input or a workload
// switch lands during the capture, the supervision pass aborts: zero keys,
// no unstuck event (no attempt charged) and the stale baseline is discarded,
// although the baseline was already quiescent for that modal. Positive
// control: the same pass without a counter move types "2\n".
func TestSuperviseInteractiveDiscardsObservationMovedDuringCapture(t *testing.T) {
	for _, tc := range []struct {
		name string
		move func(h *Host)
	}{
		{"attach input", func(h *Host) { h.noteAttachInput() }},
		{"workload switch", func(h *Host) { h.workloadEpoch.Add(1) }},
	} {
		fake := &guardBackend{}
		h := guardHost(t, fake, "")
		base := settledBaseline(h, guardUpdateModal)
		fake.set(guardUpdateModal, func() { tc.move(h) })
		h.superviseInteractive(context.Background(), &base)
		if keys, _ := fake.sent(); len(keys) != 0 {
			t.Fatalf("%s: typed %q", tc.name, keys)
		}
		if evs := h.Snapshot().UnstuckEvents; len(evs) != 0 {
			t.Fatalf("%s: charged %+v", tc.name, evs)
		}
		if base.valid {
			t.Fatalf("%s: stale baseline kept", tc.name)
		}
	}
	fake := &guardBackend{}
	h := guardHost(t, fake, "")
	base := settledBaseline(h, guardUpdateModal)
	fake.set(guardUpdateModal, nil)
	h.superviseInteractive(context.Background(), &base)
	if keys, _ := fake.sent(); len(keys) != 1 || keys[0] != "2\n" {
		t.Fatalf("positive control: expected exactly \"2\\n\", got %q", keys)
	}
}

// Claim (negative, security, HS-WAKE-009): a security-stopped, frozen,
// stop-requested or fenced host neither charges nor dispatches an unstuck
// match on a quiescent modal with injection allowed: zero keys and no event.
// Positive control: once the guard is open again the same call types "2\n"
// at attempt 1 (the refused calls consumed no retry).
func TestEvaluateUnstuckRefusesGuardedHost(t *testing.T) {
	fake := &guardBackend{}
	h := guardHost(t, fake, "")
	win := ExtractModalTailWindow(guardUpdateModal)
	for _, tc := range []struct {
		name string
		set  func(*State, bool)
	}{
		{"security_stopped", func(s *State, on bool) { s.SecurityStopped = on }},
		{"frozen", func(s *State, on bool) { s.Frozen = on }},
		{"stop_requested", func(s *State, on bool) { s.StopRequested = on }},
		{"fence held", func(s *State, on bool) {
			s.Fence = "open"
			if on {
				s.Fence = "held"
			}
		}},
	} {
		h.editState(func(s *State) { tc.set(s, true) })
		if res, ok := h.evaluateUnstuck(win, guardUpdateModal, true, true, h.unstuckCountersNow()); ok {
			t.Fatalf("%s: evaluated %+v", tc.name, res)
		}
		h.editState(func(s *State) { tc.set(s, false) })
	}
	if keys, _ := fake.sent(); len(keys) != 0 {
		t.Fatalf("guarded host typed %q", keys)
	}
	if evs := h.Snapshot().UnstuckEvents; len(evs) != 0 {
		t.Fatalf("guarded host charged %+v", evs)
	}
	res, ok := h.evaluateUnstuck(win, guardUpdateModal, true, true, h.unstuckCountersNow())
	if keys, _ := fake.sent(); !ok || res.RuleID != "codex-update-skip" || res.Attempt != 1 || len(keys) != 1 || keys[0] != "2\n" {
		t.Fatalf("positive control: ok=%v res=%+v keys=%q", ok, res, keys)
	}
}

const streamDropPane = "stream disconnected before completion\n\n❯ "

func pendingSources(h *Host) []string {
	var out []string
	for _, it := range h.Snapshot().PendingInteractive {
		out = append(out, it.Source)
	}
	return out
}

// Claim (negative, security, HS-WAKE-009): at flush time every queued
// "unstuck:*" paste is revalidated and a stale one is discarded instead of
// typed: attach input or a workload switch during the flush capture, a rule
// that no longer matches the prompt's status window, a missing binding (an
// item queued without one, as after a restart), a workspace-trust prompt
// visible on the screen, and a blank capture (never treated as ready) all
// drop it with zero pastes; an item from another source survives the blank
// capture. A stale or guarded observation is refused at enqueue time.
// Positive control: a fresh binding on the same ready prompt is pasted.
func TestFlushDiscardsStaleUnstuckPastes(t *testing.T) {
	const rule = "transient-stream-drop-retry"
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		move func(h *Host)
	}{
		{"attach input", func(h *Host) { h.noteAttachInput() }},
		{"workload switch", func(h *Host) { h.workloadEpoch.Add(1) }},
	} {
		fake := &guardBackend{}
		h := guardHost(t, fake, "")
		fake.set(streamDropPane, func() { tc.move(h) })
		if err := h.enqueueUnstuckInteractive(ctx, rule, "continue", h.unstuckCountersNow()); err != nil {
			t.Fatalf("%s: fresh observation refused at enqueue: %v", tc.name, err)
		}
		if _, pastes := fake.sent(); len(pastes) != 0 {
			t.Fatalf("%s: pasted %q", tc.name, pastes)
		}
		if src := pendingSources(h); len(src) != 0 {
			t.Fatalf("%s: stale paste kept: %v", tc.name, src)
		}
	}

	fake := &guardBackend{}
	h := guardHost(t, fake, "")
	fake.set(streamDropPane, nil)
	h.enqueueUnstuckInteractive(ctx, "security-review-refusal-reframe", "reframe", h.unstuckCountersNow())
	if _, err := h.EnqueueInteractive(ctx, unstuckSourcePrefix+rule, "continue"); err != nil {
		t.Fatal(err)
	}
	for _, prompt := range []string{"Do you trust the files in this folder?", "Safety policy violation"} {
		fake.set(prompt+"\n"+streamDropPane, nil)
		h.enqueueUnstuckInteractive(ctx, rule, "continue", h.unstuckCountersNow())
	}
	if _, pastes := fake.sent(); len(pastes) != 0 {
		t.Fatalf("unmatched, unbound or notify-only screen allowed a paste: %q", pastes)
	}
	if src := pendingSources(h); len(src) != 0 {
		t.Fatalf("stale pastes kept: %v", src)
	}

	stale := h.unstuckCountersNow()
	h.noteAttachInput()
	if h.enqueueUnstuckInteractive(ctx, rule, "continue", stale) == nil {
		t.Fatal("stale observation queued")
	}
	h.editState(func(s *State) { s.SecurityStopped = true })
	if h.enqueueUnstuckInteractive(ctx, rule, "continue", h.unstuckCountersNow()) == nil {
		t.Fatal("observation queued on a security-stopped host")
	}
	h.editState(func(s *State) { s.SecurityStopped = false })

	fake.set("", nil)
	if _, err := h.EnqueueInteractive(ctx, "goal", "keep me"); err != nil {
		t.Fatal(err)
	}
	h.enqueueUnstuckInteractive(ctx, rule, "continue", h.unstuckCountersNow())
	if src := pendingSources(h); len(src) != 1 || src[0] != "goal" {
		t.Fatalf("blank capture: expected only the goal item left, got %v", src)
	}
	if _, pastes := fake.sent(); len(pastes) != 0 {
		t.Fatalf("pasted into a blank capture: %q", pastes)
	}
	h.editState(func(s *State) { s.PendingInteractive = nil })

	fake.set(streamDropPane, nil)
	if h.enqueueUnstuckInteractive(ctx, rule, "continue", h.unstuckCountersNow()) != nil {
		t.Fatal("positive control refused")
	}
	if _, pastes := fake.sent(); len(pastes) != 1 || pastes[0] != "continue" {
		t.Fatalf("positive control: expected one \"continue\" paste, got %q", pastes)
	}
	if src := pendingSources(h); len(src) != 0 || len(h.unstuckBindings) != 0 {
		t.Fatalf("positive control: queue %v bindings %v", src, h.unstuckBindings)
	}
}

func TestUnstuckCapacityRefusalKeepsPriorBinding(t *testing.T) {
	h := guardHost(t, &guardBackend{}, "")
	const rule = "fixture"
	counters := h.unstuckCountersNow()
	h.state.PendingInteractive = []InteractiveQueueItem{{ID: "prior", Source: unstuckSourcePrefix + rule, Prompt: "old"}}
	h.unstuckBindings = map[string]unstuckBinding{"prior": {ruleID: rule, counters: counters}}
	if err := h.store.write(h.state); err != nil {
		t.Fatal(err)
	}
	err := h.enqueueUnstuckInteractive(context.Background(), rule, strings.Repeat("x", MAX_ADMISSION_STATE_BYTES), counters)
	if err != errStateCapacityExceeded || len(h.unstuckBindings) != 1 || h.unstuckBindings["prior"].ruleID != rule ||
		len(h.state.PendingInteractive) != 1 || h.state.PendingInteractive[0].ID != "prior" || h.err != nil {
		t.Fatalf("capacity refusal changed the prior binding: %v", err)
	}
}

// Claim (HS-WAKE-007/009): the full-screen trust scan wins over a clipped
// window: with a trust prompt 20 lines above a codex update banner (whose
// 16-line tail alone resolves to the codex-update-skip keys rule) the pass
// records only the notify-only trust rule and types nothing.
func TestEvaluateUnstuckFullScreenTrustPrecedence(t *testing.T) {
	var b strings.Builder
	b.WriteString("Do you trust the files in this folder?\n")
	for i := 1; i <= 20; i++ {
		b.WriteString("build log line\n")
	}
	b.WriteString("Update available\n1. Update now\n2. Skip\nEnter to confirm")
	pane := b.String()
	win := ExtractModalTailWindow(pane)
	if strings.Contains(win, "trust") {
		t.Fatal("fixture: the trust line must be outside the modal tail")
	}
	fake := &guardBackend{}
	h := guardHost(t, fake, "")
	if res, ok := h.unstuckEngine.Test("codex", win); !ok || res.RuleID != "codex-update-skip" {
		t.Fatalf("fixture: the tail alone must resolve to codex-update-skip, got ok=%v %+v", ok, res)
	}
	res, ok := h.evaluateUnstuck(win, pane, true, true, h.unstuckCountersNow())
	if !ok || res.RuleID != "workspace-trust-confirm" || res.Action != unstuck.ActionNotifySupervisor || res.Payload != "" {
		t.Fatalf("expected notify-only workspace-trust-confirm, got ok=%v %+v", ok, res)
	}
	if keys, _ := fake.sent(); len(keys) != 0 {
		t.Fatalf("typed %q", keys)
	}
}
