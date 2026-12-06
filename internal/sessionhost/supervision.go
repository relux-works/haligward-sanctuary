package sessionhost

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/goal"
	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/runner"
	"github.com/relux-works/haligward-sanctuary/internal/unstuck"
)

func (h *Host) RunnerPID() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.runnerPID
}

func (h *Host) SetRunnerPID(pid int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.runnerPID = pid
	if h.ctx.Err() == nil && h.err == nil && h.state.RunnerPID != pid {
		next := cloneState(h.state)
		next.RunnerPID = pid
		next.RunnerStartedAt = processStartedAtToken(pid)
		_ = h.persistLocked(next)
	}
}

func (h *Host) SelfToken() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.selfToken
}

func (h *Host) VerifySelfToken(tok string) bool {
	h.mu.Lock()
	expected := h.selfToken
	h.mu.Unlock()
	if tok == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func (h *Host) canMutateGoalsLocked(isSelf bool) bool {
	if h.state.Features != nil && !h.state.Features.GoalChain {
		return false
	}
	if isSelf {
		if h.state.Features != nil {
			return h.state.Features.AgentSelfGoals
		}
		return true
	}
	if h.state.AccessMode == AccessLocked {
		return false
	}
	if h.state.Features != nil {
		return h.state.Features.ExternalGoals
	}
	return true
}

func (h *Host) AddBackgroundTask(delta int) int {
	if h.goalCtrl == nil {
		return 0
	}
	return h.goalCtrl.AddBackgroundTask(delta)
}

func (h *Host) SetGoal(spec goal.Spec) (goal.Status, error) {
	return h.SetGoalWithAuth(spec, spec.SelfGoal)
}

func (h *Host) SetGoalWithAuth(spec goal.Spec, isSelf bool) (goal.Status, error) {
	h.goalMu.Lock()
	defer h.goalMu.Unlock()
	h.mu.Lock()
	if h.ctx.Err() != nil || h.err != nil {
		h.mu.Unlock()
		return goal.Status{}, errors.New("host_unavailable")
	}
	if h.state.StopRequested || h.state.SecurityStopped {
		h.mu.Unlock()
		return goal.Status{}, errors.New("session_stopped")
	}
	if !h.canMutateGoalsLocked(isSelf) {
		h.mu.Unlock()
		return goal.Status{}, ErrAccessLocked
	}
	spec.SelfGoal = isSelf || spec.SelfGoal
	prior := h.goalCtrl.Snapshot()
	st, err := h.goalCtrl.Set(spec)
	if err != nil {
		h.mu.Unlock()
		return goal.Status{}, err
	}
	next := cloneState(h.state)
	stCopy := st
	next.Goal = &stCopy
	if err := h.persistAdmissionLocked(next); err != nil {
		if errors.Is(err, errStateCapacityExceeded) {
			h.goalCtrl.Restore(prior)
		}
		h.mu.Unlock()
		return goal.Status{}, err
	}
	h.mu.Unlock()
	h.wake()
	return st, nil
}

func (h *Host) ClearGoal() (goal.Status, error) {
	return h.ClearGoalWithAuth(false)
}

func (h *Host) ClearGoalWithAuth(isSelf bool) (goal.Status, error) {
	h.goalMu.Lock()
	defer h.goalMu.Unlock()
	h.mu.Lock()
	if h.ctx.Err() != nil || h.err != nil {
		h.mu.Unlock()
		return goal.Status{}, errors.New("host_unavailable")
	}
	if !h.canMutateGoalsLocked(isSelf) {
		h.mu.Unlock()
		return goal.Status{}, ErrAccessLocked
	}
	st := h.goalCtrl.Clear()
	next := cloneState(h.state)
	next.Goal = nil
	if err := h.persistLocked(next); err != nil {
		h.mu.Unlock()
		return goal.Status{}, err
	}
	h.mu.Unlock()
	return st, nil
}

func (h *Host) AdvanceGoal(ctx context.Context) (goal.Status, error) {
	return h.AdvanceGoalWithAuth(ctx, true)
}

func (h *Host) AdvanceGoalWithAuth(ctx context.Context, isSelf bool) (goal.Status, error) {
	h.goalMu.Lock()
	defer h.goalMu.Unlock()
	h.mu.Lock()
	if h.ctx.Err() != nil || h.err != nil {
		h.mu.Unlock()
		return goal.Status{}, errors.New("host_unavailable")
	}
	if !h.canMutateGoalsLocked(isSelf) {
		h.mu.Unlock()
		return goal.Status{}, ErrAccessLocked
	}
	workDir := h.cfg.Workspace
	h.mu.Unlock()

	prior := h.goalCtrl.Snapshot()
	prompt, shouldNudge, st, err := h.goalCtrl.Advance(ctx, workDir)
	if err != nil {
		return st, err
	}
	h.mu.Lock()
	next := h.state
	next.Goal = &st
	err = h.persistLocked(next)
	if errors.Is(err, errStateCapacityExceeded) {
		h.goalCtrl.Restore(prior)
		st = prior
	}
	h.mu.Unlock()
	if err != nil {
		return st, err
	}

	if shouldNudge && prompt != "" {
		nudgeID := fmt.Sprintf("%s-step-%d", st.Spec.ID, st.CurrentIndex+1)
		_, _ = h.enqueueNotice(Notice{ID: nudgeID, Prompt: prompt}, true)
	}
	return st, nil
}

func (h *Host) GoalStatus() goal.Status {
	h.goalMu.Lock()
	defer h.goalMu.Unlock()
	if h.goalCtrl == nil {
		return goal.Status{State: goal.StatusInactive}
	}
	return h.goalCtrl.Snapshot()
}

// StepGoal evaluates the Quiescence-Aware Goal Controller and registered WakeHooks once.
func (h *Host) StepGoal(ctx context.Context) (bool, goal.Status, error) {
	if h.goalCtrl == nil {
		return false, goal.Status{State: goal.StatusInactive}, nil
	}
	h.reconcileAppliedFixtureRecords(ctx)
	h.mu.Lock()
	if h.ctx.Err() != nil || h.err != nil {
		h.mu.Unlock()
		return false, goal.Status{}, errors.New("host_unavailable")
	}
	if h.state.Frozen {
		h.mu.Unlock()
		return false, h.goalCtrl.Snapshot(), nil
	}
	hasQueued := false
	for _, r := range h.state.Records {
		if r.State == "queued" {
			hasQueued = true
			break
		}
	}
	if hasQueued && h.state.Fence == "open" && h.runnerPID > 0 && goal.CountDescendantProcesses(h.runnerPID) == 0 {
		h.wake()
	}
	idle := h.state.InputState == InputIdle && h.state.Fence == "open" && !h.state.StopRequested && !h.state.SecurityStopped
	for _, r := range h.state.Records {
		if r.State == "queued" || r.State == "unknown" {
			idle = false
			break
		}
	}
	pid := h.runnerPID
	execID := h.state.Execution
	rSock := h.cfg.Socket
	workDir := h.cfg.Workspace
	seq := h.state.Sequence
	goalEnabled := h.state.Features == nil || h.state.Features.GoalChain
	hasHooks := (h.wakeHooksEnabledLocked() && len(h.state.WakeHooks) > 0) || len(h.state.Reminders) > 0 || h.state.RevertOnEvent != ""
	h.mu.Unlock()

	if pid == 0 && rSock != "" {
		if rc, derr := runner.Dial(ctx, rSock); derr == nil {
			if rstat, rerr := rc.Call(ctx, runner.Request{Op: "status", Execution: execID}); rerr == nil && rstat.PID > 0 {
				pid = rstat.PID
				h.SetRunnerPID(pid)
			}
			_ = rc.Close()
		}
	}

	h.goalMu.Lock()
	prior := h.goalCtrl.Snapshot()
	if prior.State != goal.StatusActive || !goalEnabled {
		h.goalMu.Unlock()
		if hasHooks && idle {
			bg := h.goalCtrl.AddBackgroundTask(0) + goal.CountDescendantProcesses(pid)
			if bg == 0 {
				h.FireWakeHooks(ctx, WakeEventQuiescent, fmt.Sprintf("quiescent-seq-%d", seq), "idle_no_bg")
			}
		}
		return false, prior, nil
	}

	prevState := prior.State
	prevIdx := prior.CurrentIndex
	prompt, shouldNudge, st := h.goalCtrl.Step(ctx, goal.Observation{
		InputIdle: idle,
		RunnerPID: pid,
		WorkDir:   workDir,
		Now:       time.Now(),
	})

	h.mu.Lock()
	next := h.state
	next.Goal = &st
	next.BackgroundWork = st.ActiveBackgroundWork
	err := h.persistLocked(next)
	if errors.Is(err, errStateCapacityExceeded) {
		h.goalCtrl.Restore(prior)
		st = prior
	}
	h.mu.Unlock()
	h.goalMu.Unlock()
	if err != nil {
		return false, st, err
	}

	if hasHooks {
		if (st.State == goal.StatusCompleted || st.State == goal.StatusSatisfied) && prevState != st.State {
			h.FireWakeHooks(ctx, WakeEventGoalCompleted, fmt.Sprintf("goal-completed-%s", st.Spec.ID), st.Spec.Objective)
		} else if st.State == goal.StatusExhausted && prevState != goal.StatusExhausted {
			h.FireWakeHooks(ctx, WakeEventGoalStalled, fmt.Sprintf("goal-stalled-%s-%d", st.Spec.ID, st.CurrentIndex), st.LastReason)
		} else if st.CurrentIndex > prevIdx {
			h.FireWakeHooks(ctx, WakeEventGoalStep, fmt.Sprintf("goal-step-%s-%d", st.Spec.ID, st.CurrentIndex), st.Spec.Objective)
		}
		if idle && st.ActiveBackgroundWork == 0 && st.LastReason != "waiting_grace_period" && st.LastReason != "nudge_cooldown" {
			h.FireWakeHooks(ctx, WakeEventQuiescent, fmt.Sprintf("quiescent-goal-%s-step-%d", st.Spec.ID, st.CurrentIndex), "quiescent")
		}
	}

	if shouldNudge && prompt != "" {
		h.mu.Lock()
		interactiveActive := h.isInteractiveActiveLocked()
		h.mu.Unlock()
		if interactiveActive || h.HasWaitSubscribers() {
			_, err := h.EnqueueInteractive(ctx, "goal", prompt)
			return err == nil, st, err
		}
		nudgeID := fmt.Sprintf("%s-s%d-nudge-%d", st.Spec.ID, st.CurrentIndex+1, st.NudgesSent)
		if _, err := h.enqueueNotice(Notice{ID: nudgeID, Prompt: prompt}, true); err != nil {
			return false, st, err
		}
		return true, st, nil
	}
	return false, st, nil
}

// noteAttachInput records attached-user input: an unstuck observation or a
// queued unstuck paste taken before it is stale (HS-WAKE-009).
func (h *Host) noteAttachInput() { h.attachInputSeq.Add(1) }

// unstuckCounters (HS-WAKE-009) bind an unstuck observation to the workload
// and the attached-user input it was captured under.
type unstuckCounters struct {
	workload    uint64
	attachInput uint64
}

func (h *Host) unstuckCountersNow() unstuckCounters {
	return unstuckCounters{workload: h.workloadEpoch.Load(), attachInput: h.attachInputSeq.Load()}
}

// unstuckBinding is the observation a queued "unstuck:*" item was derived from.
type unstuckBinding struct {
	ruleID   string
	counters unstuckCounters
}

// unstuckSourcePrefix is the queue source prefix of unstuck-originated items.
const unstuckSourcePrefix = "unstuck:"

// unstuckQuietMin is the minimum time a capture must stay identical, with no
// PTY output and no counter move, before it counts as quiescent (HS-WAKE-009).
// It is below the 1 s ticker period, so an identical capture on the next tick
// settles, while a child that keeps redrawing never does.
const unstuckQuietMin = 750 * time.Millisecond

// unstuckAdmittedLocked is the HS-WAKE-009 guard, checked under h.mu right
// before an unstuck attempt is charged and again right before any key,
// queued paste or notice is dispatched: host available, not
// security-stopped, not frozen, no stop requested, fence open, and no
// observation counter moved since c was sampled.
func (h *Host) unstuckAdmittedLocked(c unstuckCounters) bool {
	return h.ctx.Err() == nil && h.err == nil && !h.state.Frozen && !h.state.StopRequested &&
		!h.state.SecurityStopped && h.state.Fence == "open" && h.unstuckCountersNow() == c
}

func (h *Host) unstuckAdmitted(c unstuckCounters) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.unstuckAdmittedLocked(c)
}

// unstuckBaseline is the supervision ticker's HS-WAKE-009 quiescence
// baseline: the previous capture, the PTY output sequence and counters
// sampled before it, and when this exact observation was first seen.
type unstuckBaseline struct {
	valid     bool
	pane      string
	outputSeq uint64
	hasSeq    bool
	counters  unstuckCounters
	since     time.Time
}

// observe records a capture and reports whether it is quiescent: identical
// pane, output sequence (native PTY only; tmux falls back to pane equality)
// and counters for at least unstuckQuietMin. Any difference restarts it.
func (b *unstuckBaseline) observe(pane string, seq uint64, hasSeq bool, c unstuckCounters, now time.Time) bool {
	if b.valid && b.pane == pane && b.hasSeq == hasSeq && b.outputSeq == seq && b.counters == c {
		return now.Sub(b.since) >= unstuckQuietMin
	}
	*b = unstuckBaseline{valid: true, pane: pane, outputSeq: seq, hasSeq: hasSeq, counters: c, since: now}
	return false
}

// outputSequencer is implemented by backends that expose PTY output
// activity (native); tmux falls back to pane equality.
type outputSequencer interface {
	OutputSeq(sessionID string) (uint64, bool)
}

// superviseInteractive runs one HS-WAKE-009 supervision pass over the
// interactive pane. Counters and the output sequence are sampled before the
// capture; if a counter moved during it (attach input, a workload switch)
// the capture and the baseline are discarded. Every tick evaluates the
// rules (cooldown, max_retries and one-time exhaustion are the engine's), so
// a static unresolved modal is retried and escalated.
func (h *Host) superviseInteractive(ctx context.Context, base *unstuckBaseline) {
	counters := h.unstuckCountersNow()
	backend := h.InteractiveBackend()
	sessID := h.InteractiveSessionID()
	var seq uint64
	hasSeq := false
	if sequencer, ok := backend.(outputSequencer); ok {
		seq, hasSeq = sequencer.OutputSeq(sessID)
	}
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	pane, err := backend.CaptureScreen(cctx, sessID)
	cancel()
	if err != nil || pane == "" || h.unstuckCountersNow() != counters {
		*base = unstuckBaseline{}
		return
	}
	stable := base.observe(pane, seq, hasSeq, counters, time.Now())
	if win, onlyModal, allowInject, scan := supervisionScan(pane, stable); scan {
		h.evaluateUnstuck(win, pane, onlyModal, allowInject, counters)
	}
}

// headlessUnstuck is the supervision ticker's HS-WAKE-009 follow-up-tick
// gate for raw headless output.
type headlessUnstuck struct {
	pending  string
	counters unstuckCounters
}

// superviseHeadless evaluates newly appended raw headless output. The tick
// that sees new bytes evaluates them notify-only; the window may inject only
// on the follow-up tick, and only when no further bytes arrived, no counter
// moved and the session is quiescent (headlessQuiescent).
func (h *Host) superviseHeadless(ctx context.Context, hs *headlessUnstuck) {
	counters := h.unstuckCountersNow()
	win, fresh := h.readHeadlessOutput(ctx)
	if fresh {
		hs.pending, hs.counters = win, counters
		if win != "" {
			h.evaluateUnstuck(win, "", false, false, counters)
		}
		return
	}
	win, hs.pending = hs.pending, ""
	if win == "" || counters != hs.counters || !h.headlessQuiescent() {
		return
	}
	h.evaluateUnstuck(win, "", false, true, counters)
}

// headlessQuiescent reports trusted idle evidence for a headless session:
// input idle, no queued or in-doubt record, and no registered background
// task or runner descendant process.
func (h *Host) headlessQuiescent() bool {
	h.mu.Lock()
	idle := h.state.InputState == InputIdle
	for _, r := range h.state.Records {
		if r.State == "queued" || r.State == "unknown" {
			idle = false
			break
		}
	}
	pid := h.runnerPID
	ctrl := h.goalCtrl
	h.mu.Unlock()
	if !idle {
		return false
	}
	bg := 0
	if ctrl != nil {
		bg += ctrl.AddBackgroundTask(0)
	}
	if pid > 1 {
		bg += goal.CountDescendantProcesses(pid)
	}
	return bg == 0
}

// supervisionScan picks the window, scan mode and HS-WAKE-009 injection
// permission for a captured interactive pane. paneStable reports that the
// pane is quiescent (unstuckBaseline.observe). Only a quiescent modal or a
// quiescent empty prompt may inject; raw text with no prompt marker
// (no_prompt_found) is notify-only; generation, user-typing and blank
// states are not scanned (empty window).
func supervisionScan(pane string, paneStable bool) (win string, onlyModal, allowInject, scan bool) {
	ready, reason := IsInputReady(pane)
	switch {
	case ready:
		return ExtractActiveStatusWindow(pane), false, paneStable, true
	case reason == "modal_menu":
		return ExtractModalTailWindow(pane), true, paneStable, true
	case reason == "no_prompt_found":
		return ExtractModalTailWindow(pane), true, false, true
	}
	return "", false, false, false
}

// EvaluateUnstuck checks output text against the hot-reloadable unstuck rules
// and records/dispatches the matching action if triggered.
func (h *Host) EvaluateUnstuck(text string) (unstuck.MatchResult, bool) {
	return h.EvaluateUnstuckWithMode(text, false)
}

// EvaluateUnstuckWithMode evaluates unstuck rules (optionally restricted to modal-eligible
// rules when IsTmuxInputReady is false), performs any configured auto-poke, and fires
// WakeEventUnstuck / WakeEventInterventionNeeded hooks to subscribed supervisors.
func (h *Host) EvaluateUnstuckWithMode(text string, onlyModal bool) (unstuck.MatchResult, bool) {
	return h.EvaluateUnstuckGated(text, onlyModal, true)
}

// EvaluateUnstuckGated is EvaluateUnstuckWithMode with the HS-WAKE-009
// anti-terminal-spoofing gate. allowInject must be true only for a confirmed
// blocked or quiescent screen; when false, input-injecting rules
// (keys/text/continue) are skipped by the engine and, as defense in depth,
// nothing is sent to the backend, the interactive queue or the notice
// mailbox. Notify-only rules still record and escalate. The observation is
// bound to the counters at call time and the safety guards apply.
func (h *Host) EvaluateUnstuckGated(text string, onlyModal, allowInject bool) (unstuck.MatchResult, bool) {
	return h.evaluateUnstuck(text, "", onlyModal, allowInject, h.unstuckCountersNow())
}

// unstuckHarnessLocked resolves the harness the unstuck rules are matched for.
func (h *Host) unstuckHarnessLocked() string {
	harness := h.state.Adapter
	if h.state.Selection.Vendor != "" {
		switch strings.ToLower(h.state.Selection.Vendor) {
		case "anthropic":
			if harness == "" || harness == "json-fixture" {
				harness = "claude"
			}
		case "openai":
			if harness == "" || harness == "json-fixture" {
				harness = "codex"
			}
		}
	}
	return harness
}

// evaluateUnstuck evaluates window (cut from the full visible screen, ""
// when there is none) for an observation bound to counters. Nothing is
// charged unless unstuckAdmittedLocked holds under h.mu; the guard is
// rechecked right before any key, queued paste or notice, and a refused
// dispatch records no event (nothing was typed).
func (h *Host) evaluateUnstuck(window, screen string, onlyModal, allowInject bool, counters unstuckCounters) (unstuck.MatchResult, bool) {
	if h.unstuckEngine == nil || (window == "" && screen == "") {
		return unstuck.MatchResult{}, false
	}
	h.mu.Lock()
	if !h.unstuckAdmittedLocked(counters) || (h.state.Features != nil && !h.state.Features.AutoUnstuck) {
		h.mu.Unlock()
		return unstuck.MatchResult{}, false
	}
	harness := h.unstuckHarnessLocked()
	if window == "" && !h.unstuckEngine.SafetyVisible(harness, screen) {
		h.mu.Unlock()
		return unstuck.MatchResult{}, false
	}
	interactiveActive := h.isInteractiveActiveLocked()
	backendName := h.effectiveInteractiveBackendLocked()
	backend := h.interactiveBackendLocked()
	sessID := h.interactiveSessionIDForLocked(backendName)
	tmuxSess := h.state.TmuxSession
	execID := h.state.Execution
	// Charged under h.mu so the guard above still holds (lock order: h.mu,
	// then the engine's own lock).
	safetySeen := h.unstuckEngine.SafetyVisible(harness, screen) || h.unstuckEngine.SafetyVisible(harness, window)
	res, ok := h.unstuckEngine.EvaluateScreen(harness, window, screen, onlyModal, allowInject && !h.safetyPoisoned, time.Now())
	poisoned := ok && res.RuleID == unstuck.ContentSafetyRuleID
	if poisoned || safetySeen {
		h.safetyPoisoned = true
		h.quarantinePending = true
	}
	h.mu.Unlock()
	if !ok {
		if safetySeen {
			_ = h.retryPendingQuarantine()
		}
		return unstuck.MatchResult{}, false
	}
	if poisoned {
		if err := h.retryPendingQuarantine(); err != nil {
			res.SuggestedAction = fmt.Sprintf("runtime.json quarantine failed: %v; run haligward up %s --fresh --attach", err, execID)
		} else {
			res.SuggestedAction = strings.ReplaceAll(res.SuggestedAction, "<seat>", execID)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), h.cfg.IOTimeout)
	defer cancel()

	if allowInject && !res.Exhausted && unstuck.IsInputInjecting(res.Action) &&
		!h.dispatchUnstuck(ctx, res, interactiveActive, backend, sessID, counters) {
		return unstuck.MatchResult{}, false
	}

	ev := UnstuckEvent{
		RuleID:    res.RuleID,
		Action:    res.Action,
		Payload:   res.Payload,
		Attempt:   res.Attempt,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	h.mu.Lock()
	if h.ctx.Err() == nil && h.err == nil {
		next := cloneState(h.state)
		h.recordUnstuckLocked(&next, ev)
		_ = h.persistLocked(next)
	}
	h.mu.Unlock()

	text := window
	if screen != "" {
		text = screen
	}
	excerpt := strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if len(excerpt) > 360 {
		excerpt = excerpt[len(excerpt)-360:]
	}
	detail := fmt.Sprintf("session=%s tmux=%s rule=%s attempt=%d action=%s exhausted=%v matched=%q suggested_action=%q excerpt=%q",
		execID, tmuxSess, res.RuleID, res.Attempt, res.Action, res.Exhausted, res.MatchedText, res.SuggestedAction, excerpt)
	triggerBase := fmt.Sprintf("%s-%d-ex-%v-%d", res.RuleID, res.Attempt, res.Exhausted, time.Now().UnixNano())
	h.FireWakeHooks(ctx, WakeEventUnstuck, "unstuck-"+triggerBase, detail)
	if res.NotifySupervisor || res.Exhausted || res.Action == unstuck.ActionNotifySupervisor {
		h.FireWakeHooks(ctx, WakeEventInterventionNeeded, "intervention-"+triggerBase, detail)
	}
	return res, true
}

func (h *Host) retryPendingQuarantine() error {
	h.quarantineMu.Lock()
	defer h.quarantineMu.Unlock()
	h.mu.Lock()
	pending, seat := h.quarantinePending, h.state.Execution
	h.mu.Unlock()
	if !pending {
		return nil
	}
	if err := launchspec.QuarantineRuntimeConversation(h.cfg.SeatDir, seat, "content_safety_poisoned", time.Now()); err != nil {
		return err
	}
	h.mu.Lock()
	h.quarantinePending = false
	h.mu.Unlock()
	return nil
}

// dispatchUnstuck delivers an injecting match after rechecking the
// HS-WAKE-009 guard for counters: keys go straight to the interactive
// backend (modal dialogs hide the input prompt), text/continue join the
// interactive queue bound to the observation, and headless sessions get an
// internal notice. It reports false when the guard refused the dispatch.
func (h *Host) dispatchUnstuck(ctx context.Context, res unstuck.MatchResult, interactiveActive bool, backend InteractiveBackend, sessID string, counters unstuckCounters) bool {
	switch {
	case interactiveActive && res.Action != unstuck.ActionKeys:
		return h.enqueueUnstuckInteractive(ctx, res.RuleID, strings.TrimSuffix(res.Payload, "\n"), counters) == nil
	case interactiveActive:
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.safetyPoisoned || !h.unstuckAdmittedLocked(counters) {
			return false
		}
		keyPayload := res.Payload
		if !strings.HasSuffix(keyPayload, "\n") && !strings.HasSuffix(keyPayload, ">") {
			keyPayload += "\n"
		}
		_ = backend.SendKeys(ctx, sessID, keyPayload)
	default:
		noticeID := fmt.Sprintf("unstuck-%s-%d-%d", res.RuleID, res.Attempt, time.Now().UnixNano())
		_, err := h.enqueueNoticeWithGuard(Notice{ID: noticeID, Prompt: res.Payload}, true, &counters)
		return err == nil
	}
	return true
}

// enqueueUnstuckInteractive queues an unstuck text/continue prompt bound to
// the observation counters (HS-WAKE-009) and attempts a flush. It is refused
// unless unstuckAdmittedLocked still holds under h.mu. A queued copy
// from an older observation of the same rule is replaced; a prompt already
// queued by another source is kept (dedupe).
func (h *Host) enqueueUnstuckInteractive(ctx context.Context, ruleID, prompt string, counters unstuckCounters) error {
	prompt = strings.TrimSpace(prompt)
	source := unstuckSourcePrefix + ruleID
	h.mu.Lock()
	if h.safetyPoisoned || !h.unstuckAdmittedLocked(counters) {
		h.mu.Unlock()
		return errors.New("unstuck_observation_stale")
	}
	if prompt == "" {
		h.mu.Unlock()
		return nil
	}
	next := cloneState(h.state)
	q := make([]InteractiveQueueItem, 0, len(next.PendingInteractive)+1)
	dup := false
	for _, it := range next.PendingInteractive {
		if it.Source == source {
			continue
		}
		dup = dup || it.Prompt == prompt
		q = append(q, it)
	}
	bindings := make(map[string]unstuckBinding, len(h.unstuckBindings)+1)
	for _, it := range q {
		if binding, ok := h.unstuckBindings[it.ID]; ok {
			bindings[it.ID] = binding
		}
	}
	if !dup {
		item := InteractiveQueueItem{
			ID:        fmt.Sprintf("iq-%d", time.Now().UnixNano()),
			Source:    source,
			Prompt:    prompt,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		q = append(q, item)
		bindings[item.ID] = unstuckBinding{ruleID: ruleID, counters: counters}
	}
	if len(q) == 0 {
		q = nil
	}
	next.PendingInteractive = q
	err := h.persistAdmissionLocked(next)
	if err == nil {
		h.unstuckBindings = bindings
	}
	h.mu.Unlock()
	if err != nil {
		return err
	}
	h.notifyWaiters()
	_, _ = h.FlushInteractiveQueue(ctx)
	return nil
}

// dropStaleUnstuckItems removes every queued "unstuck:*" item that no longer
// describes screen and returns the remaining items (HS-WAKE-009). An item is
// stale when its binding is missing or its counters moved, when the capture
// is not an empty ready prompt (ready false, including a blank capture),
// when a notify-only workspace-trust prompt is visible, or when its rule no
// longer matches the prompt's status window. A stale unstuck paste is
// discarded, never typed into a different prompt.
func (h *Host) dropStaleUnstuckItems(items []InteractiveQueueItem, screen string, ready bool) []InteractiveQueueItem {
	has := false
	for _, it := range items {
		has = has || strings.HasPrefix(it.Source, unstuckSourcePrefix)
	}
	if !has {
		return items
	}
	window := ExtractActiveStatusWindow(screen)
	h.mu.Lock()
	defer h.mu.Unlock()
	harness := h.unstuckHarnessLocked()
	blocked := h.safetyPoisoned || (h.unstuckEngine != nil &&
		(h.unstuckEngine.SafetyVisible(harness, screen) || h.unstuckEngine.TrustVisible(harness, screen)))
	stale := make(map[string]struct{})
	kept := make([]InteractiveQueueItem, 0, len(items))
	for _, it := range items {
		if strings.HasPrefix(it.Source, unstuckSourcePrefix) {
			b, ok := h.unstuckBindings[it.ID]
			if !ready || blocked || !ok || b.counters != h.unstuckCountersNow() || h.unstuckEngine == nil ||
				!h.unstuckEngine.RuleMatches(harness, b.ruleID, window, false) {
				stale[it.ID] = struct{}{}
				continue
			}
		}
		kept = append(kept, it)
	}
	if len(stale) == 0 {
		return items
	}
	for id := range stale {
		delete(h.unstuckBindings, id)
	}
	if h.ctx.Err() == nil && h.err == nil {
		next := cloneState(h.state)
		remaining := make([]InteractiveQueueItem, 0, len(next.PendingInteractive))
		for _, it := range next.PendingInteractive {
			if _, ok := stale[it.ID]; !ok {
				remaining = append(remaining, it)
			}
		}
		if len(remaining) == 0 {
			remaining = nil
		}
		next.PendingInteractive = remaining
		_ = h.persistLocked(next)
	}
	return kept
}

// unstuckBindingsCurrentLocked reports whether every "unstuck:*" item in
// items is still bound to the current counters.
func (h *Host) unstuckBindingsCurrentLocked(items []InteractiveQueueItem) bool {
	for _, it := range items {
		if !strings.HasPrefix(it.Source, unstuckSourcePrefix) {
			continue
		}
		if b, ok := h.unstuckBindings[it.ID]; h.safetyPoisoned || !ok || b.counters != h.unstuckCountersNow() {
			return false
		}
	}
	return true
}

func (h *Host) reconcileAppliedFixtureRecords(ctx context.Context) {
	h.mu.Lock()
	if h.driver != nil || h.ctx.Err() != nil || h.err != nil || h.state.Frozen || h.state.Fence != "unknown" {
		h.mu.Unlock()
		return
	}
	hasUnknown := false
	for _, r := range h.state.Records {
		if r.State == "unknown" {
			hasUnknown = true
			break
		}
	}
	if !hasUnknown {
		h.mu.Unlock()
		return
	}
	execID := h.state.Execution
	epoch := h.state.Epoch
	h.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, h.cfg.IOTimeout)
	defer cancel()
	rawOut, ok := h.readRunnerBufferAll(rctx, execID, epoch)
	if !ok || len(rawOut) == 0 {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil || h.err != nil || h.state.Epoch != epoch {
		return
	}
	next := cloneState(h.state)
	changed := false
	stillUnknown := false
	for i := range next.Records {
		if next.Records[i].State != "unknown" {
			continue
		}
		targetNotice := next.Records[i].Notice.toAdapter()
		cleaned := stripReadyPrelude(rawOut)
		matched := false
		if applied, aerr := h.cfg.Adapter.Applied(cleaned, targetNotice, h.cfg.Selection); aerr == nil && applied {
			matched = true
		} else {
			for _, line := range bytes.Split(cleaned, []byte{'\n'}) {
				if len(bytes.TrimSpace(line)) == 0 {
					continue
				}
				frame := append(bytes.Clone(line), '\n')
				if applied, aerr := h.cfg.Adapter.Applied(frame, targetNotice, h.cfg.Selection); aerr == nil && applied {
					matched = true
					break
				}
			}
		}
		if matched {
			next.Records[i].State = "applied"
			changed = true
		} else {
			stillUnknown = true
		}
	}
	if changed {
		if !stillUnknown && !next.StopRequested && !next.SecurityStopped && (next.Admission == nil || !next.Admission.Failed) {
			next.Fence = "open"
		}
		if err := h.persistLocked(next); err == nil && next.Fence == "open" {
			h.wake()
		}
	}
}

func (h *Host) readRunnerBufferAll(ctx context.Context, execID string, epoch uint64) ([]byte, bool) {
	if h.client == nil {
		return nil, false
	}
	st, err := h.client.Call(ctx, runner.Request{Op: "status", Execution: execID})
	if err != nil || st.Code != "ok" || st.Overflow || st.Offset <= st.BaseOffset {
		return nil, false
	}
	offset := st.BaseOffset
	target := st.Offset
	var buf []byte
	for offset < target && len(buf) < runner.MaxOutput && ctx.Err() == nil {
		read, rerr := h.client.Call(ctx, runner.Request{Op: "read", Execution: execID, Epoch: epoch, Offset: offset})
		if rerr != nil || read.Code != "ok" || len(read.Data) == 0 {
			break
		}
		buf = append(buf, read.Data...)
		offset = read.Offset
		if read.AtTail {
			break
		}
	}
	return buf, len(buf) > 0
}

// ReadHeadlessOutputWindow reads ONLY newly appended bytes (up to 4 KiB) since
// the last watermark from a headless runner buffer and/or the latest *-exec.log
// in StateDir so the 1-second supervision loop runs EvaluateUnstuck on fresh
// errors/refusals without ever re-triggering on historical already-handled lines.
func (h *Host) ReadHeadlessOutputWindow(ctx context.Context) string {
	win, _ := h.readHeadlessOutput(ctx)
	return win
}

// readHeadlessOutput is ReadHeadlessOutputWindow that also reports whether
// any new raw bytes arrived since the last watermark, including bytes the
// line filter drops (HS-WAKE-009 follow-up-tick gate).
func (h *Host) readHeadlessOutput(ctx context.Context) (string, bool) {
	h.mu.Lock()
	if h.ctx.Err() != nil || h.err != nil || h.state.Frozen {
		h.mu.Unlock()
		return "", false
	}
	execID := h.state.Execution
	epoch := h.state.Epoch
	stateDir := h.cfg.StateDir
	hasClient := h.client != nil
	runnerWM := h.headlessRunnerWatermark
	logPathWM := h.headlessLogPath
	logOffWM := h.headlessLogWatermark
	h.mu.Unlock()

	const maxTail = 4096
	var out string
	fresh := false
	newRunnerWM := runnerWM
	if hasClient {
		rctx, cancel := context.WithTimeout(ctx, h.cfg.IOTimeout)
		st, err := h.client.Call(rctx, runner.Request{Op: "status", Execution: execID})
		if err == nil && st.Code == "ok" && !st.Overflow {
			if st.BaseOffset > newRunnerWM {
				newRunnerWM = st.BaseOffset
			}
			if st.Offset > newRunnerWM {
				var buf []byte
				off := newRunnerWM
				for off < st.Offset && rctx.Err() == nil {
					read, rerr := h.client.Call(rctx, runner.Request{Op: "read", Execution: execID, Epoch: epoch, Offset: off})
					if rerr != nil || read.Code != "ok" || len(read.Data) == 0 {
						break
					}
					buf = append(buf, read.Data...)
					if len(buf) > maxTail*2 {
						buf = buf[len(buf)-maxTail:]
					}
					off = read.Offset
					if read.AtTail {
						break
					}
				}
				newRunnerWM = off
				fresh = fresh || len(buf) > 0
				if len(buf) > maxTail {
					buf = buf[len(buf)-maxTail:]
				}
				if filtered := filterHeadlessUnstuckLines(string(buf), true); filtered != "" {
					out = filtered
				}
			}
		}
		cancel()
	}

	newLogPath := logPathWM
	newLogOff := logOffWM
	if stateDir != "" {
		if matches, err := filepath.Glob(filepath.Join(stateDir, "*-exec.log")); err == nil && len(matches) > 0 {
			latestPath := ""
			var latestTime time.Time
			for _, m := range matches {
				if fi, err := os.Stat(m); err == nil && fi.Size() > 0 && fi.ModTime().After(latestTime) {
					latestTime = fi.ModTime()
					latestPath = m
				}
			}
			if latestPath != "" {
				if f, err := os.Open(latestPath); err == nil {
					if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
						size := fi.Size()
						if latestPath != newLogPath || size < newLogOff {
							newLogPath = latestPath
							newLogOff = 0
						}
						if size > newLogOff {
							off := newLogOff
							if size-off > maxTail {
								off = size - maxTail
							}
							buf := make([]byte, size-off)
							if n, _ := f.ReadAt(buf, off); n > 0 {
								newLogOff = off + int64(n)
								fresh = true
								if filtered := filterHeadlessUnstuckLines(string(buf[:n]), false); filtered != "" {
									if out != "" {
										out += "\n"
									}
									out += filtered
								}
							}
						}
					}
					_ = f.Close()
				}
			}
		}
	}

	h.mu.Lock()
	if newRunnerWM > h.headlessRunnerWatermark {
		h.headlessRunnerWatermark = newRunnerWM
	}
	if newLogPath != "" {
		if newLogPath != h.headlessLogPath || newLogOff < h.headlessLogWatermark || newLogOff > h.headlessLogWatermark {
			h.headlessLogPath = newLogPath
			h.headlessLogWatermark = newLogOff
		}
	}
	h.mu.Unlock()
	return strings.TrimSpace(out), fresh
}

func filterHeadlessUnstuckLines(raw string, skipFixtureJSON bool) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if skipFixtureJSON && (t == `{"kind":"ready"}` || (strings.HasPrefix(t, `{"kind":"applied",`) && strings.HasSuffix(t, "}"))) {
			continue
		}
		// Skip markdown bullet/quote/table/heading prose lines quoting error text in backticks
		cleaned := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "⏺"), "•"))
		if strings.Contains(cleaned, "`") && (strings.HasPrefix(cleaned, "- ") || strings.HasPrefix(cleaned, "* ") || strings.HasPrefix(cleaned, "1.") || strings.HasPrefix(cleaned, "2.") || strings.HasPrefix(cleaned, "3.") || strings.HasPrefix(cleaned, "|") || strings.HasPrefix(cleaned, "#") || strings.HasPrefix(cleaned, ">")) {
			continue
		}
		kept = append(kept, t)
	}
	return strings.Join(kept, "\n")
}

func stripReadyPrelude(data []byte) []byte {
	const readyLine = "{\"kind\":\"ready\"}\n"
	for bytes.HasPrefix(data, []byte(readyLine)) {
		data = data[len(readyLine):]
	}
	return data
}
