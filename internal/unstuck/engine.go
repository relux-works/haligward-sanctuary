package unstuck

import (
	"fmt"
	"strings"
	"time"
)

func (e *Engine) ConfigPath() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.configPath
}

func (e *Engine) ListRules() ([]Rule, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.reloadLocked(false); err != nil {
		return nil, err
	}
	out := make([]Rule, len(e.compiled))
	for i, c := range e.compiled {
		out[i] = c.rule
	}
	return out, nil
}

func (e *Engine) ResetRetries() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.retries)
}

// workspaceTrustRuleIDs names the workspace-trust rules. While one of them is
// visible with the notify-only action (after merging same-ID overrides), it
// takes strict precedence over every other rule on the same screen: no
// keys/text/continue rule may fire, even while the trust rule is cooling down
// or exhausted. An explicit same-ID override with a non-notify action is the
// operator's opt-in and lifts the gate.
var workspaceTrustRuleIDs = [...]string{"claude-workspace-trust-confirm", "workspace-trust-confirm"}

func isNotifyOnlyTrust(r Rule) bool {
	if r.Action != ActionNotifySupervisor {
		return false
	}
	for _, id := range workspaceTrustRuleIDs {
		if r.ID == id {
			return true
		}
	}
	return false
}

func isNotifyOnlySafety(r Rule) bool {
	return r.ID == ContentSafetyRuleID && r.Action == ActionNotifySupervisor && r.Payload == ""
}

// SafetyVisible reports whether the notify-only content-safety rule matches
// anywhere in screen, independently of cooldown and retry limits.
func (e *Engine) SafetyVisible(harness, screen string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.reloadLocked(false)
	return e.safetyVisibleLocked(harness, screen)
}

func (e *Engine) safetyVisibleLocked(harness, screen string) bool {
	if screen == "" {
		return false
	}
	for _, c := range e.compiled {
		if isNotifyOnlySafety(c.rule) && harnessMatches(c.rule.Harness, harness) && c.re.MatchString(screen) {
			return true
		}
	}
	return false
}

func eligible(r Rule, harness string, onlyModal bool) bool {
	if !harnessMatches(r.Harness, harness) {
		return false
	}
	return !(onlyModal && !r.MatchWhenModal && r.Action != ActionKeys && r.Action != ActionNotifySupervisor)
}

// trustGateLocked reports whether a notify-only workspace-trust rule eligible
// for this scan matches text. It reads no retry state, so cooldown and
// exhaustion of the trust rule never lift the gate.
func (e *Engine) trustGateLocked(harness, text string, onlyModal bool) bool {
	for _, c := range e.compiled {
		if isNotifyOnlyTrust(c.rule) && eligible(c.rule, harness, onlyModal) && c.re.MatchString(text) {
			return true
		}
	}
	return false
}

// Test evaluates rules statelessly (ignoring cooldown/retry counters) for CLI testing.
func (e *Engine) Test(harness, text string) (MatchResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.reloadLocked(false)
	safetyGate := e.safetyVisibleLocked(harness, text)
	trustGate := !safetyGate && e.trustGateLocked(harness, text, false)
	for _, c := range e.compiled {
		if !harnessMatches(c.rule.Harness, harness) || (safetyGate && !isNotifyOnlySafety(c.rule)) || (trustGate && !isNotifyOnlyTrust(c.rule)) {
			continue
		}
		if loc := c.re.FindString(text); loc != "" {
			payload := c.rule.Payload
			if payload == "" && c.rule.Action == ActionContinue {
				payload = "continue"
			}
			return MatchResult{
				RuleID:           c.rule.ID,
				Harness:          c.rule.Harness,
				Action:           c.rule.Action,
				Payload:          payload,
				MatchedText:      loc,
				Attempt:          1,
				NotifySupervisor: c.rule.NotifySupervisor || c.rule.Action == ActionNotifySupervisor,
				MatchWhenModal:   c.rule.MatchWhenModal,
				SuggestedAction:  c.rule.SuggestedAction,
			}, true
		}
	}
	return MatchResult{}, false
}

// Evaluate checks hot-reloaded rules against text and enforces cooldown and max_retries.
func (e *Engine) Evaluate(harness, text string, now time.Time) (MatchResult, bool) {
	return e.evaluateInternal(harness, text, "", false, true, false, now)
}

// EvaluateSupervision evaluates rules for live session supervision, supporting modal-only
// scanning (when IsTmuxInputReady is false due to a system dialog) and one-time supervisor
// escalation when a rule exhausts max_retries without resolving the matched state.
func (e *Engine) EvaluateSupervision(harness, text string, onlyModal bool, now time.Time) (MatchResult, bool) {
	return e.EvaluateSupervisionGated(harness, text, onlyModal, true, now)
}

// EvaluateSupervisionGated is EvaluateSupervision with the HS-WAKE-009 input
// gate: when allowInject is false (the screen is not a confirmed blocked or
// quiescent state) every input-injecting rule is skipped before matching, so
// it neither fires, consumes a retry, starts a cooldown nor escalates
// exhaustion; notify-only rules stay eligible.
func (e *Engine) EvaluateSupervisionGated(harness, text string, onlyModal, allowInject bool, now time.Time) (MatchResult, bool) {
	return e.evaluateInternal(harness, text, "", onlyModal, allowInject, true, now)
}

// EvaluateScreen is EvaluateSupervisionGated for a window cut from the full
// visible screen. A content-safety block takes precedence over workspace
// trust, and each suppresses competing rules when visible above the window.
func (e *Engine) EvaluateScreen(harness, window, screen string, onlyModal, allowInject bool, now time.Time) (MatchResult, bool) {
	return e.evaluateInternal(harness, window, screen, onlyModal, allowInject, true, now)
}

// TrustVisible reports, side-effect free, whether a notify-only
// workspace-trust rule for harness matches anywhere in screen (HS-WAKE-007).
func (e *Engine) TrustVisible(harness, screen string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.trustVisibleLocked(harness, screen)
}

func (e *Engine) trustVisibleLocked(harness, screen string) bool {
	if screen == "" {
		return false
	}
	for _, c := range e.compiled {
		if isNotifyOnlyTrust(c.rule) && harnessMatches(c.rule.Harness, harness) && c.re.MatchString(screen) {
			return true
		}
	}
	return false
}

// RuleMatches reports, side-effect free, whether rule ruleID is eligible for
// this scan and still matches text (HS-WAKE-009: a deferred unstuck paste is
// revalidated with it right before delivery).
func (e *Engine) RuleMatches(harness, ruleID, text string, onlyModal bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.compiled {
		if c.rule.ID == ruleID && eligible(c.rule, harness, onlyModal) && c.re.MatchString(text) {
			return true
		}
	}
	return false
}

func (e *Engine) evaluateInternal(harness, window, screen string, onlyModal, allowInject, escalateOnExhaust bool, now time.Time) (MatchResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.reloadLocked(false)
	if now.IsZero() {
		now = time.Now()
	}
	text := window
	safetyGate := e.safetyVisibleLocked(harness, screen)
	if safetyGate {
		text = screen
	} else {
		safetyGate = e.safetyVisibleLocked(harness, window)
	}
	trustGate := false
	if !safetyGate {
		if e.trustVisibleLocked(harness, screen) {
			text, trustGate = screen, true
		} else {
			trustGate = e.trustGateLocked(harness, text, onlyModal)
		}
	}
	for _, c := range e.compiled {
		if !eligible(c.rule, harness, onlyModal) || (safetyGate && !isNotifyOnlySafety(c.rule)) || (trustGate && !isNotifyOnlyTrust(c.rule)) {
			continue
		}
		if !allowInject && IsInputInjecting(c.rule.Action) {
			continue
		}
		loc := c.re.FindString(text)
		if loc == "" {
			continue
		}
		st := e.retries[c.rule.ID]
		if c.rule.CooldownMs > 0 && !st.lastFire.IsZero() {
			cooldown := time.Duration(c.rule.CooldownMs) * time.Millisecond
			if now.Sub(st.lastFire) < cooldown {
				continue
			}
		}
		if c.rule.MaxRetries > 0 && st.count >= c.rule.MaxRetries {
			if escalateOnExhaust && !st.escalated {
				st.escalated = true
				st.lastFire = now
				e.retries[c.rule.ID] = st
				suggested := c.rule.SuggestedAction
				if suggested == "" {
					suggested = fmt.Sprintf("Auto-unstuck rule %q exhausted max_retries (%d) without clearing state; inspect session and intervene.", c.rule.ID, c.rule.MaxRetries)
				}
				return MatchResult{
					RuleID:           c.rule.ID,
					Harness:          c.rule.Harness,
					Action:           ActionNotifySupervisor,
					MatchedText:      loc,
					Attempt:          st.count,
					NotifySupervisor: true,
					Exhausted:        true,
					MatchWhenModal:   c.rule.MatchWhenModal,
					SuggestedAction:  suggested,
				}, true
			}
			continue
		}
		st.count++
		st.lastFire = now
		e.retries[c.rule.ID] = st
		payload := c.rule.Payload
		if payload == "" && c.rule.Action == ActionContinue {
			payload = "continue"
		}
		return MatchResult{
			RuleID:           c.rule.ID,
			Harness:          c.rule.Harness,
			Action:           c.rule.Action,
			Payload:          payload,
			MatchedText:      loc,
			Attempt:          st.count,
			NotifySupervisor: c.rule.NotifySupervisor || c.rule.Action == ActionNotifySupervisor,
			MatchWhenModal:   c.rule.MatchWhenModal,
			SuggestedAction:  c.rule.SuggestedAction,
		}, true
	}
	return MatchResult{}, false
}

func harnessMatches(ruleHarness, target string) bool {
	rh := strings.ToLower(strings.TrimSpace(ruleHarness))
	th := strings.ToLower(strings.TrimSpace(target))
	if rh == "*" || rh == "" || rh == th {
		return true
	}
	if strings.HasPrefix(th, rh+"-") || strings.HasPrefix(rh, th+"-") {
		return true
	}
	return false
}
