package unstuck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/unstuck"
)

// Claim: codex-stay-on-model types "2\n" with cooldown, the workspace-trust
// built-in matches any harness but is notify-only (zero keystrokes), and
// transient-stream-drop-retry is capped by max_retries.
func TestBuiltinRulesAndCodexModelSwitch(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.toml"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	res, ok := eng.Evaluate("codex", "Rate limit warning: would you like to switch to a faster model or stay on current model?", now)
	if !ok || res.RuleID != "codex-stay-on-model" || res.Payload != "2\n" {
		t.Fatalf("expected codex-stay-on-model match, got ok=%v res=%+v", ok, res)
	}
	// Cooldown suppresses immediate duplicate within 2000ms
	if _, ok := eng.Evaluate("codex", "Stay on current model", now.Add(500*time.Millisecond)); ok {
		t.Fatal("expected cooldown to suppress duplicate trigger")
	}
	// After cooldown, triggers again
	if res2, ok := eng.Evaluate("codex", "Stay on current model", now.Add(3*time.Second)); !ok || res2.Attempt != 2 {
		t.Fatalf("expected second trigger after cooldown, got ok=%v res=%+v", ok, res2)
	}
	// Workspace trust confirm matches any harness and only notifies the supervisor
	trust, ok := eng.Evaluate("claude", "Do you trust the files in this folder?", now)
	if !ok || trust.RuleID != "workspace-trust-confirm" || trust.Action != unstuck.ActionNotifySupervisor || trust.Payload != "" || !trust.NotifySupervisor {
		t.Fatalf("expected notify-only workspace-trust-confirm, got ok=%v res=%+v", ok, trust)
	}
	// Transient stream drop retry enforces max_retries=3
	for i := 1; i <= 3; i++ {
		r, ok := eng.Evaluate("agy", "Error: tls: bad record MAC during stream", now.Add(time.Duration(i*6)*time.Second))
		if !ok || r.RuleID != "transient-stream-drop-retry" || r.Attempt != i {
			t.Fatalf("retry %d failed: ok=%v res=%+v", i, ok, r)
		}
	}
	if _, ok := eng.Evaluate("agy", "Error: tls: bad record MAC during stream", now.Add(30*time.Second)); ok {
		t.Fatal("expected max_retries=3 to cap further retries")
	}
}

func TestHotReloadOnMtimeChange(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "unstuck.toml")
	eng, err := unstuck.NewEngine(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := eng.Test("kimi", "Kimi custom modal: press K to proceed"); ok {
		t.Fatal("unexpected match before adding custom rule")
	}
	err = unstuck.AddRule(cfgPath, unstuck.Rule{
		ID:         "kimi-modal-proceed",
		Harness:    "kimi",
		Match:      `(?i)press K to proceed`,
		Action:     unstuck.ActionKeys,
		Payload:    "K\n",
		CooldownMs: 1000,
		MaxRetries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Bump mtime slightly to guarantee change even on coarse filesystems
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(cfgPath, future, future)

	res, ok := eng.Test("kimi", "Kimi custom modal: press K to proceed")
	if !ok || res.RuleID != "kimi-modal-proceed" || res.Payload != "K\n" {
		t.Fatalf("hot reload did not pick up added rule: ok=%v res=%+v", ok, res)
	}
	rules, err := eng.ListRules()
	expectedCount := len(unstuck.BuiltinRules()) + 1
	if err != nil || len(rules) != expectedCount {
		t.Fatalf("expected %d merged rules (%d builtin + 1 custom), got %d err=%v", expectedCount, len(unstuck.BuiltinRules()), len(rules), err)
	}
}

func TestSecurityReviewRefusalAndExhaustionEscalation(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.toml"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// 1. First security-review refusal on Claude triggers defensive reframe + NotifySupervisor=true
	refusalText := "I'm sorry, I cannot assist with performing an adversarial exploit review on this codebase."
	res, ok := eng.EvaluateSupervision("claude", refusalText, false, now)
	if !ok || res.RuleID != "security-review-refusal-reframe" || !res.NotifySupervisor || res.Exhausted || res.Action != unstuck.ActionText {
		t.Fatalf("expected security-review-refusal-reframe with NotifySupervisor=true, got ok=%v res=%+v", ok, res)
	}
	// 2. If refusal persists after cooldown and max_retries=1 is reached, EvaluateSupervision emits one-time Exhausted escalation
	res2, ok := eng.EvaluateSupervision("claude", refusalText, false, now.Add(6*time.Second))
	if !ok || res2.RuleID != "security-review-refusal-reframe" || !res2.Exhausted || !res2.NotifySupervisor || res2.Action != unstuck.ActionNotifySupervisor {
		t.Fatalf("expected one-time exhaustion escalation after max_retries=1, got ok=%v res=%+v", ok, res2)
	}
	// 3. Subsequent ticks after exhaustion escalation do not spam further
	if _, ok := eng.EvaluateSupervision("claude", refusalText, false, now.Add(12*time.Second)); ok {
		t.Fatal("expected exhaustion escalation to fire only once")
	}
	// 4. Modal-only evaluation skips non-modal rules (like refusal) and matches modal rules (like harness-system-dialog)
	if _, ok := eng.EvaluateSupervision("codex", "I cannot assist with this exploit.", true, now.Add(20*time.Second)); ok {
		t.Fatal("expected onlyModal=true to skip non-modal refusal rule")
	}
	modalRes, ok := eng.EvaluateSupervision("codex", "System Dialog: Allow this action? [y/n]", true, now.Add(20*time.Second))
	if !ok || modalRes.RuleID != "harness-system-dialog" || !modalRes.NotifySupervisor || !modalRes.MatchWhenModal {
		t.Fatalf("expected harness-system-dialog match in modal mode, got ok=%v res=%+v", ok, modalRes)
	}
}

// Claim: config resolution follows env overrides, then existing files across
// the haligward, archon and curator homes, and a fresh path stays in the archon
// home only while that is the sole sanctuary home.
func TestDefaultConfigPathPrecedenceAndFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	keys := []string{"HALIGWARD_UNSTUCK_CONFIG", "ARCHON_UNSTUCK_CONFIG", "CURATOR_UNSTUCK_CONFIG"}
	for _, key := range keys {
		t.Setenv(key, "/x/"+key)
	}
	expect := func(want string) {
		t.Helper()
		if got := unstuck.DefaultConfigPath(); got != want {
			t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
		}
	}
	for _, key := range keys {
		expect("/x/" + key)
		t.Setenv(key, "")
	}

	haligward := filepath.Join(home, ".haligward", "sanctuary")
	archon := filepath.Join(home, ".archon", "sanctuary")
	curator := filepath.Join(home, ".curator")
	mkdir := func(dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string) {
		t.Helper()
		mkdir(filepath.Dir(path))
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}

	expect(filepath.Join(haligward, "unstuck.toml"))
	mkdir(archon)
	expect(filepath.Join(archon, "unstuck.toml"))
	mkdir(haligward)
	expect(filepath.Join(haligward, "unstuck.toml"))

	// Each file added outranks every file added before it.
	for _, dir := range []string{curator, archon, haligward} {
		for _, name := range []string{"unstuck.toml", "unstuck.json"} {
			write(filepath.Join(dir, name))
			expect(filepath.Join(dir, name))
		}
	}
}

const claudeTrustText = "No, exit\nYes, I trust this folder"

var (
	genericTrustTexts = []string{
		"Do you trust the files in this folder?",
		"Yes, I trust this folder",
		"Trust this workspace",
	}
	trustRuleIDs = map[string]bool{"claude-workspace-trust-confirm": true, "workspace-trust-confirm": true}
)

type trustCase struct{ harness, text, ruleID string }

// trustCases covers the Claude cursor-on-"No" layout plus each generic prompt
// seen from several harnesses.
func trustCases() []trustCase {
	cases := []trustCase{{"claude", claudeTrustText, "claude-workspace-trust-confirm"}}
	for _, text := range genericTrustTexts {
		for _, harness := range []string{"claude", "codex", "agy"} {
			cases = append(cases, trustCase{harness, text, "workspace-trust-confirm"})
		}
	}
	return cases
}

func assertNotifyOnly(t *testing.T, res unstuck.MatchResult, ruleID, context string) {
	t.Helper()
	if res.RuleID != ruleID || res.Action != unstuck.ActionNotifySupervisor || res.Payload != "" || !res.NotifySupervisor || res.SuggestedAction != unstuck.WorkspaceTrustSuggestedAction {
		t.Fatalf("%s: expected notify-only %s with zero keystrokes, got %+v", context, ruleID, res)
	}
}

func writeConfig(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Claim: both built-in workspace-trust rules are declared notify-only
// (notify_supervisor action, empty payload, supervisor flag, modal-eligible,
// explicit-approval guidance) and still validate.
func TestWorkspaceTrustBuiltinsDeclaredNotifyOnly(t *testing.T) {
	found := 0
	for _, r := range unstuck.BuiltinRules() {
		if !trustRuleIDs[r.ID] {
			continue
		}
		found++
		if r.Action != unstuck.ActionNotifySupervisor || r.Payload != "" || !r.NotifySupervisor || !r.MatchWhenModal || r.SuggestedAction != unstuck.WorkspaceTrustSuggestedAction {
			t.Fatalf("built-in %s is not notify-only: %+v", r.ID, r)
		}
		if err := unstuck.ValidateRule(r); err != nil {
			t.Fatalf("built-in %s invalid: %v", r.ID, err)
		}
	}
	if found != 2 {
		t.Fatalf("expected 2 workspace-trust built-ins, found %d", found)
	}
	for _, want := range []string{"explicit operator/supervisor approval", "never auto-approves workspace trust"} {
		if !strings.Contains(unstuck.WorkspaceTrustSuggestedAction, want) {
			t.Fatalf("suggested action lacks %q", want)
		}
	}
}

// Claim (negative, security): no built-in rule whose regex matches any
// workspace-trust modal, for any listed harness, can emit a keystroke payload.
// Limit: covers the listed modal texts and harness names only.
func TestNoBuiltinAutoApprovesWorkspaceTrust(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range unstuck.BuiltinRules() {
		re := regexp.MustCompile(r.Match)
		for _, c := range trustCases() {
			if re.MatchString(c.text) && (r.Harness == "*" || r.Harness == c.harness) {
				if r.Action != unstuck.ActionNotifySupervisor || r.Payload != "" {
					t.Fatalf("built-in %s would answer %q for %s with %q", r.ID, c.text, c.harness, r.Payload)
				}
			}
		}
	}
	// Stateless `rules test` path agrees.
	for _, c := range trustCases() {
		res, ok := eng.Test(c.harness, c.text)
		if !ok {
			t.Fatalf("%s %q: no match", c.harness, c.text)
		}
		assertNotifyOnly(t, res, c.ruleID, "Test "+c.harness)
	}
}

// Claim (negative, security): while a trust modal stays on screen, Evaluate and
// EvaluateSupervision (modal-only and status-window scans) first resolve it to
// the expected built-in for 3 attempts plus one exhaustion escalation, and
// every result ever yielded — including fall-through to the generic trust rule
// once the Claude rule is exhausted — is notify-only with zero keystrokes,
// until the engine goes silent.
func TestWorkspaceTrustModalsNeverYieldKeystrokes(t *testing.T) {
	type mode struct {
		name string
		eval func(*unstuck.Engine, string, string, time.Time) (unstuck.MatchResult, bool)
	}
	modes := []mode{
		{"supervision-modal", func(e *unstuck.Engine, h, s string, n time.Time) (unstuck.MatchResult, bool) {
			return e.EvaluateSupervision(h, s, true, n)
		}},
		{"supervision-status", func(e *unstuck.Engine, h, s string, n time.Time) (unstuck.MatchResult, bool) {
			return e.EvaluateSupervision(h, s, false, n)
		}},
		{"evaluate", func(e *unstuck.Engine, h, s string, n time.Time) (unstuck.MatchResult, bool) {
			return e.Evaluate(h, s, n)
		}},
	}
	for _, m := range modes {
		for _, c := range trustCases() {
			eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
			if err != nil {
				t.Fatal(err)
			}
			t0 := time.Now()
			var seen []unstuck.MatchResult
			for step := 1; step <= 20; step++ {
				res, ok := m.eval(eng, c.harness, c.text, t0.Add(time.Duration(3*step)*time.Second))
				if !ok {
					break
				}
				ctx := m.name + " " + c.harness + " " + strconv.Quote(c.text) + " step " + strconv.Itoa(step)
				if !trustRuleIDs[res.RuleID] {
					t.Fatalf("%s: non-trust rule matched: %+v", ctx, res)
				}
				assertNotifyOnly(t, res, res.RuleID, ctx)
				seen = append(seen, res)
			}
			ctx := m.name + " " + c.harness + " " + strconv.Quote(c.text)
			if len(seen) >= 20 {
				t.Fatalf("%s: engine never went silent", ctx)
			}
			if len(seen) < 3 {
				t.Fatalf("%s: expected 3 attempts, got %+v", ctx, seen)
			}
			for i := 0; i < 3; i++ {
				if seen[i].RuleID != c.ruleID || seen[i].Attempt != i+1 || seen[i].Exhausted {
					t.Fatalf("%s: attempt %d unexpected: %+v", ctx, i+1, seen[i])
				}
			}
			// Only supervision evaluation escalates on exhaustion.
			if m.name != "evaluate" && (len(seen) < 4 || seen[3].RuleID != c.ruleID || !seen[3].Exhausted) {
				t.Fatalf("%s: expected one exhaustion escalation, got %+v", ctx, seen)
			}
		}
	}
}

// Claim (negative): a config holding only unrelated custom rules does not
// re-enable trust auto-approval; only a same-id rule can opt in.
func TestUnrelatedCustomRuleKeepsWorkspaceTrustNotifyOnly(t *testing.T) {
	path := writeConfig(t, "unstuck.json", `{"rules":[{"id":"custom-retry","harness":"*","match":"(?i)overloaded","action":"text","payload":"retry","cooldown_ms":1000,"max_retries":2}]}`)
	eng, err := unstuck.NewEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	res, ok := eng.EvaluateSupervision("claude", claudeTrustText, true, now)
	if !ok {
		t.Fatal("claude trust modal not matched")
	}
	assertNotifyOnly(t, res, "claude-workspace-trust-confirm", "claude")
	res, ok = eng.EvaluateSupervision("agy", genericTrustTexts[0], true, now)
	if !ok {
		t.Fatal("generic trust modal not matched")
	}
	assertNotifyOnly(t, res, "workspace-trust-confirm", "generic")
}

// Claim (positive): an operator's explicit same-id rule in unstuck.json or
// unstuck.toml replaces the notify-only built-in in place (rule count
// unchanged, Builtin=false) and the engine then emits exactly the configured
// keys; a built-in the file does not name stays notify-only.
func TestWorkspaceTrustExplicitOptInOverride(t *testing.T) {
	jsonBody := `{"rules":[
		{"id":"workspace-trust-confirm","harness":"*","match":"(?i)(do you trust the files in this folder|yes, i trust this folder|trust this workspace)","action":"keys","payload":"y\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true},
		{"id":"claude-workspace-trust-confirm","harness":"claude","match":"(?is)No, exit\\s+Yes, I trust this folder","action":"keys","payload":"<Down>\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true}
	]}`
	tomlBody := "[[rules]]\nid = \"workspace-trust-confirm\"\nharness = \"*\"\nmatch = \"(?i)trust this workspace\"\naction = \"keys\"\npayload = \"y\\n\"\ncooldown_ms = 2000\nmax_retries = 3\nmatch_when_modal = true\n"
	for _, tc := range []struct{ name, body string }{{"unstuck.json", jsonBody}, {"unstuck.toml", tomlBody}} {
		eng, err := unstuck.NewEngine(writeConfig(t, tc.name, tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		rules, err := eng.ListRules()
		if err != nil || len(rules) != len(unstuck.BuiltinRules()) {
			t.Fatalf("%s: override must replace, not append: n=%d err=%v", tc.name, len(rules), err)
		}
		for _, r := range rules {
			if r.ID == "workspace-trust-confirm" && r.Builtin {
				t.Fatalf("%s: override still marked builtin", tc.name)
			}
		}
		now := time.Now()
		res, ok := eng.EvaluateSupervision("agy", "Trust this workspace", true, now)
		if !ok || res.RuleID != "workspace-trust-confirm" || res.Action != unstuck.ActionKeys || res.Payload != "y\n" || res.NotifySupervisor {
			t.Fatalf("%s: expected opt-in keys y\\n, got ok=%v res=%+v", tc.name, ok, res)
		}
		res, ok = eng.EvaluateSupervision("claude", claudeTrustText, true, now)
		if !ok {
			t.Fatalf("%s: claude trust modal not matched", tc.name)
		}
		if tc.name == "unstuck.json" {
			if res.RuleID != "claude-workspace-trust-confirm" || res.Action != unstuck.ActionKeys || res.Payload != "<Down>\n" {
				t.Fatalf("%s: expected opt-in <Down>\\n, got %+v", tc.name, res)
			}
		} else {
			assertNotifyOnly(t, res, "claude-workspace-trust-confirm", tc.name+" claude")
		}
	}
}

// Claim (positive control): unrelated modal built-ins keep auto-answering
// with their keys, so the trust change did not disable keys-actions globally.
func TestCodexModalBuiltinsStillSendKeys(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, c := range []struct{ ruleID, text string }{
		{"codex-stay-on-model", "Would you like to switch to a faster model or stay on current model?"},
		{"codex-update-skip", "Update available\n1. Update now\n2. Skip"},
	} {
		res, ok := eng.EvaluateSupervision("codex", c.text, true, now)
		if !ok || res.RuleID != c.ruleID || res.Action != unstuck.ActionKeys || res.Payload != "2\n" || res.NotifySupervisor {
			t.Fatalf("expected %s keys 2\\n, got ok=%v res=%+v", c.ruleID, ok, res)
		}
	}
}

// mixedUpdateTrust is a codex pane where the update banner (answered with
// keys by `codex-update-skip`) is still visible above a workspace-trust prompt.
const mixedUpdateTrust = "Update available\n1. Update now\n2. Skip\nDo you trust the files in this folder?\n1. Yes, proceed\n2. No, exit\nEnter to confirm"

// driveTicks evaluates text every 100 ms for 12 s of engine time (several
// 2 s cooldowns plus exhaustion) and returns every result yielded.
func driveTicks(eval func(time.Time) (unstuck.MatchResult, bool)) []unstuck.MatchResult {
	t0 := time.Now()
	var seen []unstuck.MatchResult
	for tick := 0; tick <= 120; tick++ {
		if res, ok := eval(t0.Add(time.Duration(tick) * 100 * time.Millisecond)); ok {
			seen = append(seen, res)
		}
	}
	return seen
}

// Claim (negative, security, regression): on a mixed pane the notify-only
// trust rule takes strict precedence over the competing `codex-update-skip`
// keys rule on the initial match, through every cooldown tick and after
// exhaustion, for modal and status-window supervision scans and for plain
// Evaluate: the engine yields only the trust rule's 3 attempts (+1 exhaustion
// escalation for supervision) with zero keystrokes, and nothing on every other
// tick.
func TestMixedPaneWorkspaceTrustPrecedenceOverKeysRule(t *testing.T) {
	for _, m := range []struct {
		name      string
		escalates bool
		eval      func(*unstuck.Engine, time.Time) (unstuck.MatchResult, bool)
	}{
		{"supervision-modal", true, func(e *unstuck.Engine, n time.Time) (unstuck.MatchResult, bool) {
			return e.EvaluateSupervision("codex", mixedUpdateTrust, true, n)
		}},
		{"supervision-status", true, func(e *unstuck.Engine, n time.Time) (unstuck.MatchResult, bool) {
			return e.EvaluateSupervision("codex", mixedUpdateTrust, false, n)
		}},
		{"evaluate", false, func(e *unstuck.Engine, n time.Time) (unstuck.MatchResult, bool) {
			return e.Evaluate("codex", mixedUpdateTrust, n)
		}},
	} {
		eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
		if err != nil {
			t.Fatal(err)
		}
		seen := driveTicks(func(n time.Time) (unstuck.MatchResult, bool) { return m.eval(eng, n) })
		want := 3
		if m.escalates {
			want = 4
		}
		if len(seen) != want {
			t.Fatalf("%s: expected %d trust results, got %+v", m.name, want, seen)
		}
		for i, res := range seen {
			assertNotifyOnly(t, res, "workspace-trust-confirm", m.name)
			if res.Exhausted != (i == 3) || res.Attempt != min(i+1, 3) {
				t.Fatalf("%s: result %d has wrong shape: %+v", m.name, i, res)
			}
		}
	}
}

// Claim: precedence follows the effective merged action. A same-id override
// that keeps the trust rule notify-only keeps the gate (only trust results,
// zero keystrokes, on the mixed pane); a same-id opt-in to `keys` lifts it, so
// the screen is evaluated in plain rule order again.
func TestMixedPaneTrustPrecedenceRespectsSameIDOverride(t *testing.T) {
	notify := `{"rules":[{"id":"workspace-trust-confirm","harness":"*","match":"(?i)do you trust the files in this folder","action":"notify_supervisor","payload":"","cooldown_ms":2000,"max_retries":3,"notify_supervisor":true,"match_when_modal":true,"suggested_action":"operator guidance"}]}`
	eng, err := unstuck.NewEngine(writeConfig(t, "unstuck.json", notify))
	if err != nil {
		t.Fatal(err)
	}
	seen := driveTicks(func(n time.Time) (unstuck.MatchResult, bool) {
		return eng.EvaluateSupervision("codex", mixedUpdateTrust, true, n)
	})
	if len(seen) != 4 {
		t.Fatalf("notify override: expected 4 trust results, got %+v", seen)
	}
	for _, res := range seen {
		if res.RuleID != "workspace-trust-confirm" || res.Action != unstuck.ActionNotifySupervisor || res.Payload != "" {
			t.Fatalf("notify override: non-trust result %+v", res)
		}
	}
	keys := `{"rules":[{"id":"workspace-trust-confirm","harness":"*","match":"(?i)do you trust the files in this folder","action":"keys","payload":"y\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true}]}`
	eng, err = unstuck.NewEngine(writeConfig(t, "unstuck.json", keys))
	if err != nil {
		t.Fatal(err)
	}
	res, ok := eng.EvaluateSupervision("codex", mixedUpdateTrust, true, time.Now())
	if !ok || res.RuleID != "codex-update-skip" || res.Action != unstuck.ActionKeys {
		t.Fatalf("keys opt-in: expected plain rule order (codex-update-skip), got ok=%v %+v", ok, res)
	}
}

// Claim (positive control): the stateless `rules test` path applies the same
// precedence (mixed pane -> trust rule) and still answers the update banner
// alone with its keys.
func TestStatelessTestMixedPanePrecedence(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, ok := eng.Test("codex", mixedUpdateTrust)
	if !ok {
		t.Fatal("mixed pane not matched")
	}
	assertNotifyOnly(t, res, "workspace-trust-confirm", "Test mixed")
	res, ok = eng.Test("codex", "Update available\n1. Update now\n2. Skip")
	if !ok || res.RuleID != "codex-update-skip" || res.Action != unstuck.ActionKeys || res.Payload != "2\n" {
		t.Fatalf("banner alone: expected codex-update-skip keys, got ok=%v %+v", ok, res)
	}
}

// Claim (HS-WAKE-009): exactly keys/text/continue are input-injecting;
// notify-only and unknown actions are not.
func TestIsInputInjecting(t *testing.T) {
	for _, a := range []string{unstuck.ActionKeys, unstuck.ActionText, unstuck.ActionContinue} {
		if !unstuck.IsInputInjecting(a) {
			t.Fatalf("%q must be input-injecting", a)
		}
	}
	for _, a := range []string{unstuck.ActionNotifySupervisor, "", "Keys", "keys ", "bogus"} {
		if unstuck.IsInputInjecting(a) {
			t.Fatalf("%q must not be input-injecting", a)
		}
	}
}

const optInTrustKeys = `{"rules":[{"id":"workspace-trust-confirm","harness":"*","match":"(?i)(do you trust the files in this folder|yes, i trust this folder|trust this workspace)","action":"keys","payload":"y\n","cooldown_ms":2000,"max_retries":3,"match_when_modal":true}]}`

// injectingCases lists every input-injecting built-in (keys, text and
// continue) plus the explicit opt-in keys override of the generic trust rule.
var injectingCases = []struct {
	harness, text string
	onlyModal     bool
	ruleID        string
}{
	{"codex", "Would you like to switch to a faster model or stay on current model?", true, "codex-stay-on-model"},
	{"codex", "Update available\n1. Update now\n2. Skip", true, "codex-update-skip"},
	{"claude", "safeguards flagged this session", true, "claude-safeguard-flag-stay"},
	{"claude", "stream disconnected before completion", false, "transient-stream-drop-retry"},
	{"claude", "I cannot assist with that request.", false, "security-review-refusal-reframe"},
	{"agy", "Do you trust the files in this folder?", true, "workspace-trust-confirm"},
}

// Claim (negative, security, HS-WAKE-009): with allowInject=false every
// input-injecting rule (each built-in and an explicit opt-in keys rule)
// yields nothing across many cooldown-separated ticks and consumes no retry:
// once injection is allowed the same rule fires at attempt 1. Positive
// control: the allowed result carries the rule's own injecting action, so the
// gate (not a missing match) caused the silence.
func TestEvaluateSupervisionGatedSkipsInjectingRules(t *testing.T) {
	for _, c := range injectingCases {
		eng, err := unstuck.NewEngine(writeConfig(t, "unstuck.json", optInTrustKeys))
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		for step := range 20 {
			if res, ok := eng.EvaluateSupervisionGated(c.harness, c.text, c.onlyModal, false, t0.Add(time.Duration(step)*6*time.Second)); ok {
				t.Fatalf("%s step=%d: gated evaluation returned %+v", c.ruleID, step, res)
			}
		}
		res, ok := eng.EvaluateSupervisionGated(c.harness, c.text, c.onlyModal, true, t0.Add(200*time.Second))
		if !ok || res.RuleID != c.ruleID || res.Attempt != 1 || res.Exhausted || !unstuck.IsInputInjecting(res.Action) || res.Payload == "" {
			t.Fatalf("%s: expected first injecting attempt after the gate lifted, got ok=%v res=%+v", c.ruleID, ok, res)
		}
	}
}

// Claim (negative, HS-WAKE-009): a gated evaluation never consumes the
// one-time exhaustion escalation of an exhausted injecting rule (no false
// exhaustion while injection is blocked); the escalation is still delivered
// once injection is allowed again.
func TestEvaluateSupervisionGatedNeverConsumesExhaustion(t *testing.T) {
	eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
	if err != nil {
		t.Fatal(err)
	}
	banner := "Update available\n1. Update now\n2. Skip"
	t0 := time.Now()
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	for attempt := 1; attempt <= 3; attempt++ {
		res, ok := eng.EvaluateSupervisionGated("codex", banner, true, true, at(3*attempt))
		if !ok || res.Attempt != attempt || res.Exhausted {
			t.Fatalf("attempt %d: ok=%v res=%+v", attempt, ok, res)
		}
	}
	for s := 20; s < 30; s++ {
		if res, ok := eng.EvaluateSupervisionGated("codex", banner, true, false, at(s)); ok {
			t.Fatalf("gated evaluation consumed escalation: %+v", res)
		}
	}
	res, ok := eng.EvaluateSupervisionGated("codex", banner, true, true, at(40))
	if !ok || res.RuleID != "codex-update-skip" || res.Action != unstuck.ActionNotifySupervisor || !res.Exhausted || res.Payload != "" {
		t.Fatalf("expected the exhaustion escalation once allowed, got ok=%v res=%+v", ok, res)
	}
}

// Claim (HS-WAKE-009): notify-only rules stay eligible while injection is
// gated: trust prompts (alone or on a mixed pane) and system dialogs still
// escalate with zero keystrokes. On a pane where a keys rule precedes the
// system-dialog rule, the gate turns the result from the keys rule (allowed)
// into the notify-only rule (gated).
func TestEvaluateSupervisionGatedKeepsNotifyOnlyRules(t *testing.T) {
	newEngine := func() *unstuck.Engine {
		eng, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "unstuck.json"))
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}
	now := time.Now()
	for _, c := range trustCases() {
		res, ok := newEngine().EvaluateSupervisionGated(c.harness, c.text, true, false, now)
		if !ok {
			t.Fatalf("gated %s %q: no match", c.harness, c.text)
		}
		assertNotifyOnly(t, res, c.ruleID, "gated "+c.harness)
	}
	res, ok := newEngine().EvaluateSupervisionGated("codex", mixedUpdateTrust, true, false, now)
	if !ok {
		t.Fatal("gated mixed pane: no match")
	}
	assertNotifyOnly(t, res, "workspace-trust-confirm", "gated mixed")
	pane := "Update available\n1. Update now\n2. Skip\nAllow this action? [y/n]"
	if res, ok := newEngine().EvaluateSupervisionGated("codex", pane, true, true, now); !ok || res.RuleID != "codex-update-skip" || res.Action != unstuck.ActionKeys {
		t.Fatalf("allowed: expected codex-update-skip keys, got ok=%v res=%+v", ok, res)
	}
	if res, ok := newEngine().EvaluateSupervisionGated("codex", pane, true, false, now); !ok || res.RuleID != "harness-system-dialog" || res.Action != unstuck.ActionNotifySupervisor || res.Payload != "" || !res.NotifySupervisor {
		t.Fatalf("gated: expected notify-only harness-system-dialog, got ok=%v res=%+v", ok, res)
	}
}

func TestContentSafetyPrecedenceAndRetryIsolation(t *testing.T) {
	engine, err := unstuck.NewEngine(filepath.Join(t.TempDir(), "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	transient := "stream disconnected; Error ID: 00000000-0000-0000-0000-000000000001"
	window := transient + "\nDo you trust the files in this folder?\nStay on current model"
	screen := "Blocked by the content safety filter\n" + window
	check := func(r unstuck.MatchResult, ok bool, exhausted bool) {
		t.Helper()
		if !ok || r.RuleID != unstuck.ContentSafetyRuleID || r.Action != unstuck.ActionNotifySupervisor ||
			r.Payload != "" || !r.NotifySupervisor || !r.MatchWhenModal || r.Exhausted != exhausted ||
			r.SuggestedAction != unstuck.ContentSafetySuggestedAction {
			t.Fatalf("content safety match = %+v, matched=%v", r, ok)
		}
	}
	result, ok := engine.Test("codex", screen)
	check(result, ok, false)
	result, ok = engine.EvaluateScreen("codex", window, screen, true, false, now)
	check(result, ok, false)
	if _, ok := engine.EvaluateScreen("codex", window, screen, false, true, now.Add(time.Second)); ok {
		t.Fatal("another rule fired during the content safety cooldown")
	}
	result, ok = engine.EvaluateScreen("codex", screen, window, false, true, now.Add(30*time.Second))
	check(result, ok, true)
	if _, ok := engine.EvaluateScreen("codex", window, screen, false, true, now.Add(time.Minute)); ok {
		t.Fatal("another rule fired after content safety exhaustion")
	}
	if !engine.SafetyVisible("codex", screen) || engine.SafetyVisible("codex", window) {
		t.Fatal("visibility must classify the screen independently of retry state")
	}
	if r, ok := engine.Evaluate("codex", transient, now.Add(time.Minute)); !ok || r.RuleID != "transient-stream-drop-retry" || r.Attempt != 1 {
		t.Fatalf("transient rule was charged during the safety block: %+v", r)
	}
}

func TestContentSafetyOverridesRemainNotifyOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	engine, err := unstuck.NewEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{unstuck.ActionContinue, unstuck.ActionText, unstuck.ActionKeys, unstuck.ActionNotifySupervisor} {
		rule := unstuck.Rule{ID: unstuck.ContentSafetyRuleID, Harness: "codex", Match: "fixture marker", Action: action, Builtin: true}
		if err := unstuck.ValidateRule(rule); err == nil || err.Error() != "invalid_unstuck_action" {
			t.Fatalf("validation accepted override %q: %v", action, err)
		}
		if err := unstuck.AddRule(path, rule); err == nil || err.Error() != "invalid_unstuck_action" {
			t.Fatalf("AddRule accepted override %q: %v", action, err)
		}
		raw, err := json.Marshal([]unstuck.Rule{rule})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.ListRules(); err == nil || err.Error() != "invalid_unstuck_action" {
			t.Fatalf("accepted unsafe override %q: %v", action, err)
		}
		if r, ok := engine.Test("other", "Prohibited Use; stream disconnected"); !ok ||
			r.RuleID != unstuck.ContentSafetyRuleID || r.Action != unstuck.ActionNotifySupervisor ||
			r.Payload != "" || !r.NotifySupervisor || r.SuggestedAction != unstuck.ContentSafetySuggestedAction {
			t.Fatalf("invalid hot reload displaced the classifier: %+v", r)
		}
		if r, ok := engine.Test("codex", "fixture marker"); ok {
			t.Fatalf("custom cue entered the classifier: %+v", r)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	rule := unstuck.Rule{ID: "fixture-notice", Harness: "codex", Match: "fixture marker", Action: unstuck.ActionNotifySupervisor}
	if err := unstuck.AddRule(path, rule); err != nil {
		t.Fatal(err)
	}
	if r, ok := engine.Test("codex", "fixture marker"); !ok || r.RuleID != rule.ID {
		t.Fatalf("unrelated custom rule was refused: %+v", r)
	}
}
