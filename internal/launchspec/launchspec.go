// Package launchspec defines the closed declarative LaunchSpec (launch.json)
// and RuntimeSnapshot (runtime.json) contracts for Haligward seats (HS-WIRE-007).
//
// A Seat separates one concrete launch instance (model, effort, permissions,
// cwd, resume policy, supervisor, backend, tags) from its static Environment
// (profile, skills, MCP). LaunchSpec NEVER stores raw shell command strings.
package launchspec

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	// CurrentVersion is the closed schema identifier for launch.json.
	CurrentVersion = "launch-spec/v1"
	// CurrentRuntimeVersion is the closed schema identifier for runtime.json.
	CurrentRuntimeVersion = "seat-runtime/v1"

	// ResumeLast resumes the recorded runtime conversation ID if present,
	// falling back to harness --continue / resume --last.
	ResumeLast = "last"
	// ResumeContinue is an alias of ResumeLast.
	ResumeContinue = "continue"
	// ResumeNew starts a fresh session without continuing or resuming.
	ResumeNew = "new"

	// ModeInteractive (the default) attaches the seat to an interactive backend.
	ModeInteractive = "interactive"
	// ModeHeadless runs `haligward run` directly as the runner child.
	ModeHeadless = "headless"

	// MaxFileBytes bounds launch.json, runtime.json and piped `up` requests
	// (equal to the Rust MAX_RUNTIME_PROVIDER_RESPONSE).
	MaxFileBytes = 262144

	// BackendNative is the first-class default interactive Sanctuary backend.
	BackendNative = "native"
	// BackendTmux selects the tmux interactive backend explicitly.
	BackendTmux = "tmux"

	// PermissionModeNative keeps the harness's native approval posture.
	PermissionModeNative = "native"
	// PermissionModeYolo enables full-auto / skip-permissions posture.
	PermissionModeYolo = "yolo"

	// SpecFilename is the canonical declarative launch file inside a seat dir.
	SpecFilename = "launch.json"
	// RuntimeFilename is the canonical runtime snapshot inside a seat dir.
	RuntimeFilename = "runtime.json"
)

var (
	// ErrInvalidSpec reports a malformed or policy-violating LaunchSpec.
	ErrInvalidSpec = errors.New("launchspec: invalid launch specification")
	// ErrInvalidSeat reports a missing or unsafe seat identifier.
	ErrInvalidSeat = errors.New("launchspec: invalid seat identifier")
	// ErrInvalidRuntime reports a malformed RuntimeSnapshot.
	ErrInvalidRuntime = errors.New("launchspec: invalid runtime snapshot")
)

var (
	validSeatPattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validHarnessPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	attachmentKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

var canonicalHarnessAliases = map[string]string{
	"claude": "claude_code",
	"codex":  "codex_cli",
	"agy":    "antigravity",
	"kimi":   "kimi_code",
}

// LaunchSpec is the declarative configuration persisted at seats/<name>/launch.json.
// Raw shell command strings are intentionally excluded from this schema.
type LaunchSpec struct {
	Version     string   `json:"version"`
	Seat        string   `json:"seat"`
	Environment string   `json:"environment,omitempty"`
	Harness     string   `json:"harness"`
	Model       string   `json:"model,omitempty"`
	Effort      string   `json:"effort,omitempty"`
	Permissions string   `json:"permissions,omitempty"`
	Cwd         string   `json:"cwd,omitempty"`
	Workspaces  []string `json:"workspaces,omitempty"`
	Resume      string   `json:"resume,omitempty"`
	Supervisor  string   `json:"supervisor,omitempty"`
	Backend     string   `json:"backend,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	// Mode is "", "interactive" or "headless"; omitted when empty so specs
	// without it keep the exact 13-field JSON shape.
	Mode string `json:"mode,omitempty"`
	// ExtraArgs are forwarded verbatim after `--` to `haligward run`.
	ExtraArgs   []string         `json:"extra_args,omitempty"`
	Attachments []SeatAttachment `json:"attachments,omitempty"`
}

// SeatAttachment declares an abstract attachment slot and its parameters.
type SeatAttachment struct {
	Slot     string            `json:"slot"`
	Required bool              `json:"required,omitempty"`
	Params   map[string]string `json:"params,omitempty"`
}

// RuntimeSnapshot records the mutable runtime state of a seat at seats/<name>/runtime.json.
type RuntimeSnapshot struct {
	Version                   string `json:"version"`
	Seat                      string `json:"seat"`
	LastConversationID        string `json:"last_conversation_id,omitempty"`
	ProfileRev                string `json:"profile_rev,omitempty"`
	StartedAt                 string `json:"started_at,omitempty"`
	ExitStatus                *int   `json:"exit_status,omitempty"`
	QuarantinedConversationID string `json:"quarantined_conversation_id,omitempty"`
	QuarantinedReason         string `json:"quarantined_reason,omitempty"`
	QuarantinedAt             string `json:"quarantined_at,omitempty"`
}

// Overrides carries explicit CLI override fields merged onto a base LaunchSpec.
type Overrides struct {
	Environment *string
	Harness     *string
	Model       *string
	Effort      *string
	Permissions *string
	Cwd         *string
	Workspaces  []string
	SetWorksp   bool
	Resume      *string
	Supervisor  *string
	Backend     *string
	Tags        []string
	SetTags     bool
	Mode        *string
}

// CanonicalHarnessID normalizes short CLI aliases to canonical harness IDs.
func CanonicalHarnessID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if canonical, ok := canonicalHarnessAliases[trimmed]; ok {
		return canonical
	}
	return trimmed
}

// HasASCIIControl reports whether value contains a byte < 0x20 or 0x7f.
func HasASCIIControl(value string) bool {
	for i := 0; i < len(value); i++ {
		if b := value[i]; b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// ValidOptionValue reports whether value is safe as one opaque argv value:
// no ASCII control character and no leading '-'.
func ValidOptionValue(value string) bool {
	return !HasASCIIControl(value) && !strings.HasPrefix(value, "-")
}

// ValidHarnessID reports whether id is a canonical lowercase system ID.
func ValidHarnessID(id string) bool {
	return validHarnessPattern.MatchString(id)
}

func validSeatName(seat string) bool {
	return validSeatPattern.MatchString(seat) && !strings.Contains(seat, "..")
}

// ValidateSeatName rejects empty, oversized, or path-traversing seat names.
func ValidateSeatName(seat string) error {
	if s := strings.TrimSpace(seat); !validSeatName(s) {
		return fmt.Errorf("%w: %q", ErrInvalidSeat, seat)
	}
	return nil
}

// Normalize trims whitespace, canonicalizes Harness aliases and lowercases
// Permissions, Backend and Mode. ExtraArgs are preserved verbatim. Version is
// trimmed but never defaulted (SaveSpec defaults it before writing).
func (s LaunchSpec) Normalize() LaunchSpec {
	out := s
	out.Version = strings.TrimSpace(out.Version)
	out.Seat = strings.TrimSpace(out.Seat)
	out.Environment = strings.TrimSpace(out.Environment)
	out.Harness = CanonicalHarnessID(out.Harness)
	out.Model = strings.TrimSpace(out.Model)
	out.Effort = strings.TrimSpace(out.Effort)
	out.Permissions = strings.ToLower(strings.TrimSpace(out.Permissions))
	out.Cwd = strings.TrimSpace(out.Cwd)
	out.Resume = strings.TrimSpace(out.Resume)
	out.Supervisor = strings.TrimSpace(out.Supervisor)
	out.Backend = strings.ToLower(strings.TrimSpace(out.Backend))
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if len(out.Workspaces) > 0 {
		ws := make([]string, 0, len(out.Workspaces))
		for _, w := range out.Workspaces {
			if t := strings.TrimSpace(w); t != "" {
				ws = append(ws, t)
			}
		}
		out.Workspaces = ws
	}
	if len(out.Tags) > 0 {
		tags := make([]string, 0, len(out.Tags))
		for _, t := range out.Tags {
			if c := strings.TrimSpace(t); c != "" && !slices.Contains(tags, c) {
				tags = append(tags, c)
			}
		}
		out.Tags = tags
	}
	return out
}

// EffectiveBackend returns the interactive Sanctuary backend for this seat,
// defaulting to BackendNative when omitted.
func (s LaunchSpec) EffectiveBackend() string {
	b := strings.ToLower(strings.TrimSpace(s.Backend))
	if b == "" {
		return BackendNative
	}
	return b
}

// EffectiveMode returns ModeHeadless when selected, else ModeInteractive.
func (s LaunchSpec) EffectiveMode() string {
	if strings.EqualFold(strings.TrimSpace(s.Mode), ModeHeadless) {
		return ModeHeadless
	}
	return ModeInteractive
}

// EffectivePermissions returns the normalized permission posture ("native" or "yolo").
func (s LaunchSpec) EffectivePermissions() string {
	p := strings.ToLower(strings.TrimSpace(s.Permissions))
	if p == "" {
		return PermissionModeNative
	}
	return p
}

// HasTag reports whether the seat carries tag (case-insensitive).
func (s LaunchSpec) HasTag(tag string) bool {
	want := strings.TrimSpace(tag)
	if want == "" {
		return false
	}
	for _, t := range s.Tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// Validate enforces the closed LaunchSpec contract (Rust
// `LaunchSpec::validate` parity). Control characters are refused on the raw
// values so trimming never launders a trailing newline into a valid value.
func (s LaunchSpec) Validate() error {
	for _, f := range []struct{ name, value string }{
		{"version", s.Version}, {"seat", s.Seat}, {"environment", s.Environment},
		{"harness", s.Harness}, {"model", s.Model}, {"effort", s.Effort},
		{"permissions", s.Permissions}, {"cwd", s.Cwd}, {"resume", s.Resume},
		{"supervisor", s.Supervisor}, {"backend", s.Backend}, {"mode", s.Mode},
	} {
		if HasASCIIControl(f.value) {
			return fmt.Errorf("%w: control characters are forbidden in %s", ErrInvalidSpec, f.name)
		}
	}
	for _, f := range []struct {
		name   string
		values []string
	}{{"workspaces", s.Workspaces}, {"tags", s.Tags}, {"extra_args", s.ExtraArgs}} {
		if slices.ContainsFunc(f.values, HasASCIIControl) {
			return fmt.Errorf("%w: control characters are forbidden in %s", ErrInvalidSpec, f.name)
		}
	}
	// The version is compared raw: a padded or re-cased value is not
	// launch-spec/v1.
	if s.Version != CurrentVersion {
		return fmt.Errorf("%w: unsupported version %q (want %q)", ErrInvalidSpec, s.Version, CurrentVersion)
	}
	n := s.Normalize()
	if err := ValidateSeatName(n.Seat); err != nil {
		return err
	}
	if n.Harness == "" {
		return fmt.Errorf("%w: harness is required", ErrInvalidSpec)
	}
	if !ValidHarnessID(n.Harness) {
		return fmt.Errorf("%w: invalid harness %q", ErrInvalidSpec, n.Harness)
	}
	if n.Environment != "" && !validSeatName(n.Environment) {
		return fmt.Errorf("%w: invalid environment %q", ErrInvalidSpec, n.Environment)
	}
	for _, f := range []struct{ name, value string }{{"model", n.Model}, {"effort", n.Effort}, {"resume", n.Resume}} {
		if f.value != "" && !ValidOptionValue(f.value) {
			return fmt.Errorf("%w: invalid %s %q", ErrInvalidSpec, f.name, f.value)
		}
	}
	if n.Permissions != "" && n.Permissions != PermissionModeNative && n.Permissions != PermissionModeYolo {
		return fmt.Errorf("%w: invalid permissions %q (want %s or %s)", ErrInvalidSpec, n.Permissions, PermissionModeNative, PermissionModeYolo)
	}
	if n.Mode != "" && n.Mode != ModeInteractive && n.Mode != ModeHeadless {
		return fmt.Errorf("%w: invalid mode %q (want %s or %s)", ErrInvalidSpec, n.Mode, ModeInteractive, ModeHeadless)
	}
	if n.Backend != "" && n.Backend != BackendNative && n.Backend != BackendTmux {
		return fmt.Errorf("%w: invalid backend %q (want %s or %s)", ErrInvalidSpec, n.Backend, BackendNative, BackendTmux)
	}
	if n.Mode == ModeHeadless && n.Backend != "" {
		return fmt.Errorf("%w: backend applies only to interactive seats (mode is headless)", ErrInvalidSpec)
	}
	if n.Supervisor != "" && !validSeatName(n.Supervisor) {
		return fmt.Errorf("%w: invalid supervisor %q", ErrInvalidSpec, n.Supervisor)
	}
	if n.Cwd != "" && !strings.HasPrefix(n.Cwd, "/") {
		return fmt.Errorf("%w: cwd must be an absolute path: %q", ErrInvalidSpec, n.Cwd)
	}
	for _, w := range n.Workspaces {
		if !strings.HasPrefix(w, "/") {
			return fmt.Errorf("%w: workspace must be an absolute path: %q", ErrInvalidSpec, w)
		}
	}
	if len(s.Attachments) > 16 {
		return fmt.Errorf("%w: attachments may contain at most 16 slots", ErrInvalidSpec)
	}
	seen := make(map[string]bool, len(s.Attachments))
	for _, attachment := range s.Attachments {
		if !attachmentKeyPattern.MatchString(attachment.Slot) || seen[attachment.Slot] {
			return fmt.Errorf("%w: invalid or duplicate attachment slot %q", ErrInvalidSpec, attachment.Slot)
		}
		seen[attachment.Slot] = true
		if len(attachment.Params) > 16 {
			return fmt.Errorf("%w: attachment slot %q may contain at most 16 params", ErrInvalidSpec, attachment.Slot)
		}
		for key, value := range attachment.Params {
			if !attachmentKeyPattern.MatchString(key) || len(value) > 512 || HasASCIIControl(value) {
				return fmt.Errorf("%w: invalid param %q for attachment slot %q", ErrInvalidSpec, key, attachment.Slot)
			}
		}
	}
	return nil
}

// ApplyOverrides merges explicit CLI override fields onto base and reports
// whether any field changed.
func ApplyOverrides(base LaunchSpec, ov Overrides) (LaunchSpec, bool) {
	before := base.Normalize()
	out := before
	if ov.Environment != nil {
		out.Environment = strings.TrimSpace(*ov.Environment)
	}
	if ov.Harness != nil {
		out.Harness = CanonicalHarnessID(*ov.Harness)
	}
	if ov.Model != nil {
		out.Model = strings.TrimSpace(*ov.Model)
	}
	if ov.Effort != nil {
		out.Effort = strings.TrimSpace(*ov.Effort)
	}
	if ov.Permissions != nil {
		out.Permissions = strings.ToLower(strings.TrimSpace(*ov.Permissions))
	}
	if ov.Cwd != nil {
		out.Cwd = strings.TrimSpace(*ov.Cwd)
	}
	if ov.SetWorksp {
		out.Workspaces = slices.Clone(ov.Workspaces)
	}
	if ov.Resume != nil {
		out.Resume = strings.TrimSpace(*ov.Resume)
	}
	if ov.Supervisor != nil {
		out.Supervisor = strings.TrimSpace(*ov.Supervisor)
	}
	if ov.Backend != nil {
		out.Backend = strings.ToLower(strings.TrimSpace(*ov.Backend))
	}
	if ov.SetTags {
		out.Tags = slices.Clone(ov.Tags)
	}
	if ov.Mode != nil {
		out.Mode = strings.ToLower(strings.TrimSpace(*ov.Mode))
	}
	out = out.Normalize()
	changed := out.Version != before.Version ||
		out.Seat != before.Seat ||
		out.Environment != before.Environment ||
		out.Harness != before.Harness ||
		out.Model != before.Model ||
		out.Effort != before.Effort ||
		out.Permissions != before.Permissions ||
		out.Cwd != before.Cwd ||
		out.Resume != before.Resume ||
		out.Supervisor != before.Supervisor ||
		out.Backend != before.Backend ||
		out.Mode != before.Mode ||
		!slices.Equal(out.ExtraArgs, before.ExtraArgs) ||
		!slices.Equal(out.Workspaces, before.Workspaces) ||
		!slices.Equal(out.Tags, before.Tags)
	return out, changed
}

// ValidateFor enforces the runtime snapshot contract for seat (Rust
// `RuntimeSnapshot::validate_for` parity): the raw version is exactly
// CurrentRuntimeVersion, no string field carries a control character, the
// snapshot belongs to seat and the recorded conversation ID cannot be read as
// an option (no leading '-', even after whitespace).
func (rt RuntimeSnapshot) ValidateFor(seat string) error {
	if rt.Version != CurrentRuntimeVersion {
		return fmt.Errorf("%w: unsupported version %q (want %q)", ErrInvalidRuntime, rt.Version, CurrentRuntimeVersion)
	}
	for _, f := range []struct{ name, value string }{
		{"seat", rt.Seat}, {"last_conversation_id", rt.LastConversationID},
		{"profile_rev", rt.ProfileRev}, {"started_at", rt.StartedAt},
		{"quarantined_conversation_id", rt.QuarantinedConversationID},
		{"quarantined_reason", rt.QuarantinedReason}, {"quarantined_at", rt.QuarantinedAt},
	} {
		if HasASCIIControl(f.value) {
			return fmt.Errorf("%w: control characters are forbidden in %s", ErrInvalidRuntime, f.name)
		}
	}
	if rt.Seat != seat {
		return fmt.Errorf("%w: seat %q does not match %q", ErrInvalidRuntime, rt.Seat, seat)
	}
	if strings.HasPrefix(strings.TrimLeftFunc(rt.LastConversationID, unicode.IsSpace), "-") {
		return fmt.Errorf("%w: last_conversation_id must not start with '-'", ErrInvalidRuntime)
	}
	if strings.HasPrefix(strings.TrimSpace(rt.QuarantinedConversationID), "-") {
		return fmt.Errorf("%w: quarantined_conversation_id must not start with '-'", ErrInvalidRuntime)
	}
	return nil
}

// ValidFor reports whether the snapshot is honoured for seat (ValidateFor
// succeeds).
func (rt RuntimeSnapshot) ValidFor(seat string) bool {
	return rt.ValidateFor(seat) == nil
}

func (rt RuntimeSnapshot) IsQuarantined() bool {
	return strings.TrimSpace(rt.QuarantinedConversationID) != "" || strings.TrimSpace(rt.QuarantinedReason) != ""
}

func recordedConversation(rt *RuntimeSnapshot) (string, bool) {
	if rt == nil || HasASCIIControl(rt.LastConversationID) {
		return "", false
	}
	id := strings.TrimSpace(rt.LastConversationID)
	if id == "" || !ValidOptionValue(id) {
		return "", false
	}
	return id, true
}

// ResolveResume resolves spec.Resume against an optional RuntimeSnapshot into
// (continueSession, resumeID, displayLabel). "last" and "continue" resume the
// recorded conversation when it is a valid ID, else continue; "" and "new"
// start fresh; any other value resumes that explicit ID.
func ResolveResume(spec LaunchSpec, rt *RuntimeSnapshot) (bool, string, string) {
	r := strings.TrimSpace(spec.Resume)
	if rt != nil && rt.QuarantinedConversationID != "" &&
		strings.TrimSpace(rt.LastConversationID) == strings.TrimSpace(rt.QuarantinedConversationID) {
		return false, "", ResumeNew
	}
	switch {
	case r == "", strings.EqualFold(r, ResumeNew):
		return false, "", ResumeNew
	case strings.EqualFold(r, ResumeLast), strings.EqualFold(r, ResumeContinue):
		if id, ok := recordedConversation(rt); ok {
			return false, id, id
		}
		if rt != nil && rt.IsQuarantined() {
			return false, "", ResumeNew
		}
		return true, "", ResumeLast
	default:
		if rt != nil && strings.TrimSpace(rt.QuarantinedConversationID) == r {
			return false, "", ResumeNew
		}
		return false, r, r
	}
}

// ResumeArgs returns the `haligward run` resume flags: none, ["--continue"]
// or ["--resume", id]. rt must already be checked with ValidFor.
func ResumeArgs(spec LaunchSpec, rt *RuntimeSnapshot) []string {
	cont, id, _ := ResolveResume(spec, rt)
	switch {
	case cont:
		return []string{"--continue"}
	case id != "":
		return []string{"--resume", id}
	default:
		return nil
	}
}

// FormatBanner renders the mandatory crisp 1-line startup banner for a seat
// launch so operators never silently drift on stale overrides.
func FormatBanner(spec LaunchSpec, rt *RuntimeSnapshot, modeLabel string) string {
	spec = spec.Normalize()
	model := spec.Model
	if model == "" {
		model = "default"
	}
	effort := spec.Effort
	if effort == "" {
		effort = "default"
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = "."
	}
	_, _, resumeLabel := ResolveResume(spec, rt)
	if modeLabel == "" {
		modeLabel = "up"
	}
	backend := spec.EffectiveBackend()
	if spec.EffectiveMode() == ModeHeadless {
		backend = ModeHeadless
	}
	return fmt.Sprintf("seat=%s harness=%s model=%s effort=%s perms=%s backend=%s cwd=%s resume=%s [%s]",
		spec.Seat, spec.Harness, model, effort, spec.EffectivePermissions(), backend, cwd, resumeLabel, modeLabel)
}
