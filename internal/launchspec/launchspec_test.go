package launchspec_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
)

// Claim: SaveSpec defaults the version, normalizes aliases and writes 0600;
// LoadSpec/LoadRuntime round-trip; resume/banner resolve from the snapshot.
func TestLaunchSpecSaveLoadResumeAndBanner(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, launchspec.SpecFilename)
	rtPath := filepath.Join(dir, launchspec.RuntimeFilename)

	spec := launchspec.LaunchSpec{
		Seat:        "lead-a",
		Environment: "tech-lead",
		Harness:     "agy",
		Model:       "model-a",
		Effort:      "xhigh",
		Permissions: "yolo",
		Cwd:         "/work/repo",
		Resume:      launchspec.ResumeLast,
		Tags:        []string{"leads", "leads"},
	}
	if err := launchspec.SaveSpec(specPath, spec); err != nil {
		t.Fatalf("SaveSpec: %v", err)
	}
	info, err := os.Stat(specPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("launch.json mode = %o, want 0600", info.Mode().Perm())
	}

	loaded, err := launchspec.LoadSpec(specPath)
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	if loaded.Version != launchspec.CurrentVersion || loaded.Harness != "antigravity" || loaded.EffectiveBackend() != launchspec.BackendNative {
		t.Fatalf("unexpected normalized spec: %+v", loaded)
	}
	if !slices.Equal(loaded.Tags, []string{"leads"}) || !loaded.HasTag("LEADS") {
		t.Fatalf("unexpected tags: %v", loaded.Tags)
	}

	exitZero := 0
	rt := launchspec.RuntimeSnapshot{
		Seat:               "lead-a",
		LastConversationID: "conv-999",
		ProfileRev:         "sha256:abc",
		StartedAt:          "2026-12-01T13:00:00Z",
		ExitStatus:         &exitZero,
	}
	if err := launchspec.SaveRuntime(rtPath, rt); err != nil {
		t.Fatalf("SaveRuntime: %v", err)
	}
	loadedRT, err := launchspec.LoadRuntime(rtPath)
	if err != nil {
		t.Fatalf("LoadRuntime: %v", err)
	}
	if cont, id, label := launchspec.ResolveResume(loaded, &loadedRT); cont || id != "conv-999" || label != "conv-999" {
		t.Fatalf("ResolveResume(with runtime) = (%v, %q, %q)", cont, id, label)
	}
	if cont, id, label := launchspec.ResolveResume(loaded, nil); !cont || id != "" || label != launchspec.ResumeLast {
		t.Fatalf("ResolveResume(no runtime) = (%v, %q, %q)", cont, id, label)
	}

	banner := launchspec.FormatBanner(loaded, &loadedRT, "saved")
	wantBanner := "seat=lead-a harness=antigravity model=model-a effort=xhigh perms=yolo backend=native cwd=/work/repo resume=conv-999 [saved]"
	if banner != wantBanner {
		t.Fatalf("banner = %q, want %q", banner, wantBanner)
	}
}

// Claim: overrides report changes only when a field changes, and raw shell
// fields, traversal seats, unknown enums and control characters are refused.
func TestLaunchSpecApplyOverridesAndRefusals(t *testing.T) {
	base := launchspec.LaunchSpec{
		Seat:        "worker-1",
		Environment: "default",
		Harness:     "codex",
		Model:       "model-1",
		Effort:      "medium",
		Permissions: "native",
	}
	newModel := "model-2"
	newEffort := "high"
	newBackend := "tmux"
	updated, changed := launchspec.ApplyOverrides(base, launchspec.Overrides{
		Model:   &newModel,
		Effort:  &newEffort,
		Backend: &newBackend,
	})
	if !changed || updated.Model != "model-2" || updated.Effort != "high" || updated.EffectiveBackend() != launchspec.BackendTmux {
		t.Fatalf("ApplyOverrides mismatch: changed=%v updated=%+v", changed, updated)
	}
	if _, changedAgain := launchspec.ApplyOverrides(updated, launchspec.Overrides{Model: &newModel}); changedAgain {
		t.Fatalf("expected identical override to report changed=false")
	}

	// Unknown / raw shell command fields MUST be refused.
	if _, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"bad","harness":"codex","command":"rm -rf /"}`)); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for raw command field, got %v", err)
	}
	// Path traversal in seat name MUST be refused.
	if _, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"../escape","harness":"codex"}`)); !errors.Is(err, launchspec.ErrInvalidSeat) {
		t.Fatalf("expected ErrInvalidSeat for traversal seat, got %v", err)
	}
	// Unknown backend MUST be refused.
	if _, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"ok","harness":"codex","backend":"screen"}`)); !errors.Is(err, launchspec.ErrInvalidSpec) || !strings.Contains(err.Error(), "backend") {
		t.Fatalf("expected invalid backend refusal, got %v", err)
	}
	// Invalid permissions MUST be refused.
	if _, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"ok","harness":"codex","permissions":"root"}`)); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("expected invalid permissions refusal, got %v", err)
	}
	// Control characters MUST be refused.
	if _, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"ok","harness":"codex","model":"bad\nmodel"}`)); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("expected control char refusal, got %v", err)
	}
	// Runtime trailing tokens or unknown fields MUST be refused.
	if _, err := launchspec.DecodeRuntime([]byte(`{"version":"seat-runtime/v1","seat":"ok","extra":1}`)); !errors.Is(err, launchspec.ErrInvalidRuntime) {
		t.Fatalf("expected ErrInvalidRuntime for unknown field, got %v", err)
	}
}

const launch13 = `{"version":"launch-spec/v1","seat":"s","environment":"e","harness":"fixture","model":"m","effort":"low","permissions":"native","cwd":"/tmp","workspaces":["/tmp/a"],"resume":"r","supervisor":"sup","backend":"native","tags":["tag"]}`

// Claim: without mode/extra_args the JSON keeps the exact 13-field shape
// (Rust go_reference parity); the new optional fields are appended in
// declaration order only when non-empty; a raw command field is refused.
func TestLaunchSpecJSONShape(t *testing.T) {
	spec, err := launchspec.DecodeSpec([]byte(launch13))
	if err != nil {
		t.Fatalf("DecodeSpec: %v", err)
	}
	spec.ExtraArgs = []string{}
	raw, _ := json.Marshal(spec)
	if string(raw) != launch13 {
		t.Fatalf("13-field shape drifted:\n%s\n%s", raw, launch13)
	}
	spec.Mode, spec.ExtraArgs = "headless", []string{"--x"}
	spec.Backend = ""
	raw, _ = json.Marshal(spec)
	if !strings.HasSuffix(string(raw), `"tags":["tag"],"mode":"headless","extra_args":["--x"]}`) {
		t.Fatalf("new fields misplaced: %s", raw)
	}
	if _, err := launchspec.DecodeSpec(raw); err != nil {
		t.Fatalf("round trip: %v", err)
	}
}

func decodeWith(t *testing.T, patch map[string]any) (launchspec.LaunchSpec, error) {
	t.Helper()
	base := map[string]any{"version": "launch-spec/v1", "seat": "cto", "harness": "claude"}
	for k, v := range patch {
		base[k] = v
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	return launchspec.DecodeSpec(raw)
}

// Claim: DecodeSpec accepts a maximal valid spec (positive control) and
// normalizes aliases/case, while each single-field violation of the closed
// launch-spec/v1 contract is refused (Rust launch_spec_validation_table parity).
func TestLaunchSpecValidationTable(t *testing.T) {
	ok, err := decodeWith(t, map[string]any{
		"environment": "lead.v2", "model": "m-1", "effort": "xhigh", "permissions": "YOLO",
		"cwd": "/w d", "workspaces": []string{" /a "}, "resume": "Continue", "supervisor": "boss",
		"backend": "Tmux", "tags": []string{"x", " x "}, "mode": "Interactive",
		"extra_args": []string{"--flag", "-x", "$(touch m)", "it's"},
	})
	if err != nil {
		t.Fatalf("valid spec refused: %v", err)
	}
	if ok.Harness != "claude_code" || ok.Permissions != "yolo" || ok.Backend != "tmux" || ok.Mode != "interactive" ||
		!slices.Equal(ok.Tags, []string{"x"}) || !slices.Equal(ok.Workspaces, []string{"/a"}) ||
		!slices.Equal(ok.ExtraArgs, []string{"--flag", "-x", "$(touch m)", "it's"}) {
		t.Fatalf("normalization mismatch: %+v", ok)
	}
	for alias, canonical := range map[string]string{"codex": "codex_cli", "agy": "antigravity", "kimi": "kimi_code", "fixture": "fixture"} {
		if s, err := decodeWith(t, map[string]any{"harness": alias}); err != nil || s.Harness != canonical {
			t.Fatalf("harness %q -> %q, %v", alias, s.Harness, err)
		}
	}
	if s, err := decodeWith(t, map[string]any{"mode": "HEADLESS"}); err != nil || s.EffectiveMode() != launchspec.ModeHeadless {
		t.Fatalf("headless: %+v %v", s, err)
	}
	for _, tc := range []struct {
		patch  map[string]any
		needle string
	}{
		{map[string]any{"version": "1"}, "version"},
		{map[string]any{"version": ""}, "version"},
		{map[string]any{"version": " launch-spec/v1"}, "version"},
		{map[string]any{"version": "launch-spec/v1 "}, "version"},
		{map[string]any{"version": "LAUNCH-SPEC/V1"}, "version"},
		{map[string]any{"seat": "../x"}, "seat"},
		{map[string]any{"seat": "a..b"}, "seat"},
		{map[string]any{"seat": "-a"}, "seat"},
		{map[string]any{"seat": "a/b"}, "seat"},
		{map[string]any{"seat": strings.Repeat("a", 65)}, "seat"},
		{map[string]any{"harness": ""}, "harness"},
		{map[string]any{"harness": "Claude"}, "harness"},
		{map[string]any{"harness": "-x"}, "harness"},
		{map[string]any{"harness": "a/b"}, "harness"},
		{map[string]any{"harness": "a b"}, "harness"},
		{map[string]any{"harness": "a\tb"}, "harness"},
		{map[string]any{"environment": "../e"}, "environment"},
		{map[string]any{"model": "-m"}, "model"},
		{map[string]any{"model": "m\n"}, "model"},
		{map[string]any{"effort": "--high"}, "effort"},
		{map[string]any{"effort": "h\x7f"}, "effort"},
		{map[string]any{"resume": "-r"}, "resume"},
		{map[string]any{"permissions": "root"}, "permissions"},
		{map[string]any{"mode": "batch"}, "mode"},
		{map[string]any{"backend": "screen"}, "backend"},
		{map[string]any{"mode": "headless", "backend": "native"}, "backend"},
		{map[string]any{"supervisor": "a..b"}, "supervisor"},
		{map[string]any{"cwd": "relative/dir"}, "cwd"},
		{map[string]any{"cwd": "/a\nb"}, "cwd"},
		{map[string]any{"workspaces": []string{"rel"}}, "workspace"},
		{map[string]any{"workspaces": []string{"/a\x1b"}}, "workspaces"},
		{map[string]any{"tags": []string{"t\r"}}, "tags"},
		{map[string]any{"extra_args": []string{"ok", "x\x00"}}, "extra_args"},
	} {
		_, err := decodeWith(t, tc.patch)
		if err == nil || !strings.Contains(err.Error(), tc.needle) {
			t.Fatalf("%v: err = %v, want mention of %q", tc.patch, err, tc.needle)
		}
	}
	if _, err := launchspec.DecodeSpec([]byte(`{"seat":"cto","harness":"codex"}`)); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("missing version must be refused on decode, got %v", err)
	}
}

// Claim: ResumeArgs maps ""/new to no flags, last/continue to the recorded
// valid conversation (else --continue), anything else to --resume <v>; an
// unsafe recorded ID is ignored. DecodeRuntime requires the exact version.
func TestResumeArgs(t *testing.T) {
	spec := func(r string) launchspec.LaunchSpec { return launchspec.LaunchSpec{Resume: r} }
	rt := func(id string) *launchspec.RuntimeSnapshot {
		return &launchspec.RuntimeSnapshot{Version: launchspec.CurrentRuntimeVersion, Seat: "s", LastConversationID: id}
	}
	if got := launchspec.ResumeArgs(spec(""), rt("c1")); len(got) != 0 {
		t.Fatalf("empty resume = %v", got)
	}
	if got := launchspec.ResumeArgs(spec("NEW"), rt("c1")); len(got) != 0 {
		t.Fatalf("new resume = %v", got)
	}
	for _, r := range []string{"last", "LAST", "continue", "Continue"} {
		if got := launchspec.ResumeArgs(spec(r), rt(" c1 ")); !slices.Equal(got, []string{"--resume", "c1"}) {
			t.Fatalf("%s with runtime = %v", r, got)
		}
		if got := launchspec.ResumeArgs(spec(r), nil); !slices.Equal(got, []string{"--continue"}) {
			t.Fatalf("%s without runtime = %v", r, got)
		}
		for _, bad := range []string{"", "-c1", "c\n1", "   "} {
			if got := launchspec.ResumeArgs(spec(r), rt(bad)); !slices.Equal(got, []string{"--continue"}) {
				t.Fatalf("%s with unsafe id %q = %v", r, bad, got)
			}
		}
	}
	if got := launchspec.ResumeArgs(spec("conv-9"), rt("c1")); !slices.Equal(got, []string{"--resume", "conv-9"}) {
		t.Fatalf("explicit resume = %v", got)
	}
	if !rt("x").ValidFor("s") || rt("x").ValidFor("other") {
		t.Fatalf("ValidFor seat check broken")
	}
	if _, err := launchspec.DecodeRuntime([]byte(`{"seat":"s"}`)); !errors.Is(err, launchspec.ErrInvalidRuntime) {
		t.Fatalf("runtime without version accepted: %v", err)
	}
}

// Claim: launch.json and runtime.json decoding is strict (Rust serde
// parity): a duplicate key, a key differing only in case, null for a string
// field, a non-string list item, a fractional exit status, invalid UTF-8 and
// a non-object document and an unpaired UTF-16 surrogate escape (high or low,
// in a value or a key; encoding/json alone would substitute U+FFFD) are
// refused, while the same documents without the defect (including null
// lists, a null exit status and a correctly paired surrogate escape) decode.
func TestDecodingIsStrict(t *testing.T) {
	for _, ok := range []string{
		`{"version":"launch-spec/v1","seat":"s","harness":"codex"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":"m\uD83D\uDE00","tags":["\\uD800"]}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":null,"workspaces":null,"extra_args":null}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":["a"],"extra_args":["--x"]}`,
	} {
		if _, err := launchspec.DecodeSpec([]byte(ok)); err != nil {
			t.Fatalf("valid spec %s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"version":"launch-spec/v1","seat":"s","seat":"t","harness":"codex"}`,
		`{"version":"launch-spec/v1","Seat":"s","harness":"codex"}`,
		`{"version":"launch-spec/v1","seat":"s","HARNESS":"codex"}`,
		`{"version":"launch-spec/v1","seat":null,"harness":"codex"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":null}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":7}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":[null]}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":"a"}`,
		"{\"version\":\"launch-spec/v1\",\"seat\":\"s\",\"harness\":\"codex\",\"model\":\"m\xff\"}",
		`["launch-spec/v1"]`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex"} {}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":"m\uD800"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":"m\uD800x"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":"\uDBFF\u0041"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","model":"\uDC00"}`,
		`{"version":"launch-spec/v1","seat":"s","harness":"codex","tags":["\udfff"]}`,
		`{"version":"launch-spec/v1","seat\uD800":"s","harness":"codex"}`,
	} {
		if _, err := launchspec.DecodeSpec([]byte(bad)); !errors.Is(err, launchspec.ErrInvalidSpec) {
			t.Fatalf("DecodeSpec(%q) = %v, want ErrInvalidSpec", bad, err)
		}
	}
	for _, ok := range []string{
		`{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c"}`,
		`{"version":"seat-runtime/v1","seat":"s","exit_status":null}`,
		`{"version":"seat-runtime/v1","seat":"s","exit_status":-1}`,
	} {
		if _, err := launchspec.DecodeRuntime([]byte(ok)); err != nil {
			t.Fatalf("valid runtime %s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"version":"seat-runtime/v1","seat":"s","seat":"t"}`,
		`{"version":"seat-runtime/v1","SEAT":"s"}`,
		`{"version":"seat-runtime/v1","seat":"s","last_conversation_id":null}`,
		`{"version":"seat-runtime/v1","seat":"s","exit_status":1.5}`,
		`{"version":"seat-runtime/v1","seat":"s","exit_status":"0"}`,
		`{"version":" seat-runtime/v1","seat":"s"}`,
		`{"version":"seat-runtime/v1","seat":"s","last_conversation_id":"c\uD83D"}`,
	} {
		if _, err := launchspec.DecodeRuntime([]byte(bad)); !errors.Is(err, launchspec.ErrInvalidRuntime) {
			t.Fatalf("DecodeRuntime(%q) = %v, want ErrInvalidRuntime", bad, err)
		}
	}
}

// Claim: ValidateFor accepts a current, seat-owned snapshot (positive
// control, also with no conversation ID) and refuses a padded or foreign
// version, a foreign seat, a control character in any string field and an
// option-like conversation ID (Rust validate_for parity); ValidFor agrees.
func TestRuntimeValidateForIsStrict(t *testing.T) {
	rt := func(patch func(*launchspec.RuntimeSnapshot)) launchspec.RuntimeSnapshot {
		r := launchspec.RuntimeSnapshot{
			Version: launchspec.CurrentRuntimeVersion, Seat: "s", LastConversationID: "conv-1",
			ProfileRev: "r1", StartedAt: "2026-01-01T00:00:00Z",
		}
		patch(&r)
		return r
	}
	if err := rt(func(*launchspec.RuntimeSnapshot) {}).ValidateFor("s"); err != nil {
		t.Fatalf("valid snapshot refused: %v", err)
	}
	if err := rt(func(r *launchspec.RuntimeSnapshot) { r.LastConversationID = "" }).ValidateFor("s"); err != nil {
		t.Fatalf("snapshot without conversation refused: %v", err)
	}
	for _, tc := range []struct {
		needle string
		patch  func(*launchspec.RuntimeSnapshot)
	}{
		{"version", func(r *launchspec.RuntimeSnapshot) { r.Version = " seat-runtime/v1" }},
		{"version", func(r *launchspec.RuntimeSnapshot) { r.Version = "seat-runtime/v2" }},
		{"seat", func(r *launchspec.RuntimeSnapshot) { r.Seat = "other" }},
		{"seat", func(r *launchspec.RuntimeSnapshot) { r.Seat = "s\n" }},
		{"last_conversation_id", func(r *launchspec.RuntimeSnapshot) { r.LastConversationID = "-x" }},
		{"last_conversation_id", func(r *launchspec.RuntimeSnapshot) { r.LastConversationID = "  --resume" }},
		{"last_conversation_id", func(r *launchspec.RuntimeSnapshot) { r.LastConversationID = "c\x1b1" }},
		{"profile_rev", func(r *launchspec.RuntimeSnapshot) { r.ProfileRev = "r\n" }},
		{"started_at", func(r *launchspec.RuntimeSnapshot) { r.StartedAt = "t\x7f" }},
	} {
		r := rt(tc.patch)
		err := r.ValidateFor("s")
		if !errors.Is(err, launchspec.ErrInvalidRuntime) || !strings.Contains(err.Error(), tc.needle) || r.ValidFor("s") {
			t.Fatalf("%+v: err = %v, want ErrInvalidRuntime mentioning %q", r, err, tc.needle)
		}
	}
}

// Claim: ReadSeatFile returns a bounded regular file (positive control),
// reports an absent file as os.ErrNotExist, and refuses a symlink, a FIFO
// (without blocking), a directory and an oversized file as ErrUnsafeSeatFile
// before reading them; LoadSpec and LoadRuntime use it. SeatDirPresent
// reports absent as false and refuses a symlinked or non-directory seat.
func TestReadSeatFileIsSafe(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"version":"launch-spec/v1","seat":"s","harness":"codex"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := launchspec.ReadSeatFile(good); err != nil || len(raw) == 0 {
		t.Fatalf("regular file: %q %v", raw, err)
	}
	if _, err := launchspec.ReadSeatFile(filepath.Join(dir, "absent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, launchspec.MaxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, big, dir} {
		done := make(chan error, 1)
		go func() {
			_, err := launchspec.ReadSeatFile(path)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, launchspec.ErrUnsafeSeatFile) {
				t.Fatalf("ReadSeatFile(%s) = %v, want ErrUnsafeSeatFile", filepath.Base(path), err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("ReadSeatFile(%s) blocked", filepath.Base(path))
		}
	}
	if _, err := launchspec.LoadSpec(link); !errors.Is(err, launchspec.ErrUnsafeSeatFile) {
		t.Fatalf("LoadSpec(symlink) = %v", err)
	}
	if _, err := launchspec.LoadRuntime(fifo); !errors.Is(err, launchspec.ErrUnsafeSeatFile) {
		t.Fatalf("LoadRuntime(fifo) = %v", err)
	}

	if present, err := launchspec.SeatDirPresent(filepath.Join(dir, "none")); present || err != nil {
		t.Fatalf("absent seat dir: %v %v", present, err)
	}
	if present, err := launchspec.SeatDirPresent(dir); !present || err != nil {
		t.Fatalf("real seat dir: %v %v", present, err)
	}
	seatLink := filepath.Join(t.TempDir(), "seat")
	if err := os.Symlink(dir, seatLink); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{seatLink, good} {
		if present, err := launchspec.SeatDirPresent(path); present || !errors.Is(err, launchspec.ErrUnsafeSeatFile) {
			t.Fatalf("SeatDirPresent(%s) = %v %v", filepath.Base(path), present, err)
		}
	}
}

func TestLaunchSpecAbstractAttachments(t *testing.T) {
	prefix := `{"version":"launch-spec/v1","seat":"worker","harness":"codex_cli","attachments":`
	spec, err := launchspec.DecodeSpec([]byte(prefix + `[{"slot":"comms","required":true,"params":{"channel":"general"}},{"slot":"board"}]}`))
	if err != nil || len(spec.Attachments) != 2 || !spec.Attachments[0].Required || spec.Attachments[0].Params["channel"] != "general" {
		t.Fatalf("attachments = %+v, err = %v", spec.Attachments, err)
	}
	for _, value := range []string{"null", "[]"} {
		empty, err := launchspec.DecodeSpec([]byte(prefix + value + "}"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(empty)
		if err != nil || strings.Contains(string(raw), "attachments") {
			t.Fatalf("empty attachments should be omitted: %s %v", raw, err)
		}
	}
	for _, value := range []string{
		`{}`, `[null]`, `[{}]`, `[{"slot":null}]`, `[{"slot":"comms","slot":"board"}]`,
		`[{"Slot":"comms"}]`, `[{"slot":"comms","provider":"fixture"}]`,
		`[{"slot":" comms"}]`, `[{"slot":"Comms"}]`, `[{"slot":"comms"},{"slot":"comms"}]`,
		`[{"slot":"comms","required":null}]`, `[{"slot":"comms","required":"true"}]`,
		`[{"slot":"comms","params":null}]`, `[{"slot":"comms","params":{"channel":null}}]`,
		`[{"slot":"comms","params":{"channel":1}}]`, `[{"slot":"comms","params":{"channel":"a","\u0063hannel":"b"}}]`,
		`[{"slot":"comms","params":{"Channel":"a"}}]`, `[{"slot":"comms","params":{"channel":"a\u007f"}}]`,
		`[{"slot":"comms","params":{"channel":"` + strings.Repeat("é", 257) + `"}}]`,
	} {
		if _, err := launchspec.DecodeSpec([]byte(prefix + value + "}")); !errors.Is(err, launchspec.ErrInvalidSpec) {
			t.Errorf("expected invalid launch spec for %.100s, got %v", value, err)
		}
	}
	spec.Attachments = make([]launchspec.SeatAttachment, 17)
	if err := spec.Validate(); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("accepted 17 attachments: %v", err)
	}
	spec.Attachments = []launchspec.SeatAttachment{{Slot: "metrics", Params: make(map[string]string)}}
	for key := 'a'; key < 'a'+17; key++ {
		spec.Attachments[0].Params[string(key)] = ""
	}
	if err := spec.Validate(); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("accepted 17 parameters: %v", err)
	}
}

func TestQuarantineRuntimeConversationAndClear(t *testing.T) {
	const seat, reason = "worker", "content_safety_poisoned"
	dir := t.TempDir()
	path := filepath.Join(dir, launchspec.RuntimeFilename)
	now := time.Unix(1700000000, 0).UTC()
	exit := 7
	initial := launchspec.RuntimeSnapshot{
		Seat: seat, LastConversationID: " conversation-1 ", ProfileRev: "rev-1", StartedAt: "then", ExitStatus: &exit,
	}
	if err := launchspec.SaveRuntime(path, initial); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.QuarantineRuntimeConversation(dir, seat, reason, now); err != nil {
		t.Fatal(err)
	}
	check := func() launchspec.RuntimeSnapshot {
		t.Helper()
		rt, err := launchspec.LoadRuntime(path)
		if err != nil || !rt.IsQuarantined() || rt.LastConversationID != "" || rt.QuarantinedConversationID != initial.LastConversationID ||
			rt.QuarantinedReason != reason || rt.ProfileRev != initial.ProfileRev || rt.StartedAt != initial.StartedAt || rt.ExitStatus == nil || *rt.ExitStatus != exit {
			t.Fatalf("quarantine snapshot = %+v, err = %v", rt, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("runtime permissions: %v, err = %v", info, err)
		}
		return rt
	}
	rt := check()
	if rt.QuarantinedAt != now.Format(time.RFC3339) {
		t.Fatalf("quarantined_at = %q", rt.QuarantinedAt)
	}
	if err := launchspec.QuarantineRuntimeConversation(dir, seat, reason, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := check().QuarantinedAt; got != rt.QuarantinedAt {
		t.Fatalf("repeated quarantine changed timestamp to %q", got)
	}
	for _, resume := range []string{"last", "continue", "conversation-1"} {
		if args := launchspec.ResumeArgs(launchspec.LaunchSpec{Resume: resume}, &rt); len(args) != 0 {
			t.Errorf("resume %q produced %v", resume, args)
		}
	}
	if args := launchspec.ResumeArgs(launchspec.LaunchSpec{Resume: "conversation-2"}, &rt); !slices.Equal(args, []string{"--resume", "conversation-2"}) {
		t.Fatalf("unrelated explicit resume produced %v", args)
	}
	rt.LastConversationID = "conversation-1"
	for _, resume := range []string{"last", "continue", "conversation-1", "conversation-2"} {
		if args := launchspec.ResumeArgs(launchspec.LaunchSpec{Resume: resume}, &rt); args != nil {
			t.Errorf("recorded quarantine match with resume %q produced %v", resume, args)
		}
	}
	rt.LastConversationID = "conversation-2"
	if err := launchspec.SaveRuntime(path, rt); err != nil {
		t.Fatal(err)
	}
	for _, resume := range []string{"last", "continue", "conversation-2"} {
		if args := launchspec.ResumeArgs(launchspec.LaunchSpec{Resume: resume}, &rt); !slices.Equal(args, []string{"--resume", "conversation-2"}) {
			t.Fatalf("new conversation with resume %q produced %v", resume, args)
		}
	}
	if err := launchspec.ClearRuntimeConversationID(dir, seat); err != nil {
		t.Fatal(err)
	}
	check()
	if err := launchspec.SaveRuntime(path, rt); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.QuarantineRuntimeConversation(dir, seat, reason, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	initial.LastConversationID = "conversation-2"
	if got := check(); got.QuarantinedAt != now.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("second quarantine timestamp = %q", got.QuarantinedAt)
	}

	emptyDir := t.TempDir()
	if err := launchspec.ClearRuntimeConversationID(emptyDir, seat); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(emptyDir, launchspec.RuntimeFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clear created runtime.json: %v", err)
	}
	if err := launchspec.QuarantineRuntimeConversation(emptyDir, seat, reason, now); err != nil {
		t.Fatal(err)
	}
	minimal, err := launchspec.LoadRuntime(filepath.Join(emptyDir, launchspec.RuntimeFilename))
	if err != nil || !minimal.ValidFor(seat) || !minimal.IsQuarantined() || minimal.QuarantinedConversationID != "" {
		t.Fatalf("minimal snapshot = %+v, err = %v", minimal, err)
	}
	if args := launchspec.ResumeArgs(launchspec.LaunchSpec{Resume: "last"}, &minimal); len(args) != 0 {
		t.Fatalf("reason-only quarantine produced %v", args)
	}
}

func TestRuntimeConversationUpdatesRefuseUnsafeInputs(t *testing.T) {
	dir := t.TempDir()
	const seat, reason = "worker", "content_safety_poisoned"
	path := filepath.Join(dir, launchspec.RuntimeFilename)
	checkRefusal := func(sessionDir string) {
		t.Helper()
		if err := launchspec.QuarantineRuntimeConversation(sessionDir, seat, reason, time.Now()); err == nil {
			t.Fatal("quarantine accepted an unsafe snapshot or directory")
		}
		if err := launchspec.ClearRuntimeConversationID(sessionDir, seat); err == nil {
			t.Fatal("clear accepted an unsafe snapshot or directory")
		}
	}
	for _, raw := range []string{
		`{"version":"seat-runtime/v1","seat":"worker","quarantined_conversation_id":" -option"}`,
		`{"version":"seat-runtime/v1","seat":"worker","quarantined_reason":"a\u007fb"}`,
		`{"version":"seat-runtime/v1","seat":"worker","quarantined_at":"a\nb"}`,
		`{"version":"seat-runtime/v1","seat":"worker","quarantined_at":null}`,
		`{"version":"seat-runtime/v1","seat":"other"}`,
		strings.Repeat(" ", launchspec.MaxFileBytes+1),
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		checkRefusal(dir)
		if got, err := os.ReadFile(path); err != nil || string(got) != raw {
			t.Fatalf("unsafe runtime was modified: %v", err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	checkRefusal(dir)
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("runtime symlink was replaced: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// A valid no-op snapshot behind a relative symlink must still be refused.
	if err := launchspec.SaveRuntime(target, launchspec.RuntimeSnapshot{
		Seat: seat, QuarantinedReason: reason, QuarantinedAt: "then",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(target), path); err != nil {
		t.Fatal(err)
	}
	checkRefusal(dir)
	if link, err := os.Readlink(path); err != nil || link != filepath.Base(target) {
		t.Fatalf("relative runtime symlink changed: %q, %v", link, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	checkRefusal(dir)

	dirLink := filepath.Join(t.TempDir(), "seat")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	checkRefusal(dirLink)
}

func TestRuntimeConversationUpdatesShareRuntimeLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, launchspec.RuntimeFilename)
	const seat, reason = "worker", "content_safety_poisoned"
	lockPath := filepath.Join(dir, "runtime.lock")
	if err := os.Symlink("target", lockPath); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.ClearRuntimeConversationID(dir, seat); !errors.Is(err, launchspec.ErrUnsafeSeatFile) {
		t.Fatalf("symlinked runtime.lock accepted: %v", err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lockPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := launchspec.QuarantineRuntimeConversation(dir, seat, reason, time.Now()); err == nil {
		t.Fatal("directory accepted as runtime.lock")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	started, outcomes := make(chan struct{}, 2), make(chan error, 2)
	go func() {
		started <- struct{}{}
		outcomes <- launchspec.ClearRuntimeConversationID(dir, seat)
	}()
	go func() {
		started <- struct{}{}
		outcomes <- launchspec.QuarantineRuntimeConversation(dir, seat, reason, time.Now())
	}()
	<-started
	<-started
	select {
	case err := <-outcomes:
		t.Fatalf("update returned while runtime.lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := launchspec.SaveRuntime(path, launchspec.RuntimeSnapshot{Seat: seat, LastConversationID: "new-id", ProfileRev: "latest"}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-outcomes; err != nil {
			t.Fatal(err)
		}
	}
	got, err := launchspec.LoadRuntime(path)
	if err != nil || got.ProfileRev != "latest" || got.LastConversationID != "" ||
		got.QuarantinedReason != reason || got.QuarantinedAt == "" ||
		(got.QuarantinedConversationID != "" && got.QuarantinedConversationID != "new-id") {
		t.Fatalf("concurrent updates produced %+v, %v", got, err)
	}
}
