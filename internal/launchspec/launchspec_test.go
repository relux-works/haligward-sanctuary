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
