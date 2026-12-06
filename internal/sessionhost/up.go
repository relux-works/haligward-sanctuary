package sessionhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/runner"
)

// UpStatus describes the planned or executed outcome for one seat in UpReport.
type UpStatus string

const (
	UpStatusStarted        UpStatus = "started"
	UpStatusRestarted      UpStatus = "restarted"
	UpStatusAlreadyRunning UpStatus = "already_running"
	UpStatusDryRun         UpStatus = "dry_run"
	UpStatusError          UpStatus = "error"
)

// HaligwardBinEnv overrides the `haligward` executable used by `up`.
const HaligwardBinEnv = "HALIGWARD_BIN"

// maxRunnerPlanArgs mirrors the runner's own plan argument limit.
const maxRunnerPlanArgs = 32

// UpOptions configures `haligward-sanctuary up` seat discovery and launch planning.
type UpOptions struct {
	HomeDir         string
	Seat            string
	All             bool
	Tag             string
	BackendOverride string
	// HaligwardBin is the explicit --haligward-bin value. HaligwardBinSet
	// marks an explicit flag even when its value is empty (which fails closed).
	HaligwardBin    string
	HaligwardBinSet bool
	Restart         bool
	Fresh           bool
	DryRun          bool
	ProbeTimeout    time.Duration
}

// UpSeatPlan describes one discovered declarative seat ready for launch or skip.
type UpSeatPlan struct {
	Seat               string                      `json:"seat"`
	Harness            string                      `json:"harness"`
	Environment        string                      `json:"environment,omitempty"`
	Mode               string                      `json:"mode,omitempty"`
	Backend            string                      `json:"backend"`
	Supervisor         string                      `json:"supervisor,omitempty"`
	Cwd                string                      `json:"cwd,omitempty"`
	Tags               []string                    `json:"tags,omitempty"`
	HostAlive          bool                        `json:"host_alive"`
	Banner             string                      `json:"banner"`
	Status             UpStatus                    `json:"status"`
	SanctuaryArg       []string                    `json:"sanctuary_args,omitempty"`
	HaligwardArgs      []string                    `json:"haligward_args,omitempty"`
	TmuxCommand        []string                    `json:"tmux_command,omitempty"`
	RunnerPlan         *runner.Plan                `json:"runner_plan,omitempty"`
	Error              string                      `json:"error,omitempty"`
	Spec               launchspec.LaunchSpec       `json:"-"`
	Runtime            *launchspec.RuntimeSnapshot `json:"-"`
	StartupAttachments *StartupAttachments         `json:"startup_attachments,omitempty"`
	haligwardBin       string
}

// UpReport aggregates planned/executed seat launches for a Sanctuary `up` call.
type UpReport struct {
	HomeDir string       `json:"home_dir"`
	DryRun  bool         `json:"dry_run"`
	Fresh   bool         `json:"fresh,omitempty"`
	Seats   []UpSeatPlan `json:"seats"`
}

// UpLaunch is one seat's resolved launch: the Sanctuary argv plus, per mode,
// the tmux bootstrap argv (interactive tmux) or the runner plan piped to
// `start` (headless).
type UpLaunch struct {
	Mode          string
	Backend       string
	SanctuaryArgs []string
	HaligwardArgs []string
	TmuxCommand   []string
	RunnerPlan    *runner.Plan
}

// PlanUp discovers declarative seats under <home>/sessions/<seat>/launch.json,
// probes existing host.sock liveness, resolves effective interactive backends
// (defaulting to native per SPEC-016), and constructs deterministic start
// arguments that launch the canonical `haligward run` without ever passing
// raw shell strings from launch.json.
func PlanUp(ctx context.Context, opts UpOptions) (UpReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		homeDir = DefaultHomeDir()
	}
	report := UpReport{
		HomeDir: homeDir,
		DryRun:  opts.DryRun,
		Fresh:   opts.Fresh,
		Seats:   []UpSeatPlan{},
	}

	seatArg := strings.TrimSpace(opts.Seat)
	tagFilter := strings.TrimSpace(opts.Tag)
	if seatArg != "" && (opts.All || tagFilter != "") {
		return report, errors.New("invalid_request: cannot combine a seat name with --all or --tag")
	}
	if seatArg == "" && !opts.All && tagFilter == "" {
		return report, errors.New("invalid_request: specify <seat>, --all, or --tag <tag>")
	}

	var backendOverride string
	if raw := strings.TrimSpace(opts.BackendOverride); raw != "" {
		norm, err := ValidInteractiveBackend(raw)
		if err != nil {
			return report, err
		}
		backendOverride = norm
	}

	haligwardBin, err := ResolveHaligwardBin(opts.HaligwardBin, opts.HaligwardBinSet)
	if err != nil {
		return report, err
	}

	timeout := opts.ProbeTimeout
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	currentDir, err := os.Getwd()
	if err != nil {
		return report, fmt.Errorf("working_directory_unavailable: %w", err)
	}

	seatNames, err := discoverSeatNames(homeDir, seatArg)
	if err != nil {
		return report, err
	}
	explicit := seatArg != ""
	planEnv := RunnerPlanEnv()
	effectiveRestart := opts.Restart || opts.Fresh

	for _, name := range seatNames {
		paths := ResolveSessionPaths(homeDir, name, "", "", "")
		specPath := filepath.Join(paths.SessionDir, launchspec.SpecFilename)
		// Selected-seat failures are report entries (Rust `run_up` parity),
		// so --json callers always get a structured report.
		seatError := func(code, message string) {
			report.Seats = append(report.Seats, UpSeatPlan{Seat: name, Status: UpStatusError, Error: code + ": " + message})
		}
		present, derr := launchspec.SeatDirPresent(paths.SessionDir)
		if derr != nil {
			seatError("invalid_seat_launch_spec", derr.Error())
			continue
		}
		raw, rerr := []byte(nil), error(os.ErrNotExist)
		if present {
			raw, rerr = launchspec.ReadSeatFile(specPath)
		}
		if errors.Is(rerr, os.ErrNotExist) {
			if explicit {
				seatError("seat_launch_spec_not_found", fmt.Sprintf("%s (%s)", name, specPath))
			}
			continue
		}
		if rerr != nil {
			seatError("invalid_seat_launch_spec", rerr.Error())
			continue
		}
		spec, serr := launchspec.DecodeSpec(raw)
		if serr != nil {
			seatError("invalid_seat_launch_spec", serr.Error())
			continue
		}
		if spec.Seat != name {
			seatError("invalid_seat_launch_spec", fmt.Sprintf("launch.json seat %q does not match directory %q", spec.Seat, name))
			continue
		}
		if tagFilter != "" && !spec.HasTag(tagFilter) {
			continue
		}
		rtPtr, err := loadRuntime(paths.SessionDir, name)
		if err != nil {
			seatError("invalid_seat_launch_spec", "runtime.json: "+err.Error())
			continue
		}

		mode := spec.EffectiveMode()
		backend := ""
		if mode == launchspec.ModeInteractive {
			backend = spec.EffectiveBackend()
			if backendOverride != "" {
				backend = backendOverride
			}
		}
		effectiveSpec := spec
		effectiveSpec.Backend = backend
		if opts.Fresh {
			effectiveSpec.Resume = ""
			rtPtr = nil
		}

		launch := BuildUpLaunch(homeDir, haligwardBin, effectiveSpec, backend, rtPtr, currentDir, planEnv)
		plan := UpSeatPlan{
			Seat:          spec.Seat,
			Harness:       spec.Harness,
			Environment:   spec.Environment,
			Mode:          mode,
			Backend:       backend,
			Supervisor:    spec.Supervisor,
			Cwd:           spec.Cwd,
			Tags:          slices.Clone(spec.Tags),
			SanctuaryArg:  launch.SanctuaryArgs,
			HaligwardArgs: launch.HaligwardArgs,
			TmuxCommand:   launch.TmuxCommand,
			RunnerPlan:    launch.RunnerPlan,
			Spec:          effectiveSpec,
			Runtime:       rtPtr,
			haligwardBin:  haligwardBin,
		}
		// Every planning check runs before anything is probed, stopped or
		// spawned.
		if refusal := checkRunnerPlan(launch.RunnerPlan); refusal != "" {
			plan.Status = UpStatusError
			plan.Error = refusal
			plan.Banner = launchspec.FormatBanner(effectiveSpec, rtPtr, "saved")
			report.Seats = append(report.Seats, plan)
			continue
		}

		// Three-state probe: only a positively gone host (absent or refusing
		// socket inode AND a free host.lock) may be cold-started; an
		// indeterminate one fails this seat closed.
		probe := probeHost(ctx, paths, timeout, opts.DryRun)
		plan.StartupAttachments, _ = ValidateAndSanitizeStartupAttachments(probe.State.StartupAttachments)
		if probe.Err != nil {
			code := "host_unavailable"
			if effectiveRestart {
				code = "restart_stop_failed"
			}
			plan.Status = UpStatusError
			plan.Error = code + ": " + probe.Err.Error()
			plan.Banner = launchspec.FormatBanner(effectiveSpec, rtPtr, "saved")
			report.Seats = append(report.Seats, plan)
			continue
		}
		hostAlive := probe.Live

		modeLabel := "saved"
		status := UpStatusDryRun
		if hostAlive && !effectiveRestart {
			status = UpStatusAlreadyRunning
			modeLabel = "running"
		} else if opts.DryRun {
			status = UpStatusDryRun
			modeLabel = "dry-run"
		} else if hostAlive && effectiveRestart {
			modeLabel = "restarted"
		}
		plan.HostAlive = hostAlive
		plan.Status = status
		plan.Banner = launchspec.FormatBanner(effectiveSpec, rtPtr, modeLabel)
		report.Seats = append(report.Seats, plan)
	}

	for i := range report.Seats {
		plan := &report.Seats[i]
		if plan.StartupAttachments == nil {
			paths := ResolveSessionPaths(homeDir, plan.Seat, "", "", "")
			if present, err := launchspec.SeatDirPresent(paths.SessionDir); err == nil && present {
				plan.StartupAttachments = ReadUpStartupAttachments(paths, plan.Seat, State{})
			}
		}
	}
	return report, nil
}

// HostProbe is the three-state liveness of one seat host: Live (status
// answered "ok", State is its snapshot), Gone (host.sock is absent or a
// socket inode that refuses connections, AND host.lock is free) or
// indeterminate (Err non-nil: a status failure on an accepting socket, a
// non-socket file at host.sock, a held lock behind a closed socket, or any
// probe error). Only Gone may be cold-started.
type HostProbe struct {
	Live  bool
	Gone  bool
	State State
	Err   error
}

// ProbeHost classifies the host of paths (Rust `probe_host` parity). Each
// status call is bounded by timeout.
func ProbeHost(ctx context.Context, paths SessionPaths, timeout time.Duration) HostProbe {
	return probeHost(ctx, paths, timeout, false)
}

func probeHost(ctx context.Context, paths SessionPaths, timeout time.Duration, readOnly bool) HostProbe {
	info, err := os.Lstat(paths.HostSocket)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return HostProbe{Err: fmt.Errorf("host.sock cannot be inspected: %w", err)}
	case info.Mode()&os.ModeSocket == 0:
		return HostProbe{Err: errors.New("host.sock is not a socket")}
	default:
		pctx, cancel := context.WithTimeout(ctx, timeout)
		op := ControlOperation("status")
		if readOnly {
			// hook.list returns the snapshot without status side effects.
			op = HookListOp
		}
		resp, cerr := Call(pctx, paths.HostSocket, Request{Op: op})
		cancel()
		if cerr == nil && resp.Code == "ok" {
			return HostProbe{Live: true, State: resp.State}
		}
		detail := ""
		if cerr != nil {
			detail = "status failed: " + cerr.Error()
		} else {
			detail = "status answered " + resp.Code
		}
		if why := HostSocketGone(paths.HostSocket); why != "" {
			return HostProbe{Err: fmt.Errorf("%s; %s", detail, why)}
		}
	}
	held, err := HostLockHeld(paths.StateDir)
	if err != nil {
		return HostProbe{Err: fmt.Errorf("host.lock state is indeterminate: %w", err)}
	}
	if held {
		return HostProbe{Err: errors.New("host.lock is held while host.sock is closed")}
	}
	return HostProbe{Gone: true}
}

// HostSocketGone returns "" when socket is positively absent, or is a socket
// inode that refuses connections; else why it cannot be treated as gone. A
// non-socket file is never gone (connecting to one is also refused).
func HostSocketGone(socket string) string {
	info, err := os.Lstat(socket)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	} else if err != nil {
		return "host.sock state is indeterminate: " + err.Error()
	}
	if info.Mode()&os.ModeSocket == 0 {
		return "host.sock is not a socket"
	}
	conn, err := net.DialTimeout("unix", socket, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return "host.sock still accepts connections"
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		return ""
	}
	return "host.sock state is indeterminate: " + err.Error()
}

// HostLockHeld probes <stateDir>/host.lock with a non-blocking shared flock
// (Rust `is_lock_held` parity): false when absent or lockable, true while a
// host holds it. A symlink or non-regular lock is an error.
func HostLockHeld(stateDir string) (bool, error) {
	f, err := os.OpenFile(filepath.Join(stateDir, "host.lock"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false, errors.New("host.lock is not a regular file")
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var lockErr error
	if err := raw.Control(func(fd uintptr) {
		lockErr = syscall.Flock(int(fd), syscall.LOCK_SH|syscall.LOCK_NB)
		if lockErr == nil {
			_ = syscall.Flock(int(fd), syscall.LOCK_UN)
		}
	}); err != nil {
		return false, err
	}
	switch {
	case lockErr == nil:
		return false, nil
	case errors.Is(lockErr, syscall.EWOULDBLOCK):
		return true, nil
	default:
		return false, lockErr
	}
}

// TmuxSessionName is the name tmux gives a session created with
// `-s seat`: tmux replaces '.' (and ':') with '_', so a dotted seat such as
// team.one lives in tmux session team_one (Rust `tmux_session_name` parity).
func TmuxSessionName(seat string) string {
	return strings.NewReplacer(".", "_", ":", "_").Replace(seat)
}

// TmuxShellCommand is the single POSIX-quoted shell command a tmux seat
// runs: the harness argv, preceded by `cd <quoted cwd> && ` when cwd is set.
// The working directory travels inside the quoted shell string, never as
// tmux `-c` (which tmux format-expands, e.g. `#{session_name}`).
func TmuxShellCommand(cwd string, harness []string) string {
	line := ShellJoin(harness)
	if cwd != "" {
		line = "cd " + ShellQuoteArg(cwd) + " && " + line
	}
	return line
}

// checkRunnerPlan returns the refusal ("code: message") for a headless
// runner plan `start` would reject, or "" when it is acceptable: the binary
// must be absolute, the argv within the runner limit and the encoded plan
// within one local IPC frame.
func checkRunnerPlan(p *runner.Plan) string {
	if p == nil {
		return ""
	}
	if !filepath.IsAbs(p.Binary) {
		return fmt.Sprintf("invalid_haligward_bin: headless seats need an absolute haligward path, got %q", p.Binary)
	}
	if len(p.Args) > maxRunnerPlanArgs {
		return fmt.Sprintf("invalid_seat_launch_spec: headless runner plans allow at most %d arguments", maxRunnerPlanArgs)
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return "invalid_seat_launch_spec: headless runner plan cannot be encoded: " + err.Error()
	}
	if len(encoded) > localipc.MaxFrame {
		return fmt.Sprintf("invalid_seat_launch_spec: headless runner plan is %d bytes (at most %d)", len(encoded), localipc.MaxFrame)
	}
	return ""
}

// loadRuntime returns runtime.json of seat: nil when absent. When present it
// must be a bounded regular file (launchspec.ReadSeatFile) that strictly
// decodes and passes RuntimeSnapshot.ValidateFor; anything else is an error,
// so a corrupt snapshot fails the seat closed instead of silently dropping
// --resume.
func loadRuntime(sessionDir, seat string) (*launchspec.RuntimeSnapshot, error) {
	raw, err := launchspec.ReadSeatFile(filepath.Join(sessionDir, launchspec.RuntimeFilename))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rt, err := launchspec.DecodeRuntime(raw)
	if err != nil {
		return nil, err
	}
	if err := rt.ValidateFor(seat); err != nil {
		return nil, err
	}
	return &rt, nil
}

// RefreshLaunch rereads runtime.json and rebuilds the launch after the old
// host has exited. The caller holds the seat's up.lock.
func (p *UpSeatPlan) RefreshLaunch(homeDir, sessionDir string, fresh bool) error {
	rt, err := loadRuntime(sessionDir, p.Seat)
	if err != nil {
		return fmt.Errorf("invalid_seat_launch_spec: runtime.json: %w", err)
	}
	if fresh {
		p.Spec.Resume = ""
		rt = nil
	}
	var cwd string
	var env []string
	if p.RunnerPlan != nil {
		cwd, env = p.RunnerPlan.Cwd, p.RunnerPlan.Env
	}
	launch := BuildUpLaunch(homeDir, p.haligwardBin, p.Spec, p.Backend, rt, cwd, env)
	if refusal := checkRunnerPlan(launch.RunnerPlan); refusal != "" {
		return errors.New(refusal)
	}
	p.Runtime = rt
	p.SanctuaryArg = launch.SanctuaryArgs
	p.HaligwardArgs = launch.HaligwardArgs
	p.TmuxCommand = launch.TmuxCommand
	p.RunnerPlan = launch.RunnerPlan
	return nil
}

// discoverSeatNames returns the explicit seat, or every real directory under
// <home>/sessions (Rust `session_dirs` parity: a missing sessions directory
// is empty, any other read failure is sessions_unreadable). A discovered
// seat without launch.json is skipped by PlanUp.
func discoverSeatNames(homeDir, singleSeat string) ([]string, error) {
	if singleSeat != "" {
		if err := launchspec.ValidateSeatName(singleSeat); err != nil {
			return nil, fmt.Errorf("invalid_seat_name: %w", err)
		}
		return []string{singleSeat}, nil
	}
	sessionsRoot := filepath.Join(homeDir, "sessions")
	entries, err := os.ReadDir(sessionsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("sessions_unreadable: %s: %w", sessionsRoot, err)
	}
	var seats []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if launchspec.ValidateSeatName(name) != nil {
			continue
		}
		seats = append(seats, name)
	}
	sort.Strings(seats)
	return seats, nil
}

// checkedHaligwardBin applies the fail-closed value checks. Control
// characters are refused on the raw value, before trimming, so a trailing
// newline is never laundered into an accepted path.
func checkedHaligwardBin(value, source string) (string, error) {
	if launchspec.HasASCIIControl(value) {
		return "", fmt.Errorf("invalid_haligward_bin: %s contains control characters", source)
	}
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("invalid_haligward_bin: %s is not valid UTF-8", source)
	}
	v := strings.TrimSpace(value)
	switch {
	case v == "":
		return "", fmt.Errorf("invalid_haligward_bin: %s is empty", source)
	case strings.HasPrefix(v, "-"):
		return "", fmt.Errorf("invalid_haligward_bin: %s must not start with '-'", source)
	}
	return v, nil
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

// ResolveHaligwardBin picks the `haligward` executable for `up` (Rust
// `resolve_haligward_bin` parity): explicit --haligward-bin > HALIGWARD_BIN >
// `haligward` on PATH > $HOME/.local/bin/haligward (when executable) > bare
// "haligward". The explicit flag is checked before the environment is read.
// A value from any source that is empty, contains a control character,
// starts with '-' or is not valid UTF-8 fails closed.
func ResolveHaligwardBin(explicit string, explicitSet bool) (string, error) {
	if explicitSet || explicit != "" {
		return checkedHaligwardBin(explicit, "--haligward-bin")
	}
	var envValue *string
	if v, ok := os.LookupEnv(HaligwardBinEnv); ok {
		envValue = &v
	}
	home, _ := os.UserHomeDir()
	return resolveHaligwardBinWith(envValue, exec.LookPath, home)
}

func resolveHaligwardBinWith(envValue *string, lookPath func(string) (string, error), home string) (string, error) {
	if envValue != nil {
		return checkedHaligwardBin(*envValue, HaligwardBinEnv)
	}
	if found, err := lookPath("haligward"); err == nil && filepath.IsAbs(found) {
		return checkedHaligwardBin(found, "PATH")
	}
	if filepath.IsAbs(home) {
		local := filepath.Join(home, ".local", "bin", "haligward")
		if isExecutableFile(local) {
			return checkedHaligwardBin(local, "$HOME/.local/bin/haligward")
		}
	}
	return "haligward", nil
}

// BuildHaligwardRunArgs returns the canonical `haligward run` argv (without
// the binary) for a validated, normalized LaunchSpec. rt must already be
// checked with RuntimeSnapshot.ValidFor.
func BuildHaligwardRunArgs(spec launchspec.LaunchSpec, rt *launchspec.RuntimeSnapshot) []string {
	args := []string{"run", spec.Harness}
	for _, f := range []struct{ flag, value string }{
		{"--profile", spec.Environment},
		{"--model", spec.Model},
		{"--reasoning", spec.Effort},
		{"--workspace", spec.Cwd},
	} {
		if f.value != "" {
			args = append(args, f.flag, f.value)
		}
	}
	args = append(args, "--seat", spec.Seat)
	if spec.Permissions != "" {
		args = append(args, "--permissions", spec.Permissions)
	}
	args = append(args, launchspec.ResumeArgs(spec, rt)...)
	args = append(args, "--no-save")
	if len(spec.ExtraArgs) > 0 {
		args = append(args, "--")
		args = append(args, spec.ExtraArgs...)
	}
	return args
}

// RunnerPlanEnvAllowlist names the only variables a headless runner plan
// forwards from the `up` environment (Rust RUNNER_PLAN_ENV_ALLOWLIST parity);
// anything else, such as credentials, never reaches the plan.
var RunnerPlanEnvAllowlist = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
	"HALIGWARD_HOME", "HALIGWARD_SANCTUARY_HOME", "HALIGWARD_CONFIG_DIR", "HALIGWARD_STATE_DIR",
	"ARCHON_SANCTUARY_HOME", "CURATOR_SESSION_HOST_HOME",
}

// ResumeStoppedArg lets every host started by `up` clear an ordinary stop
// latch (see Config.ResumeStopped).
const ResumeStoppedArg = "--resume-stopped=true"

// TmuxHomeOption is the tmux user option `up` tags a managed session with;
// its value is the canonical Sanctuary home that owns the session.
const TmuxHomeOption = "@sanctuary_home"

// RunnerPlanEnvWith returns KEY=value entries for the allowlisted variables
// lookup reports, in allowlist order.
func RunnerPlanEnvWith(lookup func(string) (string, bool)) []string {
	env := []string{}
	for _, key := range RunnerPlanEnvAllowlist {
		if value, ok := lookup(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// RunnerPlanEnv is RunnerPlanEnvWith over the process environment; a value
// that is not valid UTF-8 is skipped (Rust `runner_plan_env` parity).
func RunnerPlanEnv() []string {
	return RunnerPlanEnvWith(func(key string) (string, bool) {
		value, ok := os.LookupEnv(key)
		return value, ok && utf8.ValidString(value)
	})
}

// BuildUpLaunch produces the Sanctuary invocation for a validated LaunchSpec
// (Rust `build_up_launch` parity): native `start --cmd`, tmux bootstrap +
// `start` (a nop runner), or headless `start` with a piped runner plan.
// backend is ignored for headless seats; planCwd is the runner working
// directory used when the spec has no cwd and planEnv the headless runner
// environment (see RunnerPlanEnv). Every mode passes ResumeStoppedArg and
// never --fresh, so persisted GoalChain, Reminders, WakeHooks and isolated
// ANTIGRAVITY_APP_DATA_DIR survive restarts and reboots. The tmux bootstrap
// passes the harness as ONE POSIX-quoted shell command string (with the
// working directory as a quoted `cd`, never tmux `-c`), so no argument (for
// example a trailing ';') is read by tmux as a separator and no `#{...}` is
// format-expanded.
func BuildUpLaunch(homeDir, haligwardBin string, spec launchspec.LaunchSpec, backend string, rt *launchspec.RuntimeSnapshot, planCwd string, planEnv []string) UpLaunch {
	if haligwardBin == "" {
		haligwardBin = "haligward"
	}
	runArgs := BuildHaligwardRunArgs(spec, rt)
	harness := append([]string{haligwardBin}, runArgs...)
	launch := UpLaunch{Mode: spec.EffectiveMode(), HaligwardArgs: runArgs}
	args := []string{"start", "--detach", "--home", homeDir, "--execution", spec.Seat}

	if launch.Mode == launchspec.ModeHeadless {
		args = append(args, "--mode", ModeHeadless, "--adapter", "json-fixture", "--input-state", string(InputIdle))
		launch.SanctuaryArgs = appendSeatFlags(args, spec)
		cwd := spec.Cwd
		if cwd == "" {
			cwd = planCwd
		}
		env := slices.Clone(planEnv)
		if env == nil {
			env = []string{}
		}
		launch.RunnerPlan = &runner.Plan{
			Binary: haligwardBin,
			Args:   slices.Clone(runArgs),
			Cwd:    cwd,
			Env:    env,
		}
		return launch
	}

	if backend == "" {
		backend = spec.EffectiveBackend()
	}
	launch.Backend = backend
	if backend == BackendTmux {
		// -P -F prints the new session's immutable $session_id, which `up`
		// uses to tag and (on failure) remove exactly the session it made.
		tmuxName := TmuxSessionName(spec.Seat)
		launch.TmuxCommand = []string{"tmux", "new-session", "-d", "-P", "-F", "#{session_id}", "-s", tmuxName,
			TmuxShellCommand(spec.Cwd, harness)}
		args = append(args,
			"--mode", ModeInteractive,
			"--interactive-backend", BackendTmux,
			"--adapter", "json-fixture",
			"--input-state", string(InputIdle),
			"--tmux-session", tmuxName,
		)
		launch.SanctuaryArgs = appendSeatFlags(args, spec)
		return launch
	}

	args = append(args, "--mode", ModeInteractive, "--interactive-backend", BackendNative)
	args = appendSeatFlags(args, spec)
	launch.SanctuaryArgs = append(args, "--cmd", ShellJoin(harness))
	return launch
}

// appendSeatFlags appends --workspace, --supervisor/--auto-supervisor-hook
// and ResumeStoppedArg, shared by every mode.
func appendSeatFlags(args []string, spec launchspec.LaunchSpec) []string {
	if spec.Cwd != "" {
		args = append(args, "--workspace", spec.Cwd)
	}
	sup := strings.TrimSpace(spec.Supervisor)
	return append(args, "--supervisor", sup, fmt.Sprintf("--auto-supervisor-hook=%t", sup != ""), ResumeStoppedArg)
}

func shellBare(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || strings.IndexByte("._/@:+=,-", b) >= 0 {
			continue
		}
		return false
	}
	return true
}

func singleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellQuoteArg applies POSIX single-quoting: s stays bare only when it is
// non-empty and every byte is in [A-Za-z0-9._/@:+=,-]; otherwise it is wrapped
// in single quotes, each embedded single quote written as the 4-byte sequence
// quote, backslash, quote, quote. The result reads back as exactly one word
// under `/bin/sh -c` and under the host's splitCommandArgs.
func ShellQuoteArg(s string) string {
	if shellBare(s) {
		return s
	}
	return singleQuote(s)
}

// ShellJoin joins argv into one command line. The command word is also
// quoted when it contains '=', so sh never reads it as an assignment. No
// `exec ` prefix is ever added.
func ShellJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if i == 0 && strings.Contains(a, "=") {
			out[i] = singleQuote(a)
		} else {
			out[i] = ShellQuoteArg(a)
		}
	}
	return strings.Join(out, " ")
}
