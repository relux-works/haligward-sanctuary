package sanctuarycli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

const (
	// upStdinProbe bounds how long `up` waits for the first bytes of a piped
	// request on stdin; upStdinComplete bounds the whole request once bytes
	// have arrived (split writes).
	upStdinProbe    = 50 * time.Millisecond
	upStdinComplete = 500 * time.Millisecond
	// maxUpStderr bounds the child stdout/stderr kept for an `up` message.
	maxUpStderr = 4096
	// upPipeDrainGrace bounds how long `up` still drains child pipes a
	// descendant holds open after the child itself exited.
	upPipeDrainGrace = 500 * time.Millisecond
	// upTmuxTimeout bounds each tmux call; upStartTimeout one
	// `start --detach`; upStopTimeout a restart's stop and exit wait.
	upTmuxTimeout  = 5 * time.Second
	upStartTimeout = 30 * time.Second
	upStopTimeout  = 10 * time.Second
	// upLockTimeout bounds the wait for another `up` holding a seat's
	// up.lock (its stop, tmux setup, start and rollback).
	upLockTimeout = 60 * time.Second
)

func upCmd(args []string) {
	flags := flag.NewFlagSet("up", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var homeDir, seat, tag, backend, haligwardBin, runtimeProvider string
	var all, restart, fresh, resetResume, dryRun, jsonOut bool
	var timeout time.Duration
	flags.StringVar(&homeDir, "home", "", "sanctuary home directory")
	flags.StringVar(&seat, "seat", "", "single seat name to launch (may also be passed positionally)")
	flags.BoolVar(&all, "all", false, "launch all declarative seats found under <home>/sessions/*/launch.json")
	flags.StringVar(&tag, "tag", "", "launch only seats carrying this tag in launch.json")
	flags.StringVar(&backend, "backend", "", "override interactive backend: native or tmux")
	flags.StringVar(&haligwardBin, "haligward-bin", "", "explicit path to the haligward executable (else HALIGWARD_BIN, PATH, ~/.local/bin)")
	flags.StringVar(&runtimeProvider, "runtime-provider", "", "accepted for compatibility; up always launches `haligward run`")
	flags.BoolVar(&restart, "restart", false, "stop and relaunch seats that are already running")
	flags.BoolVar(&fresh, "fresh", false, "relaunch the seat with a fresh conversation")
	flags.BoolVar(&resetResume, "reset-resume", false, "alias for --fresh")
	flags.BoolVar(&dryRun, "dry-run", false, "print planned seat banners and launch commands without starting")
	flags.BoolVar(&jsonOut, "json", false, "emit structured JSON report (automatic when a {\"launch_specs\":...} request is piped on stdin)")
	flags.DurationVar(&timeout, "timeout", 500*time.Millisecond, "per-socket liveness probe timeout")
	reportFlags := scanUpReportFlags(flags, args)
	positional, parseErr := parseInterspersed(flags, args)
	invalidUTF8 := slices.ContainsFunc(args, func(arg string) bool { return !utf8.ValidString(arg) })
	fresh = fresh || resetResume

	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	jsonSet := set["json"]
	if parseErr != nil || invalidUTF8 {
		homeDir, dryRun = reportFlags.homeDir, reportFlags.dryRun
		jsonSet, jsonOut = reportFlags.jsonSet, reportFlags.jsonOut
	}
	if !jsonSet {
		jsonOut = pipedLaunchSpecsRequest(os.Stdin, upStdinProbe, upStdinComplete)
	}
	failSeats := []sessionhost.UpSeatPlan{}
	failUp := func(message string, code int) {
		if jsonOut {
			resolvedHome := strings.TrimSpace(homeDir)
			if resolvedHome == "" {
				resolvedHome = sessionhost.DefaultHomeDir()
			}
			errorCode, detail, found := strings.Cut(message, ": ")
			if !found {
				detail = message
			}
			_ = json.NewEncoder(os.Stdout).Encode(struct {
				HomeDir string                   `json:"home_dir"`
				DryRun  bool                     `json:"dry_run"`
				OK      bool                     `json:"ok"`
				Error   string                   `json:"error"`
				Message string                   `json:"message"`
				Seats   []sessionhost.UpSeatPlan `json:"seats"`
			}{HomeDir: resolvedHome, DryRun: dryRun, Error: errorCode, Message: detail, Seats: failSeats})
			os.Exit(code)
		}
		fail(message, code)
	}

	if invalidUTF8 {
		failUp("invalid_utf8_arg", 2)
	}
	if errors.Is(parseErr, flag.ErrHelp) {
		flags.SetOutput(os.Stderr)
		flags.Usage()
		return
	}
	if parseErr != nil {
		failUp(upFlagError(parseErr), 2)
	}
	if len(positional) > 1 {
		failUp("invalid_seat_arguments: expected at most one positional seat name", 2)
	}
	if len(positional) == 1 {
		if set["seat"] {
			failUp("invalid_seat_arguments: cannot specify both --seat and a positional seat name", 2)
		}
		seat = strings.TrimSpace(positional[0])
	}
	if all && strings.TrimSpace(seat) != "" {
		failUp("invalid_seat_selection: cannot combine a seat name with --all", 2)
	}
	if timeout < 0 {
		failUp("negative_duration", 2)
	}
	if timeout == 0 {
		failUp("invalid_timeout", 2)
	}

	ctx := context.Background()
	report, err := sessionhost.PlanUp(ctx, sessionhost.UpOptions{
		HomeDir:         homeDir,
		Seat:            seat,
		All:             all,
		Tag:             tag,
		BackendOverride: backend,
		HaligwardBin:    haligwardBin,
		HaligwardBinSet: set["haligward-bin"],
		Restart:         restart,
		Fresh:           fresh,
		DryRun:          dryRun,
		ProbeTimeout:    timeout,
	})
	if err != nil {
		exit := 2
		if strings.HasPrefix(err.Error(), "sessions_unreadable") {
			exit = 1
		}
		failUp(err.Error(), exit)
	}
	var planningError string
	for _, s := range report.Seats {
		if s.Status == sessionhost.UpStatusError {
			planningError = s.Error
			break
		}
	}

	selfExe := os.Getenv("HALIGWARD_SANCTUARY_BIN")
	if selfExe == "" {
		exe, exeErr := os.Executable()
		if exeErr != nil && !dryRun {
			failUp("executable_lookup_failed", 1)
		}
		selfExe = exe
	}

	for i := range report.Seats {
		s := &report.Seats[i]
		if s.Status == sessionhost.UpStatusError || s.Status == sessionhost.UpStatusAlreadyRunning || dryRun {
			continue
		}
		if err := launchSeat(ctx, report.HomeDir, s, selfExe, restart, fresh, timeout); err != nil && planningError == "" {
			planningError = err.Error()
		}
	}
	hasErrors := false
	for _, s := range report.Seats {
		if s.Status == sessionhost.UpStatusError {
			hasErrors = true
		}
	}

	if jsonOut {
		if planningError != "" {
			failSeats = report.Seats
			failUp(planningError, 1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		if len(report.Seats) == 0 {
			fmt.Fprintf(os.Stdout, "haligward-sanctuary up: no declarative seats found under %s/sessions/*/launch.json\n", report.HomeDir)
		}
		for _, s := range report.Seats {
			if banner := sessionhost.FormatDegradedAttachmentsBanner(s.Seat, s.StartupAttachments); banner != "" {
				fmt.Fprintln(os.Stderr, banner)
			}
			switch s.Status {
			case sessionhost.UpStatusError:
				fmt.Fprintf(os.Stderr, "[ERROR] %s: %s\n", s.Seat, s.Error)
			case sessionhost.UpStatusAlreadyRunning:
				fmt.Fprintf(os.Stdout, "[RUNNING] %s\n", s.Banner)
			case sessionhost.UpStatusDryRun:
				fmt.Fprintf(os.Stdout, "[DRY-RUN] %s\n", s.Banner)
				fmt.Fprintf(os.Stdout, "  %s\n", describeUpLaunch(s))
			case sessionhost.UpStatusStarted:
				fmt.Fprintf(os.Stdout, "[STARTED] %s\n", s.Banner)
			case sessionhost.UpStatusRestarted:
				fmt.Fprintf(os.Stdout, "[RESTARTED] %s\n", s.Banner)
			}
		}
	}
	if hasErrors {
		os.Exit(1)
	}
}

// flag reports syntax errors as text. Preserve the CLI's wire error codes.
func upFlagError(err error) string {
	detail := err.Error()
	switch {
	case strings.HasPrefix(detail, "flag provided but not defined: -"):
		return "unknown_flag: " + strings.TrimPrefix(detail, "flag provided but not defined: -")
	case strings.HasPrefix(detail, "flag needs an argument: -"):
		return "missing_flag_value: " + strings.TrimPrefix(detail, "flag needs an argument: -")
	case strings.HasPrefix(detail, "invalid boolean value "):
		return "invalid_boolean: " + detail
	case strings.HasPrefix(detail, "invalid value ") && strings.Contains(detail, " for flag -timeout:"):
		return "invalid_duration: " + detail
	default:
		return "invalid_request: " + detail
	}
}

// seatError marks s failed with "code: message".
func seatError(s *sessionhost.UpSeatPlan, code, message string) {
	s.Status = sessionhost.UpStatusError
	s.Error = code + ": " + message
}

// launchSeat starts (or restarts) one planned seat while holding its
// exclusive sessions/<seat>/up.lock, so a concurrent `up` can neither adopt
// a tmux session this call is about to roll back nor roll back one it did
// not create. Under the lock the host is probed again: a host that became
// live is already_running (unless --restart), and an indeterminate one fails
// the seat closed. The returned error is a refusal to build the final plan.
func launchSeat(ctx context.Context, homeDir string, s *sessionhost.UpSeatPlan, selfExe string, restart, fresh bool, timeout time.Duration) error {
	effectiveRestart := restart || fresh
	paths := sessionhost.ResolveSessionPaths(homeDir, s.Seat, "", "", "")
	unlock, err := lockSeatForUp(paths.SessionDir, upLockTimeout)
	if err != nil {
		code := "up_lock_failed"
		if errors.Is(err, errUpInProgress) {
			code = "up_in_progress"
		}
		seatError(s, code, err.Error())
		return nil
	}
	defer unlock()
	probe := sessionhost.ProbeHost(ctx, paths, timeout)
	wasLive := probe.Live
	s.HostAlive = wasLive
	s.StartupAttachments = sessionhost.ReadUpStartupAttachments(paths, s.Seat, probe.State)
	switch {
	case probe.Err != nil:
		code := "host_unavailable"
		if effectiveRestart {
			code = "restart_stop_failed"
		}
		seatError(s, code, probe.Err.Error())
		return nil
	case probe.Live && !effectiveRestart:
		s.Status = sessionhost.UpStatusAlreadyRunning
		s.Banner = launchspec.FormatBanner(s.Spec, s.Runtime, "running")
		return nil
	case probe.Live:
		if err := stopSeatForRestart(ctx, homeDir, s.Seat); err != nil {
			seatError(s, "restart_stop_failed", err.Error())
			return nil
		}
	}
	if fresh {
		if err := launchspec.ClearRuntimeConversationID(paths.SessionDir, s.Seat); err != nil {
			seatError(s, "runtime_reset_failed", err.Error())
			return nil
		}
	}
	if err := s.RefreshLaunch(homeDir, paths.SessionDir, fresh); err != nil {
		s.Status = sessionhost.UpStatusError
		s.Error = err.Error()
		return err
	}
	createdTmux := ""
	if s.Backend == sessionhost.BackendTmux && len(s.TmuxCommand) > 0 {
		created, code, err := ensureTmuxSession(homeDir, s.Seat, s.TmuxCommand, effectiveRestart)
		if err != nil {
			seatError(s, code, err.Error())
			return nil
		}
		createdTmux = created
	}
	var stdin []byte
	if s.RunnerPlan != nil {
		planJSON, merr := json.Marshal(s.RunnerPlan)
		if merr != nil {
			seatError(s, "invalid_seat_launch_spec", merr.Error())
			return errors.New(s.Error)
		}
		stdin = planJSON
	}
	env := withEnvOverride(os.Environ(), "HALIGWARD_SANCTUARY_HOME", homeDir)
	out, err := runCaptured(selfExe, s.SanctuaryArg, env, stdin, upStartTimeout)
	if err == nil && out.err != nil {
		err = errors.New(out.failureText())
	}
	if err != nil {
		if createdTmux != "" {
			// Never leave a harness session behind for a host that failed;
			// only the exact session this call created ($session_id) goes.
			killTmuxSession(createdTmux)
		}
		seatError(s, "daemon_start_failed", strings.TrimPrefix(err.Error(), "daemon_start_failed: "))
		return nil
	}
	modeLabel := "saved"
	s.Status = sessionhost.UpStatusStarted
	if wasLive {
		modeLabel = "restarted"
		s.Status = sessionhost.UpStatusRestarted
	}
	s.Banner = launchspec.FormatBanner(s.Spec, s.Runtime, modeLabel)
	probe = sessionhost.ProbeHost(ctx, paths, timeout)
	s.StartupAttachments = sessionhost.ReadUpStartupAttachments(paths, s.Seat, probe.State)
	return nil
}

// errUpInProgress reports that another `up` kept a seat's up.lock for the
// whole upLockTimeout.
var errUpInProgress = errors.New("another up holds the seat's up.lock")

// lockSeatForUp takes the exclusive advisory flock on sessionDir/up.lock
// (created 0600, never through a symlink, regular file only), waiting at
// most limit for another `up` to release it. The descriptor is close-on-exec,
// so no started host inherits the lock. The returned func releases it.
func lockSeatForUp(sessionDir string, limit time.Duration) (func(), error) {
	f, err := os.OpenFile(filepath.Join(sessionDir, "up.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("up.lock cannot be opened: %w", err)
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("up.lock is not a regular file")
	}
	raw, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	flock := func(how int) error {
		var lockErr error
		if err := raw.Control(func(fd uintptr) { lockErr = syscall.Flock(int(fd), how) }); err != nil {
			return err
		}
		return lockErr
	}
	deadline := time.Now().Add(limit)
	for {
		err := flock(syscall.LOCK_EX | syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = flock(syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, fmt.Errorf("up.lock cannot be locked: %w", err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, errUpInProgress
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// parseInterspersed parses flags that may follow positional arguments (as
// the Rust CLI accepts, e.g. `up <seat> --dry-run`); everything after a
// literal "--" stays positional.
func parseInterspersed(flags *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		rest := flags.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

type upReportFlags struct {
	homeDir string
	dryRun  bool
	jsonOut bool
	jsonSet bool
}

// Recover the output mode and context even when flag.Parse stops before
// reaching them. Honor known flag values and the end-of-flags marker.
func scanUpReportFlags(flags *flag.FlagSet, args []string) upReportFlags {
	var report upReportFlags
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")
		name = strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
		f := flags.Lookup(name)
		if f == nil {
			continue
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !hasValue && (!ok || !b.IsBoolFlag()) && i+1 < len(args) {
			i++
			value = args[i]
		}
		switch name {
		case "home":
			report.homeDir = value
		case "dry-run":
			parsed, _ := strconv.ParseBool(value)
			report.dryRun = !hasValue || parsed
		case "json":
			parsed, err := strconv.ParseBool(value)
			report.jsonOut, report.jsonSet = !hasValue || parsed || err != nil, true
		}
	}
	return report
}

// describeUpLaunch renders one planned launch as a shell-quoted line.
func describeUpLaunch(s sessionhost.UpSeatPlan) string {
	var b strings.Builder
	if len(s.TmuxCommand) > 0 {
		b.WriteString(sessionhost.ShellJoin(s.TmuxCommand))
		b.WriteString(" && ")
	}
	b.WriteString(sessionhost.ShellJoin(s.SanctuaryArg))
	if s.RunnerPlan != nil {
		b.WriteString(" <<< runner: ")
		b.WriteString(sessionhost.ShellJoin(append([]string{s.RunnerPlan.Binary}, s.RunnerPlan.Args...)))
	}
	return b.String()
}

// pipedLaunchSpecsRequest reports whether stdin is a pipe/FIFO (never a TTY,
// /dev/null or a regular file) that delivers a JSON object carrying a
// "launch_specs" key (the structured request `haligward up` sends) within
// the readPipeWindow windows and at most launchspec.MaxFileBytes bytes. It
// reads a non-blocking duplicate of stdin with deadlines, so an open but
// silent pipe never leaves a blocked reader behind.
func pipedLaunchSpecsRequest(in *os.File, probe, complete time.Duration) bool {
	if in == nil {
		return false
	}
	info, err := in.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	fd, err := syscall.Dup(int(in.Fd()))
	if err != nil {
		return false
	}
	// O_NONBLOCK lives on the shared open file description: restore the
	// caller's mode once the window is over.
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_GETFL), 0)
	wasNonblock := errno == 0 && flags&syscall.O_NONBLOCK != 0
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return false
	}
	pipe := os.NewFile(uintptr(fd), "stdin")
	raw := readPipeWindow(pipe, probe, complete, launchspec.MaxFileBytes)
	if !wasNonblock {
		_ = syscall.SetNonblock(fd, false)
	}
	_ = pipe.Close()
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	_, ok := obj["launch_specs"]
	return ok
}

// readPipeWindow reads a pollable pipe on the calling goroutine (read
// deadlines, no helper goroutine): nothing within probe yields no bytes;
// after the first bytes the window becomes complete (split writes) and EOF
// ends it early. More than cap bytes yields no bytes. Rust
// `read_pipe_window` parity.
func readPipeWindow(pipe *os.File, probe, complete time.Duration, cap int) []byte {
	var raw []byte
	buf := make([]byte, 8192)
	deadline := time.Now().Add(probe)
	for time.Now().Before(deadline) {
		if pipe.SetReadDeadline(deadline) != nil {
			return nil
		}
		n, err := pipe.Read(buf)
		if n > 0 {
			if len(raw) == 0 {
				deadline = time.Now().Add(complete)
			}
			raw = append(raw, buf[:n]...)
			if len(raw) > cap {
				return nil
			}
		}
		if err != nil {
			break
		}
	}
	return raw
}

// cappedBuffer keeps the first limit bytes written and discards the rest,
// remembering whether anything was discarded.
type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if room < 0 {
		room = 0
	}
	if len(p) > room {
		c.truncated = true
		c.buf.Write(p[:room])
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// captured is a finished child: its Wait error (nil on exit 0) plus at most
// maxUpStderr bytes of trimmed stdout and stderr. rawStdout is the same
// stdout untrimmed and stdoutTruncated reports bytes beyond maxUpStderr, so
// exact values (tmux options, session IDs) are never read from cut output.
type captured struct {
	err             error
	stdout          string
	stderr          string
	rawStdout       string
	stdoutTruncated bool
}

// failureText is the child's stderr, else its exit status.
func (c captured) failureText() string {
	if c.stderr != "" {
		return c.stderr
	}
	if c.err != nil {
		return c.err.Error()
	}
	return "failed"
}

// runCaptured runs name within limit, optionally feeding stdin. Child exit
// is observed concurrently with the bounded pipe drain (exec WaitDelay):
// once the child has exited, pipes still held open by a descendant are
// drained for at most upPipeDrainGrace. A child still running at limit is
// killed and reaped. env nil inherits the environment. Rust `run_captured`
// parity.
func runCaptured(name string, args, env []string, stdin []byte, limit time.Duration) (captured, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	stdout := &cappedBuffer{limit: maxUpStderr}
	stderr := &cappedBuffer{limit: maxUpStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = upPipeDrainGrace
	err := cmd.Run()
	if ctx.Err() != nil {
		return captured{}, fmt.Errorf("did not complete within %s", limit)
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		// The child exited 0; only a descendant still held its pipes.
		err = nil
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return captured{}, err
	}
	return captured{err: err, stdout: strings.TrimSpace(stdout.String()), stderr: strings.TrimSpace(stderr.String()),
		rawStdout: stdout.String(), stdoutTruncated: stdout.truncated}, nil
}

// stopSeatForRestart sends an epoch-matched stop (Execution and Epoch from a
// fresh status, so the host never answers stale_session) and waits until the
// old host has really exited. Success needs BOTH a positively absent or
// refusing host.sock (an accepting or indeterminate socket is not gone) AND
// a positively free host.lock; anything else is retried until upStopTimeout
// and then reported (Rust `stop_for_restart` parity).
func stopSeatForRestart(ctx context.Context, homeDir, seat string) error {
	paths := sessionhost.ResolveSessionPaths(homeDir, seat, "", "", "")
	sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
	status, err := sessionhost.Call(sctx, paths.HostSocket, sessionhost.Request{Op: "status"})
	scancel()
	if err != nil {
		return fmt.Errorf("status failed: %w", err)
	}
	if status.Code != "ok" {
		return fmt.Errorf("status refused: %s", status.Code)
	}
	cctx, cancel := context.WithTimeout(ctx, upStopTimeout)
	resp, err := sessionhost.Call(cctx, paths.HostSocket, sessionhost.Request{
		Op:        "stop",
		Execution: status.State.Execution,
		Epoch:     status.State.Epoch,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("stop failed: %w", err)
	}
	if resp.Code != "ok" {
		return fmt.Errorf("stop refused: %s", resp.Code)
	}
	deadline := time.Now().Add(upStopTimeout)
	for {
		var why []string
		if reason := sessionhost.HostSocketGone(paths.HostSocket); reason != "" {
			why = append(why, reason)
		}
		if held, err := sessionhost.HostLockHeld(paths.StateDir); err != nil {
			why = append(why, "host.lock state is indeterminate: "+err.Error())
		} else if held {
			why = append(why, "host.lock is still held")
		}
		if len(why) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("host did not exit within %s: %s", upStopTimeout, strings.Join(why, "; "))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// tmuxCall runs one bounded tmux command.
func tmuxCall(args ...string) (captured, error) {
	return runCaptured("tmux", args, nil, nil, upTmuxTimeout)
}

// killTmuxSession is the best-effort removal of the session this `up`
// created, addressed by its immutable $session_id.
func killTmuxSession(sessionID string) {
	_, _ = tmuxCall("kill-session", "-t", sessionID)
}

// parseTmuxSessionID returns the `$N` session ID `new-session -P -F
// '#{session_id}'` printed: exactly one line ending in one '\n'.
func parseTmuxSessionID(c captured) (string, error) {
	if c.stdoutTruncated {
		return "", errors.New("tmux session id output was truncated")
	}
	id, ok := strings.CutSuffix(c.rawStdout, "\n")
	if !ok || len(id) < 2 || id[0] != '$' || strings.Trim(id[1:], "0123456789") != "" {
		return "", fmt.Errorf("tmux printed no session id: %q", c.rawStdout)
	}
	return id, nil
}

// tmuxOptionValue returns a `show-option -qv` value: the output with only
// ONE trailing '\n' removed and nothing else trimmed (so a value differing
// only in spaces never matches); truncated output is refused.
func tmuxOptionValue(c captured) (string, error) {
	if c.stdoutTruncated {
		return "", errors.New("tmux option output was truncated")
	}
	return strings.TrimSuffix(c.rawStdout, "\n"), nil
}

// createTmuxSession runs the tmux bootstrap and returns the new session's
// $session_id. Killing a seat's last session makes its tmux server exit
// asynchronously, and a bootstrap racing that shutdown fails ("server
// exited unexpectedly"); a failed attempt is therefore retried until
// upTmuxTimeout, but only while the seat session is positively absent, so
// an existing or indeterminate session is never replaced.
func createTmuxSession(homeDir, tmuxName string, tmuxCmd []string) (string, error) {
	env := withEnvOverride(os.Environ(), "HALIGWARD_SANCTUARY_HOME", homeDir)
	deadline := time.Now().Add(upTmuxTimeout)
	for {
		created, err := runCaptured(tmuxCmd[0], tmuxCmd[1:], env, nil, upTmuxTimeout)
		if err == nil && created.err == nil {
			id, perr := parseTmuxSessionID(created)
			if perr != nil {
				// The session exists but cannot be addressed exactly: remove
				// it by name only while it is still the one just created.
				_, _ = tmuxCall("kill-session", "-t", "="+tmuxName)
				return "", perr
			}
			return id, nil
		}
		if err == nil {
			err = errors.New(created.failureText())
		}
		if !time.Now().Before(deadline) {
			return "", err
		}
		if has, herr := tmuxCall("has-session", "-t", "="+tmuxName); herr != nil || has.err == nil {
			return "", err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ensureTmuxSession prepares the managed tmux session and returns the
// $session_id of a session this call created ("" when it adopted an existing
// one). Rust `ensure_tmux_session` parity. The session is looked up by the
// name tmux gives the seat (sessionhost.TmuxSessionName: a dotted seat
// team.one lives in team_one). An existing session is used only when its
// sessionhost.TmuxHomeOption is exactly the canonical home (else
// tmux_session_not_owned, left untouched); with restart that owned session
// is killed and recreated. A new session is tagged through its $session_id
// right after creation; one that cannot be tagged is removed the same way.
// On failure it returns the error code with the error.
func ensureTmuxSession(homeDir, seat string, tmuxCmd []string, restart bool) (string, string, error) {
	const failed = "tmux_start_failed"
	abs, err := filepath.Abs(homeDir)
	if err != nil {
		return "", failed, fmt.Errorf("home cannot be resolved: %w", err)
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", failed, fmt.Errorf("home cannot be resolved: %w", err)
	}
	if len(tmuxCmd) < 2 {
		return "", failed, errors.New("empty tmux command")
	}
	tmuxName := sessionhost.TmuxSessionName(seat)
	session, options := "="+tmuxName, "="+tmuxName+":"
	has, err := tmuxCall("has-session", "-t", session)
	if err != nil {
		return "", failed, fmt.Errorf("has-session: %w", err)
	}
	if has.err == nil {
		owner, err := tmuxCall("show-option", "-t", options, "-qv", sessionhost.TmuxHomeOption)
		if err != nil {
			return "", failed, fmt.Errorf("show-option: %w", err)
		}
		value, verr := tmuxOptionValue(owner)
		if owner.err != nil || verr != nil || value != canonical {
			return "", "tmux_session_not_owned", fmt.Errorf("tmux session %q exists but is not tagged %s=%s", tmuxName, sessionhost.TmuxHomeOption, canonical)
		}
		if !restart {
			return "", "", nil
		}
		killed, err := tmuxCall("kill-session", "-t", session)
		if err != nil {
			return "", failed, fmt.Errorf("kill-session: %w", err)
		}
		if killed.err != nil {
			return "", failed, fmt.Errorf("kill-session: %s", killed.failureText())
		}
	}
	id, err := createTmuxSession(homeDir, tmuxName, tmuxCmd)
	if err != nil {
		return "", failed, err
	}
	tagged, err := tmuxCall("set-option", "-t", id, sessionhost.TmuxHomeOption, canonical)
	if err == nil && tagged.err != nil {
		err = errors.New(tagged.failureText())
	}
	if err != nil {
		killTmuxSession(id)
		return "", failed, fmt.Errorf("cannot tag tmux session: %w", err)
	}
	return id, "", nil
}

func withEnvOverride(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return append(out, prefix+val)
}
