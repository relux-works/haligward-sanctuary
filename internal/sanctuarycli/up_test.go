package sanctuarycli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/runner"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

// Claim: the native host's splitCommandArgs reads ShellJoin(argv) back as
// exactly argv (the same command line /bin/sh -c parses in the Rust host),
// including quotes, backslashes, empty and metacharacter values, and no
// `exec ` prefix. Limit: one fixed adversarial corpus.
func TestShellJoinRoundTripsThroughSplitCommandArgs(t *testing.T) {
	argv := []string{"/opt/hw", "run", "claude_code", "--workspace", "/w d/$(x)", "--", "it's", `a\b`, `"q"`, "", "; touch m", "`id`", "a\tb", "A=b"}
	line := sessionhost.ShellJoin(argv)
	if strings.HasPrefix(line, "exec ") {
		t.Fatalf("exec prefix in %q", line)
	}
	got, err := splitCommandArgs(line)
	if err != nil {
		t.Fatalf("splitCommandArgs(%q): %v", line, err)
	}
	if !slices.Equal(got, argv) {
		t.Fatalf("round trip = %q, want %q", got, argv)
	}
}

// Claim: flags after the positional seat are still parsed (Rust CLI parity),
// everything after a literal "--" stays positional, and two seats are seen as
// two positionals (so upCmd can reject them).
func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "")
	bin := fs.String("haligward-bin", "", "")
	pos, err := parseInterspersed(fs, []string{"cto", "--dry-run", "--haligward-bin", "/x/hw"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pos, []string{"cto"}) || !*dry || *bin != "/x/hw" {
		t.Fatalf("pos=%v dry=%v bin=%q", pos, *dry, *bin)
	}
	fs2 := flag.NewFlagSet("up", flag.ContinueOnError)
	dry2 := fs2.Bool("dry-run", false, "")
	pos, err = parseInterspersed(fs2, []string{"a", "--", "--dry-run", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pos, []string{"a", "--dry-run", "b"}) || *dry2 {
		t.Fatalf("after -- pos=%v dry=%v", pos, *dry2)
	}
	fs3 := flag.NewFlagSet("up", flag.ContinueOnError)
	if pos, err := parseInterspersed(fs3, []string{"a", "b"}); err != nil || len(pos) != 2 {
		t.Fatalf("two seats = %v", pos)
	}
}

func pipeWith(t *testing.T, payload string, closeWriter bool) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	// Write asynchronously: payloads may exceed the kernel pipe buffer.
	go func() {
		if payload != "" {
			_, _ = io.WriteString(w, payload)
		}
		if closeWriter {
			_ = w.Close()
		}
	}()
	return r
}

// Claim: auto-JSON triggers only for a pipe delivering a JSON object with a
// "launch_specs" key (also on a still-open pipe); other JSON, non-JSON,
// /dev/null, a regular file and an oversized request do not; an open silent
// pipe returns within the probe window instead of hanging.
func TestPipedLaunchSpecsRequest(t *testing.T) {
	probe, complete := 50*time.Millisecond, 500*time.Millisecond
	if !pipedLaunchSpecsRequest(pipeWith(t, `{"launch_specs":[{"seat":"cto"}]}`, true), probe, complete) {
		t.Fatalf("launch_specs request not detected")
	}
	if !pipedLaunchSpecsRequest(pipeWith(t, `{"launch_specs":[]}`, false), probe, complete) {
		t.Fatalf("request on a still-open pipe not detected")
	}
	if pipedLaunchSpecsRequest(pipeWith(t, "", true), probe, complete) {
		t.Fatalf("empty pipe detected")
	}
	for _, payload := range []string{`{"other":1}`, `[{"launch_specs":1}]`, "not json", `{"launch_specs":` + strings.Repeat(" ", 300000) + `[]}`} {
		if pipedLaunchSpecsRequest(pipeWith(t, payload, true), probe, complete) {
			t.Fatalf("payload %.40q wrongly detected", payload)
		}
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	if pipedLaunchSpecsRequest(devNull, probe, complete) {
		t.Fatalf("/dev/null detected")
	}
	file, err := os.CreateTemp(t.TempDir(), "req")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.WriteString(`{"launch_specs":[]}`)
	_, _ = file.Seek(0, io.SeekStart)
	if pipedLaunchSpecsRequest(file, probe, complete) {
		t.Fatalf("regular file detected")
	}
	silent := pipeWith(t, "", false)
	start := time.Now()
	if pipedLaunchSpecsRequest(silent, probe, complete) {
		t.Fatalf("silent pipe detected")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("silent pipe blocked for %v", elapsed)
	}
}

// Claim: a request split across writes is read whole once its first bytes
// arrive within the probe (the window becomes `complete`, and EOF ends it
// early), bytes that only start after the probe yield nothing, and a silent
// open pipe yields nothing within roughly the probe. Limit: timing-based
// with generous margins.
func TestReadPipeWindowCompletesSplitWritesAndBoundsSilence(t *testing.T) {
	probe, complete := 50*time.Millisecond, 500*time.Millisecond
	split := func(first string, gap time.Duration, rest string) *os.File {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		go func() {
			if first != "" {
				_, _ = io.WriteString(w, first)
			}
			time.Sleep(gap)
			_, _ = io.WriteString(w, rest)
			_ = w.Close()
		}()
		return r
	}
	start := time.Now()
	if got := string(readPipeWindow(split(`{"launch_`, 150*time.Millisecond, `specs":[]}`), probe, complete, 1024)); got != `{"launch_specs":[]}` {
		t.Fatalf("split write = %q", got)
	}
	if elapsed := time.Since(start); elapsed > complete {
		t.Fatalf("EOF did not end the window early: %v", elapsed)
	}
	if got := readPipeWindow(split("", 200*time.Millisecond, `{"launch_specs":[]}`), probe, complete, 1024); len(got) != 0 {
		t.Fatalf("bytes after the probe were read: %q", got)
	}
	if got := readPipeWindow(split("x", 0, strings.Repeat("y", 2048)), probe, complete, 1024); got != nil {
		t.Fatalf("oversized input = %d bytes, want none", len(got))
	}
	silent := pipeWith(t, "", false)
	start = time.Now()
	if got := readPipeWindow(silent, probe, complete, 1024); len(got) != 0 {
		t.Fatalf("silent pipe = %q", got)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("silent pipe held the reader for %v", elapsed)
	}
}

// Claim: runCaptured returns once the child exits even when a background
// descendant keeps the stdout pipe open (bounded drain, the child's output
// is kept), reports a non-zero exit with its stderr, and kills a child that
// outlives the limit. Limit: timing-based with generous margins.
func TestRunCapturedBoundsChildAndPipes(t *testing.T) {
	start := time.Now()
	out, err := runCaptured("/bin/sh", []string{"-c", "sleep 20 & echo $!"}, nil, nil, 10*time.Second)
	if err != nil || out.err != nil {
		t.Fatalf("runCaptured: %+v %v", out, err)
	}
	if pid, perr := strconv.Atoi(out.stdout); perr == nil && pid > 1 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	} else {
		t.Fatalf("descendant pid not captured: %q", out.stdout)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("waited for the descendant's pipe: %v", elapsed)
	}
	failed, err := runCaptured("/bin/sh", []string{"-c", "echo boom >&2; exit 3"}, nil, nil, 5*time.Second)
	if err != nil || failed.err == nil || failed.failureText() != "boom" {
		t.Fatalf("failing child: %+v %v", failed, err)
	}
	start = time.Now()
	if _, err := runCaptured("/bin/sleep", []string{"30"}, nil, nil, 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "did not complete") {
		t.Fatalf("overdue child: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("overdue child not killed promptly: %v", elapsed)
	}
}

// Claim: HostLockHeld is false for an absent or free host.lock, true while
// another descriptor holds the lock, and an error for a symlinked lock;
// HostSocketGone accepts only an absent socket or a refusing socket inode,
// reports a listening one as still accepting, and never treats a regular
// file at the socket path (which also refuses connections) as gone.
func TestRestartProbesAreStrict(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "up-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if held, err := sessionhost.HostLockHeld(dir); held || err != nil {
		t.Fatalf("absent lock: %v %v", held, err)
	}
	lockPath := filepath.Join(dir, "host.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if held, err := sessionhost.HostLockHeld(dir); held || err != nil {
		t.Fatalf("free lock: %v %v", held, err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if held, err := sessionhost.HostLockHeld(dir); !held || err != nil {
		t.Fatalf("held lock: %v %v", held, err)
	}
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	linkDir := filepath.Join(dir, "link")
	if err := os.Mkdir(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lockPath, filepath.Join(linkDir, "host.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.HostLockHeld(linkDir); err == nil {
		t.Fatal("symlinked lock accepted")
	}

	socket := filepath.Join(dir, "h.sock")
	if why := sessionhost.HostSocketGone(socket); why != "" {
		t.Fatalf("absent socket: %q", why)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if why := sessionhost.HostSocketGone(socket); !strings.Contains(why, "still accepts") {
		t.Fatalf("live socket: %q", why)
	}
	listener.SetUnlinkOnClose(false)
	_ = listener.Close()
	if why := sessionhost.HostSocketGone(socket); why != "" {
		t.Fatalf("stale (refusing) socket: %q", why)
	}
	plain := filepath.Join(dir, "plain.sock")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := net.Dial("unix", plain); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Logf("dialing a regular file: %v (ECONNREFUSED expected on this platform)", err)
	}
	if why := sessionhost.HostSocketGone(plain); !strings.Contains(why, "not a socket") {
		t.Fatalf("regular file at socket path treated as gone: %q", why)
	}
}

// Claim: awaitDetachedHost reports ready only when the status "ok" comes
// from the expected child PID: the same answering listener (owned by this
// test process) is ready for its own PID (positive control) but never for
// another PID, which stands in for an old host still answering on the
// socket; an exited child is never ready.
func TestAwaitDetachedHostRequiresChildPeer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "up-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "h.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req sessionhost.Request
				if localipc.Read(bufio.NewReader(conn), &req) == nil {
					_ = localipc.Write(conn, sessionhost.Response{Code: "ok"})
				}
			}()
		}
	}()
	running := make(chan struct{})
	if !awaitDetachedHost(socket, os.Getpid(), running, 3*time.Second) {
		t.Fatal("status from the expected peer PID was not accepted")
	}
	start := time.Now()
	if awaitDetachedHost(socket, os.Getpid()+1_000_000, running, 500*time.Millisecond) {
		t.Fatal("status from a different PID was accepted as the child")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("foreign peer wait overran its limit: %v", elapsed)
	}
	exited := make(chan struct{})
	close(exited)
	if awaitDetachedHost(socket, os.Getpid(), exited, 3*time.Second) {
		t.Fatal("an exited child was reported ready")
	}
}

// Claim: a failed detached start reports only the lines its own child
// appended after the attempt's recorded offset, read through the attempt's
// descriptor: lines from earlier runs are never reported, and replacing
// host.log by pathname (rename plus a new file holding forged lines) does
// not redirect the read away from the attempt's own file. openAttemptLog
// refuses a symlinked log.
func TestAttemptLogLinesReadsOnlyThisAttempt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.log")
	if err := os.WriteFile(path, []byte("old failure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, start, err := openAttemptLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := attemptLogLines(f, start); got != "host did not become ready" {
		t.Fatalf("nothing new = %q", got)
	}
	if _, err := f.WriteString("host_already_active\n\nsecond\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old failure\nforged line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := attemptLogLines(f, start); got != "host_already_active; second" {
		t.Fatalf("attempt lines = %q", got)
	}
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if lf, _, err := openAttemptLog(link); err == nil {
		lf.Close()
		t.Fatal("symlinked host.log accepted")
	}
}

// Claim: a detached child that never became ready gets SIGTERM first and is
// reaped without SIGKILL when it exits within the grace (a TERM trap writes
// its marker), while a child ignoring SIGTERM is killed after the grace;
// stopUnreadyChild returns only after the child was reaped.
func TestStopUnreadyChildTermsBeforeKill(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "termed")
	start := func(script string) (*os.Process, chan struct{}) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", script)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		time.Sleep(200 * time.Millisecond) // let the trap install
		return cmd.Process, exited
	}
	p, exited := start("trap 'echo term > " + marker + "; exit 0' TERM; while :; do sleep 0.05; done")
	began := time.Now()
	stopUnreadyChild(p, exited, 3*time.Second)
	if elapsed := time.Since(began); elapsed > 2*time.Second {
		t.Fatalf("graceful child waited out the grace: %v", elapsed)
	}
	if raw, err := os.ReadFile(marker); err != nil || strings.TrimSpace(string(raw)) != "term" {
		t.Fatalf("child did not see SIGTERM first: %q %v", raw, err)
	}
	p, exited = start("trap '' TERM; while :; do sleep 0.05; done")
	began = time.Now()
	stopUnreadyChild(p, exited, 300*time.Millisecond)
	select {
	case <-exited:
	default:
		t.Fatal("stopUnreadyChild returned before the child was reaped")
	}
	if elapsed := time.Since(began); elapsed < 300*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("TERM-ignoring child not killed after the grace: %v", elapsed)
	}
}

// Claim: a piped runner plan is copied into an unlinked private file that the
// detached child reads from offset 0; a terminal-less empty pipe yields an
// empty file, and an oversized plan fails closed.
func TestDetachedPlanStdin(t *testing.T) {
	plan := runner.Plan{Binary: "/opt/hw", Args: []string{"run", "codex_cli"}, Cwd: "/", Env: []string{}}
	raw, _ := json.Marshal(plan)
	f, err := detachedPlanStdin(pipeWith(t, string(raw), true))
	if err != nil || f == nil {
		t.Fatalf("detachedPlanStdin: %v %v", f, err)
	}
	defer f.Close()
	got, _ := io.ReadAll(f)
	if string(got) != string(raw) {
		t.Fatalf("forwarded plan = %s", got)
	}
	if info, err := os.Stat(f.Name()); err == nil {
		t.Fatalf("plan file still linked: %v", info.Name())
	}
	if _, err := detachedPlanStdin(pipeWith(t, strings.Repeat("x", maxDetachedPlanBytes+1), true)); err == nil {
		t.Fatalf("oversized plan accepted")
	}
	// A failed unlink fails closed before any plan byte is written, and the
	// still-linked temporary file is removed.
	var leftover string
	failRemove := func(name string) error { leftover = name; return errors.New("unlink refused") }
	if f, err := detachedPlanStdinWith(pipeWith(t, string(raw), true), failRemove); err == nil || f != nil {
		t.Fatalf("unlink failure accepted: %v %v", f, err)
	}
	if _, err := os.Stat(leftover); leftover == "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plan temp file %q left behind: %v", leftover, err)
	}
}

// Claim: the tmux session ID is accepted only as exactly one `$N` line
// ending in one newline from untruncated output, and a show-option value
// loses only ONE trailing newline: spaces are kept (so " /home" never equals
// "/home") and truncated output is refused.
func TestTmuxOutputParsingIsExact(t *testing.T) {
	for raw, want := range map[string]string{"$0\n": "$0", "$12\n": "$12"} {
		if got, err := parseTmuxSessionID(captured{rawStdout: raw}); err != nil || got != want {
			t.Fatalf("parseTmuxSessionID(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "$1", "$\n", "1\n", "$1\n\n", " $1\n", "$1 \n", "$1\n$2\n", "team_one\n"} {
		if got, err := parseTmuxSessionID(captured{rawStdout: raw}); err == nil {
			t.Fatalf("parseTmuxSessionID(%q) accepted %q", raw, got)
		}
	}
	if _, err := parseTmuxSessionID(captured{rawStdout: "$1\n", stdoutTruncated: true}); err == nil {
		t.Fatal("truncated session id accepted")
	}
	for raw, want := range map[string]string{"/h\n": "/h", "/h": "/h", " /h \n": " /h ", "/h\n\n": "/h\n", "": ""} {
		if got, err := tmuxOptionValue(captured{rawStdout: raw}); err != nil || got != want {
			t.Fatalf("tmuxOptionValue(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := tmuxOptionValue(captured{rawStdout: "/h\n", stdoutTruncated: true}); err == nil {
		t.Fatal("truncated option value accepted")
	}
	c := &cappedBuffer{limit: 4}
	_, _ = c.Write([]byte("abcd"))
	if c.truncated {
		t.Fatal("exactly-full buffer reported truncated")
	}
	_, _ = c.Write([]byte("e"))
	if !c.truncated || c.String() != "abcd" {
		t.Fatalf("overflow not reported: %q %v", c.String(), c.truncated)
	}
}

// Claim: up.lock is exclusive per seat: while one holder has it a second
// lockSeatForUp waits and then fails with errUpInProgress after its limit;
// after release it is acquired at once (positive control); a symlinked
// up.lock is refused.
func TestLockSeatForUpIsExclusive(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockSeatForUp(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := lockSeatForUp(dir, 300*time.Millisecond); !errors.Is(err, errUpInProgress) {
		t.Fatalf("second holder admitted: %v", err)
	}
	if elapsed := time.Since(began); elapsed < 300*time.Millisecond {
		t.Fatalf("busy lock did not wait for its limit: %v", elapsed)
	}
	unlock()
	again, err := lockSeatForUp(dir, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("released lock not acquired: %v", err)
	}
	again()
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "up.lock"), filepath.Join(linked, "up.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := lockSeatForUp(linked, 100*time.Millisecond); err == nil || errors.Is(err, errUpInProgress) {
		t.Fatalf("symlinked up.lock: %v", err)
	}
}

func TestLaunchSeatRebuildsPlanAfterHostStop(t *testing.T) {
	const seat = "worker"
	for _, scenario := range []string{"new conversation", "late quarantine", "late corrupt runtime", "late oversized argv"} {
		t.Run(scenario, func(t *testing.T) {
			home, err := os.MkdirTemp("/tmp", "up-final-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(home) })
			paths := sessionhost.ResolveSessionPaths(home, seat, "", "", "")
			if err := os.MkdirAll(paths.SessionDir, 0700); err != nil {
				t.Fatal(err)
			}
			runtimePath := filepath.Join(paths.SessionDir, launchspec.RuntimeFilename)
			spec := launchspec.LaunchSpec{Seat: seat, Harness: "codex", Mode: launchspec.ModeHeadless, Resume: launchspec.ResumeLast}
			initial := launchspec.RuntimeSnapshot{Seat: seat, LastConversationID: "old-id"}
			if scenario == "late oversized argv" {
				initial.LastConversationID = ""
				for len(sessionhost.BuildHaligwardRunArgs(spec, &initial)) < 32 {
					spec.ExtraArgs = append(spec.ExtraArgs, "arg")
				}
			}
			if err := launchspec.SaveSpec(filepath.Join(paths.SessionDir, launchspec.SpecFilename), spec); err != nil {
				t.Fatal(err)
			}
			if err := launchspec.SaveRuntime(runtimePath, initial); err != nil {
				t.Fatal(err)
			}
			ln, err := localipc.Listen(paths.HostSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			oldHost := make(chan error, 1)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						oldHost <- err
						return
					}
					var req sessionhost.Request
					if err := localipc.Read(bufio.NewReader(conn), &req); err != nil {
						_ = conn.Close()
						oldHost <- err
						return
					}
					resp := sessionhost.Response{Code: "ok", State: sessionhost.State{Execution: seat, Epoch: 1}}
					if req.Op != "stop" {
						_ = localipc.Write(conn, resp)
						_ = conn.Close()
						continue
					}
					unlock, err := lockSeatForUp(paths.SessionDir, 0)
					if unlock != nil {
						unlock()
					}
					if !errors.Is(err, errUpInProgress) {
						err = fmt.Errorf("stop ran without up.lock: %v", err)
					} else {
						switch scenario {
						case "late quarantine":
							err = launchspec.QuarantineRuntimeConversation(paths.SessionDir, seat, "content_safety_poisoned", time.Now())
						case "late corrupt runtime":
							err = os.WriteFile(runtimePath, []byte("invalid"), 0600)
						default:
							err = launchspec.SaveRuntime(runtimePath, launchspec.RuntimeSnapshot{Seat: seat, LastConversationID: "new-id"})
						}
					}
					if err != nil {
						resp.Code = "fixture_error"
					}
					_ = ln.Close()
					_ = localipc.Write(conn, resp)
					_ = conn.Close()
					oldHost <- err
					return
				}
			}()
			ctx := context.Background()
			report, err := sessionhost.PlanUp(ctx, sessionhost.UpOptions{
				HomeDir: home, Seat: seat, Restart: true, HaligwardBin: "/bin/true",
			})
			if err != nil || len(report.Seats) != 1 || !report.Seats[0].HostAlive || report.Seats[0].Status == sessionhost.UpStatusError {
				t.Fatalf("initial plan: %+v, %v", report, err)
			}
			plan := &report.Seats[0]
			if scenario != "late oversized argv" && !slices.Contains(plan.HaligwardArgs, "old-id") {
				t.Fatalf("initial plan did not use old runtime: %+v", plan)
			}
			output := filepath.Join(home, "launched")
			t.Setenv("TEST_UP_RUNNER", output)
			starter := filepath.Join(home, "fixture-start")
			if err := os.WriteFile(starter, []byte("#!/bin/sh\ncat > \"$TEST_UP_RUNNER\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			err = launchSeat(ctx, home, plan, starter, true, false, time.Second)
			select {
			case stopErr := <-oldHost:
				if stopErr != nil {
					t.Fatal(stopErr)
				}
			case <-time.After(time.Second):
				t.Fatal("old host did not receive stop")
			}
			if scenario == "late corrupt runtime" || scenario == "late oversized argv" {
				if err == nil || plan.Status != sessionhost.UpStatusError || !strings.HasPrefix(plan.Error, "invalid_seat_launch_spec:") {
					t.Fatalf("final plan accepted changed runtime: %+v, %v", plan, err)
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatalf("invalid final plan reached start: %v", err)
				}
				return
			}
			var launched runner.Plan
			raw, readErr := os.ReadFile(output)
			if err != nil || readErr != nil || json.Unmarshal(raw, &launched) != nil || plan.Status != sessionhost.UpStatusRestarted {
				t.Fatalf("restart did not launch the final plan: %+v, %v; %v", plan, err, readErr)
			}
			if slices.Contains(launched.Args, "old-id") || slices.Contains(launched.Args, "--continue") ||
				(slices.Contains(launched.Args, "--resume") != (scenario == "new conversation")) ||
				(slices.Contains(launched.Args, "new-id") != (scenario == "new conversation")) {
				t.Fatalf("restart used stale resume arguments: %q", launched.Args)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Compiled CLI end-to-end tests: the real haligward-sanctuary binary is built
// from ./cmd/haligward-sanctuary and driven against a private home under
// /tmp with a fake `haligward`, a scrubbed environment and (for tmux) a
// private tmux server. Every process they start is stopped by PID or by the
// private tmux server; no shared session, binary or socket is touched.
// ---------------------------------------------------------------------------

type e2eSandbox struct {
	t     *testing.T
	dir   string
	home  string
	bin   string
	fake  string
	calls string
	// sleep is a sandbox-private symlink to /bin/sleep: the fake harness
	// execs it, so its command line carries this sandbox's unique path.
	sleep string
	env   []string
	tmux  bool
	live  map[string]bool
}

func goTool(t *testing.T) string {
	t.Helper()
	if p := filepath.Join(runtime.GOROOT(), "bin", "go"); isFile(p) {
		return p
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go toolchain not found: %v", err)
	}
	return p
}

func isFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func newE2E(t *testing.T, withTmux bool) *e2eSandbox {
	t.Helper()
	if testing.Short() {
		t.Skip("compiled CLI end-to-end test skipped in -short mode")
	}
	dir, err := os.MkdirTemp("/tmp", "upe2e-")
	if err != nil {
		t.Fatal(err)
	}
	sb := &e2eSandbox{t: t, dir: dir, home: filepath.Join(dir, "h"), bin: filepath.Join(dir, "bin", "haligward-sanctuary"),
		fake: filepath.Join(dir, "bin", "haligward"), calls: filepath.Join(dir, "calls"), sleep: filepath.Join(dir, "bin", "sbsleep"),
		live: map[string]bool{}}
	t.Cleanup(sb.cleanup)
	for _, d := range []string{sb.home, sb.calls, filepath.Join(dir, "bin"), filepath.Join(dir, "tbin"), filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command(goTool(t), "build", "-o", sb.bin, "./cmd/haligward-sanctuary")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// The fake records argv, cwd and environment under its own PID, then
	// becomes the sandbox's sleep (same PID) so it can be awaited and
	// stopped; its command line `<sandbox>/bin/sbsleep 30` is unique to
	// this sandbox, which is what the fallback cleanup matches.
	if err := os.Symlink("/bin/sleep", sb.sleep); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + sb.calls + "/'$$.argv\n" +
		"pwd > '" + sb.calls + "/'$$.cwd\n" +
		"env > '" + sb.calls + "/'$$.env\n" +
		"exec '" + sb.sleep + "' 30\n"
	if err := os.WriteFile(sb.fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tbin") + ":/usr/bin:/bin"
	if withTmux {
		tmuxPath, err := exec.LookPath("tmux")
		if err != nil {
			t.Skip("tmux not installed")
		}
		if err := os.Symlink(tmuxPath, filepath.Join(dir, "tbin", "tmux")); err != nil {
			t.Fatal(err)
		}
		sb.tmux = true
	}
	sb.env = []string{
		"PATH=" + path,
		"HOME=" + filepath.Join(dir, "userhome"),
		"TMPDIR=" + filepath.Join(dir, "tmp"),
		"TMUX_TMPDIR=" + filepath.Join(dir, "tmp"),
		"LANG=C",
		"SECRET_TOKEN=leak",
	}
	return sb
}

func (sb *e2eSandbox) writeSeat(spec launchspec.LaunchSpec) {
	sb.t.Helper()
	dir := filepath.Join(sb.home, "sessions", spec.Seat)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		sb.t.Fatal(err)
	}
	spec.Version = launchspec.CurrentVersion
	if err := launchspec.SaveSpec(filepath.Join(dir, launchspec.SpecFilename), spec); err != nil {
		sb.t.Fatal(err)
	}
}

type e2eResult struct {
	code           int
	stdout, stderr string
}

func (sb *e2eSandbox) runEnv(extra []string, args ...string) e2eResult {
	sb.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sb.bin, args...)
	cmd.Env = append(slices.Clone(sb.env), extra...)
	cmd.Dir = sb.dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			sb.t.Fatalf("%v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return e2eResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func (sb *e2eSandbox) run(args ...string) e2eResult {
	sb.t.Helper()
	return sb.runEnv(nil, args...)
}

func (sb *e2eSandbox) up(seat string, extra ...string) e2eResult {
	sb.t.Helper()
	sb.live[seat] = true
	return sb.run(append([]string{"up", seat, "--home", sb.home, "--haligward-bin", sb.fake}, extra...)...)
}

func (sb *e2eSandbox) status(seat string) (sessionhost.State, error) {
	r := sb.run("status", "--home", sb.home, "--execution", seat)
	if r.code != 0 {
		return sessionhost.State{}, fmt.Errorf("status %s: exit %d: %s", seat, r.code, strings.TrimSpace(r.stderr))
	}
	var resp sessionhost.Response
	if err := json.Unmarshal([]byte(r.stdout), &resp); err != nil || resp.Code != "ok" {
		return sessionhost.State{}, fmt.Errorf("status %s: %q %v", seat, r.stdout, err)
	}
	return resp.State, nil
}

func (sb *e2eSandbox) mustStatus(seat string) sessionhost.State {
	sb.t.Helper()
	st, err := sb.status(seat)
	if err != nil {
		sb.t.Fatal(err)
	}
	return st
}

// waitHostGone requires both a failing status (host_unavailable) and a free
// host.lock: the old host has really exited.
func (sb *e2eSandbox) waitHostGone(seat string) error {
	stateDir := filepath.Join(sb.home, "sessions", seat)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r := sb.run("status", "--home", sb.home, "--execution", seat)
		held, err := sessionhost.HostLockHeld(stateDir)
		if r.code != 0 && strings.HasPrefix(strings.TrimSpace(r.stderr), "host_unavailable") && err == nil && !held {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("host %s did not exit", seat)
}

type invocation struct {
	pid  int
	argv []string
	cwd  string
	env  []string
}

func (sb *e2eSandbox) invocations() []invocation {
	sb.t.Helper()
	paths, _ := filepath.Glob(filepath.Join(sb.calls, "*.argv"))
	var out []invocation
	for _, p := range paths {
		pid, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(p), ".argv"))
		if err != nil {
			continue
		}
		raw, _ := os.ReadFile(p)
		cwd, _ := os.ReadFile(strings.TrimSuffix(p, ".argv") + ".cwd")
		env, _ := os.ReadFile(strings.TrimSuffix(p, ".argv") + ".env")
		argv := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		out = append(out, invocation{pid: pid, argv: argv, cwd: strings.TrimSpace(string(cwd)), env: strings.Split(string(env), "\n")})
	}
	sort.Slice(out, func(i, j int) bool { return fileTime(sb.calls, out[i].pid).Before(fileTime(sb.calls, out[j].pid)) })
	return out
}

func fileTime(dir string, pid int) time.Time {
	info, err := os.Stat(filepath.Join(dir, strconv.Itoa(pid)+".argv"))
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func (sb *e2eSandbox) waitInvocations(n int) []invocation {
	sb.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		// The env file is written last, so a complete record has it.
		if calls := sb.invocations(); len(calls) >= n && len(calls[n-1].env) > 1 {
			return calls
		}
		time.Sleep(50 * time.Millisecond)
	}
	sb.t.Fatalf("expected %d harness invocations, got %d", n, len(sb.invocations()))
	return nil
}

func waitDead(pid int) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("pid %d still alive", pid)
}

// enqueueAndWait subscribes a `wait` client, enqueues one notice once the
// host reports the subscriber, and returns the waiter's JSON result.
func (sb *e2eSandbox) enqueueAndWait(seat, id, prompt string) map[string]any {
	sb.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	waiter := exec.CommandContext(ctx, sb.bin, "wait", "--home", sb.home, "--execution", seat, "--timeout", "20s")
	waiter.Env = sb.env
	var out bytes.Buffer
	waiter.Stdout = &out
	if err := waiter.Start(); err != nil {
		sb.t.Fatal(err)
	}
	defer func() {
		if waiter.ProcessState == nil {
			_ = waiter.Process.Kill()
			_ = waiter.Wait()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for sb.mustStatus(seat).WaitSubscribers < 1 {
		if time.Now().After(deadline) {
			sb.t.Fatal("waiter never subscribed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if r := sb.run("enqueue", "--home", sb.home, "--execution", seat, "--id", id, "--prompt", prompt); r.code != 0 {
		sb.t.Fatalf("enqueue refused: %s %s", r.stdout, r.stderr)
	}
	if err := waiter.Wait(); err != nil {
		sb.t.Fatalf("wait failed: %v: %s", err, out.String())
	}
	var result map[string]any
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		sb.t.Fatalf("wait output %q: %v", out.String(), err)
	}
	return result
}

func (sb *e2eSandbox) cleanup() {
	for seat := range sb.live {
		_ = sb.run("stop", "--home", sb.home, "--execution", seat)
		_ = sb.waitHostGone(seat)
	}
	if sb.tmux {
		kill := exec.Command("tmux", "kill-server")
		kill.Env = sb.env
		_ = kill.Run()
	}
	// Only fake harness PIDs recorded by this sandbox that still run this
	// sandbox's own sleep (`<sandbox>/bin/sbsleep 30`) are signalled; a bare
	// `/bin/sleep 30` of anyone else is never matched.
	for _, inv := range sb.invocations() {
		if sb.isSandboxSleep(inv.pid) {
			_ = syscall.Kill(inv.pid, syscall.SIGKILL)
		}
	}
	_ = os.RemoveAll(sb.dir)
}

// isSandboxSleep reports whether pid still runs this sandbox's sleep.
func (sb *e2eSandbox) isSandboxSleep(pid int) bool {
	out, err := exec.Command("/bin/ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	return err == nil && strings.TrimSpace(string(out)) == sb.sleep+" 30"
}

func wantRunArgv(fake, seat string, extra ...string) []string {
	argv := []string{fake, "run", "codex_cli", "--seat", seat, "--no-save"}
	if len(extra) > 0 {
		argv = append(append(argv, "--"), extra...)
	}
	return argv
}

// Claim: the compiled Go CLI starts a native seat once (the fake harness
// receives exactly the planned argv, metacharacters literal, never through a
// shell), a duplicate `up --json` reports already_running without
// relaunching, `up --restart` really replaces the host (old harness dead,
// new harness, higher epoch, stop latch cleared) while keeping a WakeHook,
// and a notice enqueued afterwards is delivered to `wait`; `stop` ends host
// and harness. Without --resume-stopped the restarted Go host would refuse
// the new runner (runner_claim_refused), so this is the Go P1 restart
// witness.
func TestUpE2ENativeLifecycle(t *testing.T) {
	sb := newE2E(t, false)
	work := filepath.Join(sb.dir, "work dir")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(sb.dir, "marker")
	extra := []string{"$(touch " + marker + ")", "x;", "it's"}
	sb.writeSeat(launchspec.LaunchSpec{Seat: "cto", Harness: "codex", Cwd: work, ExtraArgs: extra})
	want := append([]string{"run", "codex_cli", "--workspace", work, "--seat", "cto", "--no-save", "--"}, extra...)

	if r := sb.up("cto"); r.code != 0 || !strings.Contains(r.stdout, "[STARTED]") {
		t.Fatalf("first up: %+v", r)
	}
	first := sb.waitInvocations(1)[0]
	if !slices.Equal(first.argv, want) {
		t.Fatalf("harness argv = %q, want %q", first.argv, want)
	}
	epoch1 := sb.mustStatus("cto").Epoch
	if r := sb.run("hooks", "add", "--home", sb.home, "--execution", "cto", "--id", "keep-me", "--on", "goal_stalled", "--notify-execution", "cto"); r.code != 0 {
		t.Fatalf("hooks add: %+v", r)
	}

	r := sb.up("cto", "--json")
	var report sessionhost.UpReport
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &report) != nil || len(report.Seats) != 1 || report.Seats[0].Status != sessionhost.UpStatusAlreadyRunning {
		t.Fatalf("duplicate up: %+v", r)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(sb.invocations()); n != 1 {
		t.Fatalf("duplicate up relaunched the harness: %d invocations", n)
	}

	if r := sb.up("cto", "--restart"); r.code != 0 || !strings.Contains(r.stdout, "[RESTARTED]") {
		t.Fatalf("restart: %+v", r)
	}
	if err := waitDead(first.pid); err != nil {
		t.Fatalf("old harness survived restart: %v", err)
	}
	second := sb.waitInvocations(2)[1]
	if second.pid == first.pid || !slices.Equal(second.argv, want) {
		t.Fatalf("second invocation: %+v", second)
	}
	st := sb.mustStatus("cto")
	if st.Epoch <= epoch1 || st.StopRequested {
		t.Fatalf("restarted state: epoch %d (was %d) stop_requested=%v", st.Epoch, epoch1, st.StopRequested)
	}
	if !slices.ContainsFunc(st.WakeHooks, func(h sessionhost.WakeHook) bool { return h.ID == "keep-me" }) {
		t.Fatalf("WakeHook lost on restart: %+v", st.WakeHooks)
	}
	got := sb.enqueueAndWait("cto", "after-restart", "hello after restart")
	if got["code"] != "ok" || !strings.Contains(fmt.Sprint(got["combined"]), "hello after restart") {
		t.Fatalf("notice not delivered after restart: %v", got)
	}

	if r := sb.run("stop", "--home", sb.home, "--execution", "cto"); r.code != 0 {
		t.Fatalf("stop: %+v", r)
	}
	if err := waitDead(second.pid); err != nil {
		t.Fatal(err)
	}
	if err := sb.waitHostGone("cto"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a quoted extra argument was evaluated by a shell")
	}
}

// Claim: a compiled Go `up` of a headless seat launches the fake harness
// directly from the piped RunnerPlan with the planned argv and cwd; the
// harness environment holds the allowlisted HOME and PATH but not the
// caller's SECRET_TOKEN; the host reports headless mode with idle input; and
// `stop` ends harness and host.
func TestUpE2EHeadlessSeat(t *testing.T) {
	sb := newE2E(t, false)
	work := filepath.Join(sb.dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	sb.writeSeat(launchspec.LaunchSpec{Seat: "worker", Harness: "codex", Mode: launchspec.ModeHeadless, Cwd: work, ExtraArgs: []string{"a b", "$(x)"}})
	if r := sb.up("worker"); r.code != 0 || !strings.Contains(r.stdout, "[STARTED]") {
		t.Fatalf("headless up: %+v", r)
	}
	inv := sb.waitInvocations(1)[0]
	want := []string{"run", "codex_cli", "--workspace", work, "--seat", "worker", "--no-save", "--", "a b", "$(x)"}
	if !slices.Equal(inv.argv, want) {
		t.Fatalf("argv = %q, want %q", inv.argv, want)
	}
	if real, _ := filepath.EvalSymlinks(work); inv.cwd != work && inv.cwd != real {
		t.Fatalf("cwd = %q, want %q", inv.cwd, work)
	}
	if !slices.Contains(inv.env, "HOME="+filepath.Join(sb.dir, "userhome")) || !slices.ContainsFunc(inv.env, func(kv string) bool { return strings.HasPrefix(kv, "PATH=") }) ||
		slices.ContainsFunc(inv.env, func(kv string) bool { return strings.HasPrefix(kv, "SECRET_TOKEN=") }) {
		t.Fatalf("harness env not allowlisted: %q", inv.env)
	}
	if st := sb.mustStatus("worker"); st.Mode != sessionhost.ModeHeadless || st.InputState != sessionhost.InputIdle {
		t.Fatalf("headless state: mode=%q input=%q", st.Mode, st.InputState)
	}
	if r := sb.run("stop", "--home", sb.home, "--execution", "worker"); r.code != 0 {
		t.Fatalf("stop: %+v", r)
	}
	if err := waitDead(inv.pid); err != nil {
		t.Fatal(err)
	}
	if err := sb.waitHostGone("worker"); err != nil {
		t.Fatal(err)
	}
}

func (sb *e2eSandbox) tmuxOut(args ...string) (string, error) {
	cmd := exec.Command("tmux", args...)
	cmd.Env = sb.env
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// Claim: with a private tmux server the compiled Go `up` starts a tmux seat
// via `start` plus a nop runner, tags the session with the canonical home,
// passes the harness as one shell string (a trailing `x;` stays a literal
// argument), restarts it (new harness, notice delivered to `wait`); a
// dotted seat (team.one) is created, tagged and supervised as tmux session
// team_one and its cwd holding `;` and `#{session_name}` is the pane's
// literal working directory; an untagged foreign session of the same name is
// refused with tmux_session_not_owned and left running; and a session this
// `up` created is removed again (by its $session_id) when the host start
// fails.
func TestUpE2ETmuxOwnershipRestartAndRollback(t *testing.T) {
	sb := newE2E(t, true)
	sb.writeSeat(launchspec.LaunchSpec{Seat: "tm", Harness: "codex", Backend: launchspec.BackendTmux, ExtraArgs: []string{"x;", "a b"}})
	if r := sb.up("tm"); r.code != 0 || !strings.Contains(r.stdout, "[STARTED]") {
		t.Fatalf("tmux up: %+v", r)
	}
	canonical, err := filepath.EvalSymlinks(sb.home)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := sb.tmuxOut("show-option", "-t", "=tm:", "-qv", sessionhost.TmuxHomeOption); err != nil || tag != canonical {
		t.Fatalf("ownership tag = %q (%v), want %q", tag, err, canonical)
	}
	first := sb.waitInvocations(1)[0]
	if want := wantRunArgv(sb.fake, "tm", "x;", "a b")[1:]; !slices.Equal(first.argv, want) {
		t.Fatalf("tmux harness argv = %q, want %q", first.argv, want)
	}
	if r := sb.up("tm", "--restart"); r.code != 0 {
		t.Fatalf("tmux restart: %+v", r)
	}
	if err := waitDead(first.pid); err != nil {
		t.Fatalf("old tmux harness survived restart: %v", err)
	}
	sb.waitInvocations(2)
	if got := sb.enqueueAndWait("tm", "tmux-after-restart", "tmux hello"); got["code"] != "ok" || !strings.Contains(fmt.Sprint(got["combined"]), "tmux hello") {
		t.Fatalf("tmux notice not delivered: %v", got)
	}

	// A dotted seat lives in tmux session team_one (tmux renames '.'); it is
	// tagged and supervised through that name, and a cwd holding `;` and
	// `#{session_name}` reaches the pane literally (never tmux -c, which
	// would format-expand it).
	work := filepath.Join(sb.dir, "w;#{session_name}")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	before := len(sb.invocations())
	sb.writeSeat(launchspec.LaunchSpec{Seat: "team.one", Harness: "codex", Backend: launchspec.BackendTmux, Cwd: work})
	if r := sb.up("team.one"); r.code != 0 || !strings.Contains(r.stdout, "[STARTED]") {
		t.Fatalf("dotted tmux up: %+v", r)
	}
	if tag, err := sb.tmuxOut("show-option", "-t", "=team_one:", "-qv", sessionhost.TmuxHomeOption); err != nil || tag != canonical {
		t.Fatalf("dotted seat tag = %q (%v), want %q", tag, err, canonical)
	}
	dotted := sb.waitInvocations(before + 1)[before]
	if real, _ := filepath.EvalSymlinks(work); dotted.cwd != work && dotted.cwd != real {
		t.Fatalf("pane cwd = %q, want literal %q", dotted.cwd, work)
	}
	if st := sb.mustStatus("team.one"); st.TmuxSession != "team_one" {
		t.Fatalf("host supervises tmux session %q, want team_one", st.TmuxSession)
	}
	if r := sb.up("team.one", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"already_running"`) {
		t.Fatalf("dotted seat second up: %+v", r)
	}

	sb.writeSeat(launchspec.LaunchSpec{Seat: "squat", Harness: "codex", Backend: launchspec.BackendTmux})
	if _, err := sb.tmuxOut("new-session", "-d", "-s", "squat", "/bin/sleep 30"); err != nil {
		t.Fatalf("foreign session: %v", err)
	}
	if r := sb.up("squat", "--json"); r.code != 1 || !strings.Contains(r.stdout, "tmux_session_not_owned") {
		t.Fatalf("foreign session not refused in the JSON report: %+v", r)
	}
	if _, err := sb.tmuxOut("has-session", "-t", "=squat"); err != nil {
		t.Fatal("foreign session was touched")
	}
	delete(sb.live, "squat")

	sb.writeSeat(launchspec.LaunchSpec{Seat: "rb", Harness: "codex", Backend: launchspec.BackendTmux})
	r := sb.runEnv([]string{"HALIGWARD_SANCTUARY_BIN=/usr/bin/false"}, "up", "rb", "--home", sb.home, "--haligward-bin", sb.fake)
	if r.code != 1 || !strings.Contains(r.stderr, "daemon_start_failed") {
		t.Fatalf("failed start not reported: %+v", r)
	}
	if _, err := sb.tmuxOut("has-session", "-t", "=rb"); err == nil {
		t.Fatal("tmux session of a failed start was left behind")
	}
}

// Claim: a compiled `start --detach` without an execution (so without a
// resolved socket to prove peer-PID readiness on) fails closed with exit 2
// detach_requires_execution before opening a log or spawning anything; the
// same detached start with an execution (positive control) answers ok.
func TestDetachRequiresExecution(t *testing.T) {
	sb := newE2E(t, false)
	r := sb.run("start", "--detach", "--home", sb.home, "--mode", "headless", "--adapter", "json-fixture", "--input-state", "idle")
	if r.code != 2 || strings.TrimSpace(r.stderr) != "detach_requires_execution" {
		t.Fatalf("detach without execution: %+v", r)
	}
	if logs, _ := filepath.Glob(filepath.Join(sb.home, "sessions", "*", "host.log")); len(logs) != 0 {
		t.Fatalf("refused detach left logs: %v", logs)
	}
	sb.live["solo"] = true
	nop := sb.run("start", "--detach", "--home", sb.home, "--execution", "solo", "--mode", "interactive",
		"--interactive-backend", "native", "--cmd", sb.sleep+" 30")
	if nop.code != 0 || !strings.Contains(nop.stdout, `"code":"ok"`) {
		t.Fatalf("positive control: %+v", nop)
	}
}

func TestUpE2EFreshResumeAndAttachmentOutput(t *testing.T) {
	sb := newE2E(t, false)
	const seat = "worker"
	sb.writeSeat(launchspec.LaunchSpec{Seat: seat, Harness: "codex", Resume: launchspec.ResumeLast})
	paths := sessionhost.ResolveSessionPaths(sb.home, seat, "", "", "")
	runtimePath := filepath.Join(paths.SessionDir, launchspec.RuntimeFilename)
	if err := launchspec.SaveRuntime(runtimePath, launchspec.RuntimeSnapshot{
		Seat: seat, LastConversationID: "recorded-id", QuarantinedConversationID: "blocked-id",
		QuarantinedReason: "content_safety_poisoned", QuarantinedAt: "2026-01-01T00:00:00Z", ProfileRev: "rev-1",
	}); err != nil {
		t.Fatal(err)
	}
	raw := `{"seat":"worker","overall_status":"degraded","attachments":[{"slot":"comms","status":"unavailable","provider":"fixture","error":{"code":"offline","message":"Check setup","hint":"Reconnect"}}]}`
	logPath := filepath.Join(paths.SessionDir, "startup.log")
	if err := os.WriteFile(logPath, []byte(raw+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	banner := "[WARN] DEGRADED attachments on seat `worker` (overall=degraded):"
	checkJSON := func(r e2eResult, status sessionhost.UpStatus, fresh bool) sessionhost.UpSeatPlan {
		t.Helper()
		var report sessionhost.UpReport
		if err := json.Unmarshal([]byte(r.stdout), &report); r.code != 0 || err != nil || report.Fresh != fresh ||
			len(report.Seats) != 1 || report.Seats[0].Status != status || strings.Contains(r.stderr, "[WARN]") ||
			strings.Contains(r.stdout, "[WARN]") {
			t.Fatalf("invalid up output: %+v (decode error %v)", r, err)
		}
		plan := report.Seats[0]
		if !sessionhost.IsDegradedAttachments(plan.StartupAttachments) || plan.StartupAttachments.Attachments[0].Slot != "comms" {
			t.Fatalf("up report missing attachment diagnostics: %+v", plan)
		}
		return plan
	}
	checkJSON(sb.up(seat, "--dry-run", "--json"), sessionhost.UpStatusDryRun, false)
	if r := sb.up(seat, "--dry-run"); r.code != 0 || !strings.Contains(r.stdout, "[DRY-RUN]") ||
		strings.Contains(r.stdout, "[WARN]") || !strings.Contains(r.stderr, banner) || !strings.Contains(r.stderr, "Hint: Reconnect") {
		t.Fatalf("invalid text output: %+v", r)
	}
	cmd := exec.Command(sb.bin, "up", seat, "--home", sb.home, "--haligward-bin", sb.fake, "--dry-run", "--reset-resume")
	cmd.Env = sb.env
	cmd.Stdin = strings.NewReader(`{"launch_specs":[]}`)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("piped dry-run failed: %v %s", err, stderr.String())
	}
	plan := checkJSON(e2eResult{stdout: string(out), stderr: stderr.String()}, sessionhost.UpStatusDryRun, true)
	if slices.Contains(plan.HaligwardArgs, "--resume") || slices.Contains(plan.HaligwardArgs, "--continue") ||
		slices.Contains(plan.SanctuaryArg, "--fresh") || !slices.Contains(plan.SanctuaryArg, sessionhost.ResumeStoppedArg) {
		t.Fatalf("invalid fresh args: %+v", plan)
	}

	explicit := strings.Replace(raw, `"provider":"fixture"`, `"provider":"explicit"`, 1)
	started := sb.runEnv([]string{"HALIGWARD_STARTUP_ATTACHMENTS=" + explicit}, "up", seat, "--home", sb.home, "--haligward-bin", sb.fake, "--json")
	if plan := checkJSON(started, sessionhost.UpStatusStarted, false); plan.StartupAttachments.Attachments[0].Provider != "explicit" {
		t.Fatalf("host ignored the explicit startup report: %+v", plan.StartupAttachments)
	}
	first := sb.waitInvocations(1)[0]
	if !slices.Contains(first.argv, "recorded-id") {
		t.Fatalf("ordinary launch ignored the recorded ID: %q", first.argv)
	}
	if r := sb.run("hooks", "add", "--home", sb.home, "--execution", seat, "--id", "keep-me", "--on", "goal_stalled", "--notify-execution", seat); r.code != 0 {
		t.Fatalf("hooks add: %+v", r)
	}
	inspect := sb.run("inspect", "--home", sb.home, "--execution", seat)
	var view struct {
		StartupAttachments *sessionhost.StartupAttachments `json:"startup_attachments"`
		State              sessionhost.State               `json:"state"`
	}
	if inspect.code != 0 || json.Unmarshal([]byte(inspect.stdout), &view) != nil ||
		!sessionhost.IsDegradedAttachments(view.StartupAttachments) || !sessionhost.IsDegradedAttachments(view.State.StartupAttachments) {
		t.Fatalf("inspect missing attachment data: %+v", inspect)
	}
	attach := sb.run("attach", "--home", sb.home, "--execution", seat, "--interactive-backend", "invalid")
	if attach.code == 0 || !strings.HasPrefix(attach.stderr, banner) || strings.Contains(attach.stdout, "[WARN]") {
		t.Fatalf("attach warning must precede backend setup: %+v", attach)
	}

	before := sb.mustStatus(seat)
	statePath := filepath.Join(paths.StateDir, "state.json")
	stateBefore, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	checkJSON(sb.up(seat, "--fresh", "--dry-run", "--json"), sessionhost.UpStatusDryRun, true)
	if stateAfter, err := os.ReadFile(statePath); err != nil || !bytes.Equal(stateBefore, stateAfter) {
		t.Fatalf("live dry-run changed persisted host state: %v", err)
	}
	if after := sb.mustStatus(seat); after.Epoch != before.Epoch || after.StopRequested || len(sb.invocations()) != 1 {
		t.Fatalf("live dry-run changed launch state: before %+v, after %+v", before, after)
	}
	if runtime, err := launchspec.LoadRuntime(runtimePath); err != nil || runtime.LastConversationID != "recorded-id" {
		t.Fatalf("dry-run changed recorded ID: %+v, err = %v", runtime, err)
	}

	if plan := checkJSON(sb.up(seat, "--fresh", "--json"), sessionhost.UpStatusRestarted, true); plan.StartupAttachments.Attachments[0].Provider != "fixture" {
		t.Fatalf("fresh host did not load startup.log: %+v", plan.StartupAttachments)
	}
	if err := waitDead(first.pid); err != nil {
		t.Fatal(err)
	}
	second := sb.waitInvocations(2)[1]
	if !slices.Equal(second.argv, []string{"run", "codex_cli", "--seat", seat, "--no-save"}) {
		t.Fatalf("fresh launch argv: %q", second.argv)
	}
	if rt, err := launchspec.LoadRuntime(runtimePath); err != nil || rt.LastConversationID != "" || rt.QuarantinedConversationID != "blocked-id" ||
		rt.QuarantinedReason != "content_safety_poisoned" || rt.QuarantinedAt != "2026-01-01T00:00:00Z" || rt.ProfileRev != "rev-1" {
		t.Fatalf("fresh launch runtime = %+v, err = %v", rt, err)
	}
	if after := sb.mustStatus(seat); after.Epoch <= before.Epoch || after.StopRequested ||
		!slices.ContainsFunc(after.WakeHooks, func(h sessionhost.WakeHook) bool { return h.ID == "keep-me" }) {
		t.Fatalf("fresh launch did not preserve host state: %+v", after)
	}
	const other = `{"seat":"other","overall_status":"ok","attachments":[]}`
	if r := sb.run("serve", "--home", sb.home, "--execution", seat, "--startup-attachments", other); r.code != 2 || !strings.Contains(r.stderr, "invalid_startup_attachments") {
		t.Fatalf("serve accepted a report for another seat: %+v", r)
	}
}

func TestUpE2EJSONErrorEnvelopes(t *testing.T) {
	sb := newE2E(t, false)
	sb.writeSeat(launchspec.LaunchSpec{Seat: "worker", Harness: "codex"})
	wantHome := sb.home
	assertError := func(result e2eResult, exit int, code string) {
		t.Helper()
		var envelope struct {
			HomeDir string                   `json:"home_dir"`
			DryRun  bool                     `json:"dry_run"`
			OK      *bool                    `json:"ok"`
			Error   string                   `json:"error"`
			Message string                   `json:"message"`
			Seats   []sessionhost.UpSeatPlan `json:"seats"`
		}
		if err := json.Unmarshal([]byte(result.stdout), &envelope); err != nil || result.code != exit || result.stderr != "" ||
			envelope.HomeDir != wantHome || !envelope.DryRun || envelope.OK == nil || *envelope.OK ||
			envelope.Error != code || envelope.Message == "" || envelope.Seats == nil ||
			((exit == 2 || code == "sessions_unreadable") && len(envelope.Seats) != 0) ||
			(exit == 1 && code != "sessions_unreadable" && len(envelope.Seats) == 0) {
			t.Fatalf("invalid %s envelope: %+v, %v", code, result, err)
		}
	}
	base := []string{"up", "--home", sb.home, "--dry-run", "--haligward-bin", sb.fake}
	for _, tc := range []struct {
		args []string
		exit int
		code string
	}{
		{[]string{"worker", "--unknown", "--json"}, 2, "unknown_flag"},
		{[]string{"worker", "--fresh=maybe", "--json"}, 2, "invalid_boolean"},
		{[]string{"worker", "--timeout", "bad", "-json"}, 2, "invalid_duration"},
		{[]string{"worker", "--timeout", "0s", "--json"}, 2, "invalid_timeout"},
		{[]string{"worker", "--timeout", "-1s", "--json"}, 2, "negative_duration"},
		{[]string{"worker", "--seat", "other", "--json"}, 2, "invalid_seat_arguments"},
		{[]string{"worker", "other", "--json"}, 2, "invalid_seat_arguments"},
		{[]string{"worker", "--all", "--json"}, 2, "invalid_seat_selection"},
		{[]string{"worker", "--tag", "group", "--json"}, 2, "invalid_request"},
		{[]string{"worker", "--backend", "other", "--json"}, 2, "unsupported_interactive_backend"},
		{[]string{"worker", "--json", "--seat"}, 2, "missing_flag_value"},
		{[]string{"worker", "--json", "--haligward-bin=-bin"}, 2, "invalid_haligward_bin"},
		{[]string{"../seat", "--json"}, 2, "invalid_seat_name"},
		{[]string{"--seat", string([]byte{0xff}), "--json"}, 2, "invalid_utf8_arg"},
		{[]string{"--json"}, 2, "invalid_request"},
		{[]string{"missing", "--json"}, 1, "seat_launch_spec_not_found"},
	} {
		assertError(sb.run(append(slices.Clone(base), tc.args...)...), tc.exit, tc.code)
	}
	assertError(sb.run("up", "--unknown", "--json", "--home", sb.home, "--dry-run"), 2, "unknown_flag")
	runtimePath := filepath.Join(sb.home, "sessions", "worker", launchspec.RuntimeFilename)
	if err := os.WriteFile(runtimePath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	assertError(sb.run(append(slices.Clone(base), "worker", "--fresh", "--json")...), 1, "invalid_seat_launch_spec")
	if err := os.Remove(runtimePath); err != nil {
		t.Fatal(err)
	}
	valid := sb.run(append(slices.Clone(base), "worker", "--timeout", "750ms", "-json")...)
	var report sessionhost.UpReport
	if valid.code != 0 || json.Unmarshal([]byte(valid.stdout), &report) != nil || len(report.Seats) != 1 ||
		report.Seats[0].Status != sessionhost.UpStatusDryRun {
		t.Fatalf("valid JSON plan: %+v", valid)
	}
	textOutput := sb.run(append(slices.Clone(base), "worker", "--unknown")...)
	if textOutput.code != 2 || textOutput.stdout != "" || !strings.Contains(textOutput.stderr, "unknown_flag") {
		t.Fatalf("non-JSON flag failure: %+v", textOutput)
	}

	cmd := exec.Command(sb.bin, append(slices.Clone(base), "worker", "--unknown")...)
	cmd.Env = sb.env
	cmd.Stdin = pipeWith(t, `{"launch_specs":[]}`, true)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var failed *exec.ExitError
	if !errors.As(err, &failed) {
		t.Fatalf("piped parse failure exited with %v", err)
	}
	assertError(e2eResult{code: failed.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}, 2, "unknown_flag")
	unreadableHome := filepath.Join(sb.dir, "unreadable")
	if err := os.Mkdir(unreadableHome, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unreadableHome, "sessions"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	wantHome = unreadableHome
	assertError(sb.run(append(slices.Clone(base), "--all", "--json", "--home", unreadableHome)...), 1, "sessions_unreadable")
}
