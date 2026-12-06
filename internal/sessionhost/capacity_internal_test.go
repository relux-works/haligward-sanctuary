package sessionhost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/goal"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/runner"
	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
)

func capacityFixture(t *testing.T) Config {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "host-capacity-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{StateDir: filepath.Join(dir, "state"), Socket: filepath.Join(dir, "runner.sock"),
		Execution: "fixture", IOTimeout: time.Second, Adapter: fixtureadapters.JSON{},
		Selection: Selection{Vendor: "fixture", Model: "model", Reasoning: "effort"}}
	child, err := runner.Start(runner.Config{Socket: cfg.Socket, Execution: cfg.Execution, IOTimeout: cfg.IOTimeout,
		Plan: runner.Plan{Binary: binary, Args: []string{"-test.run=^TestFixtureProcess$"}, Cwd: dir,
			Env: []string{"SESSION_HOST_PROTOCOL=json", "GORACE=atexit_sleep_ms=0"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Close() })
	return cfg
}

func TestCapacityAdmissionHeadroomDeliveryStatusAndRestart(t *testing.T) {
	cfg := capacityFixture(t)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.Fence(false); err != nil {
		t.Fatal(err)
	}
	for _, n := range []Notice{
		{ID: "first", Reference: "first", Prompt: "x"},
		{ID: "second", Reference: "second", Prompt: strings.Repeat("x", 29_000)},
	} {
		if _, err := h.Enqueue(n); err != nil {
			t.Fatal(err)
		}
	}
	candidate, ok, err := h.store.read()
	if !ok || err != nil {
		t.Fatalf("read held state: %t, %v", ok, err)
	}
	last := Notice{ID: "third", Reference: "third", Prompt: "x"}
	candidate.Sequence++
	candidate.Records = append(candidate.Records, Record{
		Notice: last, Digest: digestNoticeMode(last, candidate.Selection, candidate.NoticeMode),
		Sequence: candidate.Sequence, State: "queued",
	})
	size, ok := serializedStateLen(candidate)
	if !ok || size > MAX_ADMISSION_STATE_BYTES {
		t.Fatalf("state has %d bytes before filling", size)
	}
	last.Prompt = strings.Repeat("x", 1+MAX_ADMISSION_STATE_BYTES-size)
	if _, err := h.Enqueue(last); err != nil {
		t.Fatal(err)
	}
	before := journalBytes(t, h)
	if len(before) != MAX_ADMISSION_STATE_BYTES {
		t.Fatalf("held state has %d bytes", len(before))
	}
	if _, err := h.Enqueue(Notice{ID: "excess", Prompt: "x"}); err != errStateCapacityExceeded {
		t.Fatalf("admission beyond headroom: %v", err)
	}
	if !bytes.Equal(before, journalBytes(t, h)) {
		t.Fatal("capacity refusal changed the durable state")
	}

	msg := strings.Repeat("x", 2048)
	programStatus := json.RawMessage(`{"state":"working","msg":"` + msg + `"}`)
	h.mu.Lock()
	h.programStatus = programStatus
	h.mu.Unlock()
	socket := filepath.Join(filepath.Dir(cfg.Socket), "host.sock")
	listener, err := localipc.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	served := make(chan error, 1)
	go func() { served <- ServeListener(ctx, listener, h, cfg.IOTimeout) }()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()
	status := func() State {
		t.Helper()
		r, err := Call(ctx, socket, Request{Op: "status"})
		if err != nil || r.Code != "ok" || !bytes.Equal(r.State.ProgramStatus, programStatus) {
			t.Fatalf("status: %s, %v, %d program status bytes", r.Code, err, len(r.State.ProgramStatus))
		}
		return r.State
	}
	held := status()
	for _, rec := range held.Records {
		if rec.State != "queued" || held.Fence != "held" {
			t.Fatal("mailbox was not entirely queued and held")
		}
	}
	if r, err := Call(ctx, socket, Request{Op: "release", Execution: held.Execution, Epoch: held.Epoch}); err != nil || r.Code != "ok" || r.State.Fence != "open" {
		t.Fatalf("release: %s, %v", r.Code, err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		st := h.Snapshot()
		lastRecord := st.Records[len(st.Records)-1]
		if lastRecord.Notice.ID == "third" && lastRecord.State == "applied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivery did not settle: fence %s, last record %s/%s", st.Fence, lastRecord.Notice.ID, lastRecord.State)
		}
		time.Sleep(10 * time.Millisecond)
	}
	status()
	if r, err := h.Observe(ctx, 0); err != nil || r.Writes != 3 {
		t.Fatalf("delivery: %d writes, %v", r.Writes, err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	st, ok, err := restarted.store.read()
	if !ok || err != nil || st.Epoch != held.Epoch+1 || st.Sequence != 3 || st.ProgramStatus != nil {
		t.Fatalf("restart: exists %t, epoch %d, sequence %d, error %v", ok, st.Epoch, st.Sequence, err)
	}
}

func TestCompactEmptyWindowStrictReload(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	for _, sequence := range []uint64{0, 5} {
		for _, records := range []string{`,"records":[]`, "", `,"records":null`} {
			raw := fmt.Sprintf(`{"version":1,"execution":"fixture","epoch":1,"fence":"held","input_state":"idle","sequence":%d%s}`+"\n", sequence, records)
			if err := os.WriteFile(filepath.Join(s.dir, "state.json"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			state, exists, err := s.read()
			if sequence == 0 || strings.HasSuffix(records, "[]") {
				if !exists || err != nil || state.Sequence != sequence || len(state.Records) != 0 {
					t.Fatalf("empty window %s: %t, %v", raw, exists, err)
				}
			} else if exists || err == nil || err.Error() != "state_corrupt" {
				t.Fatalf("accepted missing or null records: %s, %v", raw, err)
			}
		}
	}
}

func TestCompactEmptyWindowSequenceExhaustionAfterReload(t *testing.T) {
	cfg := capacityFixture(t)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.mu.Lock()
	next := h.state
	next.Sequence = math.MaxUint64
	next.Records = []Record{}
	err = h.persistLocked(next)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	before := journalBytes(t, restarted)
	for _, urgent := range []bool{false, true} {
		if _, err := restarted.Enqueue(Notice{ID: "next", Prompt: "x", Urgent: urgent}); err == nil || err.Error() != "sequence_exhausted" {
			t.Fatalf("urgent %t: %v", urgent, err)
		}
	}
	if !bytes.Equal(before, journalBytes(t, restarted)) {
		t.Fatal("sequence exhaustion changed the store")
	}
}

func TestCapacitySafetyTransitionFailsClosedAtHardLimit(t *testing.T) {
	for name, apply := range map[string]func(*State){
		"unknown fence":  func(s *State) { s.Fence = "unknown" },
		"security stop":  func(s *State) { s.SecurityStopped = true; s.InputState = InputSecurityStop },
		"stop requested": func(s *State) { s.StopRequested = true; s.Fence = "held" },
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := journalUnit(t, false)
			next := h.state
			next.FreezeReason = "x"
			size, _ := serializedStateLen(next)
			next.FreezeReason = strings.Repeat("x", 1+localipc.MaxFrame-size)
			if err := h.persistLocked(next); err != nil {
				t.Fatalf("mandatory write at the hard limit: %v", err)
			}
			before := journalBytes(t, h)
			apply(&next)
			size, _ = serializedStateLen(next)
			if size <= localipc.MaxFrame {
				next.FreezeReason += strings.Repeat("x", localipc.MaxFrame-size+1)
			}
			if err := h.persistLocked(next); err != errStateCapacityExceeded {
				t.Fatalf("oversize safety transition: %v", err)
			}
			if h.err != errStateCapacityExceeded || h.state.Fence != "unknown" || !bytes.Equal(before, journalBytes(t, h)) {
				t.Fatal("mandatory safety refusal failed to close delivery or changed disk")
			}
		})
	}
}

func TestGoalCapacityRefusalRestoresController(t *testing.T) {
	for _, op := range []string{"advance", "step"} {
		t.Run(op, func(t *testing.T) {
			h, _ := journalUnit(t, false)
			h.goalCtrl = goal.NewController()
			h.goalCtrl.SetPredicateEvaluator(func(context.Context, goal.Spec, string) (bool, string) { return true, "fixture_satisfied" })
			prior, err := h.SetGoal(goal.Spec{ID: "goal", Objective: "fixture", CheckCmd: "fixture",
				Steps: []goal.GoalStep{{Objective: "first", CheckCmd: "fixture"}, {Objective: strings.Repeat("x", 100), CheckCmd: "fixture"}}})
			if err != nil {
				t.Fatal(err)
			}
			next := h.state
			next.FreezeReason = "x"
			size, _ := serializedStateLen(next)
			next.FreezeReason = strings.Repeat("x", 1+localipc.MaxFrame-size)
			if err := h.persistLocked(next); err != nil {
				t.Fatal(err)
			}
			before := journalBytes(t, h)
			var got goal.Status
			if op == "advance" {
				got, err = h.AdvanceGoal(context.Background())
			} else {
				var nudged bool
				nudged, got, err = h.StepGoal(context.Background())
				if nudged {
					t.Fatal("sent nudge despite capacity refusal")
				}
			}
			if err != errStateCapacityExceeded {
				t.Fatalf("expected capacity refusal: %v", err)
			}
			if !reflect.DeepEqual(got, prior) || !reflect.DeepEqual(h.GoalStatus(), prior) {
				t.Fatalf("goal changed on refusal: returned %s/%d, live %s/%d, prior %s/%d",
					got.State, got.CurrentIndex, h.GoalStatus().State, h.GoalStatus().CurrentIndex, prior.State, prior.CurrentIndex)
			}
			if !bytes.Equal(before, journalBytes(t, h)) || h.state.Sequence != 0 || h.err != nil {
				t.Fatalf("mailbox changed on refusal: sequence %d, error %v", h.state.Sequence, h.err)
			}
		})
	}
}

func TestStoreReadRejectsSequenceWrapAfterMaxUint64(t *testing.T) {
	h, _ := journalUnit(t, false)
	n1 := Notice{ID: "max-seq", Prompt: "a"}
	n2 := Notice{ID: "wrapped-seq", Prompt: "b"}
	corrupt := h.state
	corrupt.Sequence = 0
	corrupt.Records = []Record{
		{Notice: n1, Digest: digestNoticeMode(n1, corrupt.Selection, corrupt.NoticeMode), Sequence: math.MaxUint64, State: "applied"},
		{Notice: n2, Digest: digestNoticeMode(n2, corrupt.Selection, corrupt.NoticeMode), Sequence: 0, State: "applied"},
	}
	if err := h.store.write(corrupt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.store.read(); err == nil || err.Error() != "state_corrupt" {
		t.Fatalf("wrapped sequence after MaxUint64 accepted: %v", err)
	}
}
