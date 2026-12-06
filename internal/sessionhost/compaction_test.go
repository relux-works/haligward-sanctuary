package sessionhost_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/goal"
	"github.com/relux-works/haligward-sanctuary/internal/localipc"
	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

func compactionNotice(id, prompt string) sessionhost.Notice {
	return sessionhost.Notice{ID: id, Reference: id, Prompt: prompt}
}

func enqueueCompactionNotice(t *testing.T, host *sessionhost.Host, id, prompt string, sequence uint64) {
	t.Helper()
	rec, err := host.Enqueue(compactionNotice(id, prompt))
	if err != nil || rec.Sequence != sequence {
		t.Fatalf("enqueue %s at %d: got sequence %d, error %v", id, sequence, rec.Sequence, err)
	}
}

func compactionBytes(t *testing.T, cfg sessionhost.Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil || len(raw) > localipc.MaxFrame {
		t.Fatalf("state snapshot: %d bytes, error %v", len(raw), err)
	}
	if _, err := os.Lstat(filepath.Join(cfg.StateDir, "state.pending")); !os.IsNotExist(err) {
		t.Fatalf("unexpected pending marker: %v", err)
	}
	return raw
}

func requireCompactionRefusal(t *testing.T, host *sessionhost.Host, cfg sessionhost.Config, notice sessionhost.Notice, code string) {
	t.Helper()
	before, disk := host.Snapshot(), compactionBytes(t, cfg)
	if _, err := host.Enqueue(notice); err == nil || err.Error() != code {
		t.Fatalf("enqueue %s: got %v, want %s", notice.ID, err, code)
	}
	after := host.Snapshot()
	if after.Sequence != before.Sequence || after.Fence != before.Fence ||
		!slices.Equal(after.Records, before.Records) || !bytes.Equal(compactionBytes(t, cfg), disk) {
		t.Fatal("refusal changed sequence, queue, fence, or disk")
	}
}

func compactionGoal(objective string) goal.Spec {
	return goal.Spec{ID: "goal", Objective: objective, CheckCmd: "/usr/bin/false", GraceMs: 3_600_000}
}

func compactionHook(prompt string) sessionhost.WakeHook {
	return sessionhost.WakeHook{
		ID: "hook", Events: []string{sessionhost.WakeEventGoalStalled}, TargetExecution: "fixture-target", PromptTemplate: prompt,
	}
}

func compactionReminder(prompt string) sessionhost.Reminder {
	return sessionhost.Reminder{ID: "reminder", Prompt: prompt, EverySeconds: 3600}
}

func TestCompactOneHundredAppliedNoticesAndReload(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	if _, err := host.SetGoal(compactionGoal("fixture objective")); err != nil {
		t.Fatal(err)
	}
	if _, err := host.AddWakeHook(compactionHook("fixture prompt")); err != nil {
		t.Fatal(err)
	}
	if _, err := host.AddReminder(compactionReminder("fixture prompt"), time.Now()); err != nil {
		t.Fatal(err)
	}

	initial := host.Snapshot()
	prompt := strings.Repeat("x", 4*1024)
	for sequence := uint64(1); sequence <= 100; sequence++ {
		id := fmt.Sprintf("notice-%d", sequence)
		enqueueCompactionNotice(t, host, id, prompt, sequence)
		await(t, host, id, "applied")
	}

	socket, cancelServer := startTestHostServer(t, host)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply, err := sessionhost.Call(ctx, socket, sessionhost.Request{Op: "status"})
	if err != nil || reply.Code != "ok" {
		t.Fatalf("status RPC: %s, error %v", reply.Code, err)
	}
	state := reply.State
	if state.Sequence != 100 || state.Epoch != initial.Epoch || len(state.Records) >= sessionhost.MaxRecords {
		t.Fatalf("unexpected sequence, epoch, or window length: %d, %d, %d", state.Sequence, state.Epoch, len(state.Records))
	}
	if !reflect.DeepEqual(state.Goal.Spec, initial.Goal.Spec) ||
		!reflect.DeepEqual(state.Reminders, initial.Reminders) || !reflect.DeepEqual(state.WakeHooks, initial.WakeHooks) {
		t.Fatal("goal, reminder, or wake hook changed during compaction")
	}
	if len(state.Records) == 0 {
		t.Fatal("compaction lost all recent records")
	}
	for i, rec := range state.Records {
		if rec.Sequence != 100-uint64(len(state.Records)-1-i) || rec.State != "applied" {
			t.Fatalf("unexpected retained record %d at index %d in state %s", rec.Sequence, i, rec.State)
		}
	}
	compactionBytes(t, cfg)
	cancelServer()
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}

	reloaded := openHost(t, cfg).Snapshot()
	if reloaded.Epoch != state.Epoch+1 || reloaded.Sequence != 100 || !slices.Equal(reloaded.Records, state.Records) ||
		!reflect.DeepEqual(reloaded.Goal.Spec, state.Goal.Spec) ||
		!reflect.DeepEqual(reloaded.Reminders, state.Reminders) || !reflect.DeepEqual(reloaded.WakeHooks, state.WakeHooks) {
		t.Fatal("restart changed retained records, sequence, goal, reminders, or hooks")
	}
}

func TestCompactMinimumAppliedPrefixAndKeepRecentDedup(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	prompt := strings.Repeat("x", 2700)
	for sequence := uint64(1); sequence <= 20; sequence++ {
		id := fmt.Sprintf("notice-%d", sequence)
		enqueueCompactionNotice(t, host, id, prompt, sequence)
		await(t, host, id, "applied")
	}
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	before := host.Snapshot()
	if len(before.Records) != 20 {
		t.Fatalf("expected 20 applied records before byte pressure, got %d", len(before.Records))
	}
	record, err := host.Enqueue(compactionNotice("large", strings.Repeat("y", 10*1024)))
	if err != nil || record.Sequence != 21 {
		t.Fatalf("large notice: got sequence %d, error %v", record.Sequence, err)
	}
	after := host.Snapshot()
	candidate := after
	candidate.Records = append(slices.Clone(before.Records), record)
	drop := len(candidate.Records) - len(after.Records)
	if drop <= 1 || drop >= 20 || !slices.Equal(after.Records, candidate.Records[drop:]) {
		t.Fatalf("wrong retained suffix after dropping %d from %d records", drop, len(candidate.Records))
	}
	candidate.Records = candidate.Records[drop-1:]
	data, err := json.MarshalIndent(candidate, "", "  ")
	if err != nil || len(data)+1 <= localipc.MaxFrame-4096 {
		t.Fatalf("an extra record fits: %d bytes, error %v", len(data)+1, err)
	}
	disk := compactionBytes(t, cfg)

	duplicate, err := host.Enqueue(compactionNotice("notice-20", prompt))
	if err != nil || duplicate != before.Records[19] || host.Snapshot().Sequence != 21 {
		t.Fatalf("retained retry changed its record: sequence %d, error %v", duplicate.Sequence, err)
	}
	requireCompactionRefusal(t, host, cfg, compactionNotice("notice-20", "changed"), "request_conflict")
	if !bytes.Equal(compactionBytes(t, cfg), disk) {
		t.Fatal("duplicate retry wrote state")
	}
}

func TestCompactToEmptyOnControlsAndReloadSequence(t *testing.T) {
	for _, op := range []string{"goal.set", "hook.add", "reminder.add", "stop"} {
		t.Run(op, func(t *testing.T) {
			cfg, runner := setup(t, fixtureadapters.JSON{}, false)
			host := openHost(t, cfg)
			enqueueCompactionNotice(t, host, "applied", strings.Repeat("<", 9700), 1)
			before := await(t, host, "applied", "applied")
			if len(compactionBytes(t, cfg)) < 57*1024 {
				t.Fatal("fixture did not reach byte pressure")
			}
			extra := strings.Repeat("x", 4096)
			var err error
			switch op {
			case "goal.set":
				_, err = host.SetGoal(compactionGoal(extra))
			case "hook.add":
				_, err = host.AddWakeHook(compactionHook(extra))
			case "reminder.add":
				_, err = host.AddReminder(compactionReminder(extra), time.Now())
			case "stop":
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				reply, stopErr := host.Stop(ctx)
				if stopErr != nil || reply.Code != "stopped" {
					t.Fatalf("stop: %s, error %v", reply.Code, stopErr)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			state := host.Snapshot()
			if state.Sequence != 1 {
				t.Fatalf("sequence changed: %d", state.Sequence)
			}
			if op == "stop" {
				if !state.StopRequested || !slices.Equal(state.Records, before.Records) {
					t.Fatal("stop failed or pruned a fitting snapshot")
				}
			} else if len(state.Records) != 0 {
				t.Fatal("byte pressure did not compact the entire applied window")
			}
			compactionBytes(t, cfg)
			if err := host.Close(); err != nil {
				t.Fatal(err)
			}
			if op == "stop" {
				runner.Close()
				replacementRunner(t, cfg)
				cfg.ResumeStopped = true
			}
			host = openHost(t, cfg)
			reloaded := host.Snapshot()
			if reloaded.Epoch != state.Epoch+1 || reloaded.Sequence != 1 || !slices.Equal(reloaded.Records, state.Records) ||
				!reflect.DeepEqual(reloaded.Goal, state.Goal) ||
				!reflect.DeepEqual(reloaded.Reminders, state.Reminders) || !reflect.DeepEqual(reloaded.WakeHooks, state.WakeHooks) {
				t.Fatal("restart changed compacted state")
			}
			enqueueCompactionNotice(t, host, "after", "next", 2)
			await(t, host, "after", "applied")
		})
	}
}

func TestCompactNeverEvictsAFullQueuedWindow(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= sessionhost.MaxRecords; sequence++ {
		enqueueCompactionNotice(t, host, fmt.Sprintf("queued-%d", sequence), "queued", sequence)
	}
	for _, rec := range host.Snapshot().Records {
		if rec.State != "queued" {
			t.Fatalf("unexpected state for sequence %d: %s", rec.Sequence, rec.State)
		}
	}
	requireCompactionRefusal(t, host, cfg, compactionNotice("excess", "queued"), "queue_capacity_exceeded")
}

func TestCompactByteRefusalPreservesLiveQueueAndHostHealth(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	prompt := strings.Repeat("x", 29*1024)
	enqueueCompactionNotice(t, host, "first", prompt, 1)
	enqueueCompactionNotice(t, host, "second", prompt, 2)
	requireCompactionRefusal(t, host, cfg, compactionNotice("third", prompt), "state_capacity_exceeded")

	disk := compactionBytes(t, cfg)
	if _, err := host.SetGoal(compactionGoal(strings.Repeat("x", 4096))); err == nil || err.Error() != "state_capacity_exceeded" {
		t.Fatalf("oversized goal: %v", err)
	}
	if host.GoalStatus().State != goal.StatusInactive || host.Snapshot().Goal != nil ||
		!bytes.Equal(compactionBytes(t, cfg), disk) {
		t.Fatal("refused goal changed the goal controller or disk")
	}

	if err := host.Fence(true); err != nil {
		t.Fatal(err)
	}
	await(t, host, "second", "applied")
	enqueueCompactionNotice(t, host, "third", prompt, 3)
	await(t, host, "third", "applied")
	if got := inspectRunner(t, cfg).Writes; got != 3 {
		t.Fatalf("runner writes: got %d, want 3", got)
	}
}

func TestCompactMixedWindowDeliversQueuedNoticesInOrder(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	enqueueCompactionNotice(t, host, "terminal", strings.Repeat("x", 6*1024), 1)
	await(t, host, "terminal", "applied")
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	prompt := strings.Repeat("x", 24*1024)
	enqueueCompactionNotice(t, host, "second", prompt, 2)
	enqueueCompactionNotice(t, host, "third", prompt, 3)
	before := host.Snapshot()
	requireCompactionRefusal(t, host, cfg, compactionNotice("excess", strings.Repeat("x", 22*1024)), "state_capacity_exceeded")
	enqueueCompactionNotice(t, host, "fourth", strings.Repeat("x", 10*1024), 4)

	after := host.Snapshot()
	if len(after.Records) != 3 || !slices.Equal(after.Records[:2], before.Records[1:]) || after.Records[2].State != "queued" {
		t.Fatal("compaction changed a queued record")
	}
	if err := host.Fence(true); err != nil {
		t.Fatal(err)
	}
	await(t, host, "fourth", "applied")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	observed, err := host.Observe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range bytes.Split(observed.Data, []byte{'\n'}) {
		var message fixtureadapters.Envelope
		if json.Unmarshal(line, &message) == nil && message.Kind == "applied" {
			ids = append(ids, message.Notice.ID)
		}
	}
	if !slices.Equal(ids, []string{"terminal", "second", "third", "fourth"}) {
		t.Fatalf("unexpected application order: %v", ids)
	}
}

func TestCompactReminderCoalescingPreservesSequence(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	prompt := strings.Repeat("x", 29*1024)
	for sequence := uint64(1); sequence <= 3; sequence++ {
		id := fmt.Sprintf("notice-%d", sequence)
		enqueueCompactionNotice(t, host, id, prompt, sequence)
		await(t, host, id, "applied")
	}
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := host.AddReminder(compactionReminder("tick"), now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if fired := host.StepReminders(ctx, now.Add(time.Hour+time.Second), ""); fired != 1 {
		t.Fatalf("first reminder firings: %d", fired)
	}
	before := host.Snapshot()
	if before.Sequence != 4 || before.Records[0].Sequence <= 1 {
		t.Fatal("fixture did not compact before coalescing")
	}
	if fired := host.StepReminders(ctx, now.Add(2*time.Hour+2*time.Second), ""); fired != 1 {
		t.Fatalf("second reminder firings: %d", fired)
	}
	after := host.Snapshot()
	if after.Sequence != 4 || len(after.Records) != len(before.Records) ||
		!slices.Equal(after.Records[:len(after.Records)-1], before.Records[:len(before.Records)-1]) {
		t.Fatal("coalescing changed the retained window")
	}
	oldReminder, newReminder := before.Records[len(before.Records)-1], after.Records[len(after.Records)-1]
	if newReminder.Sequence != oldReminder.Sequence || newReminder.Sequence != 4 ||
		newReminder.Notice.ID == oldReminder.Notice.ID || newReminder.State != "queued" {
		t.Fatal("coalescing did not replace the reminder at its original sequence")
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded := openHost(t, cfg).Snapshot()
	if reloaded.Sequence != 4 || !slices.Equal(reloaded.Records, after.Records) {
		t.Fatal("coalesced window failed to reload")
	}
}

func TestReminderCoalescingUsesExactIDAndKeepsRepeatableEvents(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"rem-a-b-1-2", "rem-a-user", "rem-a-1-2-extra", "rem-a-1-2"} {
		enqueueCompactionNotice(t, host, id, "original", uint64(i+1))
	}
	now := time.Unix(100, 0)
	reminder := sessionhost.Reminder{ID: "a", Prompt: "fixture", TriggerEvent: "fixture-event"}
	if _, err := host.AddReminder(reminder, now); err != nil {
		t.Fatal(err)
	}
	before := host.Snapshot()
	for step := 1; step <= 2; step++ {
		if fired := host.StepReminders(context.Background(), now.Add(time.Duration(step)*time.Second), reminder.TriggerEvent); fired != 1 {
			t.Fatalf("step %d fired %d reminders", step, fired)
		}
		st := host.Snapshot()
		if len(st.Reminders) != 1 || st.Reminders[0].FiredCount != step || len(st.Records) != 4 || st.Sequence != 4 ||
			!slices.Equal(st.Records[:3], before.Records[:3]) || st.Records[3].Notice.Prompt != reminder.Prompt {
			t.Fatal("coalescing changed an unrelated record or lost the repeatable reminder")
		}
	}
}

func TestReminderOnceSurvivesCapacityRefusal(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	host := openHost(t, cfg)
	if err := host.Fence(false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := sessionhost.Reminder{ID: "once", Prompt: strings.Repeat("x", 4096), TriggerEvent: "fixture-event", Once: true}
	if _, err := host.AddReminder(r, now); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"first", "second"} {
		enqueueCompactionNotice(t, host, id, strings.Repeat("x", 27*1024), uint64(i+1))
	}
	if n := host.StepReminders(context.Background(), now, r.TriggerEvent); n != 0 {
		t.Fatalf("refused reminder reported as fired: %d", n)
	}
	if reminders := host.ListReminders(); len(reminders) != 1 || reminders[0].FiredCount != 0 {
		t.Fatal("capacity refusal removed or settled the one-shot reminder")
	}
	if err := host.Fence(true); err != nil {
		t.Fatal(err)
	}
	await(t, host, "second", "applied")
	if n := host.StepReminders(context.Background(), now, r.TriggerEvent); n != 1 || len(host.ListReminders()) != 0 {
		t.Fatalf("retained one-shot did not fire and clear: %d", n)
	}
}
