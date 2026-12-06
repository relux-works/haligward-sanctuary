package sessionhost

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupAttachmentStrictWireFields(t *testing.T) {
	raw := `{"ts":"2026-01-01T00:00:00Z","overall_status":"degraded","attachments":[{"slot":"board","status":"unavailable","required":true,"duration_ms":12,"error":{"code":"offline","message":"line\nbreak"},"warnings":[{"hint":"retry"}]}]}`
	report, err := decodeStartupAttachments([]byte(raw))
	if err != nil || report.TS != "2026-01-01T00:00:00Z" || !IsDegradedAttachments(report) {
		t.Fatalf("wire report: %+v, %v", report, err)
	}
	if a := report.Attachments[0]; !a.Required || a.DurationMs != 12 || a.Error.Message != "linebreak" || a.Warnings[0].Hint != "retry" {
		t.Fatalf("wire result: %+v", a)
	}
	encoded, err := json.Marshal(StartupAttachments{OverallStatus: "degraded"})
	if err != nil || string(encoded) != `{"overall_status":"degraded"}` {
		t.Fatalf("empty summary: %s, %v", encoded, err)
	}
	recased := `{"overall_status":"ok","OVERALL_STATUS":"degraded","TS":"ignored","attachments":[{"slot":"board","status":"ok","STATUS":"degraded","error":{"code":"kept","CODE":"ignored"},"warnings":[{"Hint":"ignored"}]}]}`
	report, err = decodeStartupAttachments([]byte(recased))
	if err != nil || IsDegradedAttachments(report) || report.TS != "" ||
		report.Attachments[0].Error.Code != "kept" || report.Attachments[0].Warnings[0].Hint != "" {
		t.Fatalf("case variants bound to known fields: %+v, %v", report, err)
	}
	for _, bad := range []string{
		`{"overall_status":"ok","\u006fverall_status":"degraded"}`,
		`{"OVERALL_STATUS":"ok"}`,
		`{"overall_status":"ok","ts":"now\u0085"}`,
		`{"overall_status":"ok","ts":"\ud800"}`,
		`{"overall_status":"ok","ts":null}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","status":"degraded"}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","STATUS":"ok"}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","required":null}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","duration_ms":-1}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","duration_ms":1.5}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","error":{"code":"a","code":"b"}}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","warnings":[{"hint":"a","hint":"b"}]}]}`,
		`{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","warnings":[null]}]}`,
		`{"overall_status":"ok"} {"overall_status":"degraded"}`,
	} {
		if got, err := decodeStartupAttachments([]byte(bad)); !errors.Is(err, errStartupAttachments) {
			t.Errorf("accepted %s: %+v, %v", bad, got, err)
		}
	}
}

func TestStartupAttachmentFieldAndSerializedLimits(t *testing.T) {
	report := StartupAttachments{OverallStatus: "ok", Attachments: []StartupAttachmentResult{
		{Slot: "board", Status: "ok", Error: &AttachmentDiagnostic{}},
	}}
	a := &report.Attachments[0]
	for _, field := range []struct {
		value *string
		limit int
	}{
		{&report.TS, 64}, {&a.Provider, 64}, {&a.Error.Code, 64}, {&a.Error.Message, 256}, {&a.Error.Hint, 256},
	} {
		*field.value = strings.Repeat("é", field.limit/2)
		if _, err := ValidateAndSanitizeStartupAttachments(&report); err != nil {
			t.Fatalf("field with %d bytes: %v", field.limit, err)
		}
		*field.value += "x"
		if _, err := ValidateAndSanitizeStartupAttachments(&report); !errors.Is(err, errStartupAttachments) {
			t.Fatalf("field with %d bytes passed: %v", field.limit+1, err)
		}
		*field.value = ""
	}

	for i := range 16 {
		a := StartupAttachmentResult{Slot: fmt.Sprintf("slot-%d", i), Status: "ok"}
		for range 4 {
			a.Warnings = append(a.Warnings, AttachmentDiagnostic{Message: "x"})
		}
		if i == 0 {
			report.Attachments[0] = a
		} else {
			report.Attachments = append(report.Attachments, a)
		}
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	spare := maxStartupReportBytes - len(raw)
	for i := range report.Attachments {
		for j := range report.Attachments[i].Warnings {
			add := min(spare, 255)
			report.Attachments[i].Warnings[j].Message += strings.Repeat("x", add)
			spare -= add
		}
	}
	if spare != 0 {
		t.Fatalf("fixture still has %d free bytes", spare)
	}
	checked, err := ValidateAndSanitizeStartupAttachments(&report)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := json.Marshal(checked); err != nil || len(raw) != maxStartupReportBytes {
		t.Fatalf("serialized report has %d bytes, %v", len(raw), err)
	}
	last := &report.Attachments[15].Warnings[3]
	last.Message += "x"
	if len(last.Message) > 256 {
		t.Fatal("fixture exceeded the individual field limit")
	}
	if _, err := ValidateAndSanitizeStartupAttachments(&report); !errors.Is(err, errStartupAttachments) {
		t.Fatalf("report over serialized byte cap passed: %v", err)
	}
}

func TestExplicitStartupAttachmentFileValidatesSelectedRecord(t *testing.T) {
	const ok = `{"overall_status":"ok","attachments":[{"slot":"board","status":"ok","provider":"env"}]}`
	const forbidden = `{"overall_status":"degraded","extra":{"nested":[{"\u0065nv":{"KEY":"value"}}]}}`
	exact := strings.Repeat(" ", maxStartupReportBytes-len(ok)) + ok
	path := filepath.Join(t.TempDir(), "report.jsonl")
	for _, tc := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"last record", forbidden + "\n" + ok + "\n\n", true},
		{"file at cap", exact + "\n", true},
		{"selected record over cap", ok + "\n " + exact + "\n", false},
		{"standalone record over cap", " " + exact, false},
		{"nested env", ok + "\n" + forbidden + "\n", false},
		{"multiline env", "{\n\"overall_status\": \"ok\",\n\"env\": {}\n}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadStartupAttachmentsInput(path)
			if tc.ok {
				if err != nil || got.OverallStatus != "ok" {
					t.Fatalf("file report: %+v, %v", got, err)
				}
			} else if !errors.Is(err, errStartupAttachments) {
				t.Fatalf("file report was accepted: %+v, %v", got, err)
			}
		})
	}
	if _, err := LoadStartupAttachmentsInput(exact); err != nil {
		t.Fatalf("inline record at cap: %v", err)
	}
	for _, bad := range []string{" " + exact, forbidden} {
		if _, err := LoadStartupAttachmentsInput(bad); !errors.Is(err, errStartupAttachments) {
			t.Fatalf("unsafe inline record accepted: %v", err)
		}
	}
}

func TestExplicitStartupAttachmentsYieldToNewSeatLog(t *testing.T) {
	cfg := capacityFixture(t)
	cfg.SeatDir = t.TempDir()
	cfg.StartupAttachments = &StartupAttachments{TS: "explicit", OverallStatus: "ok"}
	logPath := filepath.Join(cfg.SeatDir, "startup.log")
	old := `{"ts":"old-log","overall_status":"ok"}`
	if err := os.WriteFile(logPath, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.refreshStartupAttachments()
	if got := h.Snapshot().StartupAttachments; got == nil || got.TS != "explicit" {
		t.Fatalf("existing startup.log displaced the explicit report: %+v", got)
	}
	newLog := old + "\n" + `{"ts":"new-log","overall_status":"degraded"}` + "\n"
	if err := os.WriteFile(logPath, []byte(newLog), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "startup.log"), []byte(`{"ts":"wrong-directory","overall_status":"ok"}`), 0600); err != nil {
		t.Fatal(err)
	}
	h.refreshStartupAttachments()
	if got := h.Snapshot().StartupAttachments; got == nil || got.TS != "new-log" || !IsDegradedAttachments(got) {
		t.Fatalf("new seat log did not refresh the explicit report: %+v", got)
	}
}

func TestStartupAttachmentsRetryAfterStateCapacityRefusal(t *testing.T) {
	for _, source := range []string{"boot log", "explicit boot", "refresh"} {
		t.Run(source, func(t *testing.T) {
			cfg := capacityFixture(t)
			cfg.SeatDir = t.TempDir()
			h, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if err := h.Fence(false); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"first", "second"} {
				if _, err := h.Enqueue(Notice{ID: id, Prompt: strings.Repeat("x", 28000)}); err != nil {
					t.Fatal(err)
				}
			}
			report := StartupAttachments{OverallStatus: "degraded"}
			for i := range 8 {
				report.Attachments = append(report.Attachments, StartupAttachmentResult{
					Slot: fmt.Sprintf("slot-%d", i), Status: "degraded",
					Warnings: []AttachmentDiagnostic{
						{Message: strings.Repeat("x", 256), Hint: strings.Repeat("x", 256)},
						{Message: strings.Repeat("x", 256), Hint: strings.Repeat("x", 256)},
					},
				})
			}
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if source == "explicit boot" {
				cfg.StartupAttachments = &report
				raw = []byte(`{"overall_status":"ok"}`)
			}
			if err := os.WriteFile(filepath.Join(cfg.SeatDir, "startup.log"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if source != "refresh" {
				if err := h.Close(); err != nil {
					t.Fatal(err)
				}
				h, err = Open(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer h.Close()
			}
			h.refreshStartupAttachments()
			if h.Snapshot().StartupAttachments != nil || h.startupLogStamp != (startupLogStamp{}) {
				t.Fatal("capacity refusal advanced the startup report or log stamp")
			}
			h.mu.Lock()
			next := cloneState(h.state)
			next.Records = []Record{}
			err = h.persistLocked(next)
			h.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			h.refreshStartupAttachments()
			if got := h.Snapshot().StartupAttachments; got == nil || got.OverallStatus != report.OverallStatus {
				t.Fatalf("pending report was not restored: %+v", got)
			}
			var durable State
			if err := json.Unmarshal(journalBytes(t, h), &durable); err != nil || !IsDegradedAttachments(durable.StartupAttachments) {
				t.Fatalf("retried report was not persisted: %v", err)
			}
		})
	}
}
