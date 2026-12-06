package sessionhost

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/haligward-sanctuary/internal/launchspec"
)

const (
	startupLogFilename    = "startup.log"
	maxStartupReportBytes = 16 << 10
	maxStartupTailBytes   = 64 << 10
)

var (
	startupSlotPattern    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	errStartupAttachments = errors.New("invalid_startup_attachments")
)

type AttachmentDiagnostic struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

type StartupAttachmentResult struct {
	Slot       string                 `json:"slot"`
	Provider   string                 `json:"provider,omitempty"`
	Status     string                 `json:"status"`
	Required   bool                   `json:"required,omitempty"`
	DurationMs uint64                 `json:"duration_ms,omitempty"`
	EnvKeys    []string               `json:"env_keys,omitempty"`
	Warnings   []AttachmentDiagnostic `json:"warnings,omitempty"`
	Error      *AttachmentDiagnostic  `json:"error,omitempty"`
}

type StartupAttachments struct {
	TS            string                    `json:"ts,omitempty"`
	Seat          string                    `json:"seat,omitempty"`
	OverallStatus string                    `json:"overall_status"`
	Attachments   []StartupAttachmentResult `json:"attachments,omitempty"`
}

func cloneStartupAttachments(in *StartupAttachments) *StartupAttachments {
	if in == nil {
		return nil
	}
	out := *in
	out.Attachments = slices.Clone(in.Attachments)
	for i := range out.Attachments {
		a := &out.Attachments[i]
		a.EnvKeys = slices.Clone(a.EnvKeys)
		a.Warnings = slices.Clone(a.Warnings)
		if a.Error != nil {
			d := *a.Error
			a.Error = &d
		}
	}
	return &out
}

// diagnostics yields the error before any warnings, in display order.
func (a StartupAttachmentResult) diagnostics(yield func(AttachmentDiagnostic) bool) {
	if a.Error != nil && !yield(*a.Error) {
		return
	}
	for _, d := range a.Warnings {
		if !yield(d) {
			return
		}
	}
}

func cleanAttachmentText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}

func validAttachmentStatus(status string) bool {
	return status == "ok" || status == "degraded" || status == "unavailable"
}

func validAttachmentText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func sanitizeAttachmentDiagnostic(d *AttachmentDiagnostic) {
	d.Code = cleanAttachmentText(d.Code)
	d.Message = cleanAttachmentText(d.Message)
	d.Hint = cleanAttachmentText(d.Hint)
}

// ValidateAndSanitizeStartupAttachments copies a report and strips controls
// from display text. Structured identifiers, statuses and env keys are strict.
func ValidateAndSanitizeStartupAttachments(in *StartupAttachments) (*StartupAttachments, error) {
	if in == nil {
		return nil, nil
	}
	if !validAttachmentText(in.TS, 64) || !validAttachmentText(in.Seat, 64) ||
		!validAttachmentStatus(in.OverallStatus) || len(in.Attachments) > 16 {
		return nil, errStartupAttachments
	}
	out := cloneStartupAttachments(in)
	for i := range out.Attachments {
		a := &out.Attachments[i]
		if !startupSlotPattern.MatchString(a.Slot) || !validAttachmentStatus(a.Status) || len(a.EnvKeys) > 16 || len(a.Warnings) > 8 {
			return nil, errStartupAttachments
		}
		a.Provider = cleanAttachmentText(a.Provider)
		if !validAttachmentText(a.Provider, 64) {
			return nil, errStartupAttachments
		}
		for _, key := range a.EnvKeys {
			if key == "" || strings.Contains(key, "=") || !validAttachmentText(key, 128) {
				return nil, errStartupAttachments
			}
		}
		if a.Error != nil {
			sanitizeAttachmentDiagnostic(a.Error)
		}
		for j := range a.Warnings {
			sanitizeAttachmentDiagnostic(&a.Warnings[j])
		}
		for d := range a.diagnostics {
			if !validAttachmentText(d.Code, 64) || !validAttachmentText(d.Message, 256) || !validAttachmentText(d.Hint, 256) {
				return nil, errStartupAttachments
			}
		}
	}
	if raw, err := json.Marshal(out); err != nil || len(raw) > maxStartupReportBytes {
		return nil, errStartupAttachments
	}
	return out, nil
}

func (a StartupAttachmentResult) degraded() bool {
	return a.Status != "ok"
}

func IsDegradedAttachments(in *StartupAttachments) bool {
	return in != nil && (in.OverallStatus != "ok" || slices.ContainsFunc(in.Attachments, StartupAttachmentResult.degraded))
}

func attachmentFinding(a StartupAttachmentResult) (string, string) {
	var detail strings.Builder
	detail.WriteString(a.Status)
	if a.Provider != "" {
		fmt.Fprintf(&detail, " (provider=%s)", a.Provider)
	}
	var hints []string
	for d := range a.diagnostics {
		for _, part := range []string{d.Code, d.Message} {
			if part != "" {
				detail.WriteString("; " + part)
			}
		}
		if d.Hint != "" {
			hints = append(hints, d.Hint)
		}
	}
	return detail.String(), strings.Join(hints, "; ")
}

func FormatDegradedAttachmentsBanner(seat string, in *StartupAttachments) string {
	if !IsDegradedAttachments(in) {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[WARN] DEGRADED attachments on seat `%s` (overall=%s):", cleanAttachmentText(seat), cleanAttachmentText(in.OverallStatus))
	for _, a := range in.Attachments {
		if !a.degraded() {
			continue
		}
		fmt.Fprintf(&b, "\n  - %s: %s", cleanAttachmentText(a.Slot), cleanAttachmentText(a.Status))
		if a.Provider != "" {
			fmt.Fprintf(&b, " (provider=%s)", cleanAttachmentText(a.Provider))
		}
		for d := range a.diagnostics {
			if d.Code != "" || d.Message != "" {
				b.WriteString("\n    " + cleanAttachmentText(d.Code))
				if d.Code != "" && d.Message != "" {
					b.WriteString(": ")
				}
				b.WriteString(cleanAttachmentText(d.Message))
			}
			if d.Hint != "" {
				b.WriteString("\n    Hint: " + cleanAttachmentText(d.Hint))
			}
		}
	}
	return b.String()
}

type startupFieldKind int

const (
	startupScalar startupFieldKind = iota
	startupEnvKeys
	startupResults
	startupDiagnostics
	startupDiagnostic
)

var (
	startupReportFields = map[string]startupFieldKind{
		"ts": startupScalar, "seat": startupScalar, "overall_status": startupScalar, "attachments": startupResults,
	}
	startupResultFields = map[string]startupFieldKind{
		"slot": startupScalar, "provider": startupScalar, "status": startupScalar, "required": startupScalar,
		"duration_ms": startupScalar, "env_keys": startupEnvKeys, "warnings": startupDiagnostics, "error": startupDiagnostic,
	}
	startupDiagnosticFields = map[string]startupFieldKind{
		"code": startupScalar, "message": startupScalar, "hint": startupScalar,
	}
)

// Select fields by their exact names before encoding/json can fold case.
// As in serde, ignore unknown fields and refuse duplicates of known fields.
func selectStartupFields(raw []byte, fields map[string]startupFieldKind) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errStartupAttachments
	}
	selected := make(map[string]json.RawMessage, len(fields))
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, errStartupAttachments
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, errStartupAttachments
		}
		kind, known := fields[key]
		if !known {
			continue
		}
		if _, seen := selected[key]; seen {
			return nil, errStartupAttachments
		}
		selected[key], err = selectStartupValue(value, kind)
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, errStartupAttachments
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errStartupAttachments
	}
	return json.Marshal(selected)
}

func selectStartupValue(raw json.RawMessage, kind startupFieldKind) (json.RawMessage, error) {
	if bytes.Equal(raw, []byte("null")) {
		if kind == startupScalar {
			return nil, errStartupAttachments
		}
		return raw, nil
	}
	if kind == startupScalar {
		return raw, nil // The typed decode checks the non-null scalar type.
	}
	if kind == startupDiagnostic {
		return selectStartupFields(raw, startupDiagnosticFields)
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil, errStartupAttachments
	}
	for i, item := range items {
		var err error
		switch kind {
		case startupEnvKeys:
			if item[0] != '"' {
				return nil, errStartupAttachments
			}
		case startupResults:
			items[i], err = selectStartupFields(item, startupResultFields)
		case startupDiagnostics:
			items[i], err = selectStartupFields(item, startupDiagnosticFields)
		}
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(items)
}

func decodeStartupAttachments(raw []byte) (*StartupAttachments, error) {
	if launchspec.CheckJSONUnicode(raw) != nil {
		return nil, errStartupAttachments
	}
	selected, err := selectStartupFields(raw, startupReportFields)
	if err != nil {
		return nil, errStartupAttachments
	}
	var report StartupAttachments
	if err := json.Unmarshal(selected, &report); err != nil {
		return nil, errStartupAttachments
	}
	return ValidateAndSanitizeStartupAttachments(&report)
}

func openAttachmentFile(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errStartupAttachments
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, errStartupAttachments
	}
	return f, info, nil
}

func readAttachmentTail(f *os.File, size int64) ([]byte, error) {
	start := max(int64(0), size-maxStartupTailBytes)
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, errStartupAttachments
	}
	raw, err := io.ReadAll(io.LimitReader(f, size-start))
	if err != nil {
		return nil, errStartupAttachments
	}
	if start != 0 {
		// The first line may have been cut through a record.
		_, raw, _ = bytes.Cut(raw, []byte("\n"))
	}
	return raw, nil
}

func decodeExplicitStartupAttachments(raw []byte) (*StartupAttachments, error) {
	if len(raw) > maxStartupReportBytes {
		return nil, errStartupAttachments
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil || (token == "env" && bytes.HasPrefix(bytes.TrimSpace(raw[dec.InputOffset():]), []byte(":"))) {
			return nil, errStartupAttachments
		}
	}
	return decodeStartupAttachments(raw)
}

// LoadStartupAttachmentsInput accepts inline JSON or a regular file. A JSONL
// file supplies its last nonblank record. Any JSON object key named env is refused.
func LoadStartupAttachmentsInput(input string) (*StartupAttachments, error) {
	if input == "" {
		return nil, nil
	}
	if strings.HasPrefix(strings.TrimSpace(input), "{") {
		return decodeExplicitStartupAttachments([]byte(input))
	}
	f, info, err := openAttachmentFile(input)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := readAttachmentTail(f, info.Size())
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimRight(raw, "\r\n")
	if info.Size() <= maxStartupTailBytes && json.Valid(raw) {
		return decodeExplicitStartupAttachments(raw)
	}
	for len(raw) != 0 {
		end := bytes.LastIndexByte(raw, '\n')
		line := bytes.TrimSuffix(raw[end+1:], []byte("\r"))
		if len(bytes.TrimSpace(line)) != 0 {
			return decodeExplicitStartupAttachments(line)
		}
		raw = raw[:max(end, 0)]
	}
	return nil, errStartupAttachments
}

type startupLogStamp struct {
	mtime time.Time
	size  int64
}

type pendingStartupReport struct {
	report          *StartupAttachments
	initialLogStamp startupLogStamp
}

func statStartupLog(sessionDir string) startupLogStamp {
	f, info, err := openAttachmentFile(filepath.Join(sessionDir, startupLogFilename))
	if err != nil {
		return startupLogStamp{}
	}
	f.Close()
	return startupLogStamp{mtime: info.ModTime(), size: info.Size()}
}

func readStartupLog(sessionDir, seat string, previous startupLogStamp) (startupLogStamp, *StartupAttachments) {
	if sessionDir == "" {
		return startupLogStamp{}, nil
	}
	f, info, err := openAttachmentFile(filepath.Join(sessionDir, startupLogFilename))
	if err != nil {
		return startupLogStamp{}, nil
	}
	defer f.Close()
	stamp := startupLogStamp{mtime: info.ModTime(), size: info.Size()}
	if stamp == previous {
		return startupLogStamp{}, nil
	}
	raw, err := readAttachmentTail(f, stamp.size)
	if err != nil {
		return startupLogStamp{}, nil
	}
	matchingReport := func(record []byte) *StartupAttachments {
		if report, err := decodeStartupAttachments(record); err == nil && (report.Seat == "" || report.Seat == seat) {
			return report
		}
		return nil
	}
	if report := matchingReport(raw); report != nil {
		return stamp, report
	}
	for len(raw) != 0 {
		end := bytes.LastIndexByte(raw, '\n')
		if report := matchingReport(raw[end+1:]); report != nil {
			return stamp, report
		}
		raw = raw[:max(end, 0)]
	}
	return stamp, nil
}

// ReadStartupLogLatest returns the newest valid report for seat.
func ReadStartupLogLatest(sessionDir, seat string) *StartupAttachments {
	_, report := readStartupLog(sessionDir, seat, startupLogStamp{})
	return report
}

func (h *Host) refreshStartupAttachments() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil || h.err != nil {
		return
	}
	previous := h.startupLogStamp
	if h.pendingStartupReport != nil {
		previous = h.pendingStartupReport.initialLogStamp
	}
	stamp, report := readStartupLog(h.cfg.SeatDir, h.state.Execution, previous)
	if report == nil && h.pendingStartupReport != nil {
		report = h.pendingStartupReport.report
	}
	if stamp == (startupLogStamp{}) {
		stamp = previous
	}
	if report != nil && !reflect.DeepEqual(h.state.StartupAttachments, report) {
		next := cloneState(h.state)
		next.StartupAttachments = report
		if err := h.persistAdmissionLocked(next); err != nil {
			return
		}
	}
	h.pendingStartupReport = nil
	h.startupLogStamp = stamp
}

// ReadUpStartupAttachments prefers the live report, then the durable state,
// then the seat's startup log.
func ReadUpStartupAttachments(paths SessionPaths, seat string, st State) *StartupAttachments {
	if report, err := ValidateAndSanitizeStartupAttachments(st.StartupAttachments); err == nil && report != nil {
		return report
	}
	if raw, err := launchspec.ReadSeatFile(filepath.Join(paths.StateDir, "state.json")); err == nil {
		var state State
		if json.Unmarshal(raw, &state) == nil && state.Execution == seat {
			if report, err := ValidateAndSanitizeStartupAttachments(state.StartupAttachments); err == nil && report != nil {
				return report
			}
		}
	}
	return ReadStartupLogLatest(paths.SessionDir, seat)
}
