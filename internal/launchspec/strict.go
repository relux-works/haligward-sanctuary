package launchspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"
)

// ErrUnsafeSeatFile reports a seat file that is a symlink, not a regular
// file, or larger than MaxFileBytes.
var ErrUnsafeSeatFile = errors.New("launchspec: unsafe seat file")

type fieldKind int

const (
	kindString fieldKind = iota
	kindStringList
	kindOptionalInt
	kindBool
	kindStringMap
	kindAttachmentList
)

var specFieldKinds = map[string]fieldKind{
	"version": kindString, "seat": kindString, "environment": kindString,
	"harness": kindString, "model": kindString, "effort": kindString,
	"permissions": kindString, "cwd": kindString, "workspaces": kindStringList,
	"resume": kindString, "supervisor": kindString, "backend": kindString,
	"tags": kindStringList, "mode": kindString, "extra_args": kindStringList,
	"attachments": kindAttachmentList,
}

var runtimeFieldKinds = map[string]fieldKind{
	"version": kindString, "seat": kindString, "last_conversation_id": kindString,
	"profile_rev": kindString, "started_at": kindString, "exit_status": kindOptionalInt,
	"quarantined_conversation_id": kindString, "quarantined_reason": kindString, "quarantined_at": kindString,
}

var attachmentFieldKinds = map[string]fieldKind{
	"slot": kindString, "required": kindBool, "params": kindStringMap,
}

// checkStrictObject enforces the Rust serde contract encoding/json alone does
// not: raw is valid UTF-8 holding exactly one JSON object whose keys are known
// field names matched case-sensitively and never repeated; string fields are
// JSON strings (never null); list fields are null or arrays of strings; the
// optional integer is null or an int64.
func checkStrictObject(raw []byte, kinds map[string]fieldKind) error {
	if err := CheckJSONUnicode(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return errors.New("document must be a JSON object")
	}
	if err := checkObjectFields(dec, kinds, ""); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON tokens")
	}
	return nil
}

// A nil kinds map admits arbitrary keys with string values.
func checkObjectFields(dec *json.Decoder, kinds map[string]fieldKind, required string) error {
	seen := make(map[string]bool, len(kinds))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		kind, known := kinds[key]
		if kinds != nil && !known {
			return fmt.Errorf("unknown field %q", key)
		}
		if seen[key] {
			return fmt.Errorf("duplicate field %q", key)
		}
		seen[key] = true
		if err := checkFieldValue(dec, key, kind); err != nil {
			return err
		}
	}
	if required != "" && !seen[required] {
		return fmt.Errorf("missing field %q", required)
	}
	_, err := dec.Token()
	return err
}

// CheckJSONUnicode rejects invalid UTF-8 and refuses a \u escape inside any JSON string (keys
// included) that is an unpaired UTF-16 surrogate: a high surrogate
// (\uD800-\uDBFF) not immediately followed by a low-surrogate escape
// (\uDC00-\uDFFF), or a low surrogate on its own. encoding/json silently
// replaces those with U+FFFD; serde_json rejects them (Rust parity).
// Malformed escapes are left to the decoder.
func CheckJSONUnicode(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("document is not valid UTF-8")
	}
	hex4 := func(i int) (rune, bool) {
		if i+4 > len(raw) {
			return 0, false
		}
		var r rune
		for _, c := range raw[i : i+4] {
			r <<= 4
			switch {
			case c >= '0' && c <= '9':
				r |= rune(c - '0')
			case c >= 'a' && c <= 'f':
				r |= rune(c-'a') + 10
			case c >= 'A' && c <= 'F':
				r |= rune(c-'A') + 10
			default:
				return 0, false
			}
		}
		return r, true
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return nil
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(i + 2)
			if !ok {
				i++
				continue
			}
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return errors.New("unpaired low surrogate escape in JSON string")
			case r >= 0xD800 && r <= 0xDBFF:
				low, ok := rune(0), false
				if i+7 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
					low, ok = hex4(i + 8)
				}
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return errors.New("unpaired high surrogate escape in JSON string")
				}
				i += 11
			default:
				i += 5
			}
		}
	}
	return nil
}

func checkFieldValue(dec *json.Decoder, key string, kind fieldKind) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch kind {
	case kindString:
		if _, ok := tok.(string); !ok {
			return fmt.Errorf("field %q must be a string", key)
		}
	case kindBool:
		if _, ok := tok.(bool); !ok {
			return fmt.Errorf("field %q must be a boolean", key)
		}
	case kindStringMap:
		if tok != json.Delim('{') {
			return fmt.Errorf("field %q must be an object of strings", key)
		}
		return checkObjectFields(dec, nil, "")
	case kindAttachmentList:
		if tok == nil {
			return nil
		}
		if tok != json.Delim('[') {
			return fmt.Errorf("field %q must be an array of objects or null", key)
		}
		for dec.More() {
			item, err := dec.Token()
			if err != nil {
				return err
			}
			if item != json.Delim('{') {
				return fmt.Errorf("field %q must contain objects", key)
			}
			if err := checkObjectFields(dec, attachmentFieldKinds, "slot"); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case kindOptionalInt:
		if tok == nil {
			return nil
		}
		n, ok := tok.(json.Number)
		if !ok {
			return fmt.Errorf("field %q must be an integer or null", key)
		}
		if _, err := n.Int64(); err != nil {
			return fmt.Errorf("field %q must be an integer or null", key)
		}
	case kindStringList:
		if tok == nil {
			return nil
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return fmt.Errorf("field %q must be an array of strings or null", key)
		}
		for dec.More() {
			item, err := dec.Token()
			if err != nil {
				return err
			}
			if _, ok := item.(string); !ok {
				return fmt.Errorf("field %q must be an array of strings or null", key)
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

// ReadSeatFile reads a seat file (launch.json or runtime.json) of at most
// MaxFileBytes. It is opened with O_NOFOLLOW|O_NONBLOCK and must be a regular
// file before any byte is read, so a symlink cannot redirect the read and a
// FIFO cannot block it. An absent file reports an error matching
// os.ErrNotExist; every unsafe file reports ErrUnsafeSeatFile.
func ReadSeatFile(path string) ([]byte, error) {
	name := filepath.Base(path)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeSeatFile, name)
		}
		return nil, err
	}
	defer f.Close()
	return readSeatFile(f, name)
}

func readSeatFile(f *os.File, name string) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s cannot be inspected: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeSeatFile, name)
	}
	if info.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrUnsafeSeatFile, name, MaxFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", name, err)
	}
	if len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrUnsafeSeatFile, name, MaxFileBytes)
	}
	return raw, nil
}

// SeatDirPresent reports whether sessions/<seat> exists: false when absent,
// an error unless it is a real (non-symlink) directory.
func SeatDirPresent(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("seat directory cannot be inspected: %w", err)
	case info.Mode()&os.ModeSymlink != 0:
		return false, fmt.Errorf("%w: seat directory is a symlink", ErrUnsafeSeatFile)
	case !info.IsDir():
		return false, fmt.Errorf("%w: seat directory is not a directory", ErrUnsafeSeatFile)
	}
	return true, nil
}
