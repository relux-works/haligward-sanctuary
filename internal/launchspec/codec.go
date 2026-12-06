package launchspec

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// DecodeSpec strictly parses JSON into a validated LaunchSpec (Rust serde
// parity): unknown fields (including any attempt to store raw shell
// commands), duplicate keys, keys differing only in case and null for a
// string field are refused.
func DecodeSpec(raw []byte) (LaunchSpec, error) {
	if err := checkStrictObject(raw, specFieldKinds); err != nil {
		return LaunchSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec LaunchSpec
	if err := dec.Decode(&spec); err != nil {
		return LaunchSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return LaunchSpec{}, fmt.Errorf("%w: trailing JSON tokens", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return LaunchSpec{}, err
	}
	return spec.Normalize(), nil
}

// LoadSpec reads (see ReadSeatFile) and validates seats/<name>/launch.json.
func LoadSpec(path string) (LaunchSpec, error) {
	raw, err := ReadSeatFile(path)
	if err != nil {
		return LaunchSpec{}, err
	}
	return DecodeSpec(raw)
}

// SaveSpec validates and atomically writes LaunchSpec to path with 0600 mode,
// defaulting an empty Version to CurrentVersion.
func SaveSpec(path string, spec LaunchSpec) error {
	if strings.TrimSpace(spec.Version) == "" {
		spec.Version = CurrentVersion
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	spec = spec.Normalize()
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(path, data)
}

// DecodeRuntime strictly parses a RuntimeSnapshot from JSON with the same
// key rules as DecodeSpec; the version must be exactly CurrentRuntimeVersion.
func DecodeRuntime(raw []byte) (RuntimeSnapshot, error) {
	if err := checkStrictObject(raw, runtimeFieldKinds); err != nil {
		return RuntimeSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidRuntime, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rt RuntimeSnapshot
	if err := dec.Decode(&rt); err != nil {
		return RuntimeSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidRuntime, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return RuntimeSnapshot{}, fmt.Errorf("%w: trailing JSON tokens", ErrInvalidRuntime)
	}
	if rt.Version != CurrentRuntimeVersion {
		return RuntimeSnapshot{}, fmt.Errorf("%w: unsupported version %q", ErrInvalidRuntime, rt.Version)
	}
	return rt, nil
}

// LoadRuntime reads runtime.json (see ReadSeatFile) if present; an absent
// file returns an error matching os.ErrNotExist.
func LoadRuntime(path string) (RuntimeSnapshot, error) {
	raw, err := ReadSeatFile(path)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	return DecodeRuntime(raw)
}

// SaveRuntime atomically persists RuntimeSnapshot with 0600 permissions.
func SaveRuntime(path string, rt RuntimeSnapshot) error {
	if rt.Version == "" {
		rt.Version = CurrentRuntimeVersion
	}
	if rt.Version != CurrentRuntimeVersion {
		return fmt.Errorf("%w: unsupported version %q", ErrInvalidRuntime, rt.Version)
	}
	if err := ValidateSeatName(rt.Seat); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(path, data)
}

// QuarantineRuntimeConversation removes the recorded conversation from the
// resume path and records why it was quarantined. The seat directory must exist.
func QuarantineRuntimeConversation(sessionDir, seat, reason string, now time.Time) error {
	return updateRuntimeConversation(sessionDir, seat, true, func(rt *RuntimeSnapshot) bool {
		if rt.LastConversationID == "" && rt.QuarantinedReason == reason && rt.QuarantinedAt != "" {
			return false
		}
		if rt.LastConversationID != "" {
			rt.QuarantinedConversationID = rt.LastConversationID
		}
		rt.LastConversationID = ""
		rt.QuarantinedReason = reason
		rt.QuarantinedAt = now.UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano)
		return true
	})
}

// ClearRuntimeConversationID clears the recorded resume ID for an explicit
// fresh launch. An absent runtime snapshot needs no update.
func ClearRuntimeConversationID(sessionDir, seat string) error {
	return updateRuntimeConversation(sessionDir, seat, false, func(rt *RuntimeSnapshot) bool {
		if rt.LastConversationID == "" {
			return false
		}
		rt.LastConversationID = ""
		return true
	})
}

const runtimeLockFilename = "runtime.lock"

func openSeatFileAt(dir *os.File, name string, flags int, mode uint32) (*os.File, os.FileInfo, error) {
	for {
		fd, err := openat(int(dir.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeSeatFile, name)
		}
		if err != nil {
			return nil, nil, &os.PathError{Op: "openat", Path: name, Err: err}
		}
		file := os.NewFile(uintptr(fd), name)
		info, err := file.Stat()
		if err == nil && !info.Mode().IsRegular() {
			err = fmt.Errorf("%w: %s is not a regular file", ErrUnsafeSeatFile, name)
		}
		if err != nil {
			file.Close()
			return nil, nil, err
		}
		return file, info, nil
	}
}

func lockRuntime(file *os.File) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return fmt.Errorf("%s: %w", runtimeLockFilename, err)
		}
		if remaining := time.Until(deadline); remaining > 0 {
			time.Sleep(min(50*time.Millisecond, remaining))
		} else {
			return fmt.Errorf("%s: timed out acquiring exclusive lock: %w", runtimeLockFilename, err)
		}
	}
}

func updateRuntimeConversation(sessionDir, seat string, create bool, update func(*RuntimeSnapshot) bool) error {
	if !validSeatName(seat) {
		return fmt.Errorf("%w: %q", ErrInvalidSeat, seat)
	}
	sessionDir = filepath.Clean(sessionDir)
	dir, err := os.OpenFile(sessionDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if !create && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer dir.Close()
	lock, lockInfo, err := openSeatFileAt(dir, runtimeLockFilename, syscall.O_CREAT|syscall.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if lockInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: runtime.lock must be mode 0600", ErrUnsafeSeatFile)
	}
	if err := lockRuntime(lock); err != nil {
		return err
	}

	rt := RuntimeSnapshot{Version: CurrentRuntimeVersion, Seat: seat}
	file, original, err := openSeatFileAt(dir, RuntimeFilename, syscall.O_RDONLY, 0)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !create {
			return dir.Sync()
		}
	case err != nil:
		return err
	default:
		defer file.Close()
		raw, err := readSeatFile(file, RuntimeFilename)
		if err != nil {
			return err
		}
		rt, err = DecodeRuntime(raw)
		if err != nil {
			return err
		}
		if err := rt.ValidateFor(seat); err != nil {
			return err
		}
	}
	if !update(&rt) {
		// A retry may reach a snapshot published before a failed directory sync.
		return dir.Sync()
	}
	if err := rt.ValidateFor(seat); err != nil {
		return err
	}
	data, err := json.Marshal(rt)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxFileBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrUnsafeSeatFile, RuntimeFilename, MaxFileBytes)
	}

	// Use directory-relative rename, link and unlink through a Root pinned to
	// the same directory. The trailing /. requires a directory during open.
	root, err := os.OpenRoot(sessionDir + "/.")
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if rooted, err := root.Stat("."); err != nil || !os.SameFile(info, rooted) {
		return fmt.Errorf("%w: seat directory changed", ErrUnsafeSeatFile)
	}
	tmpName := ".runtime-" + rand.Text() + ".tmp"
	tmp, _, err := openSeatFileAt(dir, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if original == nil {
		// Publish a new snapshot without replacing a file created after the read.
		if err := root.Link(tmpName, RuntimeFilename); err != nil {
			return err
		}
		if err := root.Remove(tmpName); err != nil {
			return err
		}
	} else {
		current, info, err := openSeatFileAt(dir, RuntimeFilename, syscall.O_RDONLY, 0)
		if err != nil {
			return err
		}
		defer current.Close()
		if !os.SameFile(original, info) || original.Size() != info.Size() || !original.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("%w: %s changed during update", ErrUnsafeSeatFile, RuntimeFilename)
		}
		if err := root.Rename(tmpName, RuntimeFilename); err != nil {
			return err
		}
	}
	return dir.Sync()
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".launchspec-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
