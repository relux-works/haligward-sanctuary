package launchspec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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
