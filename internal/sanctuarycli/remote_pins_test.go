package sanctuarycli

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

// parsedRemoteFlags parses args with the shared remote flag set, exactly as
// the status-style commands, inspect and attach do.
func parsedRemoteFlags(t *testing.T, args []string) (*flag.FlagSet, [4]string) {
	t.Helper()
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var v [4]string
	remoteFlags(flags, &v[0], &v[1], &v[2], &v[3])
	if err := flags.Parse(args); err != nil {
		t.Fatalf("parse %q: %v", args, err)
	}
	return flags, v
}

func errCode(err error) string {
	if err == nil {
		return "accepted"
	}
	return err.Error()
}

// Claim (negative, regression): on the CLI path an explicitly empty or blank
// --server-key / --known-hosts (`--flag=`, `--flag= `, `--flag ""`) fails
// closed before dialing with invalid_server_key / invalid_known_hosts, even
// though the client home's known_hosts pins the address; with neither flag
// that known_hosts pin is used (positive control), it is refused while the
// home is 0770 (invalid_known_hosts_permissions), and a missing --identity is
// identity_required.
func TestRemotePinsExplicitEmptyFlagsFailClosed(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	known := filepath.Join(home, sessionhost.KnownHostsFile)
	if err := os.WriteFile(known, []byte("[127.0.0.1]:4000 "+hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--remote", "127.0.0.1:4000", "--identity", "/id.key"}
	resolve := func(extra ...string) ([]ed25519.PublicKey, error) {
		flags, v := parsedRemoteFlags(t, append(append([]string{}, base...), extra...))
		return resolveRemotePins(flags, home, v[0], v[1], v[2], v[3])
	}
	pins, err := resolve()
	if err != nil || len(pins) != 1 || !pins[0].Equal(key) {
		t.Fatalf("control: pins=%d err=%v", len(pins), err)
	}
	for _, extra := range [][]string{{"--server-key="}, {"--server-key=   "}, {"--server-key", ""}} {
		if _, err := resolve(extra...); errCode(err) != "invalid_server_key" {
			t.Fatalf("%q: %v", extra, err)
		}
	}
	for _, extra := range [][]string{{"--known-hosts="}, {"--known-hosts= "}, {"--known-hosts", ""}} {
		if _, err := resolve(extra...); errCode(err) != "invalid_known_hosts" {
			t.Fatalf("%q: %v", extra, err)
		}
	}
	if err := os.Chmod(home, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(); errCode(err) != "invalid_known_hosts_permissions" {
		t.Fatalf("0770 home: %v", err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	flags, v := parsedRemoteFlags(t, []string{"--remote", "127.0.0.1:4000"})
	if _, err := resolveRemotePins(flags, home, v[0], v[1], v[2], v[3]); errCode(err) != "identity_required" {
		t.Fatalf("missing identity: %v", err)
	}
	flags, v = parsedRemoteFlags(t, nil)
	if pins, err := resolveRemotePins(flags, home, v[0], v[1], v[2], v[3]); err != nil || pins != nil {
		t.Fatalf("local dial: pins=%v err=%v", pins, err)
	}
}
