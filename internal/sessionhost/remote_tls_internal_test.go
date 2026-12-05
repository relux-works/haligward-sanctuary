package sessionhost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Claim: the rotating host certificate keeps serving the cached leaf while
// more than 12 h of validity remain, re-issues it (same host key, fresh
// window) once the margin is reached or the clock moved before its start,
// and every served leaf passes verifyEd25519Leaf for the host key at the
// instant it was requested for.
func TestRotatingHostCertReissuesBeforeExpiry(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRotatingHostCert(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first, err := r.currentAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := r.currentAt(now.Add(certLifetime - certRotateMargin - time.Hour)); again != first {
		t.Fatal("re-issued while more than the margin remained")
	}
	for _, at := range []time.Time{now.Add(certLifetime - certRotateMargin + time.Minute), now.Add(-2 * certBackdate)} {
		r.cert, r.notBefore, r.notAfter = first, first.Leaf.NotBefore, first.Leaf.NotAfter
		next, err := r.currentAt(at)
		if err != nil || next == first {
			t.Fatalf("at %v: not re-issued (err=%v)", at, err)
		}
		got, fault := verifyEd25519Leaf(next.Certificate[0], at)
		if fault != leafOK || !bytes.Equal(got, priv.Public().(ed25519.PublicKey)) {
			t.Fatalf("re-issued leaf: fault=%v", fault)
		}
	}
}

// Claim: verifyEd25519Leaf maps each defect to its fault (truncated DER and
// trailing bytes are malformed, out-of-window leaves are out of window, a
// flipped signature bit is a bad signature) and admits the intact leaf.
func TestVerifyEd25519LeafFaults(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := ed25519TLSCert(priv, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	der := cert.Certificate[0]
	forged := bytes.Clone(der)
	forged[len(forged)-1] ^= 0x01
	cases := []struct {
		name string
		der  []byte
		at   time.Time
		want leafFault
	}{
		{"intact", der, now, leafOK},
		{"truncated", der[:len(der)-5], now, leafMalformed},
		{"trailing", append(bytes.Clone(der), 0), now, leafMalformed},
		{"expired", der, now.Add(2 * time.Hour), leafOutOfWindow},
		{"not_yet_valid", der, now.Add(-2 * time.Hour), leafOutOfWindow},
		{"forged", forged, now, leafBadSignature},
	}
	for _, tc := range cases {
		if _, fault := verifyEd25519Leaf(tc.der, tc.at); fault != tc.want {
			t.Fatalf("%s: fault %v want %v", tc.name, fault, tc.want)
		}
	}
}

// Claim (regression): lookup and issuance use one clock reading — a leaf
// issued for an instant far from the wall clock is valid at exactly that
// instant and not at the wall clock. When re-issuance fails, the cached leaf
// is served only while that reading lies inside its window: inside the
// rotation margin it is served (positive), at/after notAfter or before
// notBefore no certificate is offered (fail closed).
func TestRotatingHostCertUnifiedClockAndFailClosedFallback(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRotatingHostCert(priv)
	if err != nil {
		t.Fatal(err)
	}
	notBefore, notAfter := r.notBefore, r.notAfter
	first, err := r.currentAt(notBefore.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.issueCert = func(ed25519.PrivateKey, time.Time) (tls.Certificate, error) {
		return tls.Certificate{}, errors.New("simulated_issue_failure")
	}
	served, err := r.currentAt(notAfter.Add(-time.Hour))
	if err != nil || served != first {
		t.Fatalf("valid cached leaf refused inside the margin: %v", err)
	}
	for _, at := range []time.Time{notAfter, notAfter.Add(time.Second), notAfter.Add(24 * time.Hour), notBefore.Add(-time.Second)} {
		if cert, err := r.currentAt(at); cert != nil || err == nil {
			t.Fatalf("out-of-window cached leaf served at %v", at)
		}
	}
	r.issueCert = issueHostCert
	far := time.Now().Add(100 * 24 * time.Hour)
	issued, err := r.currentAt(far)
	if err != nil {
		t.Fatal(err)
	}
	if got, fault := verifyEd25519Leaf(issued.Certificate[0], far); fault != leafOK || !bytes.Equal(got, priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("far leaf at its instant: fault=%v", fault)
	}
	if _, fault := verifyEd25519Leaf(issued.Certificate[0], time.Now()); fault != leafOutOfWindow {
		t.Fatalf("far leaf at the wall clock: fault=%v", fault)
	}
}

// recordScratch replaces secretScratch for the duration of the test and
// returns the buffers registered so far.
func recordScratch(t *testing.T) func() [][]byte {
	t.Helper()
	var bufs [][]byte
	prev := secretScratch
	secretScratch = func(b []byte) { bufs = append(bufs, b) }
	t.Cleanup(func() { secretScratch = prev })
	return func() [][]byte {
		out := bufs
		bufs = nil
		return out
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Claim: every scratch buffer that held decoded key material — PEM body
// and DER, hex seed buffers, the bounded identity read buffer, the host-key
// leaf read and the generated host-key hex — is all-zero once the parse,
// load or create returns, on success and on every refusal path (bad base64,
// strict-DER refusal, public-key mismatch, bad hex, oversized file). Every
// load, create and every parse that decodes a secret registers at least one
// non-empty buffer, so the check is not vacuous.
// Limit: covers buffers this package allocates; the returned private key and
// crypto/ed25519 internals are outside this claim.
func TestIdentityScratchBuffersCleared(t *testing.T) {
	scratch := recordScratch(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "tls", "ed25519_identity_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct{ Name, Text, Result string } `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	check := func(name string, decoded bool) {
		t.Helper()
		nonEmpty := 0
		for i, b := range scratch() {
			if len(b) > 0 {
				nonEmpty++
			}
			if !allZero(b) {
				t.Fatalf("%s: scratch buffer %d not cleared", name, i)
			}
		}
		if decoded && nonEmpty == 0 {
			t.Fatalf("%s: no non-empty scratch buffer registered", name)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.Vectors {
		_, _ = ParseEd25519Identity([]byte(v.Text))
		// A refusal before decoding (e.g. a foreign PEM label) holds no secret.
		check("parse "+v.Name, v.Result != "unsupported_ed25519_identity")
		path := filepath.Join(dir, v.Name)
		if err := os.WriteFile(path, []byte(v.Text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = LoadEd25519Identity(path)
		check("load "+v.Name, true)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(hex.EncodeToString(bytes.Repeat([]byte{7}, 32))+strings.Repeat(" ", 5000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519Identity(big); err == nil || err.Error() != "unsupported_ed25519_identity" {
		t.Fatalf("oversized: %v", err)
	}
	check("load oversized", true)

	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateHostIdentity(home); err != nil {
		t.Fatal(err)
	}
	check("create host key", true)
	if _, err := LoadHostIdentity(home); err != nil {
		t.Fatal(err)
	}
	check("load host key", true)
}

// Claim (negative): leaf I/O re-verifies the directory itself, not only the
// initial home resolution: the no-clobber writer refuses a 0755 or symlinked
// directory (no file and no temp file created) and the host-key reader
// refuses a home that turned 0755 after resolution (host_key_unavailable);
// a 0700 directory publishes and reads (positive controls).
func TestLeafIOReverifiesPrivateDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := writeLeafNoClobber(dir, "leaf", []byte("x"), 0o600); err == nil {
		t.Fatal("0755 directory accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("0755 directory written: %v", entries)
	}
	other := t.TempDir()
	if err := os.Chmod(other, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if _, err := writeLeafNoClobber(link, "leaf", []byte("x"), 0o600); err == nil {
		t.Fatal("symlinked directory accepted")
	}
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Fatalf("symlink target written: %v", entries)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if created, err := writeLeafNoClobber(dir, "leaf", []byte("x"), 0o600); err != nil || !created {
		t.Fatalf("control: created=%v err=%v", created, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "leaf")); err != nil || string(got) != "x" {
		t.Fatalf("control content %q %v", got, err)
	}

	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrCreateHostIdentity(home)
	if err != nil {
		t.Fatal(err)
	}
	canonical := filepath.Dir(id.KeyPath)
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readHostPrivate(canonical, id.KeyPath); err == nil || err.Error() != "host_key_unavailable" {
		t.Fatalf("home turned 0755: %v", err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readHostPrivate(canonical, id.KeyPath); err != nil || !ok {
		t.Fatalf("control: ok=%v err=%v", ok, err)
	}
	if _, err := os.Lstat(filepath.Join(canonical, ".haligward-host-key-x")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("unexpected temp file")
	}
}
