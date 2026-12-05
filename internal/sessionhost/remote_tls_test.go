package sessionhost_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/sessiondriver/fixtureadapters"
	"github.com/relux-works/haligward-sanctuary/internal/sessionhost"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func errCode(err error) string {
	if err == nil {
		return "accepted"
	}
	return err.Error()
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeMode(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	chmod(t, path, mode)
}

// privateDir is a 0700 temp directory: t.TempDir creates its directories
// 0777 &^ umask, which the owner-only home rule refuses.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	chmod(t, dir, 0o700)
	return dir
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pub(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }

func edCert(t *testing.T, priv ed25519.PrivateKey, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "rogue-ed25519"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub(priv), priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type remoteFixture struct {
	host     *sessionhost.Host
	home     string
	client   ed25519.PrivateKey
	addr     string
	identity *sessionhost.HostIdentity
}

// startRemote opens a remote-access host whose private (0700) home holds
// authorized_keys for a fresh client key, and serves it over TLS 1.3.
func startRemote(t *testing.T, home string) *remoteFixture {
	t.Helper()
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.AccessMode = sessionhost.AccessRemote
	h := openHost(t, cfg)
	client := newKey(t)
	writeMode(t, filepath.Join(home, sessionhost.AuthorizedKeysFile), sessionhost.FormatOpenSSHEd25519AuthorizedKey(pub(client), "client")+"\n", 0o600)
	return serveRemote(t, h, home, client)
}

func serveRemote(t *testing.T, h *sessionhost.Host, home string, client ed25519.PrivateKey) *remoteFixture {
	t.Helper()
	server, err := sessionhost.NewTLSServer(h, home, "")
	if err != nil {
		t.Fatalf("NewTLSServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ln, 2*time.Second)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &remoteFixture{host: h, home: home, client: client, addr: ln.Addr().String(), identity: server.HostIdentity()}
}

func status(t *testing.T, addr string, client ed25519.PrivateKey, pins []ed25519.PublicKey) (sessionhost.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return sessionhost.CallTLSPinned(ctx, addr, client, pins, sessionhost.Request{Op: "status"})
}

// rogueServer is an on-path attacker: a working TLS 1.3 server presenting
// cert, asking for no client certificate, and recording every request line.
type rogueServer struct {
	addr  string
	mu    sync.Mutex
	lines []string
}

func startRogue(t *testing.T, cert tls.Certificate) *rogueServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	r := &rogueServer{addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil || line == "" {
					return
				}
				r.mu.Lock()
				r.lines = append(r.lines, line)
				r.mu.Unlock()
				_, _ = c.Write([]byte(`{"code":"rogue_answer","state":{}}` + "\n"))
			}(c)
		}
	}()
	return r
}

func (r *rogueServer) received() []string {
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

// ---------------------------------------------------------------------------
// Live pinning / MITM
// ---------------------------------------------------------------------------

// Claim: a client pinned to the persistent host key is admitted over TLS 1.3
// and status reports tls_host_public_key equal to the published key, both
// over TLS and over the local control socket.
func TestRemoteTLSPinnedClientAdmittedAndStatusReportsHostKey(t *testing.T) {
	r := startRemote(t, privateDir(t))
	resp, err := status(t, r.addr, r.client, []ed25519.PublicKey{r.identity.Public})
	if err != nil || resp.Code != "ok" || resp.State.AccessMode != sessionhost.AccessRemote {
		t.Fatalf("pinned status failed: resp=%+v err=%v", resp, err)
	}
	if resp.TLSHostPublicKey != r.identity.PublicKeyLine() || r.host.TLSHostPublicKey() != r.identity.PublicKeyLine() {
		t.Fatalf("tls_host_public_key %q, want %q", resp.TLSHostPublicKey, r.identity.PublicKeyLine())
	}
	sock, _ := startTestHostServer(t, r.host)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	local, err := sessionhost.Call(ctx, sock, sessionhost.Request{Op: "status"})
	if err != nil || local.TLSHostPublicKey != r.identity.PublicKeyLine() {
		t.Fatalf("UDS status tls_host_public_key %q err=%v", local.TLSHostPublicKey, err)
	}
}

// Claim: a host without an active TLS listener omits tls_host_public_key from
// its status JSON entirely (local-mode output is unchanged).
func TestLocalStatusOmitsTLSHostPublicKey(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	h := openHost(t, cfg)
	sock, _ := startTestHostServer(t, h)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := sessionhost.Call(ctx, sock, sessionhost.Request{Op: "status"})
	if err != nil || resp.TLSHostPublicKey != "" {
		t.Fatalf("local status: %+v err=%v", resp, err)
	}
	encoded, err := json.Marshal(resp)
	if err != nil || strings.Contains(string(encoded), "tls_host_public_key") {
		t.Fatalf("local status JSON leaks tls_host_public_key: %s err=%v", encoded, err)
	}
}

// Claim: unpinned dials fail closed with server_key_required (the deprecated
// CallTLS, CallTLSPinned with no keys, and DialAttachTLSPinned with no keys),
// a client pinned to another Ed25519 key is refused with
// server_key_mismatch, and the correct pin on the same endpoint succeeds.
func TestRemoteTLSUnpinnedAndWrongPinRefused(t *testing.T) {
	r := startRemote(t, privateDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := sessionhost.CallTLS(ctx, r.addr, r.client, sessionhost.Request{Op: "status"}); errCode(err) != "server_key_required" {
		t.Fatalf("CallTLS unpinned: %v", err)
	}
	if _, err := status(t, r.addr, r.client, nil); errCode(err) != "server_key_required" {
		t.Fatalf("CallTLSPinned unpinned: %v", err)
	}
	if _, err := sessionhost.DialAttachTLSPinned(ctx, r.addr, r.client, nil); errCode(err) != "server_key_required" {
		t.Fatalf("DialAttachTLSPinned unpinned: %v", err)
	}
	if _, err := status(t, r.addr, r.client, []ed25519.PublicKey{pub(newKey(t))}); errCode(err) != "server_key_mismatch" {
		t.Fatalf("wrong pin: %v", err)
	}
	if _, err := sessionhost.DialAttachTLSPinned(ctx, r.addr, r.client, []ed25519.PublicKey{pub(newKey(t))}); errCode(err) != "server_key_mismatch" {
		t.Fatalf("wrong attach pin: %v", err)
	}
	if resp, err := status(t, r.addr, r.client, []ed25519.PublicKey{pub(newKey(t)), r.identity.Public}); err != nil || resp.Code != "ok" {
		t.Fatalf("rotation pin set: %+v %v", resp, err)
	}
}

// Claim: a rogue TLS 1.3 server presenting a valid, in-window, self-signed
// Ed25519 certificate of its own key is refused with server_key_mismatch
// and never receives the request; pinning the rogue's key instead lets the
// same rogue receive it (positive control: the rogue is a working server).
func TestRemoteTLSRogueMITMRefusedBeforeRequest(t *testing.T) {
	r := startRemote(t, privateDir(t))
	rogueKey := newKey(t)
	now := time.Now()
	rogue := startRogue(t, edCert(t, rogueKey, now.Add(-time.Hour), now.Add(24*time.Hour)))
	if _, err := status(t, rogue.addr, r.client, []ed25519.PublicKey{r.identity.Public}); errCode(err) != "server_key_mismatch" {
		t.Fatalf("rogue admitted: %v", err)
	}
	if got := rogue.received(); len(got) != 0 {
		t.Fatalf("request leaked to rogue: %q", got)
	}
	_, _ = status(t, rogue.addr, r.client, []ed25519.PublicKey{pub(rogueKey)})
	got := rogue.received()
	if len(got) != 1 || !strings.Contains(got[0], `"op":"status"`) {
		t.Fatalf("control: rogue pinned by its own key should receive the request, got %q", got)
	}
}

// Claim: a server holding the pinned key is still refused when its leaf is
// expired or not yet valid (server_cert_expired) or carries a forged
// self-signature (server_cert_bad_signature); the same key with a valid leaf
// is admitted. Refused servers receive no request.
func TestRemoteTLSExpiredOrForgedServerCertRefused(t *testing.T) {
	r := startRemote(t, privateDir(t))
	key := newKey(t)
	pins := []ed25519.PublicKey{pub(key)}
	now := time.Now()
	cases := []struct {
		name string
		cert tls.Certificate
		want string
	}{
		{"expired", edCert(t, key, now.Add(-48*time.Hour), now.Add(-time.Hour)), "server_cert_expired"},
		{"not_yet_valid", edCert(t, key, now.Add(time.Hour), now.Add(48*time.Hour)), "server_cert_expired"},
	}
	forged := edCert(t, key, now.Add(-time.Hour), now.Add(24*time.Hour))
	der := bytes.Clone(forged.Certificate[0])
	der[len(der)-1] ^= 0x01
	cases = append(cases, struct {
		name string
		cert tls.Certificate
		want string
	}{"forged_signature", tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, "server_cert_bad_signature"})
	for _, tc := range cases {
		rogue := startRogue(t, tc.cert)
		if _, err := status(t, rogue.addr, r.client, pins); errCode(err) != tc.want {
			t.Fatalf("%s: got %v want %s", tc.name, err, tc.want)
		}
		if got := rogue.received(); len(got) != 0 {
			t.Fatalf("%s: request leaked: %q", tc.name, got)
		}
	}
	control := startRogue(t, edCert(t, key, now.Add(-time.Hour), now.Add(24*time.Hour)))
	_, _ = status(t, control.addr, r.client, pins)
	if len(control.received()) != 1 {
		t.Fatal("control: valid leaf of the pinned key should be admitted")
	}
}

// Claim: with no --server-key the client home's known_hosts pins the dialed
// address ([host]:port and bare host both admit the real host), an entry for
// another port yields unpinned_server_key, and a bare-host entry for the real
// key does not admit a rogue on another port.
func TestRemoteTLSKnownHostsPinsDialedAddress(t *testing.T) {
	r := startRemote(t, privateDir(t))
	clientHome := privateDir(t)
	_, port, _ := net.SplitHostPort(r.addr)
	line := r.identity.PublicKeyLine()
	src := sessionhost.ServerPinSource{Home: clientHome}
	kh := filepath.Join(clientHome, sessionhost.KnownHostsFile)
	for _, entry := range []string{"[127.0.0.1]:" + port + " " + line + " host", "127.0.0.1 " + line} {
		writeMode(t, kh, "# pins\n"+entry+"\n", 0o600)
		pins, err := sessionhost.ResolveServerPins(src, r.addr)
		if err != nil {
			t.Fatalf("%s: %v", entry, err)
		}
		if resp, err := status(t, r.addr, r.client, pins); err != nil || resp.Code != "ok" {
			t.Fatalf("%s: %+v %v", entry, resp, err)
		}
	}
	otherPort := "1"
	if port == "1" {
		otherPort = "2"
	}
	writeMode(t, kh, "127.0.0.1:"+otherPort+" "+line+"\n", 0o600)
	if _, err := sessionhost.ResolveServerPins(src, r.addr); errCode(err) != "unpinned_server_key" {
		t.Fatalf("other port: %v", err)
	}
	rogueKey := newKey(t)
	now := time.Now()
	rogue := startRogue(t, edCert(t, rogueKey, now.Add(-time.Hour), now.Add(24*time.Hour)))
	writeMode(t, kh, "127.0.0.1 "+line+"\n", 0o600)
	pins, err := sessionhost.ResolveServerPins(src, rogue.addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := status(t, rogue.addr, r.client, pins); errCode(err) != "server_key_mismatch" {
		t.Fatalf("rogue via known_hosts: %v", err)
	}
	if got := rogue.received(); len(got) != 0 {
		t.Fatalf("request leaked: %q", got)
	}
}

// Claim: the host key persists across a server restart on the same home: the
// second server presents the identical key and the original pin connects.
func TestRemoteTLSHostKeySurvivesRestart(t *testing.T) {
	home := privateDir(t)
	first := startRemote(t, home)
	second := serveRemote(t, first.host, home, first.client)
	if !first.identity.Public.Equal(second.identity.Public) {
		t.Fatal("host key changed across restart")
	}
	if resp, err := status(t, second.addr, first.client, []ed25519.PublicKey{first.identity.Public}); err != nil || resp.Code != "ok" {
		t.Fatalf("original pin after restart: %+v %v", resp, err)
	}
}

// Claim: NewTLSServer refuses a non-remote host (remote_access_not_enabled),
// a missing (authorized_keys_unavailable), symlinked or group-writable
// (invalid_authorized_keys_permissions) authorized_keys, and a world-readable
// or symlinked host key (invalid_host_key_permissions); a 0644 regular
// authorized_keys with a 0600 key is accepted.
func TestRemoteTLSServerLeafHygiene(t *testing.T) {
	local, _ := setup(t, fixtureadapters.JSON{}, false)
	if _, err := sessionhost.NewTLSServer(openHost(t, local), t.TempDir(), ""); errCode(err) != "remote_access_not_enabled" {
		t.Fatalf("local host: %v", err)
	}
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.AccessMode = sessionhost.AccessRemote
	h := openHost(t, cfg)
	home := privateDir(t)
	auth := filepath.Join(home, sessionhost.AuthorizedKeysFile)
	if _, err := sessionhost.NewTLSServer(h, home, ""); errCode(err) != "authorized_keys_unavailable" {
		t.Fatalf("missing authorized_keys: %v", err)
	}
	real := filepath.Join(t.TempDir(), "keys")
	writeMode(t, real, hex.EncodeToString(pub(newKey(t)))+"\n", 0o644)
	if err := os.Symlink(real, auth); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.NewTLSServer(h, home, ""); errCode(err) != "invalid_authorized_keys_permissions" {
		t.Fatalf("symlinked authorized_keys: %v", err)
	}
	os.Remove(auth)
	writeMode(t, auth, hex.EncodeToString(pub(newKey(t)))+"\n", 0o664)
	if _, err := sessionhost.NewTLSServer(h, home, ""); errCode(err) != "invalid_authorized_keys_permissions" {
		t.Fatalf("group-writable authorized_keys: %v", err)
	}
	chmod(t, auth, 0o644)
	server, err := sessionhost.NewTLSServer(h, home, "")
	if err != nil {
		t.Fatal(err)
	}
	chmod(t, server.HostIdentity().KeyPath, 0o644)
	if _, err := sessionhost.NewTLSServer(h, home, ""); errCode(err) != "invalid_host_key_permissions" {
		t.Fatalf("world-readable host key: %v", err)
	}
	chmod(t, server.HostIdentity().KeyPath, 0o600)
	moved := filepath.Join(t.TempDir(), sessionhost.HostKeyFile)
	if err := os.Rename(server.HostIdentity().KeyPath, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, server.HostIdentity().KeyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.NewTLSServer(h, home, ""); errCode(err) != "invalid_host_key_permissions" {
		t.Fatalf("symlinked host key: %v", err)
	}
}

// pinFixtureServer authenticates the server by its leaf key alone, admitting
// only want (chain building is replaced by this pin, as in the product client).
func pinFixtureServer(want ed25519.PublicKey) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("no server certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		if got, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !got.Equal(want) {
			return fmt.Errorf("server key is not the fixture host key")
		}
		return nil
	}
}

// Claim: the server refuses a client whose certificate carries an authorized
// key but is expired, while a fresh certificate of the same key is admitted.
// The test client pins the fixture's host key, so both verdicts come from the
// genuine server.
func TestRemoteTLSExpiredClientCertRefused(t *testing.T) {
	r := startRemote(t, privateDir(t))
	now := time.Now()
	dial := func(cert tls.Certificate) error {
		cfg := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			// Chain building is replaced by the host-key pin below.
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: pinFixtureServer(r.identity.Public),
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", r.addr, cfg)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(`{"op":"status"}` + "\n")); err != nil {
			return err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.Contains(line, `"code":"ok"`) {
			return fmt.Errorf("unexpected %s", line)
		}
		return nil
	}
	if err := dial(edCert(t, r.client, now.Add(-48*time.Hour), now.Add(-time.Hour))); err == nil {
		t.Fatal("expired client certificate admitted")
	}
	if err := dial(edCert(t, r.client, now.Add(-time.Hour), now.Add(time.Hour))); err != nil {
		t.Fatalf("control: fresh client certificate refused: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Persistent host identity
// ---------------------------------------------------------------------------

// Claim: LoadOrCreateHostIdentity creates a 0600 regular key and a matching
// "ssh-ed25519 <b64> haligward-sanctuary-host" public file; LoadHostIdentity
// then returns the identical key; the fingerprint is SHA256 of the OpenSSH
// blob in unpadded base64.
func TestHostIdentityCreatedPrivateAndReloaded(t *testing.T) {
	home := privateDir(t)
	created, err := sessionhost.LoadOrCreateHostIdentity(home)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(created.KeyPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if body, _ := os.ReadFile(created.KeyPath); len(body) != 129 {
		t.Fatalf("key body length %d", len(body))
	}
	pubLine, _ := os.ReadFile(created.PubPath)
	if string(pubLine) != created.PublicKeyLine()+" haligward-sanctuary-host\n" {
		t.Fatalf("pub file %q", pubLine)
	}
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(created.PublicKeyLine())[1])
	sum := sha256.Sum256(blob)
	if created.Fingerprint() != "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint %s", created.Fingerprint())
	}
	reloaded, err := sessionhost.LoadHostIdentity(home)
	if err != nil || !reloaded.Public.Equal(created.Public) || reloaded.KeyPath != created.KeyPath {
		t.Fatalf("reload: %+v %v", reloaded, err)
	}
}

// Claim: without init a missing host key is host_key_unavailable and nothing
// is written.
func TestHostIdentityAbsentWithoutInitRefused(t *testing.T) {
	home := privateDir(t)
	if _, err := sessionhost.LoadHostIdentity(home); errCode(err) != "host_key_unavailable" {
		t.Fatalf("got %v", err)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}

// Claim: a host key with any group/other permission bit (0644, 0640, 0604,
// 0620) is refused with invalid_host_key_permissions, with and without init,
// and left untouched; restoring 0600 loads the same key.
func TestHostIdentityLoosePermissionsRefused(t *testing.T) {
	home := privateDir(t)
	created, err := sessionhost.LoadOrCreateHostIdentity(home)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(created.KeyPath)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o620} {
		chmod(t, created.KeyPath, mode)
		if _, err := sessionhost.LoadHostIdentity(home); errCode(err) != "invalid_host_key_permissions" {
			t.Fatalf("%o: %v", mode, err)
		}
		if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "invalid_host_key_permissions" {
			t.Fatalf("%o init: %v", mode, err)
		}
		if after, _ := os.ReadFile(created.KeyPath); !bytes.Equal(after, before) {
			t.Fatalf("%o: key rewritten", mode)
		}
	}
	chmod(t, created.KeyPath, 0o600)
	if again, err := sessionhost.LoadHostIdentity(home); err != nil || !again.Public.Equal(created.Public) {
		t.Fatalf("control: %v", err)
	}
}

// Claim: a symlinked host_ed25519.key (even to a valid 0600 key, or
// dangling) is refused with invalid_host_key_permissions and init never
// replaces the planted symlink.
func TestHostIdentitySymlinkRefusedAndNeverReplaced(t *testing.T) {
	elsewhere := privateDir(t)
	real, err := sessionhost.LoadOrCreateHostIdentity(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	home := privateDir(t)
	link := filepath.Join(home, sessionhost.HostKeyFile)
	if err := os.Symlink(real.KeyPath, link); err != nil {
		t.Fatal(err)
	}
	for _, load := range []func(string) (*sessionhost.HostIdentity, error){sessionhost.LoadHostIdentity, sessionhost.LoadOrCreateHostIdentity} {
		if _, err := load(home); errCode(err) != "invalid_host_key_permissions" {
			t.Fatalf("symlinked key: %v", err)
		}
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced")
	}
	if _, err := os.Lstat(filepath.Join(home, sessionhost.HostPubFile)); !os.IsNotExist(err) {
		t.Fatal("pub file published for a refused key")
	}
	dangling := privateDir(t)
	if err := os.Symlink(filepath.Join(dangling, "missing"), filepath.Join(dangling, sessionhost.HostKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.LoadOrCreateHostIdentity(dangling); errCode(err) != "invalid_host_key_permissions" {
		t.Fatalf("dangling symlink: %v", err)
	}
}

// Claim: a tampered host_ed25519.pub fails closed with
// host_public_key_mismatch and is not overwritten; a symlinked or
// group-writable .pub fails invalid_host_key_permissions; a deleted .pub is
// re-published from the private key.
func TestHostPubTamperedOrSymlinkedRefused(t *testing.T) {
	home := privateDir(t)
	created, err := sessionhost.LoadOrCreateHostIdentity(home)
	if err != nil {
		t.Fatal(err)
	}
	forged := sessionhost.FormatOpenSSHEd25519AuthorizedKey(pub(newKey(t)), "haligward-sanctuary-host") + "\n"
	writeMode(t, created.PubPath, forged, 0o644)
	for _, load := range []func(string) (*sessionhost.HostIdentity, error){sessionhost.LoadHostIdentity, sessionhost.LoadOrCreateHostIdentity} {
		if _, err := load(home); errCode(err) != "host_public_key_mismatch" {
			t.Fatalf("tampered pub: %v", err)
		}
	}
	if body, _ := os.ReadFile(created.PubPath); string(body) != forged {
		t.Fatal("tampered pub overwritten")
	}
	os.Remove(created.PubPath)
	target := filepath.Join(t.TempDir(), "pub")
	writeMode(t, target, created.PublicKeyLine()+"\n", 0o644)
	if err := os.Symlink(target, created.PubPath); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "invalid_host_key_permissions" {
		t.Fatalf("symlinked pub: %v", err)
	}
	os.Remove(created.PubPath)
	if again, err := sessionhost.LoadHostIdentity(home); err != nil || !again.Public.Equal(created.Public) {
		t.Fatalf("control: deleted pub should be re-published: %v", err)
	}
	chmod(t, created.PubPath, 0o664)
	if _, err := sessionhost.LoadHostIdentity(home); errCode(err) != "invalid_host_key_permissions" {
		t.Fatalf("group-writable pub: %v", err)
	}
}

// Claim: corrupt key content (garbage, or 64-byte hex whose public half does
// not match its seed) is refused with invalid_host_key.
func TestHostIdentityCorruptContentRefused(t *testing.T) {
	home := privateDir(t)
	path := filepath.Join(home, sessionhost.HostKeyFile)
	writeMode(t, path, "not a key\n", 0o600)
	if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "invalid_host_key" {
		t.Fatalf("garbage: %v", err)
	}
	seed := bytes.Repeat([]byte{1}, 32)
	writeMode(t, path, hex.EncodeToString(seed)+hex.EncodeToString(pub(newKey(t)))+"\n", 0o600)
	if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "invalid_host_key" {
		t.Fatalf("mismatched public half: %v", err)
	}
}

// Claim: a group/other-accessible home (0755, 0770, 0701) is refused with
// host_key_unavailable and no key is created; 0700 succeeds.
func TestHostHomeNotPrivateRefused(t *testing.T) {
	home := privateDir(t)
	for _, mode := range []os.FileMode{0o755, 0o770, 0o701} {
		chmod(t, home, mode)
		if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "host_key_unavailable" {
			t.Fatalf("%o: %v", mode, err)
		}
		if _, err := os.Lstat(filepath.Join(home, sessionhost.HostKeyFile)); !os.IsNotExist(err) {
			t.Fatalf("%o: key created", mode)
		}
	}
	chmod(t, home, 0o700)
	if _, err := sessionhost.LoadOrCreateHostIdentity(home); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Claim: a symlinked home whose canonical target is a 0700 directory owned
// by the user is accepted and the key lands in the canonical target; a 0755
// target is refused.
func TestHostIdentitySymlinkedHomeFollowsStoreModel(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	id, err := sessionhost.LoadOrCreateHostIdentity(link)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := filepath.EvalSymlinks(target)
	if id.KeyPath != filepath.Join(canonical, sessionhost.HostKeyFile) {
		t.Fatalf("key path %s", id.KeyPath)
	}
	if direct, err := sessionhost.LoadHostIdentity(target); err != nil || !direct.Public.Equal(id.Public) {
		t.Fatalf("direct load: %v", err)
	}
	chmod(t, target, 0o755)
	if _, err := sessionhost.LoadHostIdentity(link); errCode(err) != "host_key_unavailable" {
		t.Fatalf("0755 target: %v", err)
	}
}

// Claim: concurrent first-time initialisations converge on one key and leave
// no temp files behind.
func TestHostIdentityConcurrentInitConverges(t *testing.T) {
	home := privateDir(t)
	keys := make([]ed25519.PublicKey, 8)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id, err := sessionhost.LoadOrCreateHostIdentity(home)
			errs[i] = err
			if err == nil {
				keys[i] = id.Public
			}
		}(i)
	}
	wg.Wait()
	for i := range keys {
		if errs[i] != nil || !keys[i].Equal(keys[0]) {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
	}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".haligward-host-key-") {
			t.Fatalf("temp file left: %s", e.Name())
		}
	}
}

// ---------------------------------------------------------------------------
// known_hosts and --server-key parsing
// ---------------------------------------------------------------------------

func fixedKey(n byte) ed25519.PublicKey {
	return pub(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)))
}

func sshBlob(p ed25519.PublicKey) []byte {
	b, _ := base64.StdEncoding.DecodeString(strings.Fields(sessionhost.FormatOpenSSHEd25519AuthorizedKey(p, ""))[1])
	return b
}

func keysEqual(got []ed25519.PublicKey, want ...ed25519.PublicKey) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !got[i].Equal(want[i]) {
			return false
		}
	}
	return true
}

// Claim: every supported known_hosts form parses (OpenSSH line with comment,
// raw hex, raw base64, base64 blob, comma lists, [host]:port, bare IPv6) and
// lookups honour host+port scoping (host:port pins one port, bare host pins
// all ports), compare hostnames case-insensitively and IP literals by value.
func TestKnownHostsFormsAndPortScopedMatching(t *testing.T) {
	a, b, c, d := fixedKey(1), fixedKey(2), fixedKey(3), fixedKey(4)
	raw := fmt.Sprintf("# pins\n\n127.0.0.1:4000 %s laptop\n[::1]:4567 %s\nExample.COM %s\nalpha,beta:9 %s\n  # indented\n",
		sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, ""), hex.EncodeToString(b), base64.StdEncoding.EncodeToString(c), base64.StdEncoding.EncodeToString(sshBlob(d)))
	entries, err := sessionhost.ParseKnownHosts([]byte(raw))
	if err != nil || len(entries) != 4 {
		t.Fatalf("parse: %d %v", len(entries), err)
	}
	cases := []struct {
		addr string
		want []ed25519.PublicKey
	}{
		{"127.0.0.1:4000", []ed25519.PublicKey{a}},
		{"127.0.0.1:4001", nil},
		{"127.0.0.2:4000", nil},
		{"[::1]:4567", []ed25519.PublicKey{b}},
		{"[0:0::1]:4567", []ed25519.PublicKey{b}},
		{"[::1]:4568", nil},
		{"example.com:1", []ed25519.PublicKey{c}},
		{"EXAMPLE.com:65535", []ed25519.PublicKey{c}},
		{"alpha:22", []ed25519.PublicKey{d}},
		{"beta:9", []ed25519.PublicKey{d}},
		{"beta:10", nil},
		{"gamma:9", nil},
		{"not-an-addr:port", nil},
	}
	for _, tc := range cases {
		if got := sessionhost.KnownHostKeys(entries, tc.addr); !keysEqual(got, tc.want...) {
			t.Fatalf("%s: got %d keys", tc.addr, len(got))
		}
	}
	both, err := sessionhost.ParseKnownHosts([]byte(fmt.Sprintf("host:1 %s\nhost:1 %s\n", hex.EncodeToString(a), hex.EncodeToString(b))))
	if err != nil || !keysEqual(sessionhost.KnownHostKeys(both, "host:1"), a, b) {
		t.Fatalf("rotation entries: %v", err)
	}
}

// Claim: each malformed or unsupported known_hosts line fails the whole file
// closed with invalid_known_hosts, while the valid control line alone parses.
func TestKnownHostsMalformedLinesFailClosed(t *testing.T) {
	k := sessionhost.FormatOpenSSHEd25519AuthorizedKey(fixedKey(5), "")
	valid := "host:1 " + k
	if entries, err := sessionhost.ParseKnownHosts([]byte(valid)); err != nil || len(entries) != 1 {
		t.Fatalf("control: %v", err)
	}
	bad := []string{
		"@cert-authority host " + k,
		"@revoked host " + k,
		"|1|c2FsdA==|aGFzaA== " + k,
		"*.example " + k,
		"host? " + k,
		"!host " + k,
		"host ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
		"host",
		"host ssh-ed25519",
		"host ssh-ed25519 !!!notbase64",
		"host ssh-ed25519 " + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"host zzzz",
		"host:0 " + k,
		"host:65536 " + k,
		"host:+80 " + k,
		"host: " + k,
		"[host] " + k,
		"[]:22 " + k,
		"1:2:3:zz " + k,
		"a,,b " + k,
	}
	for _, line := range bad {
		if _, err := sessionhost.ParseKnownHosts([]byte(valid + "\n" + line + "\n")); errCode(err) != "invalid_known_hosts" {
			t.Fatalf("%q: %v", line, err)
		}
	}
}

// Claim: --server-key accepts an inline OpenSSH line (with or without
// comment), raw 64-hex, raw base64, a base64 OpenSSH blob, and a .pub /
// authorized_keys-style file path (all keys pinned).
func TestServerKeyInlineAndFileForms(t *testing.T) {
	a, b := fixedKey(6), fixedKey(7)
	for _, spec := range []string{
		sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, "host"),
		sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, ""),
		hex.EncodeToString(a),
		"  " + base64.StdEncoding.EncodeToString(a) + "  ",
		base64.StdEncoding.EncodeToString(sshBlob(a)),
	} {
		if keys, err := sessionhost.ParseServerKey(spec); err != nil || !keysEqual(keys, a) {
			t.Fatalf("%q: %v", spec, err)
		}
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "server.pub")
	writeMode(t, file, sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, "x")+"\n", 0o644)
	if keys, err := sessionhost.ParseServerKey(file); err != nil || !keysEqual(keys, a) {
		t.Fatalf("file: %v", err)
	}
	two := filepath.Join(dir, "two.pub")
	writeMode(t, two, "# rotation\n"+sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, "")+"\n"+hex.EncodeToString(b)+"\n", 0o600)
	if keys, err := sessionhost.ParseServerKey(two); err != nil || !keysEqual(keys, a, b) {
		t.Fatalf("two keys: %v", err)
	}
}

// Claim: an empty, garbled, missing, symlinked, group-writable or garbage
// --server-key is refused with a specific code.
func TestServerKeyInvalidFormsRefused(t *testing.T) {
	for spec, want := range map[string]string{"   ": "invalid_server_key", "ssh-ed25519 AAAA": "invalid_server_key", "ssh-ed25519": "invalid_server_key"} {
		if _, err := sessionhost.ParseServerKey(spec); errCode(err) != want {
			t.Fatalf("%q: %v", spec, err)
		}
	}
	dir := t.TempDir()
	if _, err := sessionhost.ParseServerKey(filepath.Join(dir, "missing.pub")); errCode(err) != "server_key_unavailable" {
		t.Fatalf("missing: %v", err)
	}
	real := filepath.Join(dir, "real.pub")
	writeMode(t, real, sessionhost.FormatOpenSSHEd25519AuthorizedKey(fixedKey(8), "")+"\n", 0o644)
	link := filepath.Join(dir, "link.pub")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.ParseServerKey(link); errCode(err) != "invalid_server_key_permissions" {
		t.Fatalf("symlink: %v", err)
	}
	chmod(t, real, 0o664)
	if _, err := sessionhost.ParseServerKey(real); errCode(err) != "invalid_server_key_permissions" {
		t.Fatalf("group-writable: %v", err)
	}
	garbage := filepath.Join(dir, "garbage.pub")
	writeMode(t, garbage, "hello world\n", 0o644)
	if _, err := sessionhost.ParseServerKey(garbage); errCode(err) != "invalid_server_key" {
		t.Fatalf("garbage: %v", err)
	}
}

// Claim: pin resolution prefers --server-key over known_hosts, otherwise uses
// the home's known_hosts entry for the dialed address, and fails closed when
// nothing pins it: server_key_required (no known_hosts / no home),
// unpinned_server_key (no matching entry), known_hosts_unavailable (explicit
// missing file), invalid_known_hosts_permissions (symlink),
// invalid_known_hosts (malformed).
func TestResolveServerPinsPrecedenceAndRefusals(t *testing.T) {
	a, b := fixedKey(9), fixedKey(10)
	home := privateDir(t)
	src := sessionhost.ServerPinSource{Home: home}
	if _, err := sessionhost.ResolveServerPins(src, "h:1"); errCode(err) != "server_key_required" {
		t.Fatalf("no known_hosts: %v", err)
	}
	kh := filepath.Join(home, sessionhost.KnownHostsFile)
	writeMode(t, kh, "h:1 "+sessionhost.FormatOpenSSHEd25519AuthorizedKey(a, "")+"\n", 0o600)
	if keys, err := sessionhost.ResolveServerPins(src, "h:1"); err != nil || !keysEqual(keys, a) {
		t.Fatalf("known_hosts: %v", err)
	}
	if _, err := sessionhost.ResolveServerPins(src, "h:2"); errCode(err) != "unpinned_server_key" {
		t.Fatalf("no entry: %v", err)
	}
	if keys, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, ServerKey: hex.EncodeToString(b)}, "h:1"); err != nil || !keysEqual(keys, b) {
		t.Fatalf("explicit --server-key must win: %v", err)
	}
	other := filepath.Join(home, "other_known_hosts")
	writeMode(t, other, "h:2 "+hex.EncodeToString(b)+"\n", 0o644)
	if keys, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, KnownHosts: other}, "h:2"); err != nil || !keysEqual(keys, b) {
		t.Fatalf("explicit known_hosts: %v", err)
	}
	if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, KnownHosts: filepath.Join(home, "nope")}, "h:2"); errCode(err) != "known_hosts_unavailable" {
		t.Fatalf("missing explicit: %v", err)
	}
	link := filepath.Join(home, "link_known_hosts")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, KnownHosts: link}, "h:2"); errCode(err) != "invalid_known_hosts_permissions" {
		t.Fatalf("symlink: %v", err)
	}
	writeMode(t, kh, "h:1 ssh-rsa AAAA\n", 0o600)
	if _, err := sessionhost.ResolveServerPins(src, "h:1"); errCode(err) != "invalid_known_hosts" {
		t.Fatalf("malformed: %v", err)
	}
	if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: filepath.Join(home, "no-such-home")}, "h:1"); errCode(err) != "server_key_required" {
		t.Fatalf("absent home: %v", err)
	}
}

// Claim: a non-Ed25519 (ECDSA P-256) server is refused with
// server_key_not_ed25519 even when the client pins some Ed25519 key.
func TestRemoteTLSNonEd25519ServerRefused(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	rogue := startRogue(t, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ec})
	if _, err := status(t, rogue.addr, newKey(t), []ed25519.PublicKey{fixedKey(11)}); errCode(err) != "server_key_not_ed25519" {
		t.Fatalf("ecdsa server: %v", err)
	}
	if len(rogue.received()) != 0 {
		t.Fatal("request leaked to ECDSA server")
	}
}

// ---------------------------------------------------------------------------
// Hardening regressions: physical home resolution, pin sources, identity
// vectors, known_hosts strictness, listener lifecycle and resumption
// ---------------------------------------------------------------------------

type identityVector struct {
	Name      string `json:"name"`
	Text      string `json:"text"`
	Result    string `json:"result"`
	PublicHex string `json:"public_hex"`
}

func loadIdentityVectors(t *testing.T) []identityVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "tls", "ed25519_identity_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []identityVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 40 {
		t.Fatalf("vector file truncated: %d", len(doc.Vectors))
	}
	return doc.Vectors
}

// Claim (negative, regression): every shared identity vector — strict v1/v2
// PKCS#8 PEMs and hex forms (ok, with the derived public key) and corrupt
// PEMs (damaged outer SEQUENCE length, trailing bytes at every level, wrong
// OID/version/lengths, foreign labels, headers, second blocks, non-canonical
// base64) — yields exactly its expected result here; the Rust suite asserts
// the same file, so both implementations agree vector by vector. Valid
// vectors also load from a 0600 file via LoadEd25519Identity.
func TestIdentityVectorsSharedWithRust(t *testing.T) {
	vectors := loadIdentityVectors(t)
	dir := privateDir(t)
	seen := map[string]bool{}
	for _, v := range vectors {
		seen[v.Result] = true
		want := v.Result
		if want == "ok" {
			want = "accepted"
		}
		priv, err := sessionhost.ParseEd25519Identity([]byte(v.Text))
		if errCode(err) != want {
			t.Fatalf("%s: got %s want %s", v.Name, errCode(err), v.Result)
		}
		if err != nil {
			continue
		}
		if got := hex.EncodeToString(pub(priv)); got != v.PublicHex {
			t.Fatalf("%s: public %s want %s", v.Name, got, v.PublicHex)
		}
		path := filepath.Join(dir, v.Name)
		writeMode(t, path, v.Text, 0o600)
		loaded, err := sessionhost.LoadEd25519Identity(path)
		if err != nil || !pub(loaded).Equal(pub(priv)) {
			t.Fatalf("%s: load: %v", v.Name, err)
		}
	}
	for _, want := range []string{"ok", "unsupported_ed25519_identity", "invalid_ed25519_private_key"} {
		if !seen[want] {
			t.Fatalf("vector file lacks a %s vector", want)
		}
	}
}

// Claim (negative): an identity file over 4 KiB is refused
// (unsupported_ed25519_identity) instead of being read unbounded, and a
// missing file is identity_unavailable; the same key under the limit loads.
func TestLoadEd25519IdentityBounded(t *testing.T) {
	dir := privateDir(t)
	seed := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	big := filepath.Join(dir, "big")
	writeMode(t, big, seed+"\n"+strings.Repeat(" ", 5000), 0o600)
	if _, err := sessionhost.LoadEd25519Identity(big); errCode(err) != "unsupported_ed25519_identity" {
		t.Fatalf("oversized: %v", err)
	}
	if _, err := sessionhost.LoadEd25519Identity(filepath.Join(dir, "absent")); errCode(err) != "identity_unavailable" {
		t.Fatalf("missing: %v", err)
	}
	small := filepath.Join(dir, "small")
	writeMode(t, small, seed+"\n", 0o600)
	if _, err := sessionhost.LoadEd25519Identity(small); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Claim (regression): a home spelled <link>/.., whose symlink target's parent
// is a private 0700 directory while the lexical parent is a 0755 directory,
// resolves physically: the key is created in the canonical physical
// directory, reported under that canonical path, and nothing is written to
// the lexical parent or the link target.
func TestHostKeyHomeDotDotAfterSymlinkResolvesPhysically(t *testing.T) {
	root := t.TempDir()
	chmod(t, root, 0o755)
	physical := filepath.Join(root, "a")
	private := filepath.Join(physical, "priv")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, physical, 0o700)
	link := filepath.Join(root, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	id, err := sessionhost.LoadOrCreateHostIdentity(link + "/..")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(physical)
	if err != nil {
		t.Fatal(err)
	}
	if id.KeyPath != filepath.Join(canonical, sessionhost.HostKeyFile) || id.PubPath != filepath.Join(canonical, sessionhost.HostPubFile) {
		t.Fatalf("paths %s %s, want under %s", id.KeyPath, id.PubPath, canonical)
	}
	if fi, err := os.Lstat(filepath.Join(physical, sessionhost.HostKeyFile)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("key not in the physical home: %v", err)
	}
	for _, wrong := range []string{root, private} {
		if _, err := os.Lstat(filepath.Join(wrong, sessionhost.HostKeyFile)); !os.IsNotExist(err) {
			t.Fatalf("key written to %s", wrong)
		}
	}
}

// Claim (negative, regression): <link>/sub/.. whose physical directory is a
// 0755 symlink target is refused for the host key (host_key_unavailable,
// nothing written) and for the default known_hosts
// (invalid_known_hosts_permissions); making the target 0700 admits the same
// known_hosts pin (positive control).
func TestHomeSymlinkSubDotDotTo0755DirRefused(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, target, 0o755)
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	home := link + "/sub/.."
	if _, err := sessionhost.LoadOrCreateHostIdentity(home); errCode(err) != "host_key_unavailable" {
		t.Fatalf("host key: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(target, sessionhost.HostKeyFile)); !os.IsNotExist(err) {
		t.Fatal("host key written into the 0755 target")
	}
	k := fixedKey(30)
	writeMode(t, filepath.Join(target, sessionhost.KnownHostsFile), "h:1 "+hex.EncodeToString(k)+"\n", 0o600)
	src := sessionhost.ServerPinSource{Home: home}
	if _, err := sessionhost.ResolveServerPins(src, "h:1"); errCode(err) != "invalid_known_hosts_permissions" {
		t.Fatalf("default known_hosts: %v", err)
	}
	chmod(t, target, 0o700)
	if keys, err := sessionhost.ResolveServerPins(src, "h:1"); err != nil || !keysEqual(keys, k) {
		t.Fatalf("control: %v", err)
	}
}

// Claim (negative, regression): an explicitly given but empty or blank
// --server-key / --known-hosts fails closed (invalid_server_key /
// invalid_known_hosts) even though <home>/known_hosts pins the address;
// omitting both uses that pin (positive control).
func TestExplicitEmptyPinSourcesFailClosed(t *testing.T) {
	a := fixedKey(20)
	home := privateDir(t)
	writeMode(t, filepath.Join(home, sessionhost.KnownHostsFile), "h:1 "+hex.EncodeToString(a)+"\n", 0o600)
	if keys, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home}, "h:1"); err != nil || !keysEqual(keys, a) {
		t.Fatalf("control: %v", err)
	}
	for _, blank := range []string{"", "   ", "\t"} {
		if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, ServerKey: blank, ServerKeySet: true}, "h:1"); errCode(err) != "invalid_server_key" {
			t.Fatalf("--server-key=%q: %v", blank, err)
		}
		if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: home, KnownHosts: blank, KnownHostsSet: true}, "h:1"); errCode(err) != "invalid_known_hosts" {
			t.Fatalf("--known-hosts=%q: %v", blank, err)
		}
	}
}

// Claim (negative, regression): the default <home>/known_hosts is read only
// from a private home: an owned 0770, 0755 or 0701 home holding a valid 0600
// known_hosts fails closed (invalid_known_hosts_permissions); a 0770 home
// without known_hosts and a missing home stay server_key_required; the same
// file in a 0700 home pins the address (positive control).
func TestDefaultKnownHostsRequiresPrivateHome(t *testing.T) {
	a := fixedKey(22)
	home := t.TempDir()
	src := sessionhost.ServerPinSource{Home: home}
	chmod(t, home, 0o770)
	if _, err := sessionhost.ResolveServerPins(src, "h:1"); errCode(err) != "server_key_required" {
		t.Fatalf("no known_hosts: %v", err)
	}
	writeMode(t, filepath.Join(home, sessionhost.KnownHostsFile), "h:1 "+hex.EncodeToString(a)+"\n", 0o600)
	for _, mode := range []os.FileMode{0o770, 0o755, 0o701} {
		chmod(t, home, mode)
		if _, err := sessionhost.ResolveServerPins(src, "h:1"); errCode(err) != "invalid_known_hosts_permissions" {
			t.Fatalf("%o: %v", mode, err)
		}
	}
	chmod(t, home, 0o700)
	if keys, err := sessionhost.ResolveServerPins(src, "h:1"); err != nil || !keysEqual(keys, a) {
		t.Fatalf("control: %v", err)
	}
	if _, err := sessionhost.ResolveServerPins(sessionhost.ServerPinSource{Home: filepath.Join(home, "absent")}, "h:1"); errCode(err) != "server_key_required" {
		t.Fatalf("missing home: %v", err)
	}
}

// Claim (negative, regression): an ssh-ed25519 blob with a trailing byte, and
// a bracketed host containing colons that is not a valid zone-less IPv6
// address (bad text, nine groups, zone, double ::), each fail the whole
// known_hosts closed next to a valid entry; the trailing-byte blob is also
// refused in authorized_keys (invalid_ssh_blob) and as an inline
// --server-key. Positive controls: [::1], [::ffff:127.0.0.1], [127.0.0.1]
// and [Example.COM] with a port parse and match the dialed address.
func TestKnownHostsStrictBlobAndBracketedIPv6(t *testing.T) {
	k := fixedKey(21)
	h := hex.EncodeToString(k)
	valid := "host:1 " + sessionhost.FormatOpenSSHEd25519AuthorizedKey(k, "")
	trailing := base64.StdEncoding.EncodeToString(append(sshBlob(k), 0))
	for _, line := range []string{
		"host:2 ssh-ed25519 " + trailing,
		"host:2 " + trailing,
		"[bad:address]:443 " + h,
		"[1:2:3:4:5:6:7:8:9]:22 " + h,
		"[fe80::1%en0]:22 " + h,
		"[::1::2]:22 " + h,
	} {
		if _, err := sessionhost.ParseKnownHosts([]byte(valid + "\n" + line + "\n")); errCode(err) != "invalid_known_hosts" {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if _, err := sessionhost.ParseAuthorizedEd25519Keys([]byte(sessionhost.FormatOpenSSHEd25519AuthorizedKey(k, "") + "\nssh-ed25519 " + trailing + "\n")); errCode(err) != "invalid_ssh_blob" {
		t.Fatalf("authorized_keys trailing blob: %v", err)
	}
	if _, err := sessionhost.ParseServerKey("ssh-ed25519 " + trailing); errCode(err) != "invalid_server_key" {
		t.Fatalf("--server-key trailing blob: %v", err)
	}
	entries, err := sessionhost.ParseKnownHosts([]byte("[::1]:22 " + h + "\n[::ffff:127.0.0.1]:23 " + h + "\n[127.0.0.1]:24 " + h + "\n[Example.COM]:25 " + h + "\n"))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, addr := range []string{"[::1]:22", "[::ffff:127.0.0.1]:23", "127.0.0.1:24", "example.com:25"} {
		if !keysEqual(sessionhost.KnownHostKeys(entries, addr), k) {
			t.Fatalf("control %s: no match", addr)
		}
	}
	if keys, err := sessionhost.ParseAuthorizedEd25519Keys([]byte(base64.StdEncoding.EncodeToString(sshBlob(k)))); err != nil || !keysEqual(keys, k) {
		t.Fatalf("control exact blob: %v", err)
	}
}

// serveTLS runs a prepared TLS server until the returned stop is called;
// stop returns after Serve has returned.
func serveTLS(t *testing.T, server *sessionhost.TLSServer) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ln, 2*time.Second)
	}()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func awaitTLSHostKey(t *testing.T, h *sessionhost.Host, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for h.TLSHostPublicKey() != want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.TLSHostPublicKey(); got != want {
		t.Fatalf("tls_host_public_key %q, want %q", got, want)
	}
}

// Claim (regression): tls_host_public_key follows the active TLS listeners:
// empty before any listener, cleared when the only listener shuts down, a
// replacement listener with a different host key publishes its own key, an
// overlapping newer listener is reported while it serves and the older
// still-serving one is reported again once the newer stops, and the key is
// cleared after the last listener stops.
func TestTLSHostPublicKeyTracksActiveListeners(t *testing.T) {
	cfg, _ := setup(t, fixtureadapters.JSON{}, false)
	cfg.AccessMode = sessionhost.AccessRemote
	h := openHost(t, cfg)
	server := func() *sessionhost.TLSServer {
		home := privateDir(t)
		writeMode(t, filepath.Join(home, sessionhost.AuthorizedKeysFile), hex.EncodeToString(pub(newKey(t)))+"\n", 0o600)
		s, err := sessionhost.NewTLSServer(h, home, "")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := server(), server()
	lineA, lineB := a.HostIdentity().PublicKeyLine(), b.HostIdentity().PublicKeyLine()
	if lineA == lineB {
		t.Fatal("fixture: distinct homes must have distinct host keys")
	}
	if got := h.TLSHostPublicKey(); got != "" {
		t.Fatalf("before any listener: %q", got)
	}
	_, stopA := serveTLS(t, a)
	awaitTLSHostKey(t, h, lineA)
	stopA()
	if got := h.TLSHostPublicKey(); got != "" {
		t.Fatalf("after the only listener stopped: %q", got)
	}
	_, stopB := serveTLS(t, b)
	awaitTLSHostKey(t, h, lineB)
	_, stopA2 := serveTLS(t, a)
	awaitTLSHostKey(t, h, lineA)
	stopA2()
	if got := h.TLSHostPublicKey(); got != lineB {
		t.Fatalf("after the newer listener stopped: %q, want %q", got, lineB)
	}
	stopB()
	if got := h.TLSHostPublicKey(); got != "" {
		t.Fatalf("after the last listener stopped: %q", got)
	}
}

// Claim (negative, regression): the remote TLS server issues no session
// tickets, so a resumption-capable client (shared ClientSessionCache) never
// resumes and a later connection presenting an expired client certificate
// runs the full handshake and is refused. Positive control: the same client
// against a ticket-issuing TLS 1.3 server with an equivalent client-cert
// check resumes and is admitted with the expired certificate — the bypass
// the server must not allow.
func TestRemoteTLSServerDisablesSessionResumption(t *testing.T) {
	r := startRemote(t, privateDir(t))
	now := time.Now()
	fresh := edCert(t, r.client, now.Add(-time.Hour), now.Add(time.Hour))
	expired := edCert(t, r.client, now.Add(-48*time.Hour), now.Add(-time.Hour))
	exchange := func(addr string, cache tls.ClientSessionCache, cert tls.Certificate, serverKey ed25519.PublicKey) (bool, error) {
		cfg := &tls.Config{
			MinVersion:            tls.VersionTLS13,
			Certificates:          []tls.Certificate{cert},
			ClientSessionCache:    cache,
			InsecureSkipVerify:    true, // replaced by the host-key pin below
			VerifyPeerCertificate: pinFixtureServer(serverKey),
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			return false, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(`{"op":"status"}` + "\n")); err != nil {
			return false, err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return false, err
		}
		if !strings.Contains(line, `"code":"ok"`) {
			return false, fmt.Errorf("unexpected %s", line)
		}
		return conn.ConnectionState().DidResume, nil
	}
	cache := tls.NewLRUClientSessionCache(8)
	for i := 0; i < 2; i++ {
		resumed, err := exchange(r.addr, cache, fresh, r.identity.Public)
		if err != nil || resumed {
			t.Fatalf("connection %d: resumed=%v err=%v", i, resumed, err)
		}
	}
	if _, err := exchange(r.addr, cache, expired, r.identity.Public); err == nil {
		t.Fatal("expired client certificate admitted on a resumption-capable connection")
	}

	controlKey := newKey(t)
	controlCert := edCert(t, controlKey, now.Add(-time.Hour), now.Add(time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{controlCert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil || time.Now().After(leaf.NotAfter) {
				return fmt.Errorf("client_cert_expired")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
					_, _ = c.Write([]byte(`{"code":"ok"}` + "\n"))
				}
			}(c)
		}
	}()
	controlCache := tls.NewLRUClientSessionCache(8)
	if resumed, err := exchange(ln.Addr().String(), controlCache, fresh, pub(controlKey)); err != nil || resumed {
		t.Fatalf("control first connection: resumed=%v err=%v", resumed, err)
	}
	if _, err := exchange(ln.Addr().String(), tls.NewLRUClientSessionCache(8), expired, pub(controlKey)); err == nil {
		t.Fatal("control: the ticket-issuing server must refuse an expired certificate on a full handshake")
	}
	if resumed, err := exchange(ln.Addr().String(), controlCache, expired, pub(controlKey)); err != nil || !resumed {
		t.Fatalf("control: expected resumption to admit the expired certificate, resumed=%v err=%v", resumed, err)
	}
}
