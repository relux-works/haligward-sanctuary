package sessionhost

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relux-works/haligward-sanctuary/internal/localipc"
)

// Persistent remote TLS identity files under the session-host home.
const (
	// HostKeyFile holds the host private key (64-hex seed||public, 0600).
	HostKeyFile = "host_ed25519.key"
	// HostPubFile publishes the host public key for client pinning.
	HostPubFile = "host_ed25519.pub"
	// KnownHostsFile is the default client pin file.
	KnownHostsFile = "known_hosts"
	// AuthorizedKeysFile is the server-side client key allow-list.
	AuthorizedKeysFile = "authorized_keys"

	hostKeyComment   = "haligward-sanctuary-host"
	hostKeyLimit     = 4 << 10
	publicFileLimit  = 64 << 10
	keyListLimit     = 1 << 20
	certBackdate     = time.Hour
	certLifetime     = 24 * time.Hour
	certRotateMargin = 12 * time.Hour
	maxSymlinkHops   = 8
)

// ParseAuthorizedEd25519Keys parses OpenSSH "ssh-ed25519 AAAA...", raw base64,
// or 64-char hex Ed25519 public keys from authorized_keys bytes.
func ParseAuthorizedEd25519Keys(raw []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "ssh-ed25519" {
			blob, err := base64.StdEncoding.DecodeString(fields[1])
			if err != nil {
				return nil, errors.New("invalid_authorized_key")
			}
			pub, err := parseOpenSSHEd25519Blob(blob)
			if err != nil {
				return nil, err
			}
			keys = append(keys, pub)
			continue
		}
		pub, ok := parseRawEd25519Key(fields[0])
		if !ok {
			return nil, errors.New("invalid_authorized_key")
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("no_authorized_keys")
	}
	return keys, nil
}

// parseRawEd25519Key accepts raw 64-hex, raw base64 (32 bytes), or a base64
// OpenSSH wire blob.
func parseRawEd25519Key(token string) (ed25519.PublicKey, bool) {
	if len(token) == 64 {
		if decoded, err := hex.DecodeString(token); err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), true
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return nil, false
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), true
	}
	if pub, err := parseOpenSSHEd25519Blob(decoded); err == nil {
		return pub, true
	}
	return nil, false
}

// parseOpenSSHEd25519Blob parses an exact OpenSSH ssh-ed25519 wire blob:
// string "ssh-ed25519", string key[32], and nothing after it.
func parseOpenSSHEd25519Blob(blob []byte) (ed25519.PublicKey, error) {
	if len(blob) < 4 {
		return nil, errors.New("invalid_ssh_blob")
	}
	klen := uint64(binary.BigEndian.Uint32(blob[:4]))
	if 4+klen+4 > uint64(len(blob)) || string(blob[4:4+klen]) != "ssh-ed25519" {
		return nil, errors.New("invalid_ssh_key_type")
	}
	pos := 4 + int(klen)
	plen := int(binary.BigEndian.Uint32(blob[pos : pos+4]))
	pos += 4
	if plen != ed25519.PublicKeySize || pos+plen > len(blob) {
		return nil, errors.New("invalid_ssh_ed25519_length")
	}
	if len(blob) != pos+plen {
		return nil, errors.New("invalid_ssh_blob")
	}
	return ed25519.PublicKey(bytes.Clone(blob[pos : pos+plen])), nil
}

func openSSHEd25519Blob(pub ed25519.PublicKey) []byte {
	var buf bytes.Buffer
	writeSSHString(&buf, []byte("ssh-ed25519"))
	writeSSHString(&buf, pub)
	return buf.Bytes()
}

// FormatOpenSSHEd25519AuthorizedKey formats an Ed25519 public key as a standard OpenSSH line.
func FormatOpenSSHEd25519AuthorizedKey(pub ed25519.PublicKey, comment string) string {
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(openSSHEd25519Blob(pub))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// Ed25519Fingerprint returns the OpenSSH-style "SHA256:<base64-nopad>" fingerprint.
func Ed25519Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(openSSHEd25519Blob(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	buf.Write(hdr[:])
	buf.Write(b)
}

func ed25519TLSCert(priv ed25519.PrivateKey, notBefore, notAfter time.Time) (tls.Certificate, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return tls.Certificate{}, errors.New("invalid_ed25519_private_key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "curator-session-host-ed25519"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

func ephemeralEd25519TLSCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	now := time.Now()
	return ed25519TLSCert(priv, now.Add(-certBackdate), now.Add(certLifetime))
}

// secretScratch observes every scratch buffer that holds decoded private key
// material while an identity is parsed or loaded; each one is cleared before
// the parse/load returns, on success and on every error path. Tests replace
// it to assert that.
var secretScratch = func([]byte) {}

var (
	pemBegin = []byte("-----BEGIN PRIVATE KEY-----")
	pemEnd   = []byte("-----END PRIVATE KEY-----")
	// ed25519AlgorithmID is the DER AlgorithmIdentifier SEQUENCE { OID
	// 1.3.101.112 } with absent parameters (RFC 8410).
	ed25519AlgorithmID = []byte{0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}
)

// ParseEd25519Identity parses a single strict "PRIVATE KEY" PEM holding an
// RFC 8410 Ed25519 PKCS#8 (v1 or v2), a raw 32-byte seed hex, or a 64-byte
// seed||public hex whose public half must match the seed. Anything else is
// unsupported_ed25519_identity; a v2 or hex public key that does not match
// the seed is invalid_ed25519_private_key. Decoded secrets are cleared before
// it returns.
func ParseEd25519Identity(raw []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		der, err := pemPrivateKeyDER(trimmed)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		return identityFromPKCS8(der)
	}
	var buf [ed25519.PrivateKeySize]byte
	secretScratch(buf[:])
	defer clear(buf[:])
	half := len(trimmed) / 2
	if len(trimmed)%2 == 0 && (half == ed25519.SeedSize || half == ed25519.PrivateKeySize) {
		if _, err := hex.Decode(buf[:half], trimmed); err == nil {
			priv := ed25519.NewKeyFromSeed(buf[:ed25519.SeedSize])
			if half == ed25519.SeedSize || subtle.ConstantTimeCompare(priv[ed25519.SeedSize:], buf[ed25519.SeedSize:]) == 1 {
				return priv, nil
			}
			clear(priv)
			return nil, errors.New("invalid_ed25519_private_key")
		}
	}
	return nil, errors.New("unsupported_ed25519_identity")
}

// pemPrivateKeyDER decodes a strict single-block PEM: exactly
// "-----BEGIN PRIVATE KEY-----" first and "-----END PRIVATE KEY-----" last,
// no headers or other armour lines, and a canonical padded base64 body. The
// returned DER (and the base64 body scratch) are secret: the caller clears
// the DER.
func pemPrivateKeyDER(trimmed []byte) ([]byte, error) {
	bad := errors.New("unsupported_ed25519_identity")
	lines := bytes.Split(trimmed, []byte("\n"))
	if !bytes.Equal(bytes.TrimSpace(lines[0]), pemBegin) {
		return nil, bad
	}
	body := make([]byte, 0, len(trimmed))
	secretScratch(body[:cap(body)])
	defer clear(body[:cap(body)])
	ended := false
	for _, line := range lines[1:] {
		line = bytes.TrimSpace(line)
		if ended {
			return nil, bad
		}
		if bytes.Equal(line, pemEnd) {
			ended = true
			continue
		}
		// '-' and ':' mark armour or header lines; an interior CR would be
		// silently skipped by encoding/base64, so it is refused here.
		if bytes.ContainsAny(line, "-:\r") {
			return nil, bad
		}
		body = append(body, line...)
	}
	if !ended {
		return nil, bad
	}
	der := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	secretScratch(der)
	n, err := base64.StdEncoding.Strict().Decode(der, body)
	if err != nil {
		clear(der)
		return nil, bad
	}
	return der[:n], nil
}

// derTLV splits one DER TLV with a definite, minimally encoded length (at
// most two length octets) into (tag, content, rest).
func derTLV(in []byte) (byte, []byte, []byte, bool) {
	if len(in) < 2 {
		return 0, nil, nil, false
	}
	tag, first, in := in[0], in[1], in[2:]
	var n int
	switch {
	case first < 0x80:
		n = int(first)
	case first == 0x81:
		if len(in) < 1 || in[0] < 0x80 {
			return 0, nil, nil, false
		}
		n, in = int(in[0]), in[1:]
	case first == 0x82:
		if len(in) < 2 {
			return 0, nil, nil, false
		}
		n, in = int(binary.BigEndian.Uint16(in)), in[2:]
		if n < 0x100 {
			return 0, nil, nil, false
		}
	default:
		return 0, nil, nil, false
	}
	if len(in) < n {
		return 0, nil, nil, false
	}
	return tag, in[:n], in[n:], true
}

// parsePKCS8Ed25519 is the strict RFC 8410 / RFC 5958 Ed25519
// OneAsymmetricKey: SEQ { INT 0|1, SEQ { OID 1.3.101.112 }, OCTET { OCTET[32] },
// [0] attributes OPTIONAL, [1] publicKey OPTIONAL (v2 only) } with exact tags
// and lengths and no trailing bytes at any level. The v2 public key is
// accepted as RFC 8410 [1] IMPLICIT BIT STRING or as the [1] EXPLICIT form
// some encoders emit. seed and public alias der.
func parsePKCS8Ed25519(der []byte) (seed, public []byte, ok bool) {
	tag, body, rest, ok := derTLV(der)
	if !ok || tag != 0x30 || len(rest) != 0 {
		return nil, nil, false
	}
	tag, version, rest, ok := derTLV(body)
	if !ok || tag != 0x02 || len(version) != 1 || version[0] > 1 {
		return nil, nil, false
	}
	v2 := version[0] == 1
	rest, ok = bytes.CutPrefix(rest, ed25519AlgorithmID)
	if !ok {
		return nil, nil, false
	}
	tag, private, rest, ok := derTLV(rest)
	if !ok || tag != 0x04 {
		return nil, nil, false
	}
	tag, seed, after, ok := derTLV(private)
	if !ok || tag != 0x04 || len(after) != 0 || len(seed) != ed25519.SeedSize {
		return nil, nil, false
	}
	if tag, _, after, ok := derTLV(rest); ok && tag == 0xa0 {
		rest = after
	}
	if v2 {
		if tag, content, after, ok := derTLV(rest); ok {
			switch tag {
			case 0x81:
				if len(content) != 1+ed25519.PublicKeySize || content[0] != 0x00 {
					return nil, nil, false
				}
				public, rest = content[1:], after
			case 0xa1:
				itag, bits, trailing, iok := derTLV(content)
				if !iok || itag != 0x03 || len(trailing) != 0 || len(bits) != 1+ed25519.PublicKeySize || bits[0] != 0x00 {
					return nil, nil, false
				}
				public, rest = bits[1:], after
			}
		}
	}
	if len(rest) != 0 {
		return nil, nil, false
	}
	return seed, public, true
}

// identityFromPKCS8 builds the key of a strict Ed25519 PKCS#8 document; an
// embedded v2 public key must match the seed (invalid_ed25519_private_key).
func identityFromPKCS8(der []byte) (ed25519.PrivateKey, error) {
	seed, public, ok := parsePKCS8Ed25519(der)
	if !ok {
		return nil, errors.New("unsupported_ed25519_identity")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if public != nil && subtle.ConstantTimeCompare(priv[ed25519.SeedSize:], public) != 1 {
		clear(priv)
		return nil, errors.New("invalid_ed25519_private_key")
	}
	return priv, nil
}

// LoadEd25519Identity loads a client identity file (see ParseEd25519Identity)
// into a pre-sized buffer that is cleared before it returns; files larger
// than 4 KiB are unsupported_ed25519_identity and an unreadable file is
// identity_unavailable.
func LoadEd25519Identity(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("identity_unavailable")
	}
	defer f.Close()
	buf := make([]byte, hostKeyLimit+1)
	secretScratch(buf)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, errors.New("identity_unavailable")
	}
	if n > hostKeyLimit {
		return nil, errors.New("unsupported_ed25519_identity")
	}
	return ParseEd25519Identity(buf[:n])
}

// ---------------------------------------------------------------------------
// Leaf files: O_NOFOLLOW, regular, owner and mode checked on the opened fd
// ---------------------------------------------------------------------------

type leafMode int

const (
	// leafSecret: private key material, owned by euid, no group/other bits.
	leafSecret leafMode = iota
	// leafOwnedPublic: a public artefact this process publishes, owned by
	// euid, not group/other-writable.
	leafOwnedPublic
	// leafPublic: operator-supplied public material, owned by euid or root,
	// not group/other-writable.
	leafPublic
)

const (
	leafPermissions = "permissions"
	leafTooLarge    = "too_large"
	leafUnavailable = "unavailable"
)

type leafError struct{ kind, why string }

func (e *leafError) Error() string { return e.kind + ": " + e.why }

func leafKind(err error) string {
	var le *leafError
	if errors.As(err, &le) {
		return le.kind
	}
	return leafUnavailable
}

func statUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// readLeaf opens path without following a final symlink and without blocking
// on FIFOs; type, owner and mode are checked on the opened descriptor. A
// missing file returns (nil, false, nil).
func readLeaf(path string, limit int64, mode leafMode) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, &leafError{leafPermissions, "symlink"}
		}
		return nil, false, &leafError{leafUnavailable, err.Error()}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, &leafError{leafUnavailable, err.Error()}
	}
	if !fi.Mode().IsRegular() {
		return nil, false, &leafError{leafPermissions, "not_regular_file"}
	}
	uid, ok := statUID(fi)
	if !ok {
		return nil, false, &leafError{leafUnavailable, "stat"}
	}
	euid := uint32(os.Geteuid())
	if uid != euid && !(mode == leafPublic && uid == 0) {
		return nil, false, &leafError{leafPermissions, "foreign_owner"}
	}
	forbidden := fs.FileMode(0o022)
	if mode == leafSecret {
		forbidden = 0o077
	}
	if fi.Mode().Perm()&forbidden != 0 {
		return nil, false, &leafError{leafPermissions, "loose_mode"}
	}
	if fi.Size() > limit {
		return nil, false, &leafError{leafTooLarge, "oversized"}
	}
	buf := make([]byte, limit+1)
	if mode == leafSecret {
		secretScratch(buf)
	}
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return nil, false, &leafError{leafUnavailable, err.Error()}
	}
	if int64(n) > limit {
		clear(buf)
		return nil, false, &leafError{leafTooLarge, "oversized"}
	}
	return buf[:n], true, nil
}

func syncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// verifyPrivateDir checks, on a descriptor opened with O_DIRECTORY|O_NOFOLLOW
// (so a symlink or non-directory is refused, and the checks run on what was
// opened), that dir is a directory owned by the effective UID with no
// group/other permission bits. It runs on the canonical home immediately
// before every leaf read, write and publishing link under it.
func verifyPrivateDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return &leafError{leafPermissions, "symlink"}
		case errors.Is(err, syscall.ENOTDIR):
			return &leafError{leafPermissions, "not_directory"}
		}
		return &leafError{leafUnavailable, err.Error()}
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return &leafError{leafUnavailable, err.Error()}
	}
	uid, ok := statUID(fi)
	switch {
	case !fi.IsDir():
		return &leafError{leafPermissions, "not_directory"}
	case !ok || uid != uint32(os.Geteuid()):
		return &leafError{leafPermissions, "foreign_owner"}
	case fi.Mode().Perm()&0o077 != 0:
		return &leafError{leafPermissions, "loose_mode"}
	}
	return nil
}

// verifyNewLeaf checks a freshly created temp leaf on its descriptor: a
// regular file owned by the effective UID with a single link.
func verifyNewLeaf(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return &leafError{leafPermissions, "temp leaf is not a private regular file"}
	}
	return nil
}

// writeLeafNoClobber publishes dir/name only if it does not exist: content is
// written and fsynced in a private temp file (checked on its descriptor),
// hard-linked into place (link(2) never replaces an existing file or planted
// symlink), and the directory is fsynced. dir must be a private (0700,
// owner-only) directory both before the temp file is created and immediately
// before the link. It returns false when name already existed.
func writeLeafNoClobber(dir, name string, data []byte, mode fs.FileMode) (bool, error) {
	if err := verifyPrivateDir(dir); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".haligward-host-key-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := verifyNewLeaf(tmp); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := verifyPrivateDir(dir); err != nil {
		return false, err
	}
	if err := os.Link(tmpName, filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, err
	}
	if err := os.Remove(tmpName); err != nil {
		return false, err
	}
	return true, syncDir(dir)
}

// ---------------------------------------------------------------------------
// Home resolution (symlinked-home model) and persistent host identity
// ---------------------------------------------------------------------------

func trimTrailingSlashes(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	return p
}

var errHomeNotPrivate = errors.New("state_directory_not_private")

// resolveHomeDir mirrors the Rust store's home resolution: trailing slashes
// are stripped before lstat, every symlink hop must be owned by the
// effective UID (at most 8 hops) and the canonical target must be a 0700
// directory owned by the effective UID; a plain directory must be owned by
// the effective UID. Either way the returned path is the physical canonical
// directory (filepath.EvalSymlinks, so an intermediate symlink followed by
// ".." resolves on disk, never lexically), and type and owner are checked on
// that canonical directory. It returns "" when the home does not exist and
// create is false.
func resolveHomeDir(dir string, create bool) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", errors.New("invalid_state_directory")
	}
	trimmed := trimTrailingSlashes(dir)
	euid := uint32(os.Geteuid())
	fi, err := os.Lstat(trimmed)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return "", nil
		}
		if err := os.MkdirAll(trimmed, 0o700); err != nil {
			return "", err
		}
		fi, err = os.Lstat(trimmed)
	}
	if err != nil {
		return "", errHomeNotPrivate
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		canonical, err := filepath.EvalSymlinks(trimmed)
		if err != nil {
			return "", errHomeNotPrivate
		}
		d, err := os.OpenFile(canonical, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return "", errHomeNotPrivate
		}
		di, err := d.Stat()
		d.Close()
		if err != nil {
			return "", errHomeNotPrivate
		}
		if uid, ok := statUID(di); !ok || !di.IsDir() || uid != euid {
			return "", errHomeNotPrivate
		}
		return canonical, nil
	}
	cur := trimmed
	for hops := 0; ; {
		hi, err := os.Lstat(cur)
		if err != nil {
			return "", errHomeNotPrivate
		}
		if hi.Mode()&fs.ModeSymlink == 0 {
			break
		}
		if uid, ok := statUID(hi); !ok || uid != euid {
			return "", errHomeNotPrivate
		}
		hops++
		if hops > maxSymlinkHops {
			return "", errHomeNotPrivate
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return "", errHomeNotPrivate
		}
		if !filepath.IsAbs(target) {
			// No lexical cleaning: ".." must resolve physically, as in Rust.
			target = filepath.Dir(cur) + "/" + target
		}
		cur = trimTrailingSlashes(target)
	}
	canonical, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", errHomeNotPrivate
	}
	d, err := os.OpenFile(canonical, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", errHomeNotPrivate
	}
	di, err := d.Stat()
	d.Close()
	if err != nil {
		return "", errHomeNotPrivate
	}
	special := fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	if uid, ok := statUID(di); !ok || !di.IsDir() || uid != euid || di.Mode().Perm() != 0o700 || di.Mode()&special != 0 {
		return "", errHomeNotPrivate
	}
	return canonical, nil
}

// privateHome resolves the home to its canonical physical directory and
// requires it to be owner-only (0700). Every leaf path is built from — and
// re-verified against — this canonical path.
func privateHome(dir string, create bool) (string, error) {
	resolved, err := resolveHomeDir(dir, create)
	if err != nil || resolved == "" {
		return "", errors.New("host_key_unavailable")
	}
	if verifyPrivateDir(resolved) != nil {
		return "", errors.New("host_key_unavailable")
	}
	return resolved, nil
}

// HostIdentity is the persistent remote TLS host key.
type HostIdentity struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	KeyPath string
	PubPath string
}

// PublicKeyLine is the pinnable "ssh-ed25519 <b64>" line (no comment).
func (h *HostIdentity) PublicKeyLine() string {
	return FormatOpenSSHEd25519AuthorizedKey(h.Public, "")
}

// Fingerprint is the OpenSSH "SHA256:" fingerprint of the host key.
func (h *HostIdentity) Fingerprint() string { return Ed25519Fingerprint(h.Public) }

func readHostPrivate(home, path string) (ed25519.PrivateKey, bool, error) {
	if verifyPrivateDir(home) != nil {
		return nil, false, errors.New("host_key_unavailable")
	}
	raw, ok, err := readLeaf(path, hostKeyLimit, leafSecret)
	if err != nil {
		switch leafKind(err) {
		case leafPermissions:
			return nil, false, errors.New("invalid_host_key_permissions")
		case leafTooLarge:
			return nil, false, errors.New("invalid_host_key")
		default:
			return nil, false, errors.New("host_key_unavailable")
		}
	}
	if !ok {
		return nil, false, nil
	}
	defer clear(raw[:cap(raw)])
	priv, err := ParseEd25519Identity(raw)
	if err != nil {
		return nil, false, errors.New("invalid_host_key")
	}
	return priv, true, nil
}

func createHostPrivate(home, keyPath string) (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("host_key_unavailable")
	}
	body := make([]byte, hex.EncodedLen(len(priv))+1)
	secretScratch(body)
	defer clear(body)
	hex.Encode(body, priv)
	body[len(body)-1] = '\n'
	created, err := writeLeafNoClobber(home, HostKeyFile, body, 0o600)
	if err != nil {
		clear(priv)
		return nil, errors.New("host_key_unavailable")
	}
	if created {
		return priv, nil
	}
	// Lost a creation race (or something already sits there): the generated
	// key is discarded and the existing leaf must pass exactly the same
	// checks as any load.
	clear(priv)
	existing, ok, err := readHostPrivate(home, keyPath)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("host_key_unavailable")
	}
	return existing, nil
}

func verifyHostPub(raw []byte, pub ed25519.PublicKey) error {
	keys, err := ParseAuthorizedEd25519Keys(raw)
	if err != nil || len(keys) != 1 || subtle.ConstantTimeCompare(keys[0], pub) != 1 {
		return errors.New("host_public_key_mismatch")
	}
	return nil
}

// ensureHostPub publishes host_ed25519.pub when absent and otherwise verifies
// it matches the private key; a tampered, symlinked or foreign file is never
// overwritten.
func ensureHostPub(home, pubPath string, pub ed25519.PublicKey) error {
	for range 2 {
		if verifyPrivateDir(home) != nil {
			return errors.New("host_key_unavailable")
		}
		raw, ok, err := readLeaf(pubPath, publicFileLimit, leafOwnedPublic)
		if err != nil {
			switch leafKind(err) {
			case leafPermissions:
				return errors.New("invalid_host_key_permissions")
			case leafTooLarge:
				return errors.New("host_public_key_mismatch")
			default:
				return errors.New("host_key_unavailable")
			}
		}
		if ok {
			return verifyHostPub(raw, pub)
		}
		line := FormatOpenSSHEd25519AuthorizedKey(pub, hostKeyComment) + "\n"
		created, err := writeLeafNoClobber(home, HostPubFile, []byte(line), 0o644)
		if err != nil {
			return errors.New("host_key_unavailable")
		}
		if created {
			return nil
		}
	}
	return errors.New("host_key_unavailable")
}

func loadHostIdentity(homeDir string, create bool) (*HostIdentity, error) {
	home, err := privateHome(homeDir, create)
	if err != nil {
		return nil, err
	}
	keyPath := filepath.Join(home, HostKeyFile)
	pubPath := filepath.Join(home, HostPubFile)
	priv, ok, err := readHostPrivate(home, keyPath)
	if err != nil {
		return nil, err
	}
	if !ok {
		if !create {
			return nil, errors.New("host_key_unavailable")
		}
		if priv, err = createHostPrivate(home, keyPath); err != nil {
			return nil, err
		}
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := ensureHostPub(home, pubPath, pub); err != nil {
		clear(priv)
		return nil, err
	}
	return &HostIdentity{Private: priv, Public: pub, KeyPath: keyPath, PubPath: pubPath}, nil
}

// LoadOrCreateHostIdentity loads <home>/host_ed25519.key, atomically creating
// it (0600) and <home>/host_ed25519.pub when absent. The home must resolve to
// an owner-only directory; a symlinked, foreign-owned or group/other-readable
// key fails closed (invalid_host_key_permissions).
func LoadOrCreateHostIdentity(homeDir string) (*HostIdentity, error) {
	return loadHostIdentity(homeDir, true)
}

// LoadHostIdentity loads an existing host key; a missing key is
// host_key_unavailable.
func LoadHostIdentity(homeDir string) (*HostIdentity, error) {
	return loadHostIdentity(homeDir, false)
}

// ---------------------------------------------------------------------------
// Client-side server pins: --server-key and known_hosts
// ---------------------------------------------------------------------------

// ParseServerKey parses a --server-key value: an inline "ssh-ed25519 <b64>"
// line, a raw 64-hex or base64 key, or otherwise a path to a .pub /
// authorized_keys-style file (read with O_NOFOLLOW; every key is pinned).
func ParseServerKey(spec string) ([]ed25519.PublicKey, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("invalid_server_key")
	}
	if strings.HasPrefix(spec, "ssh-ed25519") {
		keys, err := ParseAuthorizedEd25519Keys([]byte(spec))
		if err != nil {
			return nil, errors.New("invalid_server_key")
		}
		return keys, nil
	}
	if pub, ok := parseRawEd25519Key(spec); ok {
		return []ed25519.PublicKey{pub}, nil
	}
	raw, ok, err := readLeaf(spec, publicFileLimit, leafPublic)
	if err != nil {
		switch leafKind(err) {
		case leafPermissions:
			return nil, errors.New("invalid_server_key_permissions")
		case leafTooLarge:
			return nil, errors.New("invalid_server_key")
		default:
			return nil, errors.New("server_key_unavailable")
		}
	}
	if !ok {
		return nil, errors.New("server_key_unavailable")
	}
	keys, err := ParseAuthorizedEd25519Keys(raw)
	if err != nil {
		return nil, errors.New("invalid_server_key")
	}
	return keys, nil
}

type hostPattern struct {
	host    string
	port    uint16
	anyPort bool
}

// KnownHost is one known_hosts entry.
type KnownHost struct {
	patterns []hostPattern
	Key      ed25519.PublicKey
}

func normalizeHost(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.String()
	}
	return strings.ToLower(host)
}

func parsePort(port string) (uint16, bool) {
	if port == "" || strings.TrimLeft(port, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), true
}

func validHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, "[]/,@ \t\r\n\v\f")
}

// validBracketedHost validates the host of a "[host]:port" pattern: a host
// containing ':' must be a valid zone-less IPv6 address; any other host
// (OpenSSH also brackets hostnames and IPv4 addresses) follows validHost.
func validBracketedHost(host string) bool {
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	return validHost(host)
}

// parseHostPattern accepts host, host:port, [host]:port or a bare IPv6
// address; hashed (|1|), wildcard (*, ?) and negated (!) patterns are refused.
func parseHostPattern(raw string) (hostPattern, bool) {
	if raw == "" || strings.HasPrefix(raw, "|") || strings.ContainsAny(raw, "*?!") {
		return hostPattern{}, false
	}
	if rest, ok := strings.CutPrefix(raw, "["); ok {
		host, port, ok := strings.Cut(rest, "]:")
		if !ok || !validBracketedHost(host) {
			return hostPattern{}, false
		}
		p, ok := parsePort(port)
		if !ok {
			return hostPattern{}, false
		}
		return hostPattern{host: normalizeHost(host), port: p}, true
	}
	switch strings.Count(raw, ":") {
	case 0:
		if !validHost(raw) {
			return hostPattern{}, false
		}
		return hostPattern{host: normalizeHost(raw), anyPort: true}, true
	case 1:
		host, port, _ := strings.Cut(raw, ":")
		p, ok := parsePort(port)
		if !validHost(host) || !ok {
			return hostPattern{}, false
		}
		return hostPattern{host: normalizeHost(host), port: p}, true
	default:
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return hostPattern{}, false
		}
		return hostPattern{host: addr.String(), anyPort: true}, true
	}
}

// ParseKnownHosts parses "<patterns> ssh-ed25519 <b64> [comment]" or
// "<patterns> <64-hex|b64> [comment]" lines, where <patterns> is a
// comma-separated list of host, host:port or [host]:port. Blank lines and #
// comments are skipped; any malformed or unsupported line fails closed with
// invalid_known_hosts.
func ParseKnownHosts(raw []byte) ([]KnownHost, error) {
	var entries []KnownHost
	bad := errors.New("invalid_known_hosts")
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if strings.HasPrefix(fields[0], "@") || len(fields) < 2 {
			return nil, bad
		}
		var patterns []hostPattern
		for _, item := range strings.Split(fields[0], ",") {
			p, ok := parseHostPattern(item)
			if !ok {
				return nil, bad
			}
			patterns = append(patterns, p)
		}
		var pub ed25519.PublicKey
		if fields[1] == "ssh-ed25519" {
			if len(fields) < 3 {
				return nil, bad
			}
			blob, err := base64.StdEncoding.DecodeString(fields[2])
			if err != nil {
				return nil, bad
			}
			if pub, err = parseOpenSSHEd25519Blob(blob); err != nil {
				return nil, bad
			}
		} else {
			var ok bool
			if pub, ok = parseRawEd25519Key(fields[1]); !ok {
				return nil, bad
			}
		}
		entries = append(entries, KnownHost{patterns: patterns, Key: pub})
	}
	return entries, nil
}

func splitDialAddr(addr string) (string, uint16, bool, bool) {
	addr = strings.TrimSpace(addr)
	if rest, ok := strings.CutPrefix(addr, "["); ok {
		host, port, ok := strings.Cut(rest, "]:")
		p, pok := parsePort(port)
		if !ok || !pok {
			return "", 0, false, false
		}
		return normalizeHost(host), p, true, true
	}
	switch strings.Count(addr, ":") {
	case 0:
		return normalizeHost(addr), 0, false, true
	case 1:
		host, port, _ := strings.Cut(addr, ":")
		p, ok := parsePort(port)
		if !ok {
			return "", 0, false, false
		}
		return normalizeHost(host), p, true, true
	default:
		return normalizeHost(addr), 0, false, true
	}
}

// KnownHostKeys returns every key whose patterns match the dialed addr.
func KnownHostKeys(entries []KnownHost, addr string) []ed25519.PublicKey {
	host, port, hasPort, ok := splitDialAddr(addr)
	if !ok {
		return nil
	}
	var keys []ed25519.PublicKey
	for _, entry := range entries {
		for _, p := range entry.patterns {
			if p.host == host && (p.anyPort || (hasPort && p.port == port)) {
				keys = append(keys, entry.Key)
				break
			}
		}
	}
	return keys
}

// ServerPinSource says where a client takes the pinned server key(s) from.
type ServerPinSource struct {
	// ServerKey is an explicit --server-key; it wins over known_hosts.
	ServerKey string
	// ServerKeySet records that --server-key was given, even as an empty
	// value: an explicitly empty or blank key fails closed
	// (invalid_server_key) instead of falling back to known_hosts.
	ServerKeySet bool
	// KnownHosts is an explicit --known-hosts path; unset means
	// <Home>/known_hosts.
	KnownHosts string
	// KnownHostsSet records that --known-hosts was given, even as an empty
	// value: an explicitly empty or blank path fails closed
	// (invalid_known_hosts) instead of falling back to the default.
	KnownHostsSet bool
	// Home is the client home for the default known_hosts.
	Home string
}

// defaultKnownHosts returns <home>/known_hosts for the canonical physical
// home, which must be a private (0700, owner-only) directory before the file
// is read. A missing home or a missing file is "" (no pin); a non-private
// home holding a known_hosts fails closed (invalid_known_hosts_permissions).
func defaultKnownHosts(homeDir string) (string, error) {
	home, err := resolveHomeDir(homeDir, false)
	if err != nil {
		return "", errors.New("known_hosts_unavailable")
	}
	if home == "" {
		return "", nil
	}
	path := filepath.Join(home, KnownHostsFile)
	if verifyPrivateDir(home) != nil {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", errors.New("invalid_known_hosts_permissions")
	}
	return path, nil
}

// ResolveServerPins resolves the pinned server keys for addr: explicit
// --server-key, then matching known_hosts entries; otherwise it fails closed
// (server_key_required / unpinned_server_key). An explicitly given but empty
// or blank --server-key / --known-hosts is refused (invalid_server_key /
// invalid_known_hosts). It never returns an empty set.
func ResolveServerPins(src ServerPinSource, addr string) ([]ed25519.PublicKey, error) {
	if src.ServerKeySet || src.ServerKey != "" {
		return ParseServerKey(src.ServerKey)
	}
	path, explicit := src.KnownHosts, src.KnownHostsSet || src.KnownHosts != ""
	if explicit && strings.TrimSpace(path) == "" {
		return nil, errors.New("invalid_known_hosts")
	}
	if !explicit {
		var err error
		if path, err = defaultKnownHosts(src.Home); err != nil {
			return nil, err
		}
		if path == "" {
			return nil, errServerKeyRequired
		}
	}
	raw, ok, err := readLeaf(path, keyListLimit, leafPublic)
	if err != nil {
		switch leafKind(err) {
		case leafPermissions:
			return nil, errors.New("invalid_known_hosts_permissions")
		case leafTooLarge:
			return nil, errors.New("invalid_known_hosts")
		default:
			return nil, errors.New("known_hosts_unavailable")
		}
	}
	if !ok {
		if explicit {
			return nil, errors.New("known_hosts_unavailable")
		}
		return nil, errServerKeyRequired
	}
	entries, err := ParseKnownHosts(raw)
	if err != nil {
		return nil, err
	}
	keys := KnownHostKeys(entries, addr)
	if len(keys) == 0 {
		return nil, errors.New("unpinned_server_key")
	}
	return keys, nil
}

// ---------------------------------------------------------------------------
// Certificate verification
// ---------------------------------------------------------------------------

type leafFault int

const (
	leafOK leafFault = iota
	leafMalformed
	leafNotEd25519
	leafOutOfWindow
	leafBadSignature
)

func clientFault(f leafFault) string {
	switch f {
	case leafNotEd25519:
		return "client_key_not_ed25519"
	case leafOutOfWindow:
		return "client_cert_expired"
	case leafBadSignature:
		return "client_cert_bad_signature"
	default:
		return "invalid_client_cert"
	}
}

func serverFault(f leafFault) string {
	switch f {
	case leafNotEd25519:
		return "server_key_not_ed25519"
	case leafOutOfWindow:
		return "server_cert_expired"
	case leafBadSignature:
		return "server_cert_bad_signature"
	default:
		return "invalid_server_cert"
	}
}

// verifyEd25519Leaf checks an Ed25519 SubjectPublicKey, the PureEd25519
// signature algorithm, the validity window at now, and a valid self-signature
// over the exact tbsCertificate bytes under the leaf's own key (equivalent to
// the Rust verifier; x509.CheckSignatureFrom would additionally demand CA
// constraints that these leaf-only certificates do not carry).
func verifyEd25519Leaf(der []byte, now time.Time) (ed25519.PublicKey, leafFault) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, leafMalformed
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || cert.PublicKeyAlgorithm != x509.Ed25519 || cert.SignatureAlgorithm != x509.PureEd25519 || len(pub) != ed25519.PublicKeySize {
		return nil, leafNotEd25519
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, leafOutOfWindow
	}
	if !ed25519.Verify(pub, cert.RawTBSCertificate, cert.Signature) {
		return nil, leafBadSignature
	}
	return pub, leafOK
}

// pinnedKey compares key against every pinned key in constant time, with no
// early exit.
func pinnedKey(keys []ed25519.PublicKey, key ed25519.PublicKey) bool {
	match := 0
	for _, candidate := range keys {
		match |= subtle.ConstantTimeCompare(candidate, key)
	}
	return match == 1
}

// pinRefusal is a server-authentication refusal raised inside the handshake.
type pinRefusal struct{ code string }

func (e *pinRefusal) Error() string { return e.code }

var errServerKeyRequired = errors.New("server_key_required")

func verifyPinnedServer(rawCerts [][]byte, keys []ed25519.PublicKey, now time.Time) error {
	if len(keys) == 0 {
		return &pinRefusal{"server_key_required"}
	}
	if len(rawCerts) == 0 {
		return &pinRefusal{"invalid_server_cert"}
	}
	pub, fault := verifyEd25519Leaf(rawCerts[0], now)
	if fault != leafOK {
		return &pinRefusal{serverFault(fault)}
	}
	if !pinnedKey(keys, pub) {
		return &pinRefusal{"server_key_mismatch"}
	}
	return nil
}

// pinnedClientConfig builds a TLS 1.3 client config that authenticates the
// server only by the pinned Ed25519 key(s); an empty pin set fails closed
// before any dial.
func pinnedClientConfig(clientPriv ed25519.PrivateKey, serverKeys []ed25519.PublicKey) (*tls.Config, error) {
	if len(serverKeys) == 0 {
		return nil, errServerKeyRequired
	}
	keys := make([]ed25519.PublicKey, 0, len(serverKeys))
	for _, k := range serverKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("invalid_server_key")
		}
		keys = append(keys, bytes.Clone(k))
	}
	clientCert, err := ephemeralEd25519TLSCert(clientPriv)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		// Chain building is replaced by the pinned-key check below; crypto/tls
		// still verifies the TLS 1.3 CertificateVerify signature with the leaf
		// key. No ClientSessionCache: every connection runs the pin check.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedServer(rawCerts, keys, time.Now())
		},
	}, nil
}

// dialRefusal surfaces a pinned-verifier refusal code; any other dial or
// handshake failure is remote_host_unavailable.
func dialRefusal(err error) error {
	var refusal *pinRefusal
	if errors.As(err, &refusal) {
		return errors.New(refusal.code)
	}
	return errors.New("remote_host_unavailable")
}

func dialPinnedTLS(ctx context.Context, addr string, clientPriv ed25519.PrivateKey, serverKeys []ed25519.PublicKey) (net.Conn, error) {
	cfg, err := pinnedClientConfig(clientPriv, serverKeys)
	if err != nil {
		return nil, err
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, dialRefusal(err)
	}
	return conn, nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// rotatingHostCert serves certificates for the persistent host key,
// re-issuing the short-lived leaf once less than 12 h of validity remain (or
// the clock moved before its start). One clock reading drives both the
// freshness check and the issuance.
type rotatingHostCert struct {
	priv      ed25519.PrivateKey
	mu        sync.Mutex
	cert      *tls.Certificate
	notBefore time.Time
	notAfter  time.Time
	// issueCert builds a leaf valid around now; tests replace it to simulate
	// an issuance failure.
	issueCert func(priv ed25519.PrivateKey, now time.Time) (tls.Certificate, error)
}

func issueHostCert(priv ed25519.PrivateKey, now time.Time) (tls.Certificate, error) {
	return ed25519TLSCert(priv, now.Add(-certBackdate), now.Add(certLifetime))
}

func newRotatingHostCert(priv ed25519.PrivateKey) (*rotatingHostCert, error) {
	r := &rotatingHostCert{priv: priv, issueCert: issueHostCert}
	if err := r.issue(time.Now()); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *rotatingHostCert) issue(now time.Time) error {
	cert, err := r.issueCert(r.priv, now)
	if err != nil {
		return err
	}
	r.cert, r.notBefore, r.notAfter = &cert, cert.Leaf.NotBefore, cert.Leaf.NotAfter
	return nil
}

// currentAt returns the leaf for now, re-issuing it at now when it is not
// fresh. If re-issuance fails, the cached leaf is served only while now lies
// strictly inside its validity window; otherwise no certificate is offered.
func (r *rotatingHostCert) currentAt(now time.Time) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fresh := r.cert != nil && !now.Before(r.notBefore) && now.Add(certRotateMargin).Before(r.notAfter)
	if fresh {
		return r.cert, nil
	}
	if err := r.issue(now); err != nil {
		if r.cert != nil && !now.Before(r.notBefore) && now.Before(r.notAfter) {
			return r.cert, nil
		}
		return nil, errors.New("host_cert_unavailable")
	}
	return r.cert, nil
}

func loadAuthorizedKeys(path string) ([]ed25519.PublicKey, error) {
	raw, ok, err := readLeaf(path, keyListLimit, leafPublic)
	if err != nil {
		switch leafKind(err) {
		case leafPermissions:
			return nil, errors.New("invalid_authorized_keys_permissions")
		case leafTooLarge:
			return nil, errors.New("invalid_authorized_key")
		default:
			return nil, errors.New("authorized_keys_unavailable")
		}
	}
	if !ok {
		return nil, errors.New("authorized_keys_unavailable")
	}
	return ParseAuthorizedEd25519Keys(raw)
}

// TLSServer is a prepared remote-mode TLS 1.3 listener configuration: the
// authorized client keys are loaded and the persistent host key is ready.
type TLSServer struct {
	host     *Host
	identity *HostIdentity
	config   *tls.Config
}

// NewTLSServer validates remote access, loads authorizedKeysPath (default
// <home>/authorized_keys, O_NOFOLLOW) and loads or creates the persistent host
// key under homeDir. Every failure is returned before anything listens.
func NewTLSServer(host *Host, homeDir, authorizedKeysPath string) (*TLSServer, error) {
	if host.Snapshot().AccessMode != AccessRemote {
		return nil, errors.New("remote_access_not_enabled")
	}
	home, err := privateHome(homeDir, false)
	if err != nil {
		return nil, err
	}
	if authorizedKeysPath == "" {
		authorizedKeysPath = filepath.Join(home, AuthorizedKeysFile)
		if verifyPrivateDir(home) != nil {
			return nil, errors.New("host_key_unavailable")
		}
	}
	allowedKeys, err := loadAuthorizedKeys(authorizedKeysPath)
	if err != nil {
		return nil, err
	}
	identity, err := loadHostIdentity(home, true)
	if err != nil {
		return nil, err
	}
	rotating, err := newRotatingHostCert(identity.Private)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		// No session tickets: every connection runs the full handshake, so the
		// client certificate is re-verified (window and allow-list) each time.
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return rotating.currentAt(time.Now())
		},
		ClientAuth: tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing_client_cert")
			}
			pub, fault := verifyEd25519Leaf(rawCerts[0], time.Now())
			if fault != leafOK {
				return errors.New(clientFault(fault))
			}
			if !pinnedKey(allowedKeys, pub) {
				return errors.New("unauthorized_ed25519_key")
			}
			return nil
		},
	}
	return &TLSServer{host: host, identity: identity, config: config}, nil
}

// HostIdentity returns the persistent host key this server presents.
func (s *TLSServer) HostIdentity() *HostIdentity { return s.identity }

// Serve accepts TLS 1.3 connections on listener until ctx ends. While it
// runs, status responses report its pinnable host key; once it returns the
// key is withdrawn (an older listener still serving is reported again).
func (s *TLSServer) Serve(ctx context.Context, listener net.Listener, timeout time.Duration) error {
	if timeout <= 0 || timeout > time.Minute {
		return errors.New("invalid_server_timeout")
	}
	release := s.host.publishTLSHostKey(s.identity.PublicKeyLine())
	defer release()
	tlsListener := tls.NewListener(listener, s.config)
	stop := context.AfterFunc(ctx, func() { tlsListener.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := tlsListener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(timeout))
			reader := bufio.NewReaderSize(c, localipc.MaxFrame)
			var request Request
			if err := localipc.Read(reader, &request); err != nil {
				return
			}
			if request.Op == AttachOp {
				serveAttachConn(ctx, c, reader, timeout, s.host, request)
				return
			}
			_ = localipc.Write(c, execute(ctx, timeout, s.host, request))
		}(conn)
	}
}

// publishTLSHostKey registers the host key line of a TLS listener that
// starts serving; the returned release withdraws exactly that registration.
func (h *Host) publishTLSHostKey(line string) (release func()) {
	entry := &line
	h.tlsMu.Lock()
	h.tlsListeners = append(h.tlsListeners, entry)
	h.tlsMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			h.tlsMu.Lock()
			defer h.tlsMu.Unlock()
			for i, e := range h.tlsListeners {
				if e == entry {
					h.tlsListeners = append(h.tlsListeners[:i:i], h.tlsListeners[i+1:]...)
					return
				}
			}
		})
	}
}

// TLSHostPublicKey is the pinnable host key line of the newest remote TLS
// listener that is still serving, or "" when none is.
func (h *Host) TLSHostPublicKey() string {
	h.tlsMu.Lock()
	defer h.tlsMu.Unlock()
	if n := len(h.tlsListeners); n > 0 {
		return *h.tlsListeners[n-1]
	}
	return ""
}

// ServeTLSWithHome serves the Host control protocol over TLS 1.3 with mutual
// Ed25519 authentication: clients are pinned by authorizedKeysPath and the
// server presents the persistent host key from homeDir.
func ServeTLSWithHome(ctx context.Context, listener net.Listener, host *Host, homeDir, authorizedKeysPath string, timeout time.Duration) error {
	if timeout <= 0 || timeout > time.Minute {
		return errors.New("invalid_server_timeout")
	}
	server, err := NewTLSServer(host, homeDir, authorizedKeysPath)
	if err != nil {
		return err
	}
	return server.Serve(ctx, listener, timeout)
}

// ServeTLS is ServeTLSWithHome with the home taken as the directory that
// holds authorizedKeysPath (the default <home>/authorized_keys layout).
func ServeTLS(ctx context.Context, listener net.Listener, host *Host, authorizedKeysPath string, timeout time.Duration) error {
	return ServeTLSWithHome(ctx, listener, host, filepath.Dir(authorizedKeysPath), authorizedKeysPath, timeout)
}

// CallTLSPinned sends a control request over TLS 1.3 authenticated with
// clientPriv, admitting the server only if it presents one of serverKeys.
func CallTLSPinned(ctx context.Context, addr string, clientPriv ed25519.PrivateKey, serverKeys []ed25519.PublicKey, request Request) (Response, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return Response{}, errors.New("deadline_required")
	}
	conn, err := dialPinnedTLS(ctx, addr, clientPriv, serverKeys)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	if err := localipc.Write(conn, request); err != nil {
		return Response{}, errors.New("remote_request_failed")
	}
	var response Response
	if err := localipc.ReadCompat(bufio.NewReaderSize(conn, localipc.MaxFrame), &response); err != nil {
		return Response{}, errors.New("remote_response_failed")
	}
	return response, nil
}

// CallTLS always fails closed with server_key_required: a remote host is
// never contacted without a pinned server key.
//
// Deprecated: use CallTLSPinned.
func CallTLS(ctx context.Context, addr string, clientPriv ed25519.PrivateKey, request Request) (Response, error) {
	return CallTLSPinned(ctx, addr, clientPriv, nil, request)
}
