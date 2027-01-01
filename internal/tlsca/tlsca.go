// Package tlsca is WeiStack's local certificate authority. It lets the
// emulator answer HTTPS requests for real Huawei Cloud host names
// (vpc.ap-southeast-1.myhuaweicloud.com, ...) that clients send through
// it as a proxy: each host gets a certificate signed by a CA created on
// first use and kept on disk, so a client can trust it once.
//
// Clients trust the CA as much as any public one, so a CA that could sign
// for any name would let whoever holds its key impersonate any site to
// them. A new CA is therefore limited by name constraints (RFC 5280
// 4.2.1.10) to the names WeiStack answers. There are two:
//
//   - The proxy CA, which clients may trust system-wide, signs only for
//     the emulated domains, localhost and loopback addresses.
//   - The LAN CA, which -lan's listener presents, signs only for the
//     names and addresses other machines reach this one by, fixed when it
//     is created. Clients trust it for WeiStack only.
//
// Whoever obtains the proxy CA's key can then impersonate nothing beyond
// the emulated domains and this machine. CAs created before v0.3 have no
// constraints, and proxy CAs created before v0.7 also permit every local
// name and private address: Broad reports both.
package tlsca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// File names in the CA directory.
const (
	CertFile    = "ca.pem"
	KeyFile     = "ca-key.pem"
	LANCertFile = "lan-ca.pem"
	LANKeyFile  = "lan-ca-key.pem"

	// Generation directories used during CA rotation.
	NextDir    = "ca.next"
	PrevDir    = "ca.prev"
	LANNextDir = "lan-ca.next"
	LANPrevDir = "lan-ca.prev"
)

// DefaultDomain is Huawei Cloud's, which every new CA may sign for.
const DefaultDomain = "myhuaweicloud.com"

// loopbackDomain and loopbackRanges are this machine's own name and
// addresses, which every CA may sign for.
const loopbackDomain = "localhost"

var loopbackRanges = []string{"127.0.0.0/8", "::1/128"}

const (
	caValidity    = 10 * 365 * 24 * time.Hour
	leafValidity  = 397 * 24 * time.Hour // the longest browsers accept
	commonName    = "WeiStack local CA"
	lanCommonName = "WeiStack LAN CA"
)

// spec is what a CA is: its files and the names it may sign for.
type spec struct {
	certFile, keyFile string
	nextDir, prevDir  string
	commonName        string
	domains           []string
	ranges            []*net.IPNet
}

// proxySpec is the proxy CA's: the emulated domains and loopback.
func proxySpec(domains []string) spec {
	return spec{
		certFile: CertFile, keyFile: KeyFile,
		nextDir: NextDir, prevDir: PrevDir,
		commonName: commonName,
		domains:    permittedDomains(append([]string{DefaultDomain}, append(domains, loopbackDomain)...)),
		ranges:     mustRanges(loopbackRanges),
	}
}

// lanSpec is the LAN CA's: localhost, loopback and names, each a host
// name (with its subdomains), an address or an address range.
func lanSpec(names []string) (spec, error) {
	sp := spec{
		certFile: LANCertFile, keyFile: LANKeyFile,
		nextDir: LANNextDir, prevDir: LANPrevDir,
		commonName: lanCommonName,
		ranges:     mustRanges(loopbackRanges),
	}
	domains := []string{loopbackDomain}
	for _, n := range names {
		n = strings.ToLower(strings.Trim(strings.TrimSpace(n), "[]"))
		switch {
		case n == "":
		case strings.Contains(n, "/"):
			_, r, err := net.ParseCIDR(n)
			if err != nil {
				return spec{}, fmt.Errorf("tlsca: %q is not an address range", n)
			}
			sp.ranges = append(sp.ranges, r)
		case net.ParseIP(n) != nil:
			ip := net.ParseIP(n)
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			sp.ranges = append(sp.ranges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		default:
			domains = append(domains, n)
		}
	}
	sp.domains = permittedDomains(domains)
	return sp, nil
}

func mustRanges(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// Authority issues certificates for host names. It is safe for
// concurrent use.
type Authority struct {
	cert    *x509.Certificate
	certPEM []byte
	key     crypto.Signer
	// leafKey is shared by every issued certificate: generating a key
	// per host would cost far more than it protects in a local emulator.
	leafKey *ecdsa.PrivateKey
	now     func() time.Time

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// createWait is how long Load waits for another process that is creating
// the CA in the same directory.
const createWait = 5 * time.Second

// errClaimed means another process created the CA key first.
var errClaimed = errors.New("tlsca: another process is creating the CA")

// Load reads the proxy CA from dir, creating it (and dir) on first use.
// An empty dir gives an in-memory CA that lasts as long as the process. A
// new proxy CA may sign for DefaultDomain, domains, localhost and loopback
// addresses, and nothing else.
//
// Several processes may start on the same new directory at once: the one
// that creates the key file creates the CA, and the others wait for its
// certificate, which is written last (see create).
func Load(dir string, domains ...string) (*Authority, error) {
	return loadSpec(dir, proxySpec(domains))
}

// LoadLAN reads the LAN CA from dir, creating it on first use, as Load
// does. A new LAN CA may sign for localhost, loopback addresses and names:
// host names (with their subdomains), addresses and address ranges. The
// names of an existing LAN CA stay as they were when it was created.
func LoadLAN(dir string, names []string) (*Authority, error) {
	sp, err := lanSpec(names)
	if err != nil {
		return nil, err
	}
	return loadSpec(dir, sp)
}

// Rotate replaces the proxy CA in dir with a freshly generated one using a
// staged generation switch (ca.next/ and ca.prev/). The previous pair is kept
// in ca.prev/ until the next rotation.
func Rotate(dir string, domains ...string) (*Authority, error) {
	return rotateSpec(dir, proxySpec(domains), nil)
}

// RotateLAN replaces the LAN CA in dir with a freshly generated one using a
// staged generation switch (lan-ca.next/ and lan-ca.prev/). The previous pair
// is kept in lan-ca.prev/ until the next rotation.
func RotateLAN(dir string, names []string) (*Authority, error) {
	sp, err := lanSpec(names)
	if err != nil {
		return nil, err
	}
	return rotateSpec(dir, sp, nil)
}

// Exists reports whether dir holds the LAN CA's certificate (lan true)
// or the proxy CA's.
func Exists(dir string, lan bool) bool {
	name := CertFile
	if lan {
		name = LANCertFile
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

// Remove deletes the LAN CA (lan true) or the proxy CA from dir, so that
// the next Load or LoadLAN creates a new one. The certificate goes first,
// so that a half-removed CA is reported as one, never used.
func Remove(dir string, lan bool) error {
	certFile, keyFile := CertFile, KeyFile
	if lan {
		certFile, keyFile = LANCertFile, LANKeyFile
	}
	for _, f := range []string{certFile, keyFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("tlsca: %w", err)
		}
	}
	return nil
}

var errNoKey = errors.New("tlsca: " + KeyFile + " holds no key: make a new one with weistack ca rotate")

// Prove returns what only somebody who can read the key of the proxy CA in
// dir can make of claim. It says nothing about the key.
func Prove(dir, claim string) (string, error) {
	key, err := os.ReadFile(filepath.Join(dir, KeyFile)) //nolint:gosec // the directory is configured by whoever runs WeiStack
	if err != nil {
		return "", fmt.Errorf("tlsca: %w", err)
	}
	// A stop while it was written leaves an empty file, which anybody knows.
	if b, _ := pem.Decode(key); b == nil {
		return "", errNoKey
	} else if _, err := x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
		return "", errNoKey
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("weistack proof\x00" + claim))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func loadSpec(dir string, sp spec) (*Authority, error) {
	if dir == "" {
		return generate(sp)
	}
	return load(dir, sp, createWait)
}

func load(dir string, sp spec, wait time.Duration) (*Authority, error) {
	certPath, keyPath := filepath.Join(dir, sp.certFile), filepath.Join(dir, sp.keyFile)
	nextPath, prevPath := filepath.Join(dir, sp.nextDir), filepath.Join(dir, sp.prevDir)
	half := fmt.Errorf("tlsca: %s holds only half of a CA (%s or %s is missing); delete both to create a new one", dir, sp.certFile, sp.keyFile)

	// Reconcile interrupted rotations before attempting normal load or create.
	if hasGenerationState(nextPath, prevPath) {
		return reconcile(dir, sp)
	}

	deadline := time.Now().Add(wait)
	for {
		// The certificate first: once it exists, the key is complete.
		certPEM, certErr := os.ReadFile(certPath) //nolint:gosec // operator-chosen directory
		keyPEM, keyErr := os.ReadFile(keyPath)    //nolint:gosec // operator-chosen directory
		certMissing, keyMissing := errors.Is(certErr, os.ErrNotExist), errors.Is(keyErr, os.ErrNotExist)
		switch {
		case certErr == nil && keyErr == nil:
			return parse(certPEM, keyPEM)
		case certErr != nil && !certMissing:
			return nil, fmt.Errorf("tlsca: reading %s: %w", certPath, certErr)
		case keyErr != nil && !keyMissing:
			return nil, fmt.Errorf("tlsca: reading %s: %w", keyPath, keyErr)
		case !certMissing: // a certificate without its key
			return nil, half
		case keyMissing:
			a, err := create(dir, sp)
			if !errors.Is(err, errClaimed) {
				return a, err
			}
		}
		// A key without its certificate: another process is creating the
		// CA, or one died while doing so.
		if time.Now().After(deadline) {
			return nil, half
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func hasGenerationState(nextPath, prevPath string) bool {
	for _, p := range []string{nextPath, prevPath} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// loadValidPair reads and validates a CA pair in baseDir. It returns the
// parsed Authority, raw cert/key PEM bytes, and any validation/read error.
func loadValidPair(baseDir string, sp spec) (auth *Authority, certPEM, keyPEM []byte, err error) {
	certPath := filepath.Join(baseDir, sp.certFile)
	keyPath := filepath.Join(baseDir, sp.keyFile)
	certPEM, certErr := os.ReadFile(certPath) //nolint:gosec // operator-chosen directory
	keyPEM, keyErr := os.ReadFile(keyPath)    //nolint:gosec // operator-chosen directory
	certMissing := errors.Is(certErr, os.ErrNotExist)
	keyMissing := errors.Is(keyErr, os.ErrNotExist)
	switch {
	case certMissing && keyMissing:
		return nil, nil, nil, os.ErrNotExist
	case certMissing:
		return nil, nil, nil, fmt.Errorf("holds only half of a CA (%s is missing)", sp.certFile)
	case keyMissing:
		return nil, nil, nil, fmt.Errorf("holds only half of a CA (%s is missing)", sp.keyFile)
	case certErr != nil:
		return nil, nil, nil, fmt.Errorf("reading %s: %w", certPath, certErr)
	case keyErr != nil:
		return nil, nil, nil, fmt.Errorf("reading %s: %w", keyPath, keyErr)
	}
	auth, err = parse(certPEM, keyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	return auth, certPEM, keyPEM, nil
}

// reconcile recovers from an interrupted CA rotation using pair validity:
// live pair if valid, else nextDir if valid (finish the switch), else prevDir
// if valid (restore it), else split nextDir+live if valid, else refuse naming
// every candidate and why it failed.
func reconcile(dir string, sp spec) (*Authority, error) {
	nextPath := filepath.Join(dir, sp.nextDir)
	prevPath := filepath.Join(dir, sp.prevDir)

	// 1. Live pair.
	liveAuth, _, _, liveErr := loadValidPair(dir, sp)
	if liveErr == nil {
		return liveAuth, nil
	}

	// 2. ca.next/ pair (finish the switch).
	nextAuth, nextCert, nextKey, nextErr := loadValidPair(nextPath, sp)
	if nextErr == nil {
		// Preserve any remaining half of the old live pair into prevDir if
		// prevDir exists and is missing that file.
		if _, statErr := os.Stat(prevPath); statErr == nil {
			for _, name := range []string{sp.certFile, sp.keyFile} {
				liveFile := filepath.Join(dir, name)
				prevFile := filepath.Join(prevPath, name)
				if _, err := os.Stat(liveFile); err == nil {
					if _, pErr := os.Stat(prevFile); errors.Is(pErr, os.ErrNotExist) {
						_ = os.Rename(liveFile, prevFile)
						_ = syncDir(prevPath)
						_ = syncDir(dir)
					}
				}
			}
		}
		if err := installPairAtomic(dir, sp, nextCert, nextKey); err != nil {
			return nil, fmt.Errorf("tlsca: finishing switch from %s: %w", sp.nextDir, err)
		}
		_ = os.RemoveAll(nextPath)
		_ = syncDir(dir)
		return nextAuth, nil
	}

	// 3. ca.prev/ pair (restore it, keeping ca.prev/ intact).
	prevAuth, prevCert, prevKey, prevErr := loadValidPair(prevPath, sp)
	if prevErr == nil {
		if err := installPairAtomic(dir, sp, prevCert, prevKey); err != nil {
			return nil, fmt.Errorf("tlsca: restoring from %s: %w", sp.prevDir, err)
		}
		_ = os.RemoveAll(nextPath)
		_ = syncDir(dir)
		return prevAuth, nil
	}

	// 4. Split switch with no valid prevDir (e.g. crash between moving key
	// and cert out of ca.next/ during a first rotation).
	if splitAuth, splitCert, splitKey, ok := trySplitNextPair(dir, nextPath, sp); ok {
		if err := installPairAtomic(dir, sp, splitCert, splitKey); err != nil {
			return nil, fmt.Errorf("tlsca: finishing split switch from %s: %w", sp.nextDir, err)
		}
		_ = os.RemoveAll(nextPath)
		_ = syncDir(dir)
		return splitAuth, nil
	}

	return nil, fmt.Errorf(
		"tlsca: no valid CA pair in %s (live: %w; %s: %w; %s: %w)",
		dir, liveErr, sp.nextDir, nextErr, sp.prevDir, prevErr,
	)
}

func trySplitNextPair(dir, nextPath string, sp spec) (auth *Authority, certPEM, keyPEM []byte, ok bool) {
	liveCertPath := filepath.Join(dir, sp.certFile)
	liveKeyPath := filepath.Join(dir, sp.keyFile)
	nextCertPath := filepath.Join(nextPath, sp.certFile)
	nextKeyPath := filepath.Join(nextPath, sp.keyFile)

	_, liveCertErr := os.Stat(liveCertPath)
	_, liveKeyErr := os.Stat(liveKeyPath)
	_, nextCertErr := os.Stat(nextCertPath)
	_, nextKeyErr := os.Stat(nextKeyPath)

	// Case A: key already moved to live (live has key only, next has cert only).
	if errors.Is(liveCertErr, os.ErrNotExist) && liveKeyErr == nil &&
		nextCertErr == nil && errors.Is(nextKeyErr, os.ErrNotExist) {
		liveKey, kErr := os.ReadFile(liveKeyPath)   //nolint:gosec // operator-chosen directory
		nextCert, cErr := os.ReadFile(nextCertPath) //nolint:gosec // operator-chosen directory
		if kErr == nil && cErr == nil {
			if a, err := parse(nextCert, liveKey); err == nil {
				return a, nextCert, liveKey, true
			}
		}
	}
	// Case B: cert already moved to live (live has cert only, next has key only).
	if liveCertErr == nil && errors.Is(liveKeyErr, os.ErrNotExist) &&
		errors.Is(nextCertErr, os.ErrNotExist) && nextKeyErr == nil {
		liveCert, cErr := os.ReadFile(liveCertPath) //nolint:gosec // operator-chosen directory
		nextKey, kErr := os.ReadFile(nextKeyPath)   //nolint:gosec // operator-chosen directory
		if cErr == nil && kErr == nil {
			if a, err := parse(liveCert, nextKey); err == nil {
				return a, liveCert, nextKey, true
			}
		}
	}
	return nil, nil, nil, false
}

func installPairAtomic(dir string, sp spec, certPEM, keyPEM []byte) error {
	if err := writeAtomicFile(filepath.Join(dir, sp.keyFile), keyPEM, 0o600); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(dir, sp.certFile), certPEM, 0o644); err != nil { //nolint:gosec // public certificate
		return err
	}
	return syncDir(dir)
}

func writeAtomicFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".tlsca-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := writeAndClose(tmp, data); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

func writeExactFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm) //nolint:gosec // operator-chosen directory
	if err != nil {
		return err
	}
	if err := writeAndClose(f, data); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir) //nolint:gosec // operator-chosen directory
	if err != nil {
		return err
	}
	serr := f.Sync()
	cerr := f.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

// rotateSpec performs a staged CA rotation into sp.nextDir, moves any existing
// live pair into sp.prevDir, and renames the new pair into place with directory
// fsyncs after each step. afterStep is an optional test hook for crash testing.
func rotateSpec(dir string, sp spec, afterStep func(step string) error) (*Authority, error) {
	if dir == "" {
		return generate(sp)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tlsca: creating %s: %w", dir, err)
	}

	nextPath := filepath.Join(dir, sp.nextDir)
	prevPath := filepath.Join(dir, sp.prevDir)
	liveCert := filepath.Join(dir, sp.certFile)
	liveKey := filepath.Join(dir, sp.keyFile)

	// Reconcile any interrupted prior rotation first if the live pair is broken.
	if hasGenerationState(nextPath, prevPath) {
		if _, _, _, liveErr := loadValidPair(dir, sp); liveErr != nil {
			if _, err := reconcile(dir, sp); err != nil {
				return nil, err
			}
		}
	}

	a, err := generate(sp)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Stage new pair in ca.next/.
	if err := os.RemoveAll(nextPath); err != nil {
		return nil, fmt.Errorf("tlsca: clearing %s: %w", nextPath, err)
	}
	if err := os.MkdirAll(nextPath, 0o700); err != nil {
		return nil, fmt.Errorf("tlsca: creating %s: %w", nextPath, err)
	}
	nextKeyPath := filepath.Join(nextPath, sp.keyFile)
	nextCertPath := filepath.Join(nextPath, sp.certFile)

	if err := writeExactFile(nextKeyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("tlsca: staging key: %w", err)
	}
	if afterStep != nil {
		if err := afterStep("write-next-key"); err != nil {
			return nil, err
		}
	}
	if err := writeExactFile(nextCertPath, a.certPEM, 0o644); err != nil { //nolint:gosec // public certificate
		return nil, fmt.Errorf("tlsca: staging certificate: %w", err)
	}
	if afterStep != nil {
		if err := afterStep("write-next-cert"); err != nil {
			return nil, err
		}
	}
	if err := syncDir(nextPath); err != nil {
		return nil, fmt.Errorf("tlsca: syncing %s: %w", nextPath, err)
	}
	if afterStep != nil {
		if err := afterStep("sync-next-dir"); err != nil {
			return nil, err
		}
	}

	// Move existing live pair (if any) into ca.prev/.
	_, certStatErr := os.Stat(liveCert)
	_, keyStatErr := os.Stat(liveKey)
	hasLiveCert := certStatErr == nil
	hasLiveKey := keyStatErr == nil
	if hasLiveCert || hasLiveKey {
		if err := os.RemoveAll(prevPath); err != nil {
			return nil, fmt.Errorf("tlsca: clearing %s: %w", prevPath, err)
		}
		if err := os.MkdirAll(prevPath, 0o700); err != nil {
			return nil, fmt.Errorf("tlsca: creating %s: %w", prevPath, err)
		}
		if hasLiveCert {
			if err := os.Rename(liveCert, filepath.Join(prevPath, sp.certFile)); err != nil {
				return nil, fmt.Errorf("tlsca: archiving %s: %w", sp.certFile, err)
			}
			if err := syncDir(prevPath); err != nil {
				return nil, fmt.Errorf("tlsca: syncing %s: %w", prevPath, err)
			}
			if err := syncDir(dir); err != nil {
				return nil, fmt.Errorf("tlsca: syncing %s: %w", dir, err)
			}
			if afterStep != nil {
				if err := afterStep("move-live-cert-to-prev"); err != nil {
					return nil, err
				}
			}
		}
		if hasLiveKey {
			if err := os.Rename(liveKey, filepath.Join(prevPath, sp.keyFile)); err != nil {
				return nil, fmt.Errorf("tlsca: archiving %s: %w", sp.keyFile, err)
			}
			if err := syncDir(prevPath); err != nil {
				return nil, fmt.Errorf("tlsca: syncing %s: %w", prevPath, err)
			}
			if err := syncDir(dir); err != nil {
				return nil, fmt.Errorf("tlsca: syncing %s: %w", dir, err)
			}
			if afterStep != nil {
				if err := afterStep("move-live-key-to-prev"); err != nil {
					return nil, err
				}
			}
		}
	}

	// Rename new pair from ca.next/ into place, fsyncing dir after each rename.
	if err := os.Rename(nextKeyPath, liveKey); err != nil {
		return nil, fmt.Errorf("tlsca: installing key: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("tlsca: syncing %s: %w", dir, err)
	}
	if afterStep != nil {
		if err := afterStep("move-next-key-to-live"); err != nil {
			return nil, err
		}
	}
	if err := os.Rename(nextCertPath, liveCert); err != nil {
		return nil, fmt.Errorf("tlsca: installing certificate: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("tlsca: syncing %s: %w", dir, err)
	}
	if afterStep != nil {
		if err := afterStep("move-next-cert-to-live"); err != nil {
			return nil, err
		}
	}

	// Clean up empty ca.next/; keep ca.prev/ until the next rotation.
	if err := os.Remove(nextPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("tlsca: removing %s: %w", nextPath, err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("tlsca: syncing %s: %w", dir, err)
	}
	if afterStep != nil {
		if err := afterStep("remove-next-dir"); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func newAuthority(cert *x509.Certificate, certPEM []byte, key crypto.Signer) (*Authority, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlsca: generating key: %w", err)
	}
	return &Authority{cert: cert, certPEM: certPEM, key: key, leafKey: leafKey, now: time.Now, leaves: map[string]*tls.Certificate{}}, nil
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func generate(sp spec) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlsca: generating CA key: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: sp.commonName, Organization: []string{"WeiStack"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		// RFC 5280 says name constraints MUST be critical, so a client
		// that cannot check them refuses the CA rather than ignores them.
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         sp.domains,
		PermittedIPRanges:           sp.ranges,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tlsca: creating CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return newAuthority(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key)
}

func parse(certPEM, keyPEM []byte) (*Authority, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("tlsca: the CA files are not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tlsca: parsing CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("tlsca: the CA certificate is not a CA")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tlsca: parsing CA key: %w", err)
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("tlsca: the CA key cannot sign")
	}
	eq, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(key.Public()) {
		return nil, errors.New("tlsca: the CA certificate and key do not match")
	}
	return newAuthority(cert, certPEM, key)
}

// create makes a new CA in dir. The key file is created exclusively, so
// of several processes starting at once only one creates the CA; the
// others get errClaimed. The certificate is renamed into place last, so a
// reader that finds it also finds the whole key.
func create(dir string, sp spec) (*Authority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tlsca: creating %s: %w", dir, err)
	}
	a, err := generate(sp)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, sp.keyFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-chosen directory
	if errors.Is(err, os.ErrExist) {
		return nil, errClaimed
	}
	if err != nil {
		return nil, fmt.Errorf("tlsca: saving key: %w", err)
	}
	if err := writeAndClose(f, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, fmt.Errorf("tlsca: saving key: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".ca-*.pem")
	if err != nil {
		return nil, fmt.Errorf("tlsca: saving certificate: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fails harmlessly once renamed
	if err := writeAndClose(tmp, a.certPEM); err != nil {
		return nil, fmt.Errorf("tlsca: saving certificate: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { //nolint:gosec // a public certificate
		return nil, fmt.Errorf("tlsca: saving certificate: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, sp.certFile)); err != nil {
		return nil, fmt.Errorf("tlsca: saving certificate: %w", err)
	}
	return a, nil
}

func writeAndClose(f *os.File, data []byte) error {
	_, werr := f.Write(data)
	serr := f.Sync()
	return errors.Join(werr, serr, f.Close())
}

// CertPEM returns the CA certificate, for clients to trust.
func (a *Authority) CertPEM() []byte { return a.certPEM }

// Pool returns a pool holding the CA, for tests and in-process clients.
func (a *Authority) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}

// Certificate returns a certificate for host, issuing it on first use. A
// constrained CA refuses hosts outside its constraints, whose
// certificates every client would reject.
func (a *Authority) Certificate(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, errors.New("tlsca: no host name")
	}
	if !a.Permits(host) {
		return nil, fmt.Errorf("tlsca: the CA does not sign for %s (it signs for %s)", host, strings.Join(a.Names(), ", "))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaves[host]; ok && a.now().Before(c.Leaf.NotAfter.Add(-time.Hour)) {
		return c, nil
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := a.now()
	notAfter := now.Add(leafValidity)
	if notAfter.After(a.cert.NotAfter) {
		notAfter = a.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		// An address goes only in the subject alternative name, with an
		// empty subject (RFC 5280 4.1.2.6). OpenSSL checks a common name
		// that looks like a host name against the CA's DNS name
		// constraints, and an address is under none of them, so a
		// common name would make curl, Python and every other OpenSSL
		// client refuse the certificate.
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.Subject = pkix.Name{CommonName: host}
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, fmt.Errorf("tlsca: issuing a certificate for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: a.leafKey, Leaf: leaf}
	a.leaves[host] = c
	return c, nil
}

// ServerConfig returns a TLS configuration that presents a certificate
// for the name the client asks for, or for fallback when it sends none.
func (a *Authority) ServerConfig(fallback string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = fallback
			}
			return a.Certificate(name)
		},
	}
}

// permittedDomains are domains, lower case, without duplicates.
func permittedDomains(domains []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range domains {
		d = strings.ToLower(strings.Trim(d, "."))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// Names are the names and address ranges the CA may sign for, or "any
// name" for an unconstrained CA.
func (a *Authority) Names() []string {
	if !a.Constrained() {
		return []string{"any name"}
	}
	out := append([]string(nil), a.cert.PermittedDNSDomains...)
	for _, r := range a.cert.PermittedIPRanges {
		out = append(out, r.String())
	}
	return out
}

// Broad reports whether a proxy CA may sign for more than a new one for
// domains would: a CA created before v0.3, which has no constraints, or
// before v0.7, which also permits local names (.local, .lan, .internal,
// home.arpa) and private address ranges.
func (a *Authority) Broad(domains ...string) bool {
	if !a.Constrained() {
		return true
	}
	want := proxySpec(domains)
	allowed := map[string]bool{}
	for _, d := range want.domains {
		allowed[d] = true
	}
	for _, d := range a.cert.PermittedDNSDomains {
		if !allowed[strings.ToLower(strings.Trim(d, "."))] {
			return true
		}
	}
	ranges := map[string]bool{}
	for _, r := range want.ranges {
		ranges[r.String()] = true
	}
	for _, r := range a.cert.PermittedIPRanges {
		if !ranges[r.String()] {
			return true
		}
	}
	return false
}

// Constrained reports whether the CA is limited by name constraints, as
// every CA created since v0.3 is.
func (a *Authority) Constrained() bool {
	return len(a.cert.PermittedDNSDomains) > 0 || len(a.cert.PermittedIPRanges) > 0
}

// CertPermits reports whether cert may sign for host, a name or an
// address. A certificate with no name constraints signs for anything.
func CertPermits(cert *x509.Certificate, host string) bool {
	if cert == nil {
		return false
	}
	if len(cert.PermittedDNSDomains) == 0 && len(cert.PermittedIPRanges) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range cert.PermittedIPRanges {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range cert.PermittedDNSDomains {
		// As RFC 5280 and crypto/x509 read them: "example.com" is the
		// domain and its subdomains, ".example.com" only its subdomains.
		if strings.HasPrefix(d, ".") {
			if strings.HasSuffix(host, d) {
				return true
			}
		} else if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// Permits reports whether the CA may sign for host, a name or an
// address. An unconstrained CA signs for anything.
func (a *Authority) Permits(host string) bool {
	return CertPermits(a.cert, host)
}
