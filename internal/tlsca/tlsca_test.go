package tlsca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func verify(t *testing.T, a *Authority, host string) *x509.Certificate {
	t.Helper()
	c, err := a.Certificate(host)
	if err != nil {
		t.Fatalf("Certificate(%s): %v", host, err)
	}
	if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: a.Pool()}); err != nil {
		t.Fatalf("certificate for %s does not verify against the CA: %v", host, err)
	}
	return c.Leaf
}

func TestIssueAndVerify(t *testing.T) {
	t.Parallel()
	a, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"vpc.ap-southeast-1.myhuaweicloud.com", "my-bucket.obs.af-south-1.myhuaweicloud.com", "127.0.0.1"} {
		leaf := verify(t, a, h)
		if leaf.NotAfter.Sub(leaf.NotBefore) > leafValidity+2*time.Hour {
			t.Errorf("%s: validity %s is too long for clients", h, leaf.NotAfter.Sub(leaf.NotBefore))
		}
	}
	// Names are case-insensitive and cached.
	first, _ := a.Certificate("VPC.ap-southeast-1.myhuaweicloud.com.")
	second, _ := a.Certificate("vpc.ap-southeast-1.myhuaweicloud.com")
	if first != second {
		t.Error("the same host was issued two certificates")
	}
	// A certificate for one host does not cover another.
	c, _ := a.Certificate("vpc.ap-southeast-1.myhuaweicloud.com")
	if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: "ecs.ap-southeast-1.myhuaweicloud.com", Roots: a.Pool()}); err == nil {
		t.Error("a certificate verified for the wrong host")
	}
	if _, err := a.Certificate(""); err == nil {
		t.Error("issued a certificate for no host")
	}
}

func TestExpiredLeafIsReissued(t *testing.T) {
	t.Parallel()
	a, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := a.Certificate("vpc.ap-southeast-1.myhuaweicloud.com")
	a.now = func() time.Time { return time.Now().Add(leafValidity) }
	second, _ := a.Certificate("vpc.ap-southeast-1.myhuaweicloud.com")
	if first == second {
		t.Error("an expiring certificate was not reissued")
	}
}

func TestPersistedCAIsReused(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "nested", "tls")
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("CA key file: %v, mode %v", err, info.Mode())
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.CertPEM()) != string(b.CertPEM()) {
		t.Fatal("reloading the directory created a new CA")
	}
	// A certificate issued by the reloaded CA verifies against the first.
	c, _ := b.Certificate("rds.ap-southeast-1.myhuaweicloud.com")
	if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: "rds.ap-southeast-1.myhuaweicloud.com", Roots: a.Pool()}); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(a.CertPEM())
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("CertPEM is not a PEM certificate")
	}
	ca, _ := x509.ParseCertificate(block.Bytes)
	if !ca.IsCA || ca.Subject.CommonName != commonName {
		t.Errorf("CA = %+v", ca.Subject)
	}
}

func TestBrokenCADirectories(t *testing.T) {
	t.Parallel()

	half := t.TempDir()
	if err := os.WriteFile(filepath.Join(half, CertFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(half); err == nil || !strings.Contains(err.Error(), "half") {
		t.Errorf("half a CA: %v", err)
	}

	// A key without its certificate: Load waits for the process creating
	// the CA, then gives up.
	keyOnly := t.TempDir()
	if err := os.WriteFile(filepath.Join(keyOnly, KeyFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(keyOnly, proxySpec(nil), 50*time.Millisecond); err == nil || !strings.Contains(err.Error(), "half") {
		t.Errorf("a key without its certificate: %v", err)
	}

	junk := t.TempDir()
	for _, f := range []string{CertFile, KeyFile} {
		if err := os.WriteFile(filepath.Join(junk, f), []byte("not pem"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(junk); err == nil {
		t.Error("junk CA files were accepted")
	}

	// A leaf certificate where the CA should be.
	a, _ := Load("")
	leaf, _ := a.Certificate("x.myhuaweicloud.com")
	notCA := t.TempDir()
	keyDER, _ := x509.MarshalPKCS8PrivateKey(a.leafKey)
	_ = os.WriteFile(filepath.Join(notCA, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Leaf.Raw}), 0o600)
	_ = os.WriteFile(filepath.Join(notCA, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	if _, err := Load(notCA); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Errorf("a non-CA certificate: %v", err)
	}

	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := Load(filepath.Join(file, "tls")); err == nil {
		t.Error("an unusable directory was accepted")
	}
}

func TestServerConfigUsesSNI(t *testing.T) {
	t.Parallel()
	a, _ := Load("")
	cfg := a.ServerConfig("fallback.myhuaweicloud.com")
	for name, want := range map[string]string{"ims.ap-southeast-1.myhuaweicloud.com": "ims.ap-southeast-1.myhuaweicloud.com", "": "fallback.myhuaweicloud.com"} {
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil || c.Leaf.DNSNames[0] != want {
			t.Errorf("SNI %q: %v, %v", name, c, err)
		}
	}
}

func TestConcurrentIssue(t *testing.T) {
	t.Parallel()
	a, _ := Load("")
	var wg sync.WaitGroup
	certs := make([]*tls.Certificate, 20)
	for i := range certs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			certs[i], _ = a.Certificate("obs.ap-southeast-1.myhuaweicloud.com")
		}()
	}
	wg.Wait()
	for _, c := range certs {
		if c != certs[0] {
			t.Fatal("concurrent requests for one host got different certificates")
		}
	}
}

// Processes starting at once on a new directory agree on one CA.
func TestConcurrentLoadCreatesOneCA(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "tls")
	const n = 8
	pems := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := Load(dir)
			errs[i] = err
			if err == nil {
				pems[i] = a.CertPEM()
			}
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("Load %d: %v", i, errs[i])
		}
		if string(pems[i]) != string(pems[0]) {
			t.Fatalf("Load %d returned a different CA", i)
		}
	}
	b, err := Load(dir)
	if err != nil || string(b.CertPEM()) != string(pems[0]) {
		t.Fatalf("reload: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("the directory holds %d files, want the certificate and the key", len(entries))
	}
}

func TestCertPermitsAgreesWithPermits(t *testing.T) {
	t.Parallel()
	proxyCA, err := Load("", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	lanCA, err := LoadLAN("", []string{"10.0.0.5", "192.168.1.0/24", "fd00::1", "nas.lan", "nas"})
	if err != nil {
		t.Fatal(err)
	}
	unconstrained := &Authority{cert: &x509.Certificate{}}
	dotConstrained := &Authority{cert: &x509.Certificate{PermittedDNSDomains: []string{".sub.example"}}}

	hosts := []string{
		"vpc.ap-southeast-1.myhuaweicloud.com",
		"VPC.AP-SOUTHEAST-1.MYHUAWEICLOUD.COM.",
		"myhuaweicloud.com",
		"api.example.test",
		"localhost",
		"ecs.localhost",
		"127.0.0.1",
		"127.8.9.10",
		"::1",
		"[::1]",
		"example.com",
		"myhuaweicloud.com.evil.example",
		"evilmyhuaweicloud.com",
		"victor-pc",
		"8.8.8.8",
		"2001:db8::1",
		"mypc.local",
		"nas.home.arpa",
		"box.lan",
		"nas.lan",
		"a.nas.lan",
		"nas",
		"svc.internal",
		"192.168.1.5",
		"10.0.0.5",
		"10.0.0.1",
		"172.16.4.4",
		"100.64.1.1",
		"169.254.1.1",
		"fd00::1",
		"fd12::1",
		"fe80::1",
		"sub.example",
		"a.sub.example",
	}

	for _, tc := range []struct {
		name string
		ca   *Authority
	}{
		{"proxy", proxyCA},
		{"lan", lanCA},
		{"unconstrained", unconstrained},
		{"dot-constrained", dotConstrained},
	} {
		for _, h := range hosts {
			got := CertPermits(tc.ca.cert, h)
			want := tc.ca.Permits(h)
			if got != want {
				t.Errorf("%s: CertPermits(%q) = %v, Permits(%q) = %v", tc.name, h, got, h, want)
			}
		}
	}

	if CertPermits(nil, "myhuaweicloud.com") {
		t.Error("CertPermits(nil, ...) = true, want false")
	}
}

func TestParseRejectsMismatchedKeyAndCert(t *testing.T) {
	t.Parallel()
	dirA := t.TempDir()
	dirB := t.TempDir()
	if _, err := Load(dirA); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dirB); err != nil {
		t.Fatal(err)
	}
	certA, err := os.ReadFile(filepath.Join(dirA, CertFile))
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := os.ReadFile(filepath.Join(dirB, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(certA, keyB); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("parse(certA, keyB) = %v, want mismatch error", err)
	}
}

func TestRotateKeepsPrevAndReplacesLive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oldCA, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	newCA, err := Rotate(dir)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if bytes.Equal(oldCA.CertPEM(), newCA.CertPEM()) {
		t.Fatal("Rotate returned the same certificate")
	}
	// Reloading returns newCA and issues verifiable certs.
	reloaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load after Rotate: %v", err)
	}
	if !bytes.Equal(reloaded.CertPEM(), newCA.CertPEM()) {
		t.Fatal("Load after Rotate did not return rotated CA")
	}
	verify(t, reloaded, "vpc.ap-southeast-1.myhuaweicloud.com")

	// ca.next/ is gone; ca.prev/ holds the valid old CA.
	if _, err := os.Stat(filepath.Join(dir, NextDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s removed, err=%v", NextDir, err)
	}
	prevAuth, _, _, err := loadValidPair(filepath.Join(dir, PrevDir), proxySpec(nil))
	if err != nil {
		t.Fatalf("ca.prev/ does not hold a valid pair: %v", err)
	}
	if !bytes.Equal(prevAuth.CertPEM(), oldCA.CertPEM()) {
		t.Error("ca.prev/ cert does not match original CA")
	}
	// Key mode 0600, cert mode 0644.
	if info, err := os.Stat(filepath.Join(dir, KeyFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("live key mode = %v, err=%v; want 0600", info, err)
	}
	if info, err := os.Stat(filepath.Join(dir, CertFile)); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("live cert mode = %v, err=%v; want 0644", info, err)
	}
}

func TestRotateCrashAtEveryStepRecoversValidPair(t *testing.T) {
	t.Parallel()
	steps := []string{
		"write-next-key",
		"write-next-cert",
		"sync-next-dir",
		"move-live-cert-to-prev",
		"move-live-key-to-prev",
		"move-next-key-to-live",
		"move-next-cert-to-live",
		"remove-next-dir",
	}
	errInjected := errors.New("simulated crash")

	for _, crashAt := range steps {
		t.Run("with-existing-ca/"+crashAt, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			oldCA, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}

			_, err = rotateSpec(dir, proxySpec(nil), func(step string) error {
				if step == crashAt {
					return errInjected
				}
				return nil
			})
			if !errors.Is(err, errInjected) {
				t.Fatalf("rotateSpec crash at %s: got err=%v, want %v", crashAt, err, errInjected)
			}

			// Load must reconcile to a complete, valid, usable CA.
			recovered, err := Load(dir)
			if err != nil {
				t.Fatalf("Load after crash at %s failed: %v", crashAt, err)
			}
			verify(t, recovered, "vpc.ap-southeast-1.myhuaweicloud.com")

			// A second Load must return the exact same recovered CA.
			again, err := Load(dir)
			if err != nil {
				t.Fatalf("second Load after crash at %s failed: %v", crashAt, err)
			}
			if !bytes.Equal(recovered.CertPEM(), again.CertPEM()) {
				t.Errorf("second Load differed after crash at %s", crashAt)
			}

			// Verify expected generation choice: before moving live out, live stays oldCA;
			// after moving live out while next is complete, next wins.
			switch crashAt {
			case "write-next-key", "write-next-cert", "sync-next-dir":
				if !bytes.Equal(recovered.CertPEM(), oldCA.CertPEM()) {
					t.Errorf("crash at %s: expected live old CA to stay active", crashAt)
				}
			case "move-live-cert-to-prev", "move-live-key-to-prev", "move-next-cert-to-live", "remove-next-dir":
				if bytes.Equal(recovered.CertPEM(), oldCA.CertPEM()) {
					t.Errorf("crash at %s: expected rotated new CA to be active", crashAt)
				}
			case "move-next-key-to-live":
				// Live has only new key and ca.next has only new cert; ca.prev has complete old CA.
				if !bytes.Equal(recovered.CertPEM(), oldCA.CertPEM()) {
					t.Errorf("crash at %s: expected recovery from ca.prev/", crashAt)
				}
			}
		})
	}

	// Also verify crash mid-switch when rotating an empty directory (no ca.prev/).
	t.Run("fresh-dir/move-next-key-to-live", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		_, err := rotateSpec(dir, proxySpec(nil), func(step string) error {
			if step == "move-next-key-to-live" {
				return errInjected
			}
			return nil
		})
		if !errors.Is(err, errInjected) {
			t.Fatalf("got err=%v, want %v", err, errInjected)
		}
		recovered, err := Load(dir)
		if err != nil {
			t.Fatalf("Load after split fresh rotate failed: %v", err)
		}
		verify(t, recovered, "vpc.ap-southeast-1.myhuaweicloud.com")
	})
}

func TestReconcileMismatchedPairsAndRefusal(t *testing.T) {
	t.Parallel()

	makePair := func(t *testing.T) (certPEM, keyPEM []byte) {
		t.Helper()
		d := t.TempDir()
		if _, err := Load(d); err != nil {
			t.Fatal(err)
		}
		c, err := os.ReadFile(filepath.Join(d, CertFile))
		if err != nil {
			t.Fatal(err)
		}
		k, err := os.ReadFile(filepath.Join(d, KeyFile))
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}

	oldCert, oldKey := makePair(t)
	newCert, newKey := makePair(t)

	cases := []struct {
		name      string
		liveCert  []byte
		liveKey   []byte
		nextCert  []byte
		nextKey   []byte
		prevCert  []byte
		prevKey   []byte
		wantCert  []byte
		wantError bool
	}{
		{
			name:     "old-key-new-cert-recovered-from-next",
			liveCert: newCert, liveKey: oldKey,
			nextCert: newCert, nextKey: newKey,
			prevCert: oldCert, prevKey: oldKey,
			wantCert: newCert,
		},
		{
			name:     "new-key-old-cert-recovered-from-next",
			liveCert: oldCert, liveKey: newKey,
			nextCert: newCert, nextKey: newKey,
			prevCert: oldCert, prevKey: oldKey,
			wantCert: newCert,
		},
		{
			name:     "old-key-new-cert-recovered-from-prev-when-next-invalid",
			liveCert: newCert, liveKey: oldKey,
			nextCert: newCert, nextKey: oldKey, // invalid next
			prevCert: oldCert, prevKey: oldKey,
			wantCert: oldCert,
		},
		{
			name:     "new-key-old-cert-recovered-from-prev-when-no-next",
			liveCert: oldCert, liveKey: newKey,
			prevCert: oldCert, prevKey: oldKey,
			wantCert: oldCert,
		},
		{
			name:     "all-candidates-invalid-refuses-naming-each",
			liveCert: newCert, liveKey: oldKey,
			nextCert: oldCert, nextKey: newKey,
			prevCert: []byte("bad"), prevKey: []byte("bad"),
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeIf := func(base string, cert, key []byte) {
				if cert == nil && key == nil {
					return
				}
				if err := os.MkdirAll(base, 0o700); err != nil {
					t.Fatal(err)
				}
				if cert != nil {
					if err := os.WriteFile(filepath.Join(base, CertFile), cert, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if key != nil {
					if err := os.WriteFile(filepath.Join(base, KeyFile), key, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			writeIf(dir, tc.liveCert, tc.liveKey)
			writeIf(filepath.Join(dir, NextDir), tc.nextCert, tc.nextKey)
			writeIf(filepath.Join(dir, PrevDir), tc.prevCert, tc.prevKey)

			a, err := Load(dir)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected Load to refuse when all candidates are invalid")
				}
				for _, want := range []string{"live:", NextDir + ":", PrevDir + ":", "do not match"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q missing %q", err.Error(), want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			if !bytes.Equal(a.CertPEM(), tc.wantCert) {
				t.Errorf("Load recovered unexpected CA")
			}
			verify(t, a, "vpc.ap-southeast-1.myhuaweicloud.com")
		})
	}
}

// TestProveNeedsAKey: what is left of a key that was not written whole is
// known to everybody.
func TestProveNeedsAKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}
	if p, err := Prove(dir, "x"); err != nil || p == "" {
		t.Fatalf("%q, %v", p, err)
	}
	file := filepath.Join(dir, KeyFile)
	whole, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, left := range []string{"", "\n", string(whole[:20]), string(whole[:len(whole)/2]), "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"} {
		if err := os.WriteFile(file, []byte(left), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err := Prove(dir, "x"); err == nil || p != "" {
			t.Errorf("%q proves %q", left, p)
		}
	}
}
