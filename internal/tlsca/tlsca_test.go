package tlsca

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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
