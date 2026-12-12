package tlsca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// forged reports whether a certificate for host, signed with a's key
// outside the issuing code, as whoever stole the key would, verifies
// against a alone.
func forged(t *testing.T, a *Authority, host string) bool {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: mustSerial(t),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: a.Pool()})
	return err == nil
}

// TestForgedCertificateMatrix: with either CA's key, a forged certificate
// verifies only for the names that CA serves. The proxy CA's reaches no
// intranet name or private address; the LAN CA's reaches only the names
// it was created for.
func TestForgedCertificateMatrix(t *testing.T) {
	t.Parallel()
	proxyCA, err := Load("", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	lanCA, err := LoadLAN("", []string{"nas", "10.1.2.3", "fd00::7", "192.168.50.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	intranet := []string{
		"gitlab.internal", "printer.local", "router.lan", "nas.home.arpa", "intranet",
		"10.20.30.40", "172.16.0.9", "192.168.1.1", "100.64.0.1", "169.254.169.254", "fd12::1", "fe80::1",
	}
	public := []string{"bank.example", "www.google.com", "myhuaweicloud.com.evil.example", "8.8.8.8", "2001:db8::1"}
	for _, tc := range []struct {
		name   string
		a      *Authority
		accept []string
		refuse [][]string
	}{
		{
			name:   "proxy",
			a:      proxyCA,
			accept: []string{"vpc.ap-southeast-1.myhuaweicloud.com", "api.example.test", "localhost", "127.0.0.1", "::1"},
			refuse: [][]string{intranet, public, {"nas", "10.1.2.3"}},
		},
		{
			name:   "lan",
			a:      lanCA,
			accept: []string{"nas", "files.nas", "10.1.2.3", "fd00::7", "192.168.50.9", "localhost", "127.0.0.1", "::1"},
			refuse: [][]string{intranet, public, {"vpc.ap-southeast-1.myhuaweicloud.com", "nas2", "10.1.2.4", "192.168.51.1"}},
		},
	} {
		for _, h := range tc.accept {
			if !forged(t, tc.a, h) {
				t.Errorf("%s CA: a certificate for %s was refused", tc.name, h)
			}
		}
		for _, group := range tc.refuse {
			for _, h := range group {
				if forged(t, tc.a, h) {
					t.Errorf("%s CA: a forged certificate for %s verified", tc.name, h)
				}
			}
		}
	}
}

func TestLANCAIsSeparateAndPersisted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	proxyCA, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if Exists(dir, true) {
		t.Fatal("the LAN CA exists before LoadLAN")
	}
	lanCA, err := LoadLAN(dir, []string{"nas"})
	if err != nil {
		t.Fatal(err)
	}
	if string(lanCA.CertPEM()) == string(proxyCA.CertPEM()) || !Exists(dir, true) || !Exists(dir, false) {
		t.Fatal("the LAN CA is not a CA of its own")
	}
	for _, f := range []string{LANCertFile, LANKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	// The names are fixed when the CA is created.
	again, err := LoadLAN(dir, []string{"other"})
	if err != nil {
		t.Fatal(err)
	}
	if string(again.CertPEM()) != string(lanCA.CertPEM()) || again.Permits("other") || !again.Permits("nas") {
		t.Fatal("LoadLAN did not reuse the LAN CA")
	}

	// Remove makes the next load create a new one; the proxy CA stays.
	if err := Remove(dir, true); err != nil {
		t.Fatal(err)
	}
	if Exists(dir, true) {
		t.Fatal("the LAN CA is still there")
	}
	fresh, err := LoadLAN(dir, []string{"other"})
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.Permits("other") || fresh.Permits("nas") {
		t.Fatalf("new LAN CA names %v", fresh.Names())
	}
	same, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(same.CertPEM()) != string(proxyCA.CertPEM()) {
		t.Fatal("removing the LAN CA changed the proxy CA")
	}
}

func TestLANNamesAreChecked(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"10.0.0.0/33", "nas/8"} {
		if _, err := LoadLAN("", []string{bad}); err == nil {
			t.Errorf("LoadLAN accepted %q", bad)
		}
	}
}

// TestPreV07CAIsBroad: a proxy CA created before v0.7, which permits
// local names and private ranges, keeps working and is reported broad.
func TestPreV07CAIsBroad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: mustSerial(t), Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{DefaultDomain, "localhost", "local", "lan", "internal", "home.arpa"},
		PermittedIPRanges:           mustRanges([]string{"127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "::1/128", "fc00::/7"}),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Broad() {
		t.Error("a pre-v0.7 CA is not reported broad")
	}
	if !a.Permits("printer.local") || !a.Permits("10.1.1.1") {
		t.Error("a pre-v0.7 CA no longer signs for what it did")
	}
	verify(t, a, "printer.local")

	if fresh, err := Load(""); err != nil || fresh.Broad() {
		t.Errorf("a new CA: broad %v, %v", fresh != nil && fresh.Broad(), err)
	}
	// A proxy domain added since the CA was made is not breadth.
	withDomain, err := Load("", "example.test")
	if err != nil || withDomain.Broad("example.test") || !withDomain.Broad() {
		t.Errorf("proxy domains: %v", err)
	}
}
