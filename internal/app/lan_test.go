package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

const lanProject = "0123456789abcdef0123456789abcdef"

type lanInstance struct {
	main, lan string
	tlsDir    string
	// pool trusts both CAs, as a client of -lan does; proxyPool and
	// lanPool trust one each.
	pool, proxyPool, lanPool *x509.CertPool
}

// startLAN starts WeiStack with -lan in accept mode, so that whatever the
// LAN listener checks, it checks because of -lan.
func startLAN(t *testing.T, extra map[string]string) lanInstance {
	t.Helper()
	return startLANIn(t, t.TempDir(), extra)
}

// startLANIn is startLAN with the CAs in tls.
func startLANIn(t *testing.T, tls string, extra map[string]string) lanInstance {
	t.Helper()
	env := map[string]string{
		"WEISTACK_PORT": "0", "WEISTACK_LAN": "1", "WEISTACK_LAN_PORT": "0", "WEISTACK_TLS_DIR": tls,
		"WEISTACK_LIFECYCLE_DELAY": "0", "WEISTACK_PROJECT_ID": lanProject,
		"WEISTACK_ADMIN_ACCESS_KEY": testAdmin.AccessKey, "WEISTACK_ADMIN_SECRET_KEY": testAdmin.SecretKey,
	}
	for k, v := range extra {
		env[k] = v
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready, lanReady := make(chan net.Addr, 1), make(chan net.Addr, 1)
	go func() {
		done <- Run(ctx, Env{
			Getenv: func(k string) string { return env[k] }, Stdout: io.Discard, Stderr: io.Discard,
			OnReady: func(a net.Addr) { ready <- a }, OnLAN: func(a net.Addr) { lanReady <- a },
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("emulator stopped with %v", err)
		}
	})
	var inst lanInstance
	select {
	case a := <-ready:
		inst.main = a.String()
	case err := <-done:
		t.Fatalf("emulator exited: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("emulator did not become ready")
	}
	_, port, _ := net.SplitHostPort((<-lanReady).String())
	inst.lan = net.JoinHostPort("127.0.0.1", port)
	inst.tlsDir = tls
	inst.pool, inst.proxyPool, inst.lanPool = x509.NewCertPool(), x509.NewCertPool(), x509.NewCertPool()
	for _, f := range []struct {
		name string
		pool *x509.CertPool
	}{{"ca.pem", inst.proxyPool}, {"lan-ca.pem", inst.lanPool}} {
		pem, err := os.ReadFile(filepath.Join(tls, f.name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		f.pool.AppendCertsFromPEM(pem)
		inst.pool.AppendCertsFromPEM(pem)
	}
	return inst
}

func (i lanInstance) client() *http.Client {
	return poolClient(i.pool)
}

func poolClient(pool *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

// do sends a request, signed as the administrator if sign is set.
func lanDo(t *testing.T, c *http.Client, method, target string, sign bool) int {
	t.Helper()
	r, err := http.NewRequestWithContext(context.Background(), method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sign {
		sigcheck.SignSDKHMAC(r, testAdmin.AccessKey, testAdmin.SecretKey, r.URL.Path, nil, time.Now())
	}
	res, err := c.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

func TestLAN(t *testing.T) {
	t.Parallel()
	inst := startLAN(t, nil)
	c := inst.client()
	_, port, _ := net.SplitHostPort(inst.lan)
	vpcs := "/vpc/v1/" + lanProject + "/vpcs"

	for _, tc := range []struct {
		name, method, target string
		sign                 bool
		want                 int
	}{
		{"health by IP, without a server name", http.MethodGet, "https://" + inst.lan + "/_weistack/health", false, http.StatusOK},
		{"health by name", http.MethodGet, "https://localhost:" + port + "/_weistack/health", false, http.StatusOK},
		{"the CA stays open", http.MethodGet, "https://" + inst.lan + "/_weistack/ca", false, http.StatusOK},
		{"the LAN CA stays open", http.MethodGet, "https://" + inst.lan + "/_weistack/lan-ca", false, http.StatusOK},
		{"a service, unsigned, in accept mode", http.MethodGet, "https://" + inst.lan + vpcs, false, http.StatusUnauthorized},
		{"a service, signed", http.MethodGet, "https://" + inst.lan + vpcs, true, http.StatusOK},
		{"the admin API, unsigned", http.MethodGet, "https://" + inst.lan + "/_weistack/services", false, http.StatusUnauthorized},
		{"the admin API, signed", http.MethodGet, "https://" + inst.lan + "/_weistack/services", true, http.StatusOK},
		{"state is local only", http.MethodGet, "https://" + inst.lan + "/_weistack/state", true, http.StatusForbidden},
		{"reset is local only", http.MethodPost, "https://" + inst.lan + "/_weistack/reset", true, http.StatusForbidden},
		{"loopback is unchanged", http.MethodGet, "http://" + inst.main + vpcs, false, http.StatusOK},
		{"loopback state is unchanged", http.MethodGet, "http://" + inst.main + "/_weistack/state", false, http.StatusOK},
		{"plain HTTP on the LAN port", http.MethodGet, "http://" + inst.lan + "/_weistack/health", false, http.StatusBadRequest},
	} {
		if got := lanDo(t, c, tc.method, tc.target, tc.sign); got != tc.want {
			t.Errorf("%s: %s %s = %d, want %d", tc.name, tc.method, tc.target, got, tc.want)
		}
	}

	// Through the LAN port as an HTTPS proxy, the tunnel's requests are
	// the network's too.
	proxied := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "https", Host: inst.lan}),
		TLSClientConfig: &tls.Config{RootCAs: inst.pool},
	}}
	cloud := "https://vpc.ap-southeast-1.myhuaweicloud.com/v1/" + lanProject + "/vpcs"
	if got := lanDo(t, proxied, http.MethodGet, cloud, false); got != http.StatusUnauthorized {
		t.Errorf("unsigned through the LAN proxy = %d, want 401", got)
	}
	if got := lanDo(t, proxied, http.MethodGet, cloud, true); got != http.StatusOK {
		t.Errorf("signed through the LAN proxy = %d, want 200", got)
	}
}

// TestLANHasItsOwnCA: -lan's listener presents certificates from the LAN
// CA, which the proxy CA cannot stand in for, and the proxy CA still
// signs the emulated domains tunnelled through it.
func TestLANHasItsOwnCA(t *testing.T) {
	t.Parallel()
	inst := startLAN(t, nil)
	health := "https://" + inst.lan + "/_weistack/health"
	if _, err := poolClient(inst.proxyPool).Get(health); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a client trusting only the proxy CA: %v", err)
	}
	if got := lanDo(t, poolClient(inst.lanPool), http.MethodGet, health, false); got != http.StatusOK {
		t.Fatalf("a client trusting the LAN CA = %d", got)
	}
	// The LAN CA's certificate is what /_weistack/lan-ca serves.
	res, err := inst.client().Get("https://" + inst.lan + "/_weistack/lan-ca")
	if err != nil {
		t.Fatal(err)
	}
	served, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	onDisk, err := os.ReadFile(filepath.Join(inst.tlsDir, "lan-ca.pem"))
	if err != nil || string(served) != string(onDisk) {
		t.Fatalf("/_weistack/lan-ca does not serve lan-ca.pem (%v)", err)
	}
	// Through the LAN listener as a proxy, a client trusting only the
	// LAN CA refuses the emulated domains: those are the proxy CA's.
	proxied := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "https", Host: inst.lan}),
		TLSClientConfig: &tls.Config{RootCAs: inst.lanPool},
	}}
	if _, err := proxied.Get("https://vpc.ap-southeast-1.myhuaweicloud.com/v1/" + lanProject + "/vpcs"); err == nil {
		t.Fatal("the LAN CA signed an emulated domain")
	}
}

// TestLANSignsEmulatedHostsWithTheProxyCA: a client that calls an
// emulated host name on the -lan port directly, as the OBS SDK does, gets
// the proxy CA's certificate; a name neither CA signs gets none.
func TestLANSignsEmulatedHostsWithTheProxyCA(t *testing.T) {
	t.Parallel()
	inst := startLAN(t, nil)
	handshake := func(name string, roots *x509.CertPool) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", inst.lan,
			&tls.Config{ServerName: name, RootCAs: roots})
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	const obs = "obs.ap-southeast-1.myhuaweicloud.com"
	if err := handshake(obs, inst.proxyPool); err != nil {
		t.Fatalf("%s trusting the proxy CA: %v", obs, err)
	}
	if err := handshake(obs, inst.lanPool); err == nil {
		t.Fatalf("the LAN CA signed %s", obs)
	}
	if err := handshake("localhost", inst.lanPool); err != nil {
		t.Fatalf("localhost trusting the LAN CA: %v", err)
	}
	both := x509.NewCertPool()
	both.AppendCertsFromPEM(append(readFile(t, filepath.Join(inst.tlsDir, "ca.pem")), readFile(t, filepath.Join(inst.tlsDir, "lan-ca.pem"))...))
	if err := handshake("example.com", both); err == nil {
		t.Fatal("-lan presented a certificate for example.com")
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestLANKeepsAPreV07CA: after an upgrade, -lan keeps presenting the CA
// that other machines already trust, until it is rotated.
func TestLANKeepsAPreV07CA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeBroadCA(t, dir)
	inst := startLANIn(t, dir, nil)
	if _, err := os.Stat(filepath.Join(dir, "lan-ca.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a LAN CA was created beside a pre-v0.7 CA: %v", err)
	}
	if got := lanDo(t, poolClient(inst.proxyPool), http.MethodGet, "https://"+inst.lan+"/_weistack/health", false); got != http.StatusOK {
		t.Fatalf("a client trusting the old CA = %d", got)
	}
}

// writeBroadCA writes a CA as WeiStack v0.3 to v0.6 created them: local
// names and private ranges permitted.
func writeBroadCA(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var ranges []*net.IPNet
	for _, c := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		ranges = append(ranges, n)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "WeiStack local CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"myhuaweicloud.com", "localhost", "local", "lan", "internal", "home.arpa"},
		PermittedIPRanges:           ranges,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLANRefusesOtherClients(t *testing.T) {
	t.Parallel()
	inst := startLAN(t, map[string]string{"WEISTACK_LAN_CLIENTS": "10.0.0.0/8"})
	_, err := inst.client().Get("https://" + inst.lan + "/_weistack/health")
	if err == nil {
		t.Fatal("a client outside -lan-clients was served")
	}
	if strings.Contains(err.Error(), "certificate") {
		t.Fatalf("refused with a certificate error, not a closed connection: %v", err)
	}
}
