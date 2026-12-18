package service

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/tlsca"
)

func startRealProxy(t *testing.T, ca *tlsca.Authority, domains []string) string {
	t.Helper()
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyDomains = domains
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	srv, err := server.New(server.Options{
		Config:    cfg,
		ProjectID: "test-project",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:     st,
		Engine:    lifecycle.New(lifecycle.Options{}),
		IDs:       ids.New(),
		Proxy: server.ProxyOptions{
			CA:          ca,
			Domains:     domains,
			Passthrough: server.PassthroughNone,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		ts.Close()
	})
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestProofPassesAgainstRealProxy(t *testing.T) {
	t.Parallel()
	ca, err := tlsca.Load("")
	if err != nil {
		t.Fatal(err)
	}
	addr := startRealProxy(t, ca, []string{tlsca.DefaultDomain})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	host, err := Prove(ctx, Target{
		Addr:    addr,
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return ca.CertPEM(), nil
	})
	if err != nil {
		t.Fatalf("Prove() failed: %v", err)
	}
	if host != "weistack.myhuaweicloud.com" {
		t.Errorf("host = %q, want %q", host, "weistack.myhuaweicloud.com")
	}
}

func TestProofFailsAgainstSquatterSendingGenuineCAInChain(t *testing.T) {
	t.Parallel()
	genuineCA, err := tlsca.Load("")
	if err != nil {
		t.Fatal(err)
	}
	genuineBlock, _ := pem.Decode(genuineCA.CertPEM())
	if genuineBlock == nil {
		t.Fatal("failed to decode genuine CA PEM")
	}
	genuineCert, err := x509.ParseCertificate(genuineBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	// Build a leaf certificate signed by a squatter's own CA key (same Subject
	// as genuineCert, different private key), and include genuineCert.Raw in
	// the TLS chain.
	squatterCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	squatterParent := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               genuineCert.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		PublicKey:             &squatterCAKey.PublicKey,
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "weistack.myhuaweicloud.com"},
		DNSNames:     []string{"weistack.myhuaweicloud.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	forgedLeafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, squatterParent, &leafKey.PublicKey, squatterCAKey)
	if err != nil {
		t.Fatal(err)
	}
	forgedCert := tls.Certificate{
		Certificate: [][]byte{forgedLeafDER, genuineCert.Raw},
		PrivateKey:  leafKey,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				tlsConn := tls.Server(c, &tls.Config{
					Certificates: []tls.Certificate{forgedCert},
					MinVersion:   tls.VersionTLS12,
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				_, _ = io.WriteString(tlsConn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	_, err = Prove(ctx, Target{
		Addr:    ln.Addr().String(),
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return genuineCA.CertPEM(), nil
	})
	if err == nil {
		t.Fatal("Prove() succeeded against squatter without the CA private key")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}
	if !strings.Contains(err.Error(), "is not WeiStack holding its CA key") {
		t.Errorf("err = %q, want CA key refusal message", err.Error())
	}
}

func TestProofFailsWhenOnlyLANCAIsTrusted(t *testing.T) {
	t.Parallel()
	proxyCA, err := tlsca.Load("")
	if err != nil {
		t.Fatal(err)
	}
	addr := startRealProxy(t, proxyCA, []string{tlsca.DefaultDomain})

	// Case 1: standard LAN CA cannot sign for myhuaweicloud.com -> ProofHost refuses immediately.
	lanCA, err := tlsca.LoadLAN("", []string{"127.0.0.1", "box.lan"})
	if err != nil {
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	start := time.Now()
	_, err = Prove(ctx1, Target{
		Addr:    addr,
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return lanCA.CertPEM(), nil
	})
	if err == nil {
		t.Fatal("Prove() succeeded with standard LAN CA")
	}
	if time.Since(start) > time.Second {
		t.Errorf("Prove() retried instead of failing immediately on unpermitted domain (%v)", time.Since(start))
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}

	// Case 2: LAN CA permitting myhuaweicloud.com still does not match the proxy CA key -> handshake fails.
	broadLANCA, err := tlsca.LoadLAN("", []string{tlsca.DefaultDomain})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel2()
	_, err = Prove(ctx2, Target{
		Addr:    addr,
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return broadLANCA.CertPEM(), nil
	})
	if err == nil {
		t.Fatal("Prove() succeeded when trusting only a LAN CA with a different key")
	}
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}
	if !strings.Contains(err.Error(), "is not WeiStack holding its CA key") {
		t.Errorf("err = %q, want CA key refusal message", err.Error())
	}
}

func TestProofFailsOnConnect501(t *testing.T) {
	t.Parallel()
	ca, err := tlsca.Load("")
	if err != nil {
		t.Fatal(err)
	}
	// Proxy with nil CA answers CONNECT with 501 Not Implemented.
	addr := startRealProxy(t, nil, []string{tlsca.DefaultDomain})

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	_, err = Prove(ctx, Target{
		Addr:    addr,
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return ca.CertPEM(), nil
	})
	if err == nil {
		t.Fatal("Prove() succeeded against 501 CONNECT response")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}
	if !strings.Contains(err.Error(), "501") {
		t.Errorf("err = %q, want mention of 501 status", err.Error())
	}
}

func TestProofFailsOnSilentServerDeadline(t *testing.T) {
	t.Parallel()
	ca, err := tlsca.Load("")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				<-done
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = Prove(ctx, Target{
		Addr:    ln.Addr().String(),
		Domains: []string{tlsca.DefaultDomain},
	}, func() ([]byte, error) {
		return ca.CertPEM(), nil
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Prove() succeeded against silent server")
	}
	if elapsed > 2*time.Second {
		t.Errorf("Prove() took %v, expected deadline to bound it", elapsed)
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}
	if !strings.Contains(err.Error(), "is not WeiStack holding its CA key") {
		t.Errorf("err = %q, want CA key refusal message", err.Error())
	}
}

func TestProofRetriesUntilCAAppears(t *testing.T) {
	t.Parallel()
	ca, err := tlsca.Load("", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	addr := startRealProxy(t, ca, []string{tlsca.DefaultDomain, "example.test"})

	bypass, err := hostpattern.Compile("*.myhuaweicloud.com")
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	host, err := Prove(ctx, Target{
		Addr:    addr,
		Domains: []string{tlsca.DefaultDomain, "example.test"},
		Bypass:  []*hostpattern.Pattern{bypass},
	}, func() ([]byte, error) {
		if calls.Add(1) < 3 {
			return nil, os.ErrNotExist
		}
		return ca.CertPEM(), nil
	})
	if err != nil {
		t.Fatalf("Prove() failed: %v", err)
	}
	if host != "weistack.example.test" {
		t.Errorf("host = %q, want %q", host, "weistack.example.test")
	}
	if got := calls.Load(); got < 3 {
		t.Errorf("readCA called %d times, want >= 3", got)
	}
}

func TestProofHostAndCertFingerprint(t *testing.T) {
	t.Parallel()
	ca, err := tlsca.Load("", "alt.test")
	if err != nil {
		t.Fatal(err)
	}

	// ProofHost skips bypassed domain and returns the next permitted one.
	bypass, err := hostpattern.Compile("weistack.myhuaweicloud.com")
	if err != nil {
		t.Fatal(err)
	}
	host, err := ProofHost(ca.CertPEM(), []string{tlsca.DefaultDomain, "alt.test"}, []*hostpattern.Pattern{bypass})
	if err != nil {
		t.Fatalf("ProofHost() failed: %v", err)
	}
	if host != "weistack.alt.test" {
		t.Errorf("host = %q, want %q", host, "weistack.alt.test")
	}

	// No permitted domain returns KindData with exact §9.9 message.
	_, err = ProofHost(ca.CertPEM(), []string{"unpermitted.example"}, nil)
	if err == nil {
		t.Fatal("ProofHost() succeeded for unpermitted domain")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error with KindData", err, err)
	}
	wantMsg := "no domain the proxy intercepts and the CA may sign is left to prove the server's identity (-proxy-domains, -proxy-bypass; or run ca rotate -service)"
	if err.Error() != wantMsg {
		t.Errorf("err = %q, want %q", err.Error(), wantMsg)
	}

	// CertFingerprint formats SHA-256 of DER bytes as colon-separated uppercase hex.
	fp, err := CertFingerprint(ca.CertPEM())
	if err != nil {
		t.Fatalf("CertFingerprint() failed: %v", err)
	}
	block, _ := pem.Decode(ca.CertPEM())
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	wantFP := strings.Join(parts, ":")
	if fp != wantFP {
		t.Errorf("CertFingerprint() = %q, want %q", fp, wantFP)
	}
}
