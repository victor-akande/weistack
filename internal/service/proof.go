package service

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/tlsca"
)

const proofRetryInterval = 250 * time.Millisecond

var errNoProofHost = errors.New("no domain the proxy intercepts and the CA may sign is left to prove the server's identity (-proxy-domains, -proxy-bypass; or run ca rotate -service)")

// Target says where the proof goes.
type Target struct {
	Addr    string                 // 127.0.0.1:P or [::1]:P
	Domains []string               // the marker's proxy_domains
	Bypass  []*hostpattern.Pattern // the marker's proxy_bypass, compiled
}

func parseCertPEM(caPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return nil, errors.New("CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing CA certificate: %w", err)
	}
	return cert, nil
}

func proofHostForCert(cert *x509.Certificate, domains []string, bypass []*hostpattern.Pattern) (string, error) {
	for _, d := range domains {
		d = strings.Trim(strings.TrimSpace(d), ".")
		if d == "" {
			continue
		}
		host := "weistack." + d
		if server.Intercepts(domains, bypass, host) && tlsca.CertPermits(cert, host) {
			return host, nil
		}
	}
	return "", &Error{Kind: KindData, Err: errNoProofHost}
}

// ProofHost returns the first host of the form "weistack.<domain>" that the
// proxy intercepts and the CA certificate permits.
func ProofHost(caPEM []byte, domains []string, bypass []*hostpattern.Pattern) (string, error) {
	cert, err := parseCertPEM(caPEM)
	if err != nil {
		return "", &Error{Kind: KindData, Err: err}
	}
	return proofHostForCert(cert, domains, bypass)
}

// CertFingerprint returns the SHA-256 fingerprint of the first PEM certificate
// in caPEM as upper-case hex pairs joined by colons.
func CertFingerprint(caPEM []byte) (string, error) {
	cert, err := parseCertPEM(caPEM)
	if err != nil {
		return "", &Error{Kind: KindData, Err: err}
	}
	sum := sha256.Sum256(cert.Raw)
	var b strings.Builder
	b.Grow(len(sum)*3 - 1)
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", v)
	}
	return b.String(), nil
}

// Prove reads the CA with readCA, chooses the proof host from t and the CA,
// asks the proxy at t.Addr for a tunnel to host:443, completes a TLS
// handshake that trusts only that CA, and asks for /_weistack/health.
// It retries the whole proof until it passes or ctx ends; readCA is called
// on every try, so a CA the service is still creating is found when it
// appears. It returns the host it proved.
func Prove(ctx context.Context, t Target, readCA func() ([]byte, error)) (host string, err error) {
	var lastErr error
	for {
		host, err := proveOnce(ctx, t, readCA)
		if err == nil {
			return host, nil
		}
		if errors.Is(err, errNoProofHost) {
			return "", err
		}
		lastErr = err
		if ctx.Err() != nil {
			return "", wrapProofFailure(t.Addr, lastErr)
		}
		timer := time.NewTimer(proofRetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", wrapProofFailure(t.Addr, lastErr)
		case <-timer.C:
		}
	}
}

func wrapProofFailure(addr string, err error) error {
	_, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || port == "" {
		port = addr
	}
	return &Error{
		Kind: KindData,
		Err:  fmt.Errorf("the process on %s is not WeiStack holding its CA key: another process may hold the port (see: sudo lsof -nP -iTCP:%s -sTCP:LISTEN): %w", addr, port, err),
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func proveOnce(ctx context.Context, t Target, readCA func() ([]byte, error)) (string, error) {
	caPEM, err := readCA()
	if err != nil {
		return "", fmt.Errorf("reading CA certificate: %w", err)
	}
	cert, err := parseCertPEM(caPEM)
	if err != nil {
		return "", err
	}
	host, err := proofHostForCert(cert, t.Domains, t.Bypass)
	if err != nil {
		return "", err
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()

	target := net.JoinHostPort(host, "443")
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return "", fmt.Errorf("sending CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "", fmt.Errorf("reading CONNECT response: %w", err)
	}
	_ = connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CONNECT %s returned %s", target, connectResp.Status)
	}

	tunnelConn := conn
	if br.Buffered() > 0 {
		tunnelConn = &bufferedConn{Conn: conn, r: br}
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsConn := tls.Client(tunnelConn, &tls.Config{
		ServerName: host,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("TLS handshake for %s: %w", host, err)
	}

	if _, err := fmt.Fprintf(tlsConn, "GET /_weistack/health HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", fmt.Errorf("sending health request: %w", err)
	}
	healthBR := bufio.NewReader(tlsConn)
	healthResp, err := http.ReadResponse(healthBR, &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", fmt.Errorf("reading health response: %w", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET /_weistack/health returned %s", healthResp.Status)
	}
	return host, nil
}
