package smn

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

func newTransportTestService(t *testing.T, res Resolver, dial func(context.Context, string, string) (net.Conn, error)) *Service {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	vkey, err := vault.NewKey()
	if err != nil {
		t.Fatalf("vault.NewKey: %v", err)
	}
	vlt, err := vault.New(vkey)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	svc, err := New(Deps{
		Store:    st,
		IDs:      ids.NewSeeded(1),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Vault:    vlt,
		Resolver: res,
		Dial:     dial,
		Clock:    lifecycle.NewFakeClock(testEpoch),
	})
	if err != nil {
		t.Fatalf("smn.New: %v", err)
	}
	return svc
}

type fakeResolver struct {
	calls atomic.Int32
	fn    func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return r.fn(ctx, network, host)
}

func TestTransportRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(targetSrv.Close)

	var firstHits atomic.Int32
	firstSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHits.Add(1)
		http.Redirect(w, r, targetSrv.URL+"/redirected", http.StatusFound)
	}))
	t.Cleanup(firstSrv.Close)

	status, err := e.svc.deliverHTTP(context.Background(), Runtime{}, firstSrv.URL+"/hook", http.Header{}, []byte(`{}`))
	if err != nil {
		t.Fatalf("deliverHTTP: %v", err)
	}
	if status != http.StatusFound {
		t.Fatalf("status = %d, want %d", status, http.StatusFound)
	}
	if got := firstHits.Load(); got != 1 {
		t.Fatalf("first server hits = %d, want 1", got)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target hits = %d, want 0", got)
	}
}

func TestTransportDNSRebindingUsesCheckedIPOnly(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	res := &fakeResolver{
		fn: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			if calls := int(0); calls == 0 {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
	}
	// Override fn so second call (if any ever happened) would return metadata IP.
	var lookupCount atomic.Int32
	res.fn = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		if lookupCount.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}

	var dialed []string
	svc := newTransportTestService(t, res, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})

	status, err := svc.deliverHTTP(context.Background(), Runtime{}, "http://rebind.example.test:"+portStr+"/hook", http.Header{}, []byte(`{}`))
	if err != nil {
		t.Fatalf("deliverHTTP: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if res.calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.calls.Load())
	}
	wantDial := "127.0.0.1:" + portStr
	if len(dialed) != 1 || dialed[0] != wantDial {
		t.Fatalf("dialed = %v, want [%s]", dialed, wantDial)
	}
}

func TestTransportBlockedIPResolverRefused(t *testing.T) {
	t.Parallel()

	res := &fakeResolver{
		fn: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("93.184.216.34"),
			}, nil
		},
	}
	dialCalled := false
	svc := newTransportTestService(t, res, func(_ context.Context, _, _ string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("should not dial")
	})

	_, err := svc.deliverHTTP(context.Background(), Runtime{}, "http://blocked.example.test:8080/hook", http.Header{}, []byte(`{}`))
	if !errors.Is(err, errHostGuardRefused) {
		t.Fatalf("err = %v, want errHostGuardRefused", err)
	}
	if dialCalled {
		t.Fatal("dial was called for refused IP")
	}
}

func TestTransportProxyEnvIgnored(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")

	e := newEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	status, err := e.svc.deliverHTTP(context.Background(), Runtime{}, srv.URL+"/hook", http.Header{}, []byte(`{}`))
	if err != nil {
		t.Fatalf("deliverHTTP: %v", err)
	}
	if status != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", status)
	}
}

func TestTransportTimeoutWithFakeClock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	arrived := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(arrived)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := e.svc.deliverHTTP(context.Background(), Runtime{}, srv.URL+"/slow", http.Header{}, []byte(`{}`))
		errCh <- err
	}()

	<-arrived
	// Advance just shy of deliveryTimeout: should not have timed out yet.
	e.clock.Advance(deliveryTimeout - time.Millisecond)
	select {
	case err := <-errCh:
		t.Fatalf("returned early before timeout: %v", err)
	case <-time.After(10 * time.Millisecond):
	}

	e.clock.Advance(time.Millisecond)
	err := <-errCh
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestTransportResponseReadCapped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Send more than maxResponseReadBytes; server writes in chunks and checks if client closes early or succeeds.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := []byte(strings.Repeat("a", 8192))
		for range (maxResponseReadBytes / len(chunk)) + 16 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)

	status, err := e.svc.deliverHTTP(context.Background(), Runtime{}, srv.URL+"/big", http.Header{}, []byte(`{}`))
	if err != nil {
		t.Fatalf("deliverHTTP: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
}

func TestTransportHTTPSTLSServerWithRootCAs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	status, err := e.svc.deliverHTTP(context.Background(), Runtime{RootCAs: func() *x509.CertPool { return pool }}, srv.URL+"/tls", http.Header{}, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("deliverHTTP with RootCAs: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	// Without the server's CA in RootCAs, TLS verification must fail.
	if _, err := e.svc.deliverHTTP(context.Background(), Runtime{}, srv.URL+"/tls", http.Header{}, []byte(`{"ok":true}`)); err == nil {
		t.Fatal("deliverHTTP without RootCAs succeeded, want TLS error")
	}
}
