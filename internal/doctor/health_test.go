package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/service"
)

func TestDefaultURL(t *testing.T) {
	t.Parallel()

	t.Run("uses marker port when present", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{
			marker: service.Marker{Format: service.MarkerFormat, Port: 9443},
		}
		if got := DefaultURL(sys); got != "http://127.0.0.1:9443" {
			t.Fatalf("DefaultURL = %q, want http://127.0.0.1:9443", got)
		}
	})

	t.Run("falls back to default port when marker absent", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{
			markerErr: os.ErrNotExist,
		}
		if got := DefaultURL(sys); got != "http://127.0.0.1:8780" {
			t.Fatalf("DefaultURL = %q, want http://127.0.0.1:8780", got)
		}
	})

	t.Run("falls back to default port when marker port is zero", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{
			marker: service.Marker{Format: service.MarkerFormat, Port: 0},
		}
		if got := DefaultURL(sys); got != "http://127.0.0.1:8780" {
			t.Fatalf("DefaultURL = %q, want http://127.0.0.1:8780", got)
		}
	})
}

func TestHealthURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"http://127.0.0.1:8780", "http://127.0.0.1:8780/_weistack/health", false},
		{"http://127.0.0.1:8780/", "http://127.0.0.1:8780/_weistack/health", false},
		{"http://127.0.0.1:8780/_weistack/health", "http://127.0.0.1:8780/_weistack/health", false},
		{"http://127.255.255.254:8780", "http://127.255.255.254:8780/_weistack/health", false},
		{"http://[::1]:8780", "http://[::1]:8780/_weistack/health", false},
		{"https://localhost:8781/", "https://localhost:8781/_weistack/health", false},
		{"http://LOCALHOST:8780", "http://LOCALHOST:8780/_weistack/health", false},
		{"", "", true},
		{"   ", "", true},
		{"ftp://127.0.0.1:8780", "", true},
		{"http:///no-host", "", true},
		{"127.0.0.1:8780", "", true},
		{"http://example.com:8780", "", true},
		{"https://192.168.1.10:8780", "", true},
		{"http://10.0.0.1:8780", "", true},
		{"http://0.0.0.0:8780", "", true},
		{"http://[::]:8780", "", true},
		{"http://[::ffff:127.0.0.1]:8780", "", true},
		{"http://localhost.evil.com:8780", "", true},
		{"http://foo.localhost:8780", "", true},
		{"http://user:topsecret@127.0.0.1:8780", "", true},
		{"http://user@localhost:8780", "", true},
		{"http://@127.0.0.1:8780", "", true},
	}
	for _, tc := range cases {
		got, err := HealthURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("HealthURL(%q) = %q, want error", tc.in, got)
			} else if strings.Contains(err.Error(), "topsecret") {
				t.Errorf("HealthURL(%q) error leaked credentials: %v", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("HealthURL(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("HealthURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFetchHealth(t *testing.T) {
	t.Parallel()

	t.Run("checked separated_user true with loopback pid", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/_weistack/health" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "ok",
				"version":        "v0.7.0",
				"uptime_seconds": 12.3,
				"isolation": map[string]any{
					"server_view":    "Checked",
					"separated_user": true,
					"verdict":        "unverified: run weistack doctor",
					"pid":            4321,
				},
			})
		}))
		t.Cleanup(ts.Close)

		got, err := FetchHealth(context.Background(), ts.Client(), ts.URL)
		if err != nil {
			t.Fatalf("FetchHealth: %v", err)
		}
		if got.ServerView != LevelChecked || !got.SeparatedUser || got.PID != 4321 || got.Verdict != "unverified: run weistack doctor" {
			t.Fatalf("FetchHealth = %+v", got)
		}
	})

	t.Run("open separated_user false without pid", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","isolation":{"server_view":"Open","separated_user":false,"verdict":"unverified: run weistack doctor"}}`))
		}))
		t.Cleanup(ts.Close)

		got, err := FetchHealth(context.Background(), ts.Client(), ts.URL)
		if err != nil {
			t.Fatalf("FetchHealth: %v", err)
		}
		if got.ServerView != LevelOpen || got.SeparatedUser || got.PID != 0 {
			t.Fatalf("FetchHealth = %+v", got)
		}
	})

	t.Run("unreachable server returns error", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		if _, err := FetchHealth(context.Background(), nil, "http://"+addr); err == nil {
			t.Fatal("FetchHealth against closed port succeeded, want error")
		}
	})

	t.Run("non-200 status returns error", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable"}`))
		}))
		t.Cleanup(ts.Close)

		if _, err := FetchHealth(context.Background(), ts.Client(), ts.URL); err == nil {
			t.Fatal("FetchHealth on 503 succeeded, want error")
		}
	})

	t.Run("malformed JSON returns error", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("{not json"))
		}))
		t.Cleanup(ts.Close)

		if _, err := FetchHealth(context.Background(), ts.Client(), ts.URL); err == nil {
			t.Fatal("FetchHealth on invalid JSON succeeded, want error")
		}
	})

	t.Run("missing isolation field returns error", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		t.Cleanup(ts.Close)

		if _, err := FetchHealth(context.Background(), ts.Client(), ts.URL); err == nil {
			t.Fatal("FetchHealth without isolation field succeeded, want error")
		}
	})

	t.Run("unrecognized server_view returns error", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ok","isolation":{"server_view":"Isolated","separated_user":true}}`))
		}))
		t.Cleanup(ts.Close)

		if _, err := FetchHealth(context.Background(), ts.Client(), ts.URL); err == nil {
			t.Fatal("FetchHealth with unrecognized server_view succeeded, want error")
		}
	})

	t.Run("cancelled context returns error", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ok","isolation":{"server_view":"Open","separated_user":false}}`))
		}))
		t.Cleanup(ts.Close)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := FetchHealth(ctx, ts.Client(), ts.URL)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("FetchHealth with cancelled ctx = %v, want context.Canceled", err)
		}
	})

	t.Run("rejects userinfo and remote URLs without sending requests or credentials", func(t *testing.T) {
		t.Parallel()
		var hit bool
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Errorf("unexpected credential header in request: %v", r.Header)
			}
			hit = true
			_, _ = w.Write([]byte(`{"status":"ok","isolation":{"server_view":"Checked","separated_user":false}}`))
		}))
		t.Cleanup(ts.Close)

		credURL := strings.Replace(ts.URL, "http://", "http://alice:topsecret@", 1)
		if _, err := FetchHealth(context.Background(), ts.Client(), credURL); err == nil {
			t.Fatal("FetchHealth accepted credential-bearing URL, want error")
		}
		if hit {
			t.Fatal("FetchHealth sent request for credential-bearing URL")
		}
		if _, err := FetchHealth(context.Background(), nil, "http://example.com:8780"); err == nil {
			t.Fatal("FetchHealth accepted remote URL, want error")
		}
		// Valid loopback call succeeds with default client and sends no credentials.
		if _, err := FetchHealth(context.Background(), nil, ts.URL); err != nil {
			t.Fatalf("FetchHealth with default client on loopback failed: %v", err)
		}
		if !hit {
			t.Fatal("expected valid loopback request to reach server")
		}
	})
}
