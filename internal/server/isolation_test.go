package server

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
)

var updateGolden = flag.Bool("update", false, "update golden files")

func assertGolden(t *testing.T, relPath string, got []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", relPath)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(goldenPath), err)
		}
		if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
			t.Fatalf("write golden %s: %v", goldenPath, err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", goldenPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden mismatch for %s (run with -update to refresh)\n--- want ---\n%s\n--- got ---\n%s", goldenPath, want, got)
	}
}

func newHealthTestServer(t *testing.T, iam string, iso IsolationView) (*Server, func(time.Duration)) {
	t.Helper()
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.IAM = iam

	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	opts := Options{
		Config:    cfg,
		ProjectID: testProject,
		Logger:    slog.New(slog.DiscardHandler),
		Store:     st,
		Engine:    lifecycle.New(lifecycle.Options{Delay: time.Hour}),
		IDs:       ids.NewSeeded(1),
		Now:       func() time.Time { return now },
		Isolation: &iso,
	}
	if iam == config.IAMEnforce {
		opts.Directory = identity.NewDirectory(
			identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: "weistack"},
			identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "ADMINSECRET0000000000000000000000000000000"},
		)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.pid = 4242
	return srv, func(d time.Duration) { now = now.Add(d) }
}

func TestHealthGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		iam        string
		iso        IsolationView
		remoteAddr string
		golden     string
	}{
		{
			name:       "open_loopback",
			iam:        config.IAMAccept,
			iso:        IsolationView{ServerView: IsolationOpen, SeparatedUser: false},
			remoteAddr: "127.0.0.1:54321",
			golden:     "golden/health_open_loopback.json",
		},
		{
			name:       "open_remote",
			iam:        config.IAMAccept,
			iso:        IsolationView{ServerView: IsolationOpen, SeparatedUser: false},
			remoteAddr: "192.0.2.1:54321",
			golden:     "golden/health_open_remote.json",
		},
		{
			name:       "checked_separated_loopback",
			iam:        config.IAMEnforce,
			iso:        IsolationView{ServerView: IsolationChecked, SeparatedUser: true},
			remoteAddr: "[::1]:54321",
			golden:     "golden/health_checked_separated_loopback.json",
		},
		{
			name:       "checked_separated_remote",
			iam:        config.IAMEnforce,
			iso:        IsolationView{ServerView: IsolationChecked, SeparatedUser: true},
			remoteAddr: "10.0.0.5:54321",
			golden:     "golden/health_checked_separated_remote.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, advance := newHealthTestServer(t, tc.iam, tc.iso)
			advance(1250 * time.Millisecond)

			req := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
			req.Host = "localhost"
			req.RemoteAddr = tc.remoteAddr
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			res := w.Result()
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", res.StatusCode)
			}
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, body, "", "  "); err != nil {
				t.Fatalf("indent %s: %v", body, err)
			}
			pretty.WriteByte('\n')
			assertGolden(t, tc.golden, pretty.Bytes())
		})
	}
}

func TestHealthPIDLoopbackOnly(t *testing.T) {
	t.Parallel()

	srv, _ := newHealthTestServer(t, config.IAMEnforce, IsolationView{
		ServerView:    IsolationChecked,
		SeparatedUser: true,
	})

	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		wantPID    int
	}{
		{name: "ipv4 loopback", remoteAddr: "127.0.0.1:54321", wantPID: 4242},
		{name: "ipv4 other loopback", remoteAddr: "127.0.0.2:54321", wantPID: 4242},
		{name: "ipv6 loopback", remoteAddr: "[::1]:54321", wantPID: 4242},
		{name: "ipv4-mapped ipv6 loopback", remoteAddr: "[::ffff:127.0.0.1]:54321", wantPID: 4242},
		{name: "remote ipv4", remoteAddr: "192.0.2.1:54321", wantPID: 0},
		{name: "remote lan ipv4", remoteAddr: "10.0.0.5:54321", wantPID: 0},
		{name: "remote ipv6", remoteAddr: "[2001:db8::1]:54321", wantPID: 0},
		{name: "remote with spoofed X-Forwarded-For", remoteAddr: "192.0.2.1:54321", xff: "127.0.0.1", wantPID: 0},
		{name: "empty remote", remoteAddr: "", wantPID: 0},
		{name: "invalid remote", remoteAddr: "localhost:54321", wantPID: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
			req.Host = "localhost"
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			res := w.Result()
			defer res.Body.Close()
			raw := readBody(t, res)
			var body struct {
				Isolation *isolationInfo `json:"isolation"`
			}
			if err := json.Unmarshal([]byte(raw), &body); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
			if body.Isolation == nil {
				t.Fatalf("missing isolation in %s", raw)
			}
			if body.Isolation.PID != tc.wantPID {
				t.Errorf("pid = %d, want %d (body: %s)", body.Isolation.PID, tc.wantPID, raw)
			}
			if tc.wantPID == 0 && strings.Contains(raw, `"pid"`) {
				t.Errorf("non-loopback response must omit pid key: %s", raw)
			}
		})
	}
}
