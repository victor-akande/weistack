package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/mcp"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
)

type fakeIsolationSource struct {
	osName   string
	marker   service.Marker
	markerFn func(path string) (service.Marker, error)
	uid      int
	symlinks map[string]string
}

func (f fakeIsolationSource) goos() string {
	if f.osName != "" {
		return f.osName
	}
	return "linux"
}

func (f fakeIsolationSource) readMarker(path string) (service.Marker, error) {
	if f.markerFn != nil {
		return f.markerFn(path)
	}
	return f.marker, nil
}

func (f fakeIsolationSource) euid() int { return f.uid }

func (f fakeIsolationSource) evalSymlinks(path string) (string, error) {
	if f.symlinks != nil {
		if target, ok := f.symlinks[path]; ok {
			return target, nil
		}
	}
	return filepath.Clean(path), nil
}

func (f fakeIsolationSource) evalDataDir(path string) (string, error) {
	return f.evalSymlinks(path)
}

// diskIsolationSource resolves paths on the real filesystem.
type diskIsolationSource struct{ fakeIsolationSource }

func (diskIsolationSource) evalSymlinks(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

func (diskIsolationSource) evalDataDir(path string) (string, error) {
	return resolveDataDir(path)
}

// #350: a fresh service's data directory does not exist at its first start.
func TestVerifyIsolationOnFirstStart(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, outside := filepath.Join(root, "state"), filepath.Join(root, "outside")
	for _, d := range []string{state, outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	src := diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 999, StateDir: state}, uid: 999}}

	data := filepath.Join(state, "data")
	view, verified := verifyIsolation(config.Config{DataDir: data}, src)
	if !view.SeparatedUser || verified != data {
		t.Errorf("first start: separated %v on %q, want true on %q", view.SeparatedUser, verified, data)
	}
	if _, err := os.Lstat(data); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("verifying created the data directory (Lstat: %v)", err)
	}

	links := map[string]string{
		"dangling": filepath.Join(state, "nowhere"),
		"escaping": outside,
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(state, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{
		filepath.Join(state, "dangling"),         // a symlink that leads nowhere
		filepath.Join(state, "escaping", "data"), // missing, under a symlink that leaves the state directory
		filepath.Join(outside, "data"),           // missing, outside
		filepath.Join(state, "no", "such", "data"),
	} {
		if view, got := verifyIsolation(config.Config{DataDir: dir}, src); view.SeparatedUser || got != "" {
			t.Errorf("%s: separated %v on %q, want false", dir, view.SeparatedUser, got)
		}
	}
}

// swapIsolationSource runs swap just before the data directory is resolved
// again, after the start has created it.
type swapIsolationSource struct {
	diskIsolationSource
	dir  string
	swap func()
}

func (s swapIsolationSource) evalSymlinks(path string) (string, error) {
	if path == s.dir {
		s.swap()
	}
	return s.diskIsolationSource.evalSymlinks(path)
}

// The data directory of a first start is checked before it exists, so it is
// checked again once it does: the server does not say it is separated when
// something else has taken the directory's place in between.
func TestPrepareDataDirVerifiesAgain(t *testing.T) {
	const beforeCreate, afterCreate = "before it is created", "after it is created"
	for _, tc := range []struct {
		name, when string
		// swap puts something else at data; elsewhere is a directory
		// outside the state directory, inside one within it.
		swap    func(t *testing.T, data, elsewhere, inside string)
		want    bool
		wantErr bool
	}{
		{name: "nothing changes", want: true},
		{name: "symlink out, " + beforeCreate, when: beforeCreate, swap: func(t *testing.T, data, elsewhere, _ string) {
			mustSymlink(t, elsewhere, data)
		}},
		{name: "symlink out, " + afterCreate, when: afterCreate, swap: func(t *testing.T, data, elsewhere, _ string) {
			mustRemove(t, data)
			mustSymlink(t, elsewhere, data)
		}},
		{name: "symlink within the state directory", when: beforeCreate, swap: func(t *testing.T, data, _, inside string) {
			mustSymlink(t, inside, data)
		}},
		{name: "gone", when: afterCreate, swap: func(t *testing.T, data, _, _ string) {
			mustRemove(t, data)
		}},
		{name: "a file", when: afterCreate, swap: func(t *testing.T, data, _, _ string) {
			mustRemove(t, data)
			if err := os.WriteFile(data, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a file, " + beforeCreate, when: beforeCreate, wantErr: true, swap: func(t *testing.T, data, _, _ string) {
			if err := os.WriteFile(data, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			state, elsewhere := filepath.Join(root, "state"), filepath.Join(root, "elsewhere")
			data, inside := filepath.Join(state, "data"), filepath.Join(state, "other")
			for _, d := range []string{state, elsewhere, inside} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			disk := diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 999, StateDir: state}, uid: 999}}
			cfg, view := startupIsolation(config.Config{DataDir: data, Persist: true}, disk)
			if !view.SeparatedUser {
				t.Fatal("not separated on the first start")
			}

			src := swapIsolationSource{diskIsolationSource: disk, dir: data, swap: func() {
				if tc.when == afterCreate {
					tc.swap(t, data, elsewhere, inside)
				}
			}}
			if tc.when == beforeCreate {
				tc.swap(t, data, elsewhere, inside)
			}
			view, err = prepareDataDir(cfg, view, src, slog.New(slog.DiscardHandler))
			if (err != nil) != tc.wantErr {
				t.Fatalf("prepareDataDir: %v, want an error: %v", err, tc.wantErr)
			}
			if view.SeparatedUser != tc.want {
				t.Errorf("separated = %v, want %v", view.SeparatedUser, tc.want)
			}
			if _, err := os.Lstat(filepath.Join(data, databaseFile)); err == nil {
				t.Error("the store was opened before the second check")
			}
		})
	}
}

// Without -persist the data is not in the data directory: nothing is
// created there, and a missing directory is not separated.
func TestPrepareDataDirWithoutPersist(t *testing.T) {
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(state, "data")
	src := diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 999, StateDir: state}, uid: 999}}
	cfg, view := startupIsolation(config.Config{DataDir: data}, src)
	view, err = prepareDataDir(cfg, view, src, slog.New(slog.DiscardHandler))
	if err != nil || view.SeparatedUser {
		t.Errorf("prepareDataDir = separated %v, %v; want false, no error", view.SeparatedUser, err)
	}
	if _, err := os.Lstat(data); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data directory was created (Lstat: %v)", err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestComputeIsolationView(t *testing.T) {
	t.Parallel()

	validMarker := service.Marker{
		Format:   service.MarkerFormat,
		UID:      999,
		StateDir: "/var/lib/weistack",
	}

	iamModes := []struct {
		iam  string
		want string
	}{
		{config.IAMAccept, server.IsolationOpen},
		{config.IAMEnforce, server.IsolationChecked},
	}

	cases := []struct {
		name    string
		dataDir string
		src     fakeIsolationSource
		wantSep bool
	}{
		{
			name:    "marker absent",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				uid: 999,
				markerFn: func(string) (service.Marker, error) {
					return service.Marker{}, os.ErrNotExist
				},
			},
			wantSep: false,
		},
		{
			name:    "marker unparsable JSON",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				uid: 999,
				markerFn: func(path string) (service.Marker, error) {
					return service.ParseMarker([]byte("{not json"), path)
				},
			},
			wantSep: false,
		},
		{
			name:    "marker unsupported format",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				uid: 999,
				markerFn: func(path string) (service.Marker, error) {
					return service.ParseMarker([]byte(`{"format":99,"uid":999,"state_dir":"/var/lib/weistack"}`), path)
				},
			},
			wantSep: false,
		},
		{
			name:    "marker read error",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				uid: 999,
				markerFn: func(string) (service.Marker, error) {
					return service.Marker{}, errors.New("untrusted chain")
				},
			},
			wantSep: false,
		},
		{
			name:    "UID match and data dir under StateDir",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    999,
			},
			wantSep: true,
		},
		{
			name:    "UID match and data dir equals StateDir",
			dataDir: "/var/lib/weistack",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    999,
			},
			wantSep: true,
		},
		{
			name:    "UID mismatch",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    1000,
			},
			wantSep: false,
		},
		{
			name:    "UID 0 with non-zero marker UID",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    0,
			},
			wantSep: false,
		},
		{
			name:    "UID 0 matching marker UID 0",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				marker: service.Marker{Format: service.MarkerFormat, UID: 0, StateDir: "/var/lib/weistack"},
				uid:    0,
			},
			wantSep: false,
		},
		{
			name:    "data dir outside StateDir",
			dataDir: "/tmp/weistack-data",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    999,
			},
			wantSep: false,
		},
		{
			name:    "data dir sibling prefix outside StateDir",
			dataDir: "/var/lib/weistack-other/data",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    999,
			},
			wantSep: false,
		},
		{
			name:    "data dir symlink escapes StateDir",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				marker:   validMarker,
				uid:      999,
				symlinks: map[string]string{"/var/lib/weistack/data": "/tmp/escaped"},
			},
			wantSep: false,
		},
		{
			name:    "data dir empty",
			dataDir: "",
			src: fakeIsolationSource{
				marker: validMarker,
				uid:    999,
			},
			wantSep: false,
		},
		{
			name:    "Windows always false",
			dataDir: "/var/lib/weistack/data",
			src: fakeIsolationSource{
				osName: "windows",
				marker: validMarker,
				uid:    999,
			},
			wantSep: false,
		},
	}

	for _, mode := range iamModes {
		for _, tc := range cases {
			t.Run(mode.iam+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := config.Config{IAM: mode.iam, DataDir: tc.dataDir}
				got := computeIsolationView(cfg, tc.src)
				if got.ServerView != mode.want {
					t.Errorf("ServerView = %q, want %q", got.ServerView, mode.want)
				}
				if got.SeparatedUser != tc.wantSep {
					t.Errorf("SeparatedUser = %v, want %v", got.SeparatedUser, tc.wantSep)
				}
			})
		}
	}
}

func TestBannerIsolationLines(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		cfg      config.Config
		iso      server.IsolationView
		lanAddr  string
		wantLine string
	}{
		{
			name:     "open not separated",
			cfg:      config.Config{IAM: config.IAMAccept},
			iso:      server.IsolationView{ServerView: server.IsolationOpen, SeparatedUser: false},
			wantLine: "isolation: Open (any request is accepted; see weistack doctor)",
		},
		{
			name:     "open separated",
			cfg:      config.Config{IAM: config.IAMAccept},
			iso:      server.IsolationView{ServerView: server.IsolationOpen, SeparatedUser: true},
			wantLine: "isolation: Open (any request is accepted; see weistack doctor)",
		},
		{
			name:     "checked not separated",
			cfg:      config.Config{IAM: config.IAMEnforce},
			iso:      server.IsolationView{ServerView: server.IsolationChecked, SeparatedUser: false},
			wantLine: "isolation: Checked, unverified (run weistack doctor as each agent's OS user)",
		},
		{
			name:     "checked separated with lan",
			cfg:      config.Config{IAM: config.IAMEnforce, LAN: true},
			iso:      server.IsolationView{ServerView: server.IsolationChecked, SeparatedUser: true},
			lanAddr:  "0.0.0.0:8781",
			wantLine: "isolation: Checked, unverified (run weistack doctor as each agent's OS user)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			printBanner(&buf, tc.cfg, tc.iso, "127.0.0.1:8780", tc.lanAddr, "0123456789abcdef0123456789abcdef", testAccount, testAdmin)
			lines := strings.Split(buf.String(), "\n")
			foundReady := -1
			for i, l := range lines {
				if strings.Contains(l, "is ready on http://127.0.0.1:8780") {
					foundReady = i
					break
				}
			}
			if foundReady < 0 || foundReady+1 >= len(lines) {
				t.Fatalf("banner missing ready line:\n%s", buf.String())
			}
			gotLine := strings.TrimSpace(lines[foundReady+1])
			if gotLine != tc.wantLine {
				t.Errorf("banner isolation line = %q, want %q\nfull banner:\n%s", gotLine, tc.wantLine, buf.String())
			}
		})
	}
}

// TestServerOutputsNeverClaimIsolatedOrSeparated is the §2 guard test: render
// the banner, health JSON (loopback and remote), and MCP initialize
// instructions in every state, and fail if "Isolated", or "separated" as a
// verdict, appears.
func TestServerOutputsNeverClaimIsolatedOrSeparated(t *testing.T) {
	t.Parallel()

	states := []struct {
		name string
		iam  string
		iso  server.IsolationView
	}{
		{"open_false", config.IAMAccept, server.IsolationView{ServerView: server.IsolationOpen, SeparatedUser: false}},
		{"open_true", config.IAMAccept, server.IsolationView{ServerView: server.IsolationOpen, SeparatedUser: true}},
		{"checked_false", config.IAMEnforce, server.IsolationView{ServerView: server.IsolationChecked, SeparatedUser: false}},
		{"checked_true", config.IAMEnforce, server.IsolationView{ServerView: server.IsolationChecked, SeparatedUser: true}},
	}

	for _, st := range states {
		t.Run(st.name, func(t *testing.T) {
			t.Parallel()

			// 1. Banner
			cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			cfg.IAM = st.iam
			var banner bytes.Buffer
			printBanner(&banner, cfg, st.iso, "127.0.0.1:8780", "", "0123456789abcdef0123456789abcdef", testAccount, testAdmin)
			bannerOut := banner.String()
			assertNoForbiddenWords(t, "banner", bannerOut, false)

			// 2. Health JSON (both loopback and remote)
			mem := store.NewMemory()
			t.Cleanup(func() { _ = mem.Close() })
			opts := server.Options{
				Config:    cfg,
				ProjectID: "0123456789abcdef0123456789abcdef",
				Logger:    slog.New(slog.DiscardHandler),
				Store:     mem,
				Engine:    lifecycle.New(lifecycle.Options{Delay: time.Hour}),
				IDs:       ids.NewSeeded(1),
				Isolation: &st.iso,
			}
			if st.iam == config.IAMEnforce {
				opts.Directory = identity.NewDirectory(testAccount, testAdmin)
			}
			srv, err := server.New(opts)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}

			var healthLoopbackBody []byte
			for _, remote := range []string{"127.0.0.1:54321", "192.0.2.1:54321"} {
				req := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
				req.Host = "localhost"
				req.RemoteAddr = remote
				w := httptest.NewRecorder()
				srv.Handler().ServeHTTP(w, req)
				res := w.Result()
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != http.StatusOK {
					t.Fatalf("health %s: status %d", remote, res.StatusCode)
				}
				if remote == "127.0.0.1:54321" {
					healthLoopbackBody = body
				}

				assertNoForbiddenWords(t, "health("+remote+")", string(body), true)

				var parsed struct {
					Isolation struct {
						ServerView string `json:"server_view"`
						Verdict    string `json:"verdict"`
					} `json:"isolation"`
				}
				if err := json.Unmarshal(body, &parsed); err != nil {
					t.Fatalf("unmarshal health: %v", err)
				}
				if parsed.Isolation.Verdict != server.IsolationVerdict {
					t.Errorf("verdict = %q, want %q", parsed.Isolation.Verdict, server.IsolationVerdict)
				}
				if strings.Contains(strings.ToLower(parsed.Isolation.Verdict), "separated") ||
					strings.Contains(strings.ToLower(parsed.Isolation.ServerView), "separated") {
					t.Errorf("health claims separated as verdict: %s", body)
				}
			}

			// 3. MCP initialize instructions fed from the server's actual health payload
			mux := http.NewServeMux()
			mux.HandleFunc("/_weistack/operations", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(mcp.Catalogue{IAM: "enforce"})
			})
			mux.HandleFunc("/_weistack/health", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(healthLoopbackBody)
			})
			mux.HandleFunc("/sts/v5/agencies/assume", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"credentials": map[string]string{
					"access_key_id": "SESSION1", "secret_access_key": "sk",
					"security_token": "token-1",
					"expiration":     time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
				}})
			})
			ts := httptest.NewServer(mux)
			t.Cleanup(ts.Close)

			af := agents.File{
				Name: "bot", Policy: "readonly", AgencyURN: "iam::0:agency:weistack-agent-bot",
				AgencyName: "weistack-agent-bot", AccessKey: "AK", SecretKey: "SK", TTLSeconds: 3600,
			}
			caller, err := mcp.NewCaller(af, ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			mcpSrv, err := mcp.New(t.Context(), af, caller, "test")
			if err != nil {
				t.Fatal(err)
			}
			ct, stTrans := sdk.NewInMemoryTransports()
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			go func() { _ = mcpSrv.MCP().Run(ctx, stTrans) }()
			client := sdk.NewClient(&sdk.Implementation{Name: "guard-test", Version: "1.0"}, nil)
			cs, err := client.Connect(ctx, ct, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cs.Close() })
			mcpOut := cs.InitializeResult().Instructions
			assertNoForbiddenWords(t, "mcp instructions", mcpOut, false)
		})
	}
}

func assertNoForbiddenWords(t *testing.T, surface, text string, allowSeparatedUserKey bool) {
	t.Helper()
	lower := strings.ToLower(text)
	if strings.Contains(lower, "isolated") {
		t.Errorf("%s must never mention Isolated:\n%s", surface, text)
	}
	check := lower
	if allowSeparatedUserKey {
		check = strings.ReplaceAll(check, `"separated_user"`, "")
	}
	if strings.Contains(check, "separated") {
		t.Errorf("%s must never report separated as a verdict:\n%s", surface, text)
	}
}

// #262: a separated server runs on the data directory that was verified,
// symlinks resolved, so changing a symlink in the given path after the
// check cannot move the live store. A real symlink is swapped after the
// check: the verified directory still names the checked target.
func TestVerifyIsolationReturnsResolvedDataDir(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	inside := filepath.Join(state, "data")
	outside := filepath.Join(root, "escaped")
	for _, d := range []string{inside, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "data-link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	src := fakeIsolationSource{
		marker:   service.Marker{UID: 999, StateDir: state},
		uid:      999,
		symlinks: map[string]string{},
	}
	// The fake resolves through the real filesystem for these paths.
	resolve := func(p string) string {
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	src.symlinks[state] = resolve(state)
	src.symlinks[link] = resolve(link)

	view, verified := verifyIsolation(config.Config{DataDir: link}, src)
	if !view.SeparatedUser || verified != resolve(inside) {
		t.Fatalf("verifyIsolation = %v, %q; want separated on %q", view.SeparatedUser, verified, resolve(inside))
	}
	// The link now points outside: the server, running on verified, does
	// not follow it.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if verified == resolve(link) || !isUnderDir(verified, resolve(state)) {
		t.Fatalf("verified %q follows the swapped link to %q", verified, resolve(link))
	}

	// Not separated: no directory is handed back, and the given path is used.
	if _, got := verifyIsolation(config.Config{DataDir: link}, fakeIsolationSource{osName: "windows"}); got != "" {
		t.Errorf("unseparated verifyIsolation returned %q", got)
	}
	if cfg, _ := startupIsolation(config.Config{DataDir: link}, fakeIsolationSource{osName: "windows"}); cfg.DataDir != link {
		t.Errorf("unseparated startupIsolation changed the data directory to %q", cfg.DataDir)
	}
}

// C-050-1: serve's first step hands every later open the verified
// directory, not the path given.
func TestStartupIsolationUsesVerifiedDir(t *testing.T) {
	src := fakeIsolationSource{
		marker:   service.Marker{UID: 999, StateDir: "/var/lib/weistack"},
		uid:      999,
		symlinks: map[string]string{"/var/lib/weistack": "/var/lib/weistack", "/srv/link": "/var/lib/weistack/data"},
	}
	cfg, view := startupIsolation(config.Config{DataDir: "/srv/link", Persist: true}, src)
	if !view.SeparatedUser || cfg.DataDir != "/var/lib/weistack/data" || !cfg.Persist {
		t.Fatalf("startupIsolation = %+v, data dir %q", view, cfg.DataDir)
	}
}
