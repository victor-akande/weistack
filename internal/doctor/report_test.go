package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "update golden files in testdata/golden")

func newHealthTestServer(t *testing.T, serverView string, separatedUser bool, pid int) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_weistack/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"isolation": map[string]any{
				"server_view":    serverView,
				"separated_user": separatedUser,
				"verdict":        "unverified: run weistack doctor",
				"pid":            pid,
			},
		})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func assertGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("reading golden %s: %v (run with -update to create)", goldenPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch for %s:\ngot:\n%s\nwant:\n%s", goldenPath, got, want)
	}
}

func TestReportGoldens(t *testing.T) {
	t.Parallel()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := "http://" + closedLn.Addr().String()
	_ = closedLn.Close()

	checkedSepSrv := newHealthTestServer(t, LevelChecked, true, 4321)
	openSrv := newHealthTestServer(t, LevelOpen, false, 4321)

	cases := []struct {
		name      string
		makeSys   func() *fakeSystem
		url       string
		client    *http.Client
		wantLevel string
		wantSep   bool
		wantReach bool
	}{
		{
			name:      "checked_separated",
			makeSys:   func() *fakeSystem { return isolatedLinuxFake(false) },
			url:       checkedSepSrv.URL,
			client:    checkedSepSrv.Client(),
			wantLevel: LevelChecked,
			wantSep:   false,
			wantReach: true,
		},
		{
			name: "checked_not_separated",
			makeSys: func() *fakeSystem {
				sys := isolatedLinuxFake(false)
				sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
				sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
				sys.fs.addFile("/var/lib/weistack/tls/ca-key.pem", 0o644, 999, 999, []byte("secret"))
				return sys
			},
			url:       checkedSepSrv.URL,
			client:    checkedSepSrv.Client(),
			wantLevel: LevelChecked,
			wantSep:   false,
			wantReach: true,
		},
		{
			name: "open",
			makeSys: func() *fakeSystem {
				sys := isolatedLinuxFake(false)
				sys.markerErr = os.ErrNotExist
				sys.proc.uid = 1001
				sys.proc.addProcess(4321, 1001)
				return sys
			},
			url:       openSrv.URL,
			client:    openSrv.Client(),
			wantLevel: LevelOpen,
			wantSep:   false,
			wantReach: true,
		},
		{
			name:      "unreachable",
			makeSys:   func() *fakeSystem { return isolatedLinuxFake(false) },
			url:       closedURL,
			client:    nil,
			wantLevel: LevelUnknown,
			wantSep:   false,
			wantReach: false,
		},
		{
			name: "windows_checked",
			makeSys: func() *fakeSystem {
				return &fakeSystem{
					goos:      "windows",
					fs:        newFakeFS(),
					proc:      newFakeProc(-1, "alice"),
					runner:    newFakeRun(),
					markerErr: os.ErrNotExist,
				}
			},
			url:       checkedSepSrv.URL,
			client:    checkedSepSrv.Client(),
			wantLevel: LevelChecked,
			wantSep:   false,
			wantReach: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := Run(context.Background(), Options{
				System:     tc.makeSys(),
				HTTPClient: tc.client,
				URL:        tc.url,
			})
			if rep.Level != tc.wantLevel || rep.Separated != tc.wantSep || rep.Reachable != tc.wantReach {
				t.Fatalf("report = (level=%q, sep=%v, reach=%v), want (%q, %v, %v)",
					rep.Level, rep.Separated, rep.Reachable, tc.wantLevel, tc.wantSep, tc.wantReach)
			}

			var textBuf, jsonBuf bytes.Buffer
			if err := rep.FormatText(&textBuf); err != nil {
				t.Fatalf("FormatText: %v", err)
			}
			if err := rep.FormatJSON(&jsonBuf); err != nil {
				t.Fatalf("FormatJSON: %v", err)
			}

			// Guard: v0.7 never prints "Isolated".
			if strings.Contains(strings.ToLower(textBuf.String()), "isolated") {
				t.Errorf("text report must never mention Isolated:\n%s", textBuf.String())
			}
			if strings.Contains(strings.ToLower(jsonBuf.String()), "isolated") {
				t.Errorf("JSON report must never mention Isolated:\n%s", jsonBuf.String())
			}
			if !strings.Contains(textBuf.String(), Scope) {
				t.Errorf("text report missing scope sentence")
			}
			if !strings.Contains(textBuf.String(), ClosingParagraph) {
				t.Errorf("text report missing closing paragraph")
			}

			if rep.RoutesComplete || !strings.Contains(jsonBuf.String(), `"routes_complete":false`) {
				t.Errorf("JSON report must include \"routes_complete\":false:\n%s", jsonBuf.String())
			}

			assertGolden(t, tc.name+".txt", textBuf.Bytes())
			assertGolden(t, tc.name+".json", jsonBuf.Bytes())
		})
	}
}

func TestReportSeparationPreconditionsAndMeets(t *testing.T) {
	t.Parallel()

	t.Run("separated always false while privilege routes are not complete", func(t *testing.T) {
		t.Parallel()
		srv := newHealthTestServer(t, LevelChecked, true, 4321)
		rep := Run(context.Background(), Options{
			System:     isolatedLinuxFake(false),
			HTTPClient: srv.Client(),
			URL:        srv.URL,
		})
		if rep.Level != LevelChecked || rep.Separated {
			t.Fatalf("got level=%q sep=%v, want Checked/false", rep.Level, rep.Separated)
		}
		for _, c := range rep.Checks {
			if c.Status != StatusPass {
				t.Fatalf("expected all direct checks to pass, got %+v", c)
			}
		}
		if !rep.Meets(RequireNone) || !rep.Meets(RequireChecked) || rep.Meets(RequireSeparated) {
			t.Fatalf("unexpected Meets results while routes incomplete: none=%v checked=%v sep=%v",
				rep.Meets(RequireNone), rep.Meets(RequireChecked), rep.Meets(RequireSeparated))
		}
	})

	t.Run("separated false when server reports separated_user false even if all checks pass", func(t *testing.T) {
		t.Parallel()
		srv := newHealthTestServer(t, LevelChecked, false, 4321)
		rep := Run(context.Background(), Options{
			System:     isolatedLinuxFake(false),
			HTTPClient: srv.Client(),
			URL:        srv.URL,
		})
		if rep.Level != LevelChecked || rep.Separated {
			t.Fatalf("got level=%q sep=%v, want Checked/false", rep.Level, rep.Separated)
		}
		if !rep.Meets(RequireNone) || !rep.Meets(RequireChecked) || rep.Meets(RequireSeparated) {
			t.Fatalf("unexpected Meets results for Checked/not-separated")
		}
	})

	t.Run("separated false when server is Open even if separated_user true and all checks pass", func(t *testing.T) {
		t.Parallel()
		srv := newHealthTestServer(t, LevelOpen, true, 4321)
		rep := Run(context.Background(), Options{
			System:     isolatedLinuxFake(false),
			HTTPClient: srv.Client(),
			URL:        srv.URL,
		})
		if rep.Level != LevelOpen || rep.Separated {
			t.Fatalf("got level=%q sep=%v, want Open/false", rep.Level, rep.Separated)
		}
		if !rep.Meets(RequireNone) || rep.Meets(RequireChecked) || rep.Meets(RequireSeparated) {
			t.Fatalf("unexpected Meets results for Open")
		}
	})

	t.Run("windows unreachable is unknown and fails Meets", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		rep := Run(context.Background(), Options{
			System: &fakeSystem{
				goos:      "windows",
				fs:        newFakeFS(),
				proc:      newFakeProc(-1, "alice"),
				runner:    newFakeRun(),
				markerErr: os.ErrNotExist,
			},
			URL: "http://" + addr,
		})
		if rep.Level != LevelUnknown || rep.Separated || rep.Reachable || rep.Note != WindowsNote {
			t.Fatalf("windows unreachable = %+v", rep)
		}
		if rep.Meets(RequireNone) || rep.Meets(RequireChecked) || rep.Meets(RequireSeparated) {
			t.Fatal("unreachable report must not satisfy any Meets level")
		}
	})
}
