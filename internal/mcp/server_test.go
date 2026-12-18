package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/victor-akande/weistack/internal/core/agents"
)

func initInstructions(t *testing.T, srv *Server) string {
	t.Helper()
	ct, st := sdk.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.MCP().Run(ctx, st) }()
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	res := cs.InitializeResult()
	if res == nil {
		t.Fatal("nil InitializeResult")
	}
	return res.Instructions
}

func TestMCPInstructionsIsolationSentence(t *testing.T) {
	t.Parallel()

	agentFile := agents.File{
		Name:       "bot",
		Policy:     "readonly",
		AgencyURN:  "iam::0:agency:weistack-agent-bot",
		AgencyName: "weistack-agent-bot",
		AccessKey:  "AK",
		SecretKey:  "SK",
		TTLSeconds: 3600,
	}
	baseInstructions := fmt.Sprintf(instructions, agentFile.Name, agentFile.Policy)

	cases := []struct {
		name        string
		health      func(w http.ResponseWriter, r *http.Request)
		wantAppend  string
		wantNoExtra bool
	}{
		{
			name: "checked not separated",
			health: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "ok",
					"isolation": map[string]any{
						"server_view":    "Checked",
						"separated_user": false,
						"verdict":        "unverified: run weistack doctor",
					},
				})
			},
			wantAppend: " WeiStack reports isolation Checked, unverified; ask the user to run weistack doctor.",
		},
		{
			name: "checked separated",
			health: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "ok",
					"isolation": map[string]any{
						"server_view":    "Checked",
						"separated_user": true,
						"verdict":        "unverified: run weistack doctor",
						"pid":            4242,
					},
				})
			},
			wantAppend: " WeiStack reports isolation Checked, unverified; ask the user to run weistack doctor.",
		},
		{
			name: "open",
			health: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "ok",
					"isolation": map[string]any{
						"server_view":    "Open",
						"separated_user": false,
						"verdict":        "unverified: run weistack doctor",
					},
				})
			},
			wantAppend: " WeiStack reports isolation Open, unverified; ask the user to run weistack doctor.",
		},
		{
			name: "health returns 503",
			health: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			wantNoExtra: true,
		},
		{
			name: "health unreachable closes connection",
			health: func(w http.ResponseWriter, _ *http.Request) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
			},
			wantNoExtra: true,
		},
		{
			name: "older server omits isolation",
			health: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			},
			wantNoExtra: true,
		},
		{
			name: "unexpected server_view ignored",
			health: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "ok",
					"isolation": map[string]any{
						"server_view": "Isolated",
					},
				})
			},
			wantNoExtra: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sts := &fakeSTS{ttl: time.Hour, now: time.Now}
			mux := http.NewServeMux()
			mux.HandleFunc("/_weistack/operations", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(Catalogue{IAM: "enforce"})
			})
			mux.HandleFunc("/_weistack/health", tc.health)
			mux.Handle("/", sts)

			ts := httptest.NewServer(mux)
			t.Cleanup(ts.Close)

			caller, err := NewCaller(agentFile, ts.URL)
			if err != nil {
				t.Fatalf("NewCaller: %v", err)
			}
			srv, err := New(t.Context(), agentFile, caller, "test")
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			got := initInstructions(t, srv)
			if tc.wantNoExtra {
				if got != baseInstructions {
					t.Errorf("instructions = %q\nwant unchanged %q", got, baseInstructions)
				}
				if strings.Contains(got, "weistack doctor") {
					t.Errorf("unexpected doctor mention when health unavailable: %q", got)
				}
				return
			}
			want := baseInstructions + tc.wantAppend
			if got != want {
				t.Errorf("instructions = %q\nwant %q", got, want)
			}
		})
	}
}
