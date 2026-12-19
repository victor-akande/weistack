package app

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
)

func TestEmptyProjectIDAllServices(t *testing.T) {
	t.Parallel()

	const project = "0123456789abcdef0123456789abcdef"
	const wantBody = `{"error_code":"APIGW.0101","error_msg":"The API does not exist or has not been published in the environment"}`

	logs := &safeBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Region: "ap-southeast-1", SeedDir: t.TempDir(), IAM: config.IAMAccept}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	eng := lifecycle.New(lifecycle.Options{Delay: time.Hour, Logger: log})
	gen := ids.NewSeeded(1)

	services, hosted, err := buildServices(t.Context(), cfg, project, t.TempDir(), st, nil,
		eng, gen, log, identity.NewDirectory(acct, adm), vlt, audit.DirReader(t.TempDir()), audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Options{
		Config:          cfg,
		ProjectID:       project,
		Logger:          log,
		Store:           st,
		Engine:          eng,
		IDs:             gen,
		Services:        services,
		HostedReporters: hosted,
	})
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"vpc create", http.MethodPost, "/vpc/v1//vpcs", `{"vpc":{"name":"demo","cidr":"10.0.0.0/16"}}`},
		{"vpc list", http.MethodGet, "/vpc/v1//vpcs", ""},
		{"vpc eip", http.MethodGet, "/vpc/v3//eip/publicips", ""},
		{"ecs", http.MethodGet, "/ecs/v1//cloudservers/detail", ""},
		{"evs", http.MethodGet, "/evs/v2//cloudvolumes/detail", ""},
		{"ims job", http.MethodGet, "/ims/v1//jobs/job-1", ""},
		{"ims tags", http.MethodGet, "/ims/v2//images/tags", ""},
		{"rds", http.MethodGet, "/rds/v3//instances", ""},
		{"nat", http.MethodGet, "/nat/v2//nat_gateways", ""},
		{"elb", http.MethodGet, "/elb/v3//elb/loadbalancers", ""},
		{"smn", http.MethodGet, "/smn/v2//notifications/topics", ""},
		{"cts", http.MethodGet, "/cts/v3//traces", ""},
		{"kms", http.MethodPost, "/kms/v1.0//kms/list-keys", `{}`},
		{"kms kps", http.MethodGet, "/kms/v3//keypairs", ""},
		{"kms csms", http.MethodGet, "/kms/v1//secrets", ""},
		{"iam", http.MethodGet, "/iam/v3/projects//groups/g1/roles", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(tc.method, tc.path, tc.body)
			if w.Code != http.StatusNotFound || w.Body.String() != wantBody {
				t.Fatalf("%s %s = %d %s, want 404 %s", tc.method, tc.path, w.Code, w.Body.String(), wantBody)
			}
		})
	}

	// Normal requests still work.
	w := do(http.MethodPost, "/vpc/v1/"+project+"/vpcs", `{"vpc":{"name":"demo","cidr":"10.0.0.0/16"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("normal VPC create = %d %s, want 200", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/eps/v1.0/enterprise-projects", "")
	if w.Code != http.StatusOK {
		t.Fatalf("normal EPS list = %d %s, want 200", w.Code, w.Body.String())
	}

	// Nothing logged at ERROR; every request logged at INFO.
	var sawInfo bool
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid log JSON %q: %v", line, err)
		}
		if entry["level"] == "ERROR" {
			t.Fatalf("unexpected ERROR log: %s", line)
		}
		if entry["msg"] == "request" && entry["level"] == "INFO" {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected INFO request log, got:\n%s", logs.String())
	}

	// Second line of defence: even if a service router is called directly
	// (bypassing internal/server) with an empty project segment so the
	// handler hits store.ErrInvalidScope, it answers 404 APIGW.0101 and
	// logs nothing at ERROR.
	byName := map[string]server.Service{}
	for _, svc := range services {
		byName[svc.Name()] = svc
	}
	directCases := []struct {
		service string
		method  string
		path    string
		body    string
	}{
		{"vpc", http.MethodPost, "/v1//vpcs", `{"vpc":{"name":"direct","cidr":"10.1.0.0/16"}}`},
		{"smn", http.MethodGet, "/v2//notifications/topics", ""},
	}
	for _, dc := range directCases {
		t.Run("direct "+dc.service, func(t *testing.T) {
			r := chi.NewRouter()
			byName[dc.service].Routes(r)
			req := httptest.NewRequest(dc.method, dc.path, strings.NewReader(dc.body))
			if dc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			req = req.WithContext(reqctx.With(req.Context(), &reqctx.Info{RequestID: "r1", Region: cfg.Region, Service: dc.service}))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "APIGW.0101") {
				t.Fatalf("direct %s %s = %d %s, want 404 APIGW.0101", dc.service, dc.path, rec.Code, rec.Body.String())
			}
		})
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid log JSON %q: %v", line, err)
		}
		if entry["level"] == "ERROR" {
			t.Fatalf("unexpected ERROR log after direct handler call: %s", line)
		}
	}
}
