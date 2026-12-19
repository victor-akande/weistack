package rms

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type grants struct{ g authz.Grants }

func (p grants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return p.g, nil
}

// enforced calls the service's routes under -iam=enforce, as a principal
// of account caller holding what g grants.
func (e *env) enforced(t *testing.T, caller string, g authz.Grants, method, path, body string) (int, string) {
	t.Helper()
	r := chi.NewRouter()
	e.svc.Routes(r)
	p := identity.Principal{AccountID: caller, UserID: "u1", UserName: "agent"}
	gate := authz.NewGate(authz.GateOptions{
		Principal: p, Account: caller, Provider: grants{g},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, strings.TrimPrefix(path, "/rms"), rd)
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "r", Service: "rms", Region: testRegion})
	ctx = auth.WithIdentity(ctx, auth.Identity{Known: true, Principal: p, Verified: true})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
	return w.Code, w.Body.String()
}

func errorCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Code string `json:"error_code"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return e.Code
}

// TestAccountBinding is B1's first check: under -iam=enforce a caller
// reaches only its own account's Config, on every route, even holding
// every permission.
func TestAccountBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.vpc.set(vpcRes("prod", nil), eipRes())
	e.enable(t)
	e.capture(t)
	admin := authz.Grants{All: true}

	r := chi.NewRouter()
	e.svc.Routes(r)
	var routes [][2]string
	if err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, [2]string{method, route})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 20 {
		t.Fatalf("%d routes, want 20", len(routes))
	}
	fill := strings.NewReplacer("{provider}", "vpc", "{type}", "vpcs", "{resource_id}", "vpc-1")
	for _, rt := range routes {
		method, route := rt[0], fill.Replace(rt[1])
		body := ""
		if method == http.MethodPut {
			body = trackerBodyJSON
		}
		foreign := strings.Replace(route, "{domain_id}", acctID, 1)
		code, out := e.enforced(t, otherID, admin, method, foreign+"?direction=in", body)
		if code != http.StatusForbidden || errorCode(t, out) != codeAccessDenied {
			t.Errorf("%s %s by another account: %d %s", method, rt[1], code, out)
		}
		// An account that does not exist answers the same, so a caller
		// cannot tell which accounts exist.
		missing := strings.Replace(route, "{domain_id}", "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", 1)
		if code, out := e.enforced(t, otherID, admin, method, missing+"?direction=in", body); code != http.StatusForbidden {
			t.Errorf("%s %s of a missing account: %d %s", method, rt[1], code, out)
		}
	}
	// The owner reaches its own.
	if code, out := e.enforced(t, acctID, admin, http.MethodGet, base+acctID+"/tracked-resources", ""); code != http.StatusOK {
		t.Fatalf("own account: %d %s", code, out)
	}
}

// TestTrackerBucketConditionKeys checks that PUT tracker-config supplies
// rms:TrackerBucketName and rms:TrackerBucketPathPrefix to policies.
func TestTrackerBucketConditionKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	doc := `{"Version": "5.0", "Statement": [{"Effect": "Allow", "Action": ["rms:trackerConfig:put"],
	  "Condition": {"StringEquals": {"rms:TrackerBucketName": ["ours"]}, "StringStartWith": {"rms:TrackerBucketPathPrefix": ["conf"]}}}]}`
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	g := authz.Grants{Sources: []policy.Source{{Name: "bucket-only", Policy: p}}}
	put := base + acctID + "/tracker-config"
	if code, out := e.enforced(t, acctID, g, http.MethodPut, put, trackerBodyJSON); code != http.StatusOK {
		t.Fatalf("the allowed bucket and prefix: %d %s", code, out)
	}
	for name, body := range map[string]string{
		"another bucket": strings.Replace(trackerBodyJSON, `"ours"`, `"theirs"`, 1),
		"another prefix": strings.Replace(trackerBodyJSON, `"bucket_prefix": "config"`, `"bucket_prefix": "logs"`, 1),
		"no bucket":      strings.Replace(trackerBodyJSON, `"obs": {"bucket_name": "ours", "bucket_prefix": "config", "region_id": "`+testRegion+`"}`, `"obs": null`, 1),
	} {
		code, out := e.enforced(t, acctID, g, http.MethodPut, put, body)
		if code != http.StatusForbidden || errorCode(t, out) != codeAccessDenied {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
}

// TestTargetHintsAreTheSame checks that a foreign bucket and a missing one
// are refused alike (B1), as are a foreign topic and a missing one.
func TestTargetHintsAreTheSame(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := func(body string) string {
		r := httptest.NewRequest(http.MethodPut, base+acctID+"/tracker-config", strings.NewReader(body))
		r.Host = "localhost"
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Header().Get("X-WeiStack-Hint")
	}
	foreign, missing := hint(strings.Replace(trackerBodyJSON, `"ours"`, `"theirs"`, 1)), hint(strings.Replace(trackerBodyJSON, `"ours"`, `"nobodys"`, 1))
	if foreign == "" || foreign != missing {
		t.Errorf("bucket hints differ: %q and %q", foreign, missing)
	}
	foreign = hint(strings.Replace(trackerBodyJSON, topicURN, otherURN, 1))
	missing = hint(strings.Replace(trackerBodyJSON, topicURN, "urn:smn:"+testRegion+":"+testProject+":nothing", 1))
	if foreign == "" || foreign != missing {
		t.Errorf("topic hints differ: %q and %q", foreign, missing)
	}
}

// TestKeylessBucketUnderEnforce refuses, under -iam=enforce, a bucket that
// belongs to no account, as a bucket made in accept mode does (C-035-1).
func TestKeylessBucketUnderEnforce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	body := strings.Replace(trackerBodyJSON, `"ours"`, `"keyless"`, 1)
	code, out := e.enforced(t, acctID, authz.Grants{All: true}, http.MethodPut, base+acctID+"/tracker-config", body)
	if code != http.StatusBadRequest || !strings.Contains(out, "RMS.00010002") {
		t.Fatalf("%d %s", code, out)
	}
}
