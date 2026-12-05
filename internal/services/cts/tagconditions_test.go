package cts

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// ctsTagEnv makes a data tracker tagged team=x and returns a sender that
// runs a request under a 5.0 doc, and the tracker's tag path.
func ctsTagEnv(t *testing.T) (*env, string, func(doc, method, path, body string) int) {
	t.Helper()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	out := e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("tagged", trackedBucket, "READ"), http.StatusCreated)
	var tr map[string]any
	if err := json.Unmarshal(out, &tr); err != nil {
		t.Fatal(err)
	}
	base := "/v3/{project}/cts-tracker/" + tr["id"].(string)
	e.mustCall(t, http.MethodPost, base+"/tags", `{"tag":{"key":"team","value":"x"}}`, http.StatusNoContent)
	r := chi.NewRouter()
	e.svc.Routes(r)
	return e, base, func(doc, method, path, body string) int {
		t.Helper()
		p, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: e.acct.ID, UserID: "u"}, Account: e.acct.ID,
			Provider: managedCTSGrants{p}, ResourceTags: e.svc.TagLookups(), Sealer: e.vault})
		ctx := authz.WithGate(reqctx.With(req.Context(), &reqctx.Info{RequestID: "cts-tags", Service: "cts", Region: testRegion}), gate)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code
	}
}

func (e *env) trackerTags(t *testing.T, base string) map[string]string {
	t.Helper()
	var out struct {
		Tags []struct{ Key, Value string } `json:"tags"`
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodGet, base+"/tags", "", http.StatusOK), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range out.Tags {
		got[tg.Key] = tg.Value
	}
	return got
}

const ctsAllowAll = `{"Effect":"Allow","Action":["cts:*:*"],"Resource":["*"]}`

// cts:tag:create and cts:tag:delete supply g:RequestTag (#178): a batch
// create meets its new values, a batch delete the stored ones.
func TestCTSBatchTagsMeetRequestTags(t *testing.T) {
	t.Parallel()
	allow := func(action, value string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["` + action + `"],"Resource":["*"],"Condition":{"StringEquals":{"g:RequestTag/env":["` + value + `"]}}}]}`
	}
	_, base, send := ctsTagEnv(t)
	body := `{"tags":[{"key":"env","value":"prod"}]}`
	if got := send(allow("cts:tag:create", "dev"), http.MethodPost, base+"/tags/create", body); got != http.StatusForbidden {
		t.Errorf("create env=prod under env=dev = %d", got)
	}
	if got := send(allow("cts:tag:create", "prod"), http.MethodPost, base+"/tags/create", body); got != http.StatusOK {
		t.Errorf("create env=prod under env=prod = %d", got)
	}
	decoy := `{"tags":[{"key":"env","value":"decoy"}]}`
	if got := send(allow("cts:tag:delete", "decoy"), http.MethodDelete, base+"/tags/delete", decoy); got != http.StatusForbidden {
		t.Errorf("delete presenting the body's decoy = %d, want 403", got)
	}
	if got := send(allow("cts:tag:delete", "prod"), http.MethodDelete, base+"/tags/delete", decoy); got != http.StatusNoContent && got != http.StatusOK {
		t.Errorf("delete presenting the stored env=prod = %d", got)
	}
}

// R3-2: a tag write that overwrites a stored value presents it too, so a
// Deny on the stored value refuses both create routes.
func TestCTSTagOverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ action, suffix, body string }{
		{"cts:resourceTag:create", "/tags", `{"tag":{"key":"team","value":"other"}}`},
		{"cts:tag:create", "/tags/create", `{"tags":[{"key":"team","value":"other"}]}`},
	} {
		e, base, send := ctsTagEnv(t)
		doc := `{"Version":"5.0","Statement":[` + ctsAllowAll + `,{"Effect":"Deny","Action":["` + c.action + `"],"Resource":["*"],"Condition":{"StringEquals":{"g:RequestTag/team":["x"]}}}]}`
		if got := send(doc, http.MethodPost, base+c.suffix, c.body); got != http.StatusForbidden {
			t.Errorf("%s overwriting team=x = %d, want 403", c.action, got)
		}
		if got := e.trackerTags(t, base); got["team"] != "x" {
			t.Errorf("%s: tags after refusal = %v", c.action, got)
		}
	}
}
