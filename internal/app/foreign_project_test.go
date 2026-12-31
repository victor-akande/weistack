package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// The administrator of another account reaches no project of this one, not
// even with the calls that need no permission.
func TestPublicRoutesKeepToTheAccount(t *testing.T) {
	t.Parallel()
	in := newAuthzInstance(t)
	_, other, err := in.accounts.NewAccount(t.Context(), "second", nil)
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"is_sync_global_trace":true,"is_support_read_only":false}`
	for _, call := range []struct{ req, body string }{
		{"cts PUT /v3/" + authzProject + "/configuration", body},
		{"cts GET /v3/" + authzProject + "/configuration", ""},
		{"nat GET /v2.0/" + authzProject + "/nat_gateways/quotas", ""},
		{"ecs GET /v1/" + authzProject + "/jobs/x", ""},
		{"evs GET /v1/" + authzProject + "/jobs/x", ""},
		{"evs GET /v2/" + authzProject + "/os-availability-zone", ""},
	} {
		in.sink.take()
		before := in.state(t)
		w := in.do(t, other, call.req, call.body, nil)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s, want 403", call.req, w.Code, w.Body)
		}
		if d := before.diff(in.state(t)); len(d) > 0 {
			t.Errorf("%s changed %v", call.req, d)
		}
		if e := in.sink.take(); len(e) != 1 || e[0].Decision.By != audit.ByForeignProject {
			t.Errorf("%s: events %+v", call.req, e)
		}
		for who, c := range map[string]identity.Credentials{"the owner": in.admin, "a user of the account": in.caller} {
			if w := in.do(t, c, call.req, call.body, nil); w.Code == http.StatusForbidden {
				t.Errorf("%s is refused %s: %s", who, call.req, w.Body)
			}
		}
	}
}

// A token that is not valid is nobody's own.
func TestInvalidTokenIsNotAllowed(t *testing.T) {
	t.Parallel()
	in := newAuthzInstance(t)
	in.sink.take()
	w := in.do(t, in.caller, "iam POST /v3.0/OS-CREDENTIAL/securitytokens", `{"auth":{"identity":{"methods":["token"],"token":{"id":"nope"}}}}`, nil)
	e := in.sink.take()
	if w.Code != http.StatusUnauthorized || len(e) != 1 || e[0].Decision.Outcome == audit.OutcomeAllowed {
		t.Errorf("%d %s, events %+v", w.Code, strings.TrimSpace(w.Body.String()), e)
	}
}
