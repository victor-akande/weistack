package app

import (
	"net/http"
	"testing"
)

// TestRefusedTagsMakeNoTracker: a request to tag a tracker of a project
// that has used none changes nothing when refused.
func TestRefusedTagsMakeNoTracker(t *testing.T) {
	t.Parallel()
	in := newAuthzInstance(t)
	sd := in.side("a", in.admin)
	const on = "/v3/$p/cts-tracker/00000000-0000-0000-0000-000000000000/tags"
	for _, s := range []authzStep{
		{req: "cts POST " + on, body: addTag, perm: "cts:resourceTag:create"},
		{req: "cts DELETE " + on + "/k", perm: "cts:resourceTag:delete"},
		{req: "cts POST " + on + "/create", body: `{"tags":[{"key":"k","value":"v"}]}`, perm: "cts:tag:create"},
		{req: "cts DELETE " + on + "/delete", body: `{"tags":[{"key":"k","value":"v"}]}`, perm: "cts:tag:delete"},
	} {
		in.grants.allBut(t, s.perm)
		sd.refused(t, s, s.perm, "without "+s.perm)
		if w := sd.request(t, in.admin, s); w.Code != http.StatusNotFound {
			t.Errorf("%s as the administrator = %d %s, want 404", s.req, w.Code, w.Body)
		}
	}
}
