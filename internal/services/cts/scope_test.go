package cts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// scopeEnv is CTS called by a user who holds one policy.
type scopeEnv struct {
	*env
	router chi.Router
	// checking, when set, runs whenever a request is being authorized.
	checking func()
	// audited and auditedName are the ID and the name of the resource in the
	// audit event of the last request.
	audited, auditedName string
}

func newScopeEnv(t *testing.T) *scopeEnv {
	t.Helper()
	e := &scopeEnv{env: newEnv(t), router: chi.NewRouter()}
	e.svc.Routes(e.router)
	return e
}

type hookedGrants struct {
	managedCTSGrants
	hook func()
}

func (g hookedGrants) Grants(ctx context.Context, p identity.Principal, s authz.Scope) (authz.Grants, error) {
	if g.hook != nil {
		g.hook()
	}
	return g.managedCTSGrants.Grants(ctx, p, s)
}

// allowOn is a policy that allows CTS's operations on these resources only,
// and denyOn one that allows them on every resource but these. A resource is
// "tracker:<id>".
func (e *scopeEnv) allowOn(resources ...string) string {
	return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["cts:*:*"],"Resource":` + e.names(resources) + `}]}`
}

func (e *scopeEnv) denyOn(resources ...string) string {
	return `{"Version":"5.0","Statement":[` + ctsAllowAll + `,{"Effect":"Deny","Action":["cts:*:*"],"Resource":` + e.names(resources) + `}]}`
}

func (e *scopeEnv) names(resources []string) string {
	urns := make([]string, len(resources))
	for i, r := range resources {
		urns[i] = "cts:" + testRegion + ":" + e.acct.ID + ":" + r
	}
	b, _ := json.Marshal(urns)
	return string(b)
}

// as sends a request under the policy doc, expects the status, and returns
// the error code of the answer.
func (e *scopeEnv) as(t *testing.T, doc, method, path, body string, want int) string {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: e.acct.ID, UserID: "u"}, Account: e.acct.ID,
		Provider: hookedGrants{managedCTSGrants{p}, e.checking}, ResourceTags: e.svc.TagLookups(), Sealer: e.vault})
	info := &reqctx.Info{RequestID: "cts-scope", Service: "cts", Region: testRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req.WithContext(ctx))
	e.audited, e.auditedName = info.Draft().ResourceID, info.Draft().ResourceName
	if w.Code != want {
		t.Errorf("%s %s %s = %d %s, want %d", method, path, body, w.Code, w.Body, want)
	}
	var answer struct {
		Code string `json:"error_code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	return answer.Code
}

// make creates a resource without a policy, and returns its ID.
func (e *scopeEnv) make(t *testing.T, path, body, idField string) string {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(e.mustCall(t, http.MethodPost, path, body, http.StatusCreated), &out); err != nil {
		t.Fatal(err)
	}
	return out[idField].(string)
}

func (e *scopeEnv) makeTracker(t *testing.T, name string) string {
	t.Helper()
	bucket := "bucket-" + name
	e.buckets.add(bucket, e.acct.ID)
	return "tracker:" + e.make(t, "/v3/{project}/tracker", dataTrackerBody(name, bucket, "READ"), "id")
}

func (e *scopeEnv) makeNotice(t *testing.T, name string) string {
	t.Helper()
	return "notification:" + e.make(t, "/v3/{project}/notifications", noteBody(name, ""), "notification_id")
}

// stored are the names of the stored trackers and notifications, with the
// status of those that are disabled, in order.
func (e *scopeEnv) stored(t *testing.T) string {
	t.Helper()
	in := tenant{Region: testRegion, ProjectID: testProject}
	var out []string
	add := func(name, status string) {
		if status == statusDisabled {
			name += "=" + status
		}
		out = append(out, name)
	}
	trackers, err := e.svc.trackers(in).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range trackers {
		add(k.Name, k.Status)
	}
	notices, err := e.svc.notifications(in).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range notices {
		add(n.Name, n.Status)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (e *scopeEnv) expectStored(t *testing.T, want string) {
	t.Helper()
	if got := e.stored(t); got != want {
		t.Errorf("stored %q, want %q", got, want)
	}
}

func disableTracker(name string) string {
	return `{"tracker_type":"data","tracker_name":"` + name + `","status":"disabled"}`
}

func disableNotice(resource, name string) string {
	return `{"notification_id":"` + strings.TrimPrefix(resource, "notification:") + `","notification_name":"` + name +
		`","operation_type":"complete","status":"disabled"}`
}

// A policy that names a tracker decides on that tracker and on no other.
func TestTrackerChangesAreCheckedOnTheTracker(t *testing.T) {
	t.Parallel()
	const trackers = "/v3/{project}/trackers?tracker_name="
	for _, mode := range []string{"deny on b", "allow on a"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			e := newScopeEnv(t)
			a, b := e.makeTracker(t, "a"), e.makeTracker(t, "b")
			doc := e.denyOn(b)
			if mode == "allow on a" {
				doc = e.allowOn(a)
			}
			e.as(t, doc, http.MethodPut, "/v3/{project}/tracker", disableTracker("b"), http.StatusForbidden)
			e.expectStored(t, "a b system")
			e.as(t, doc, http.MethodPut, "/v3/{project}/tracker", disableTracker("a"), http.StatusOK)
			e.expectStored(t, "a=disabled b system")
			e.as(t, doc, http.MethodDelete, trackers+"b", "", http.StatusForbidden)
			// Without a name every data tracker would go, so none does.
			e.as(t, doc, http.MethodDelete, "/v3/{project}/trackers", "", http.StatusForbidden)
			e.expectStored(t, "a=disabled b system")
			e.as(t, doc, http.MethodDelete, trackers+"a&tracker_type=data", "", http.StatusNoContent)
			e.expectStored(t, "b system")
		})
	}
	t.Run("allow on every one that goes", func(t *testing.T) {
		t.Parallel()
		e := newScopeEnv(t)
		a, b := e.makeTracker(t, "a"), e.makeTracker(t, "b")
		e.as(t, e.allowOn(a, b), http.MethodDelete, "/v3/{project}/trackers", "", http.StatusNoContent)
		e.expectStored(t, "system")
	})
}

// The system tracker has an ID of its own, and exists before it is stored:
// a refused request does not store it.
func TestSystemTrackerChangesAreChecked(t *testing.T) {
	t.Parallel()
	const remove = "/v3/{project}/trackers?tracker_type=system"
	const disable = `{"tracker_type":"system","status":"disabled"}`
	e := newScopeEnv(t)
	for _, doc := range []string{e.allowOn("tracker:other"), e.denyOn("tracker:*")} {
		e.as(t, doc, http.MethodPut, "/v3/{project}/tracker", disable, http.StatusForbidden)
		e.as(t, doc, http.MethodDelete, remove, "", http.StatusForbidden)
	}
	e.expectStored(t, "")

	e.as(t, e.allowOn("tracker:*"), http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","status":"enabled"}`, http.StatusOK)
	e.expectStored(t, "system")
	system := "tracker:" + e.trackers(t, "").Trackers[0]["id"].(string)
	e.as(t, e.denyOn(system), http.MethodPut, "/v3/{project}/tracker", disable, http.StatusForbidden)
	e.as(t, e.denyOn(system), http.MethodDelete, remove, "", http.StatusForbidden)
	e.expectStored(t, "system")
	e.as(t, e.allowOn(system), http.MethodPut, "/v3/{project}/tracker", disable, http.StatusOK)
	e.expectStored(t, "system=disabled")
	e.as(t, e.allowOn(system), http.MethodDelete, remove, "", http.StatusNoContent)
	e.expectStored(t, "")
}

// The same for notifications, whose delete can name several.
func TestNotificationChangesAreCheckedOnTheNotification(t *testing.T) {
	t.Parallel()
	const notifications = "/v3/{project}/notifications"
	for _, mode := range []string{"deny on b", "allow on a"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			e := newScopeEnv(t)
			a, b := e.makeNotice(t, "a"), e.makeNotice(t, "b")
			doc := e.denyOn(b)
			if mode == "allow on a" {
				doc = e.allowOn(a)
			}
			remove := func(list ...string) string {
				return notifications + "?notification_id=" + strings.ReplaceAll(strings.Join(list, ","), "notification:", "")
			}
			e.as(t, doc, http.MethodPut, notifications, disableNotice(b, "b"), http.StatusForbidden)
			e.expectStored(t, "a b")
			e.as(t, doc, http.MethodPut, notifications, disableNotice(a, "a"), http.StatusOK)
			e.expectStored(t, "a=disabled b")
			e.as(t, doc, http.MethodDelete, remove(b), "", http.StatusForbidden)
			e.as(t, doc, http.MethodDelete, remove(a, b), "", http.StatusForbidden)
			e.expectStored(t, "a=disabled b")
			e.as(t, doc, http.MethodDelete, remove(a), "", http.StatusNoContent)
			e.expectStored(t, "b")
		})
	}
}

// The audit event of a refused change names what the caller tried to change.
func TestRefusedChangesAreAuditedOnTheirResource(t *testing.T) {
	t.Parallel()
	e := newScopeEnv(t)
	tracker, notice := e.makeTracker(t, "a"), e.makeNotice(t, "a")
	system := "tracker:" + e.trackers(t, "?tracker_type=system").Trackers[0]["id"].(string)
	const trackers, notifications = "/v3/{project}/trackers", "/v3/{project}/notifications"
	id := strings.TrimPrefix(notice, "notification:")
	for _, c := range []struct{ method, path, body, want string }{
		{http.MethodPut, "/v3/{project}/tracker", disableTracker("a"), tracker},
		{http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","status":"disabled"}`, system},
		{http.MethodDelete, trackers + "?tracker_name=a", "", tracker},
		{http.MethodDelete, trackers + "?tracker_type=system", "", system},
		{http.MethodPut, notifications, disableNotice(notice, "a"), notice},
		{http.MethodDelete, notifications + "?notification_id=" + id, "", notice},
	} {
		e.as(t, e.denyOn("*:*"), c.method, c.path, c.body, http.StatusForbidden)
		if _, want, _ := strings.Cut(c.want, ":"); e.audited != want {
			t.Errorf("%s %s: the event names %q, want %q", c.method, c.path, e.audited, want)
		}
	}
}

// A system tracker that is not stored yet has no ID, but a name.
func TestRefusedChangeOfTheUnmadeSystemTracker(t *testing.T) {
	t.Parallel()
	e := newScopeEnv(t)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","status":"disabled"}`},
		{http.MethodDelete, "/v3/{project}/trackers?tracker_type=system", ""},
	} {
		e.as(t, e.denyOn("*:*"), c.method, c.path, c.body, http.StatusForbidden)
		if e.audited != "" || e.auditedName != systemName {
			t.Errorf("%s: the event names %q %q, want only the name", c.method, e.audited, e.auditedName)
		}
	}
	e.expectStored(t, "")
}

// What a refused caller sends as an ID is recorded only if it is one, so that
// it cannot fill the audit log.
func TestRefusedChangesRecordNoMalformedID(t *testing.T) {
	t.Parallel()
	e := newScopeEnv(t)
	const trackers, notifications = "/v3/{project}/trackers", "/v3/{project}/notifications"
	long := strings.Repeat("x", 1<<20)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPut, notifications, disableNotice(long, "a")},
		{http.MethodPut, notifications, disableNotice("two\\nlines", "a")},
		{http.MethodDelete, notifications + "?notification_id=" + long, ""},
		{http.MethodPut, "/v3/{project}/tracker", disableTracker(long)},
		{http.MethodDelete, trackers + "?tracker_name=" + long, ""},
	} {
		e.as(t, e.denyOn("*:*"), c.method, c.path, c.body, http.StatusForbidden)
		if n := len(e.audited) + len(e.auditedName); n != 0 {
			t.Errorf("%s %s: the event names %d bytes, want none", c.method, c.path[:min(60, len(c.path))], n)
		}
	}
}

// A caller that may change one resource cannot tell from the answers which
// others exist; one that may change them all gets the documented errors.
func TestMissingResourcesAreNotRevealed(t *testing.T) {
	t.Parallel()
	e := newScopeEnv(t)
	tracker, notice := e.makeTracker(t, "a"), e.makeNotice(t, "a")
	e.makeTracker(t, "b")
	other := e.makeNotice(t, "b")
	one := e.allowOn(tracker, notice)
	const trackers, notifications = "/v3/{project}/trackers", "/v3/{project}/notifications"
	for _, c := range []struct {
		method, path, body string
		status             int // for a caller with the permission
		code               string
	}{
		{http.MethodPut, "/v3/{project}/tracker", disableTracker("missing"), http.StatusNotFound, "CTS.0214"},
		{http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"data","tracker_name":"b","status":"off"}`, http.StatusBadRequest, "CTS.0205"},
		{http.MethodPut, "/v3/{project}/tracker", `{`, http.StatusBadRequest, "CTS.0003"},
		{http.MethodPut, "/v3/{project}/tracker", `{}`, http.StatusBadRequest, "CTS.0202"},
		{http.MethodDelete, trackers + "?tracker_name=missing", "", http.StatusNotFound, "CTS.0214"},
		{http.MethodDelete, trackers + "?tracker_type=other", "", http.StatusBadRequest, "CTS.0202"},
		{http.MethodDelete, trackers + "?tracker_type=system&tracker_name=x", "", http.StatusBadRequest, "CTS.0204"},
		{http.MethodPut, notifications, disableNotice("missing", "x"), http.StatusBadRequest, "CTS.0003"},
		{http.MethodPut, notifications, strings.Replace(disableNotice(other, "b"), "disabled", "off", 1), http.StatusBadRequest, "CTS.0003"},
		{http.MethodPut, notifications, `{`, http.StatusBadRequest, "CTS.0003"},
		{http.MethodPut, notifications, `{}`, http.StatusBadRequest, "CTS.0003"},
		{http.MethodDelete, notifications + "?notification_id=missing", "", http.StatusNoContent, ""},
		{http.MethodDelete, notifications + "?notification_id=,", "", http.StatusNoContent, ""},
		{http.MethodDelete, notifications, "", http.StatusBadRequest, "CTS.0003"},
	} {
		if code := e.as(t, one, c.method, c.path, c.body, http.StatusForbidden); code != "CTS.0013" {
			t.Errorf("%s %s %s: code %q, want the denial's", c.method, c.path, c.body, code)
		}
		if code := e.as(t, e.allowOn("*:*"), c.method, c.path, c.body, c.status); code != c.code {
			t.Errorf("%s %s %s: code %q, want %q", c.method, c.path, c.body, code, c.code)
		}
	}
	e.expectStored(t, "a a b b system")
}

// A tracker created while a delete of every tracker is being authorized was
// not checked, and stays.
func TestDeleteEveryTrackerDeletesOnlyThoseChecked(t *testing.T) {
	t.Parallel()
	e := newScopeEnv(t)
	a := e.makeTracker(t, "a")
	e.buckets.add("bucket-late", e.acct.ID)
	created := make(chan int, 1)
	e.checking = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			r := httptest.NewRequest(http.MethodPost, "/v3/"+testProject+"/tracker", strings.NewReader(dataTrackerBody("late", "bucket-late", "READ")))
			r.Host = "cts." + testRegion + ".myhuaweicloud.com"
			r.Header.Set("Authorization", "SDK-HMAC-SHA256 Access="+testAccessKey+", SignedHeaders=host, Signature=00")
			w := httptest.NewRecorder()
			e.handler.ServeHTTP(w, r)
			created <- w.Code
		}()
		select {
		case <-done: // nothing holds it back
		case <-time.After(100 * time.Millisecond):
		}
	}
	e.as(t, e.allowOn(a), http.MethodDelete, "/v3/{project}/trackers", "", http.StatusNoContent)
	if code := <-created; code != http.StatusCreated {
		t.Fatalf("create = %d", code)
	}
	e.expectStored(t, "late system")
}
