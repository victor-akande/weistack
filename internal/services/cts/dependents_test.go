package cts

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/services/obs"
)

// heldEnv is CTS behind the gate, with rules.
type heldEnv struct {
	*scopeEnv
	approvals *approval.Store
	topics    *fakeTopics
}

// fakeTopics is SMN: the ID of the topic that each URN names.
type fakeTopics struct {
	mu      sync.Mutex
	ids     map[string]string
	entries int // how often TopicEntry was called
}

func (f *fakeTopics) set(urn, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids[urn] = id
}

func (f *fakeTopics) TopicEntry(_ context.Context, _ approval.Where, urn, of string) (approval.Target, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries++
	id, ok := f.ids[urn]
	return approval.Target{Of: of, Effect: approval.EffectUses, ID: id}, ok, nil
}

func newHeldEnv(t *testing.T) *heldEnv {
	t.Helper()
	e := &heldEnv{scopeEnv: newScopeEnv(t), topics: &fakeTopics{ids: map[string]string{}}}
	e.svc.topics = e.topics
	e.approvals = approval.NewStore(time.Now, approval.DefaultLimits,
		func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil })
	return e
}

func (e *heldEnv) where() approval.Where {
	return approval.Where{AccountID: e.acct.ID, Region: testRegion, ProjectID: testProject}
}

// between runs a function once the gate has let a check through, before the
// handler goes on.
type between struct {
	*approval.Call
	then func()
}

func (b between) Allow(ctx context.Context, checks ...approval.Check) (string, error) {
	id, err := b.Call.Allow(ctx, checks...)
	if err == nil && b.then != nil {
		b.then()
	}
	return id, err
}

// send sends a request while there is a rule on action.
func (e *heldEnv) send(t *testing.T, action, method, path, body string, then func()) *httptest.ResponseRecorder {
	t.Helper()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + action + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(`{"Version":"5.0","Statement":[` + ctsAllowAll + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	who := identity.Principal{AccountID: e.acct.ID, UserID: "u"}
	call := approval.NewCall(approval.CallOptions{
		Store: e.approvals, Rules: rules, Principal: who,
		Request: approval.Request{Identity: approval.Identity{AccountID: e.acct.ID, UserID: "u", RootKey: "k"},
			Method: method, Path: path, Body: []byte(body)},
		Dependents: approval.Dependents(e.where(), e.svc.ApprovalListers()),
		Describe: func(_ context.Context, ts []approval.Target) ([]approval.Target, error) {
			for _, x := range ts { // as the server refuses what nothing pins
				if x.For != "" && x.URN == "" && x.ID == "" && x.Hash == "" {
					return nil, approval.ErrUnclear
				}
			}
			return ts, nil
		},
	})
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
	gate := authz.NewGate(authz.GateOptions{Principal: who, Account: e.acct.ID, Provider: managedCTSGrants{pol},
		ResourceTags: e.svc.TagLookups(), Sealer: e.vault, Approver: between{call, then}})
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "cts-held", Service: "cts", Region: testRegion})
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req.WithContext(approval.With(authz.WithGate(ctx, gate), call)))
	return w
}

// approve says yes to what waits.
func (e *heldEnv) approve(t *testing.T) {
	t.Helper()
	for _, a := range e.approvals.List() {
		if a.State == approval.Pending {
			if _, err := e.approvals.Decide(t.Context(), a.ID, a.Set, true, approval.Administrator, approval.Asker{}); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("nothing waits")
}

func (f *fakeBuckets) remake(name string, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.created == nil {
		f.created = map[string]time.Time{}
	}
	f.created[name] = at
}

// What changes after the gate has seen it, and before the handler writes,
// is held back by the handler, which leaves nothing behind.
func TestChangesAfterTheGateAreHeldBack(t *testing.T) {
	t.Parallel()
	const topic = "urn:smn:x"
	for name, tt := range map[string]struct {
		action, method, path, body string
		change                     func(*heldEnv)
	}{
		"bucket of a new tracker": {actionCreateTracker, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("b", "tracked", "WRITE"),
			func(e *heldEnv) { e.buckets.remake("tracked", testEpoch) }},
		"transfer bucket": {actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`,
			func(e *heldEnv) { e.buckets.remake("logs", testEpoch) }},
		"transfer bucket gone": {actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`,
			func(e *heldEnv) { e.buckets.remove("logs") }},
		"transfer bucket of another account": {actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`,
			func(e *heldEnv) { e.buckets.add("logs", "somebody") }},
		"topic of a new notification": {actionCreateNotification, http.MethodPost, "/v3/{project}/notifications", noteBody("b", topic),
			func(e *heldEnv) { e.topics.set(topic, "t2") }},
		"topic of a notification": {actionUpdateNotification, http.MethodPut, "/v3/{project}/notifications", "",
			func(e *heldEnv) { e.topics.set(topic, "t2") }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, changed := range []bool{false, true} {
				e := newHeldEnv(t)
				for _, b := range []string{"tracked", "logs", transferBucket} {
					e.buckets.add(b, e.acct.ID)
				}
				e.topics.set(topic, "t1")
				body := tt.body
				if body == "" {
					body = strings.Replace(disableNotice(e.makeNotice(t, "a"), "a"), "{", `{"topic_id":"`+topic+`",`, 1)
				}
				if w := e.send(t, tt.action, tt.method, tt.path, body, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) {
					t.Fatalf("%d %s, want %s", w.Code, w.Body, approval.CodeNeeded)
				}
				e.approve(t)
				before := e.stored(t)
				var then func()
				if changed {
					var once atomic.Bool
					then = func() {
						if once.CompareAndSwap(false, true) {
							tt.change(e)
						}
					}
				}
				w := e.send(t, tt.action, tt.method, tt.path, body, then)
				switch {
				case !changed && w.Code/100 != 2:
					t.Errorf("approved: %d %s", w.Code, w.Body)
				case changed && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "WeiStack.09")):
					t.Errorf("changed after the gate: %d %s, want it held back", w.Code, w.Body)
				case changed:
					e.expectStored(t, before)
				}
			}
		})
	}
}

// A notification that goes while a delete of two waits for the lock is
// skipped, and the delete needs nothing new.
func TestDeleteOfNotificationsActsOnWhatWasChecked(t *testing.T) {
	t.Parallel()
	e := newHeldEnv(t)
	a, b := strings.TrimPrefix(e.makeNotice(t, "a"), "notification:"), strings.TrimPrefix(e.makeNotice(t, "b"), "notification:")
	path := "/v3/{project}/notifications?notification_id=" + a + "," + b + "," + b
	if w := e.send(t, actionDeleteNotification, http.MethodDelete, path, "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("%d %s, want it held back", w.Code, w.Body)
	}
	e.approve(t)
	w := e.send(t, actionDeleteNotification, http.MethodDelete, path, "", func() {
		if err := e.svc.notifications(tenantOf(e.where())).Delete(t.Context(), a); err != nil {
			t.Error(err)
		}
		e.makeNotice(t, "a")
	})
	if w.Code != http.StatusNoContent {
		t.Errorf("approved: %d %s", w.Code, w.Body)
	}
	e.expectStored(t, "a")
}

// One approval lets one of many equal calls through.
func TestOneApprovalOfATrackerIsUsedOnce(t *testing.T) {
	t.Parallel()
	e := newHeldEnv(t)
	const body = `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`
	e.buckets.add("logs", e.acct.ID)
	_ = e.send(t, actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", body, nil)
	e.approve(t)
	var done atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if w := e.send(t, actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", body, nil); w.Code == http.StatusOK {
				done.Add(1)
			}
		})
	}
	wg.Wait()
	if n := done.Load(); n != 1 {
		t.Errorf("%d calls went through with one approval", n)
	}
	e.expectStored(t, "system")
}

// A caller that OBS knows no owner for makes no bucket, and that is known
// before anybody is asked.
func TestBucketWithoutAnOwnerIsRefusedFirst(t *testing.T) {
	t.Parallel()
	e := newHeldEnv(t)
	e.buckets.add("tracked", e.acct.ID)
	for method, body := range map[string]string{
		http.MethodPut: `{"tracker_type":"system","obs_info":{"bucket_name":"logs","is_obs_created":true}}`,
		http.MethodPost: `{"tracker_type":"data","tracker_name":"a","data_bucket":{"data_bucket_name":"tracked","data_event":["READ"]},` +
			`"obs_info":{"bucket_name":"logs","is_obs_created":true}}`,
	} {
		w := e.send(t, "cts:tracker:delete", method, "/v3/{project}/tracker", body, nil)
		if !strings.Contains(w.Body.String(), "CTS.0216") || e.buckets.has("logs") {
			t.Errorf("%s: %d %s, want CTS.0216 and no bucket", method, w.Code, w.Body)
		}
	}
	e.expectStored(t, "")
}

// lastDecision is what the audit log says of the last request.
func (e *env) lastDecision(t *testing.T) audit.Decision {
	t.Helper()
	if err := e.log.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	events, _, err := e.log.Query(t.Context(), audit.Filter{})
	if err != nil || len(events) == 0 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	last := events[0]
	for _, ev := range events {
		if ev.Seq > last.Seq {
			last = ev
		}
	}
	return last.Decision
}

// A bucket that OBS would not make is refused before anybody is asked, and
// without a rule as before.
func TestBucketThatCannotBeMadeIsNotAskedFor(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		bucket string
		full   bool
	}{"a name that OBS refuses": {"acme..traces", false}, "the bucket quota": {"logs", true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHeldEnv(t)
			e.buckets.add("tracked", e.acct.ID)
			e.buckets.full = tt.full
			obsInfo := `"obs_info":{"bucket_name":"` + tt.bucket + `","is_obs_created":true}}`
			for _, c := range []struct{ action, method, body string }{
				{actionUpdateTracker, http.MethodPut, `{"tracker_type":"system",` + obsInfo},
				{actionCreateTracker, http.MethodPost, `{"tracker_type":"data","tracker_name":"a","data_bucket":{"data_bucket_name":"tracked","data_event":["READ"]},` + obsInfo},
			} {
				if w := e.send(t, c.action, c.method, "/v3/{project}/tracker", c.body, nil); !strings.Contains(w.Body.String(), approval.CodeUnavailable) || len(e.approvals.List()) != 0 {
					t.Errorf("%s: %d %s, want %s and nothing that waits", c.action, w.Code, w.Body, approval.CodeUnavailable)
				}
				if _, out := e.call(t, c.method, "/v3/{project}/tracker", c.body); !strings.Contains(string(out), "CTS.0216") {
					t.Errorf("%s: without a rule %s, want CTS.0216", c.action, out)
				}
				if d := e.lastDecision(t); (d.By == audit.ByQuota) != tt.full || tt.full && d.Detail != string(quota.OBSBuckets) {
					t.Errorf("%s: the audit log says %+v", c.action, d)
				}
			}
			e.expectStored(t, "")
		})
	}
}

// A bucket that the tracker has, and that the request does not name, counts
// too: an approval that shows it is not for a call after it has gone.
func TestStoredBucketThatGoesNeedsANewApproval(t *testing.T) {
	t.Parallel()
	const body = `{"tracker_type":"system","status":"disabled"}`
	for name, change := range map[string]func(*heldEnv){
		"gone":              func(e *heldEnv) { e.buckets.remove("logs") },
		"another account's": func(e *heldEnv) { e.buckets.add("logs", "somebody") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHeldEnv(t)
			e.buckets.add("logs", e.acct.ID)
			e.mustCall(t, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`, http.StatusOK)
			put := func(then func()) *httptest.ResponseRecorder {
				return e.send(t, actionUpdateTracker, http.MethodPut, "/v3/{project}/tracker", body, then)
			}
			put(nil)
			e.approve(t)
			if w := put(func() { change(e) }); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) {
				t.Errorf("%d %s, want %s", w.Code, w.Body, approval.CodeNeeded)
			}
			e.expectStored(t, "system")
			// It can still be switched off, and the person sees why it is odd.
			// They are not told which of the two it is.
			shown := false
			for _, a := range e.approvals.List() {
				for _, x := range a.Targets {
					shown = shown || x.Name == "bucket logs (not there, or not this account's)"
				}
			}
			if !shown {
				t.Error("the approval does not show the bucket")
			}
			e.approve(t)
			if w := put(nil); w.Code != http.StatusOK {
				t.Errorf("approved: %d %s", w.Code, w.Body)
			}
		})
	}
}

// Without rules nothing is read for a person to see.
func TestNoRulesReadNoEntries(t *testing.T) {
	t.Parallel()
	const topic = "urn:smn:x"
	e := newHeldEnv(t)
	for _, b := range []string{"tracked", transferBucket} {
		e.buckets.add(b, e.acct.ID)
	}
	e.topics.set(topic, "t1")
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("a", "tracked", "READ"), http.StatusCreated)
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker", dataTrackerBody("a", "tracked", "WRITE"), http.StatusOK)
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications", noteBody("b", topic), http.StatusCreated)
	e.mustCall(t, http.MethodPut, "/v3/{project}/notifications",
		strings.Replace(disableNotice(e.makeNotice(t, "c"), "c"), "{", `{"topic_id":"`+topic+`",`, 1), http.StatusOK)
	if e.buckets.entries != 0 || e.topics.entries != 0 {
		t.Errorf("read %d buckets and %d topics for an approval", e.buckets.entries, e.topics.entries)
	}
}

// The lister gives no hash as soon as one thing that the call names is
// missing, and still says that a bucket would be made.
func TestListersGiveNoHashForWhatTheyMiss(t *testing.T) {
	t.Parallel()
	e := newHeldEnv(t)
	id := strings.TrimPrefix(e.makeTracker(t, "a"), "tracker:")
	e.buckets.remove("bucket-a")
	list := func(action, urn, body string) []approval.Target {
		t.Helper()
		got, err := e.svc.ApprovalListers()[action](t.Context(), e.where(), approval.Request{Body: []byte(body)}, approval.Target{Action: action, URN: urn})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	own := TrackerURN(testRegion, e.acct.ID, id)
	every := TrackerURN(testRegion, e.acct.ID, "*")
	for name, got := range map[string][]approval.Target{
		"tracked bucket": list(actionUpdateTracker, own, dataTrackerBody("a", "bucket-a", "READ")),
		"not the one checked": list(actionUpdateTracker, every,
			`{"tracker_type":"data","tracker_name":"a"}`),
		"no such tracker":      list(actionUpdateTracker, every, `{"tracker_type":"data","tracker_name":"b"}`),
		"no JSON":              list(actionUpdateTracker, own, `{`),
		"no JSON, create":      list(actionCreateTracker, "", `[]`),
		"two values":           list(actionCreateNotification, "", noteBody("a", "")+"{}"),
		"no such topic":        list(actionCreateNotification, "", noteBody("a", "urn:smn:none")),
		"no such notification": list(actionUpdateNotification, "x", disableNotice("none", "a")),
	} {
		if len(got) == 0 || got[0].Hash != "" || got[0].URN != "" || got[0].ID != "" {
			t.Errorf("%s: %+v, want an entry that nothing pins", name, got)
		}
		for _, x := range got {
			if x.Hash != "" {
				t.Errorf("%s: %+v has a hash", name, x)
			}
		}
	}
	// A rule on making buckets still sees the new one.
	got, err := e.svc.trackerEntries(t.Context(), approval.Target{Of: own, URN: own, Hash: "h"},
		&tracker{DataBucket: "bucket-a", Transfer: transfer{Bucket: "new"}}, change{createBucket: "new"}, true, true)
	if err != nil || len(got) != 2 || got[1].Action != actionCreateBucket || got[1].URN != obs.BucketURN("new") || got[0].Hash+got[1].Hash != "" {
		t.Errorf("a missing bucket and a new one: %+v, %v", got, err)
	}
}

// A store that fails is no answer to a lister, and refuses nothing by
// itself.
func TestListersTellAFailureFromARefusal(t *testing.T) {
	t.Parallel()
	if got, err := refusedPlan(errTrackerExists, "x"); err != nil || len(got) != 1 {
		t.Errorf("a refusal: %+v, %v", got, err)
	}
	for _, failed := range []error{readFailed(errors.New("disk")), errors.New("disk"), apierr.Internal(errors.New("disk"))} {
		if got, err := refusedPlan(failed, "x"); err == nil {
			t.Errorf("%v: %+v, want the error", failed, got)
		}
	}
}
