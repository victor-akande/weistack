package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/services/cts"
	"github.com/victor-akande/weistack/internal/services/obs"
)

const (
	ctsTracker       = "/cts/v3/" + approvalProject + "/tracker"
	ctsTrackers      = "/cts/v3/" + approvalProject + "/trackers"
	ctsNotifications = "/cts/v3/" + approvalProject + "/notifications"

	// makesBucket is an update of the system tracker with a new bucket.
	makesBucket = `{"tracker_type":"system","obs_info":{"bucket_name":"acme-traces","is_obs_created":true}}`
)

// objectsTracker is the body of a data tracker on the bucket tracked.
func objectsTracker(more string) string {
	return `{"tracker_type":"data","tracker_name":"objects","data_bucket":{"data_bucket_name":"tracked","data_event":["WRITE"]}` + more + `}`
}

// systemTracker makes it, as the first look at the trackers does.
func (e approvalEnv) systemTracker(t *testing.T) {
	t.Helper()
	e.must(t, http.StatusOK, http.MethodGet, ctsTrackers, "")
}

func (e approvalEnv) dataTracker(t *testing.T) (id string) {
	t.Helper()
	return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, ctsTracker, objectsTracker("")), "id")
}

func notificationBody(id, name, topic string) string {
	body := map[string]string{"notification_name": name, "operation_type": "complete"}
	if id != "" {
		body["notification_id"], body["status"] = id, "disabled"
	}
	if topic != "" {
		body["topic_id"] = topic
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

func (e approvalEnv) notification(t *testing.T, name, topic string) (id string) {
	t.Helper()
	return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, ctsNotifications, notificationBody("", name, topic)), "notification_id")
}

// ctsCases are those of trackers and notifications.
var ctsCases = map[string]alongCase{
	"make a tracker with a bucket": {
		checked: "cts:tracker:create", on: []string{"obs:bucket:createBucket"}, takes: []string{"made cts.trackers", "made obs.buckets"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.mustOBS(t, http.MethodPut, "/tracked", "")
			e.systemTracker(t)
			return http.MethodPost, ctsTracker, objectsTracker(`,"obs_info":{"bucket_name":"made-by-cts","is_obs_created":true}`), nil
		},
	},
	"change a tracker to a new bucket": {
		checked: "cts:tracker:update", on: []string{"obs:bucket:createBucket"}, takes: []string{"made obs.buckets"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.systemTracker(t)
			return http.MethodPut, ctsTracker, makesBucket, nil
		},
	},
	"change the tracker that is not made yet": {
		checked: "cts:tracker:update", on: []string{"obs:bucket:createBucket"}, takes: []string{"made cts.trackers", "made obs.buckets"},
		prepare: func(*testing.T, approvalEnv) (string, string, string, func() bool) {
			return http.MethodPut, ctsTracker, makesBucket, nil
		},
	},
	"make a notification": {
		checked: "cts:notification:create", takes: []string{"made cts.notifications"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			return http.MethodPost, ctsNotifications, notificationBody("", "n1", e.topic(t)), nil
		},
	},
	"change a notification": {
		checked: "cts:notification:update",
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			return http.MethodPut, ctsNotifications, notificationBody(e.notification(t, "n1", ""), "n1", e.topic(t)), nil
		},
	},
}

// An approval is for the tracker, the notification, the bucket and the
// topic that there were, and not for others that have taken their names.
func TestTrackerMadeAgainNeedsANewApproval(t *testing.T) {
	t.Parallel()
	remakeTracker := func(t *testing.T, e approvalEnv) {
		e.must(t, http.StatusNoContent, http.MethodDelete, ctsTrackers+"?tracker_name=objects", "")
		e.dataTracker(t)
	}
	remakeSystem := func(t *testing.T, e approvalEnv) {
		e.must(t, http.StatusNoContent, http.MethodDelete, ctsTrackers+"?tracker_type=system", "")
		e.must(t, http.StatusCreated, http.MethodPost, ctsTracker, `{"tracker_type":"system"}`)
	}
	makeSystem := func(t *testing.T, e approvalEnv) { e.systemTracker(t) }
	remakeNotification := func(t *testing.T, e approvalEnv) {
		e.must(t, http.StatusNoContent, http.MethodDelete, ctsNotifications+"?notification_id="+e.only(t, inventory.CTSNotifications), "")
		e.notification(t, "n1", "")
	}
	remakeBucket := func(name string) func(*testing.T, approvalEnv) {
		return func(t *testing.T, e approvalEnv) {
			e.mustOBS(t, http.MethodDelete, "/"+name, "")
			e.mustOBS(t, http.MethodPut, "/"+name, "")
		}
	}
	remakeTopic := func(t *testing.T, e approvalEnv) {
		e.must(t, http.StatusOK, http.MethodDelete, "/smn/v2/"+approvalProject+"/notifications/topics/urn:smn:ap-southeast-1:"+approvalProject+":alerts", "")
		e.topic(t)
	}
	bucket := func(name string) func(*testing.T, approvalEnv) {
		return func(t *testing.T, e approvalEnv) { e.mustOBS(t, http.MethodPut, "/"+name, "") }
	}
	const newBucket = "obs:bucket:createBucket"
	for name, tt := range map[string]struct {
		rule    string
		prepare func(*testing.T, approvalEnv) (method, path, body string)
		change  func(*testing.T, approvalEnv)
		want    string // CodeNeeded when empty
	}{
		"data tracker, update": {rule: "cts:tracker:update", change: remakeTracker, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			e.dataTracker(t)
			return http.MethodPut, ctsTracker, `{"tracker_type":"data","tracker_name":"objects","status":"disabled"}`
		}},
		"data tracker, delete by name": {rule: "cts:tracker:delete", change: remakeTracker, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			e.dataTracker(t)
			return http.MethodDelete, ctsTrackers + "?tracker_name=objects", ""
		}},
		"data tracker, delete by type": {rule: "cts:tracker:delete", change: remakeTracker, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			e.dataTracker(t)
			return http.MethodDelete, ctsTrackers + "?tracker_type=data", ""
		}},
		"one more data tracker, delete all": {rule: "cts:tracker:delete", prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			e.dataTracker(t)
			return http.MethodDelete, ctsTrackers, ""
		}, change: func(t *testing.T, e approvalEnv) {
			e.must(t, http.StatusCreated, http.MethodPost, ctsTracker, strings.NewReplacer("objects", "reads", "WRITE", "READ").Replace(objectsTracker("")))
		}},
		"system tracker, update": {rule: "cts:tracker:update", change: remakeSystem, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			e.systemTracker(t)
			return http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"disabled"}`
		}},
		"system tracker, delete": {rule: "cts:tracker:delete", change: remakeSystem, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			e.systemTracker(t)
			return http.MethodDelete, ctsTrackers + "?tracker_type=system", ""
		}},
		"system tracker made since": {rule: "cts:tracker:update", change: makeSystem, prepare: func(*testing.T, approvalEnv) (string, string, string) {
			return http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"disabled"}`
		}},
		"system tracker made since, rule on buckets": {rule: newBucket, change: makeSystem, prepare: func(*testing.T, approvalEnv) (string, string, string) {
			return http.MethodPut, ctsTracker, makesBucket
		}},
		"system tracker made again, rule on buckets": {rule: newBucket, change: remakeSystem, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			e.systemTracker(t)
			return http.MethodPut, ctsTracker, makesBucket
		}},
		// CTS's own answer: nothing is made, so the rule names nothing.
		"somebody makes the bucket first, rule on buckets": {rule: newBucket, change: bucket("acme-traces"), want: "CTS.0215", prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			e.systemTracker(t)
			return http.MethodPut, ctsTracker, makesBucket
		}},
		"somebody makes the bucket first": {rule: "cts:tracker:update", change: bucket("acme-traces"), want: approval.CodeUnavailable, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			e.systemTracker(t)
			return http.MethodPut, ctsTracker, makesBucket
		}},
		"named bucket": {rule: "cts:tracker:update", change: remakeBucket("logs"), prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("logs")(t, e)
			return http.MethodPut, ctsTracker, `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`
		}},
		"bucket the tracker has": {rule: "cts:tracker:update", change: remakeBucket("logs"), prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("logs")(t, e)
			e.must(t, http.StatusOK, http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"disabled","obs_info":{"bucket_name":"logs"}}`)
			return http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"enabled"}`
		}},
		"tracked bucket": {rule: "cts:tracker:create", change: remakeBucket("tracked"), prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			return http.MethodPost, ctsTracker, objectsTracker("")
		}},
		"named bucket of a new tracker": {rule: "cts:tracker:create", change: remakeBucket("logs"), prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			bucket("tracked")(t, e)
			bucket("logs")(t, e)
			return http.MethodPost, ctsTracker, objectsTracker(`,"obs_info":{"bucket_name":"logs"}`)
		}},
		"topic of a new notification": {rule: "cts:notification:create", change: remakeTopic, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			return http.MethodPost, ctsNotifications, notificationBody("", "n1", e.topic(t))
		}},
		"topic of a notification": {rule: "cts:notification:update", change: remakeTopic, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			return http.MethodPut, ctsNotifications, notificationBody(e.notification(t, "n1", ""), "n1", e.topic(t))
		}},
		// Its ID is never given again, so there is nothing to approve.
		"notification, update": {rule: "cts:notification:update", want: approval.CodeUnavailable, change: remakeNotification, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			return http.MethodPut, ctsNotifications, notificationBody(e.notification(t, "n1", ""), "n1", "")
		}},
		"notification, delete": {rule: "cts:notification:delete", want: approval.CodeUnavailable, change: remakeNotification, prepare: func(t *testing.T, e approvalEnv) (string, string, string) {
			return http.MethodDelete, ctsNotifications + "?notification_id=" + e.notification(t, "n1", ""), ""
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Approved, it works, so the change is what holds it back.
			start := func() (e approvalEnv, method, path, body, asked string) {
				e = newApprovalEnv(t, "")
				method, path, body = tt.prepare(t, e)
				e.rules.use(t, `{"id":"r","actions":["`+tt.rule+`"]}`)
				asked = e.refused(t, approval.CodeNeeded, method, path, body)
				e.approve(t, asked)
				return e, method, path, body, asked
			}
			e, method, path, body, _ := start()
			if code, out := e.do(e.user, method, path, body); code/100 != 2 {
				t.Fatalf("approved: %d %s", code, out)
			}

			e, method, path, body, asked := start()
			tt.change(t, e)
			before := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", "")
			code, out := e.do(e.user, method, path, body)
			want := tt.want
			if want == "" {
				want = approval.CodeNeeded
			}
			if code/100 != 4 || !strings.Contains(out, want) || want == approval.CodeNeeded && waitsAs(out) == waitsAs(asked) {
				t.Errorf("after the change: %d %s, want %s, and not for %s", code, out, want, waitsAs(asked))
			}
			if after := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", ""); after != before {
				t.Errorf("it was held back, and still changed: %s\nbefore: %s", after, before)
			}
		})
	}
}

// A held back call leaves neither a bucket nor the system tracker, which
// the first change of the trackers makes.
func TestRefusedTrackerUpdateMakesNothing(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{"cts:tracker:update", "obs:bucket:createBucket"} {
		e := newApprovalEnv(t, `{"id":"r","actions":["`+rule+`"]}`)
		e.refused(t, approval.CodeNeeded, http.MethodPut, ctsTracker, makesBucket)
		nothing := func(when string) {
			t.Helper()
			for _, r := range e.resources(t) {
				if r.Type == inventory.CTSTrackers || r.Type == inventory.OBSBuckets {
					t.Errorf("a rule on %s, %s: there is a %s %s", rule, when, r.Type, r.ID)
				}
			}
		}
		nothing("held back")
		if ok, why := e.confirms(t, "cts:tracker:update", http.MethodPut, ctsTracker, makesBucket); !ok || why != "" {
			t.Errorf("a rule on %s: tried %t: %s", rule, ok, why)
		}
		nothing("held back by the handler")

		e.rules.use(t, `{"id":"r","actions":["`+rule+`"]}`)
		e.approve(t, e.refused(t, approval.CodeNeeded, http.MethodPut, ctsTracker, makesBucket))
		if code, out := e.do(e.user, http.MethodPut, ctsTracker, makesBucket); code != http.StatusOK {
			t.Fatalf("approved: %d %s", code, out)
		}
		if got := len(e.all(t, inventory.OBSBuckets)) + len(e.all(t, inventory.CTSTrackers)); got != 2 {
			t.Errorf("a rule on %s: approved, it made %d things, want a tracker and a bucket", rule, got)
		}
	}
}

// What cannot be found by the name in the body cannot be approved, and
// neither can a call that CTS refuses. Without a rule CTS answers.
func TestUnfoundNamesOfTrackersCannotBeApproved(t *testing.T) {
	t.Parallel()
	const topic = "urn:smn:ap-southeast-1:" + approvalProject + ":nobody"
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	e.dataTracker(t)
	id := e.notification(t, "n1", "")
	const all = `{"id":"r","actions":["cts:tracker:*","cts:notification:*"]}`
	for name, c := range map[string]struct {
		method, path, body string
		code               int // without a rule
	}{
		"missing bucket":          {http.MethodPut, ctsTracker, `{"tracker_type":"system","obs_info":{"bucket_name":"nowhere"}}`, http.StatusOK},
		"bucket name of two dots": {http.MethodPut, ctsTracker, strings.Replace(makesBucket, "acme-traces", "acme..traces", 1), http.StatusBadRequest},
		"bucket name of an IP":    {http.MethodPut, ctsTracker, strings.Replace(makesBucket, "acme-traces", "192.168.1.1", 1), http.StatusBadRequest},
		"bucket name's end":       {http.MethodPost, ctsTracker, strings.Replace(objectsTracker(`,"obs_info":{"bucket_name":"acme-","is_obs_created":true}`), "objects", "x", 1), http.StatusBadRequest},
		"missing tracker":         {http.MethodPut, ctsTracker, `{"tracker_type":"data","tracker_name":"nobody"}`, http.StatusNotFound},
		"missing tracked bucket":  {http.MethodPost, ctsTracker, strings.NewReplacer("objects", "x", "tracked", "nowhere").Replace(objectsTracker("")), http.StatusBadRequest},
		"tracker that exists":     {http.MethodPost, ctsTracker, objectsTracker(""), http.StatusBadRequest},
		"bad status":              {http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"off"}`, http.StatusBadRequest},
		"no JSON":                 {http.MethodPut, ctsTracker, `{} {}`, http.StatusBadRequest},
		"missing topic, create":   {http.MethodPost, ctsNotifications, notificationBody("", "n2", topic), http.StatusCreated},
		"missing topic, update":   {http.MethodPut, ctsNotifications, notificationBody(id, "n1", topic), http.StatusOK},
		"function":                {http.MethodPut, ctsNotifications, notificationBody(id, "n1", "urn:fss:x:y:function:default:f"), http.StatusOK},
		"missing notification":    {http.MethodPut, ctsNotifications, notificationBody("nobody", "n1", ""), http.StatusBadRequest},
		"one missing of a delete": {http.MethodDelete, ctsNotifications + "?notification_id=" + e.notification(t, "n3", "") + ",nobody", "", http.StatusNoContent},
	} {
		e.rules.use(t, all)
		before := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", "")
		e.refused(t, approval.CodeUnavailable, c.method, c.path, c.body)
		if after := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", ""); after != before {
			t.Errorf("%s: something changed", name)
		}
		e.rules.use(t, "")
		if code, out := e.do(e.user, c.method, c.path, c.body); code != c.code {
			t.Errorf("%s: without a rule %d %s, want %d", name, code, out, c.code)
		}
	}
}

// A tracker whose bucket is gone can still be switched off: the request does
// not name the bucket.
func TestTrackerWithoutItsBucketCanBeApproved(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	e.dataTracker(t)
	e.mustOBS(t, http.MethodDelete, "/tracked", "")
	e.rules.use(t, `{"id":"r","actions":["cts:tracker:update"]}`)
	const off = `{"tracker_type":"data","tracker_name":"objects","status":"disabled"}`
	e.approve(t, e.refused(t, approval.CodeNeeded, http.MethodPut, ctsTracker, off))
	if code, out := e.do(e.user, http.MethodPut, ctsTracker, off); code != http.StatusOK {
		t.Errorf("approved: %d %s", code, out)
	}
}

// A rule on making one bucket holds the tracker that makes it, also when
// the call names another thing that is not there.
func TestNewBucketOfATrackerIsSeen(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	e.dataTracker(t)
	e.mustOBS(t, http.MethodDelete, "/tracked", "")
	use := func(bucket string) {
		e.rules.use(t, `{"id":"buckets","actions":["obs:bucket:createBucket"],"resources":["`+obs.BucketURN(bucket)+`"]}`)
	}
	use("acme-traces")
	e.refused(t, approval.CodeUnavailable, http.MethodPut, ctsTracker, objectsTracker(`,"obs_info":{"bucket_name":"acme-traces","is_obs_created":true}`))
	use("other")
	if code, out := e.do(e.user, http.MethodPut, ctsTracker, makesBucket); code != http.StatusOK {
		t.Errorf("a rule on another bucket: %d %s", code, out)
	}
}

// What a person reads before they answer.
func TestTrackerPrompt(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	topic := e.topic(t)
	prompt := func(method, path, body string) string {
		t.Helper()
		id := waitsAs(e.refused(t, approval.CodeNeeded, method, path, body))
		var d approvalDetailResp
		if err := json.Unmarshal([]byte(e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")), &d); err != nil {
			t.Fatal(err)
		}
		return approvalPrompt(d)
	}
	expect := func(text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("no %q in:\n%s", w, text)
			}
		}
	}
	e.rules.use(t, `{"id":"buckets","actions":["obs:bucket:createBucket"]}`)
	expect(prompt(http.MethodPut, ctsTracker, makesBucket),
		"now           no system tracker yet", "also made     bucket acme-traces", "[rule buckets]")
	e.systemTracker(t)
	expect(prompt(http.MethodPut, ctsTracker, makesBucket),
		"now           system, ", ", created 20", "also made     bucket acme-traces", "[rule buckets]")
	e.rules.use(t, `{"id":"all","actions":["cts:*:*","obs:bucket:createBucket"]}`)
	// The new tracker and the call that makes it are one, and what is not
	// there yet has no hash to compare.
	made := prompt(http.MethodPost, ctsTracker, objectsTracker(`,"obs_info":{"bucket_name":"acme-traces","is_obs_created":true}`))
	expect(made, "It acts on 3 resources, 2 of them named by a rule:", "also made     tracker objects\n",
		"uses          bucket tracked   tracked, created 20", "also made     bucket acme-traces   [")
	expect(prompt(http.MethodPost, ctsNotifications, notificationBody("", "n1", topic)),
		"It acts on 2 resources, 1 of them named by a rule:", "also made     notification n1\n", "uses          topic alerts")
	e.rules.use(t, `{"id":"cts","actions":["cts:*:*"]}`)
	expect(prompt(http.MethodPut, ctsNotifications, notificationBody(e.notification(t, "n0", ""), "n1", topic)), "now           n0, ", "uses          topic alerts")

	// What an update takes away.
	alerting := e.notification(t, "n2", topic)
	expect(prompt(http.MethodPut, ctsNotifications, notificationBody(alerting, "n2", "")), "now           n2, ", "also released topic alerts")
	if text := prompt(http.MethodPut, ctsNotifications, notificationBody(alerting, "n2", topic)); strings.Contains(text, "also released") {
		t.Errorf("it keeps its topic:\n%s", text)
	}
	e.mustOBS(t, http.MethodPut, "/logs", "")
	e.mustOBS(t, http.MethodPut, "/newer", "")
	e.rules.use(t, "")
	e.must(t, http.StatusOK, http.MethodPut, ctsTracker, `{"tracker_type":"system","obs_info":{"bucket_name":"logs"}}`)
	e.rules.use(t, `{"id":"cts","actions":["cts:*:*"]}`)
	const stops, enabled = `{"tracker_type":"system","obs_info":{}}`, `{"tracker_type":"system","status":"enabled"}`
	expect(prompt(http.MethodPut, ctsTracker, stops), "also released bucket logs   logs, created 20")
	expect(prompt(http.MethodPut, ctsTracker, `{"tracker_type":"system","obs_info":{"bucket_name":"newer"}}`), "uses          bucket newer", "also released bucket logs")
	if text := prompt(http.MethodPut, ctsTracker, enabled); strings.Contains(text, "also released") {
		t.Errorf("it keeps its bucket:\n%s", text)
	}
	e.mustOBS(t, http.MethodDelete, "/logs", "")
	expect(prompt(http.MethodPut, ctsTracker, stops), "also released bucket logs (not there, or not this account's)")
	expect(prompt(http.MethodPut, ctsTracker, enabled), "It acts on 2 resources", "uses          bucket logs (not there, or not this account's)")
	e.must(t, http.StatusOK, http.MethodDelete, "/smn/v2/"+approvalProject+"/notifications/topics/"+topic, "")
	expect(prompt(http.MethodPut, ctsNotifications, notificationBody(alerting, "n2", "")), "also released "+topic+" (not there)")
}

// Policy comes first: a caller without the permission is not told to ask a
// person, and nothing waits.
func TestTrackerPolicyComesBeforeApproval(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	tracker, id := e.dataTracker(t), e.notification(t, "n1", "")
	user := ""
	for _, r := range e.resources(t) {
		if r.Type == inventory.IAMUsers && r.Name == "ann" {
			user = r.ID
		}
	}
	pol := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"no-cts","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"cts:*:*\"]}]}"}`), "policy", "policy_id")
	e.must(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+pol+"/attach-user", `{"user_id":"`+user+`"}`)
	e.rules.use(t, `{"id":"r","actions":["cts:*:*","obs:bucket:createBucket"],"resources":["*"]}`)
	for _, c := range [][3]string{
		{http.MethodPost, ctsTracker, objectsTracker("")},
		{http.MethodPut, ctsTracker, makesBucket},
		{http.MethodPut, ctsTracker, `{"tracker_type":"data","tracker_name":"objects"}`},
		{http.MethodDelete, ctsTrackers + "?tracker_name=objects", ""},
		{http.MethodDelete, ctsTrackers, ""},
		{http.MethodPost, ctsNotifications, notificationBody("", "n2", "")},
		{http.MethodPut, ctsNotifications, notificationBody(id, "n1", "")},
		{http.MethodDelete, ctsNotifications + "?notification_id=" + id, ""},
	} {
		e.refused(t, "CTS.0013", c[0], c[1], c[2])
	}
	e.nothingWaits(t)
	if got := e.all(t, inventory.CTSTrackers); len(got) != 2 {
		t.Errorf("trackers are now %v; %s was one of 2", got, tracker)
	}
}

// A rule can be limited to one tracker or notification.
func TestRuleOnOneTracker(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.mustOBS(t, http.MethodPut, "/tracked", "")
	tracker, id, other := e.dataTracker(t), e.notification(t, "n1", ""), e.notification(t, "n2", "")
	e.rules.use(t, `{"id":"r","actions":["cts:tracker:*","cts:notification:*"],"resources":["`+
		cts.TrackerURN("ap-southeast-1", e.account.ID, tracker)+`","`+cts.NotificationURN("ap-southeast-1", e.account.ID, id)+`"]}`)
	e.refused(t, approval.CodeNeeded, http.MethodPut, ctsTracker, `{"tracker_type":"data","tracker_name":"objects","status":"disabled"}`)
	e.refused(t, approval.CodeNeeded, http.MethodPut, ctsNotifications, notificationBody(id, "n1", ""))
	for _, c := range [][3]string{
		{http.MethodPut, ctsTracker, `{"tracker_type":"system","status":"disabled"}`},
		{http.MethodPut, ctsNotifications, notificationBody(other, "n2", "")},
	} {
		if code, out := e.do(e.user, c[0], c[1], c[2]); code != http.StatusOK {
			t.Errorf("%s: %d %s, want it let through", c[2], code, out)
		}
	}
	// A delete of several takes the approval of all.
	asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, ctsNotifications+"?notification_id="+id+","+other, "")
	e.approve(t, asked)
	if code, out := e.do(e.user, http.MethodDelete, ctsNotifications+"?notification_id="+id+","+other, ""); code != http.StatusNoContent {
		t.Errorf("approved delete: %d %s", code, out)
	}
	if left := e.all(t, inventory.CTSNotifications); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}
