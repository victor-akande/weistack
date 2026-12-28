package cts

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

const (
	trackedBucket  = "tracked-bucket"
	transferBucket = "transfer-bucket"
)

// dataTrackerBody is a data tracker on bucket following events.
func dataTrackerBody(name, bucket string, events ...string) string {
	ev, _ := json.Marshal(events)
	return `{"tracker_type":"data","tracker_name":"` + name + `","agency_name":"cts_admin_trust","is_lts_enabled":true,` +
		`"is_support_validate":false,"data_bucket":{"data_bucket_name":"` + bucket + `","data_event":` + string(ev) + `},` +
		`"obs_info":{"is_obs_created":false,"bucket_name":"` + transferBucket + `","file_prefix_name":"cts","bucket_lifecycle":30,` +
		`"compress_type":"json","is_sort_by_service":false}}`
}

// trackerList is a ListTrackers response.
type trackerList struct {
	Trackers []map[string]any `json:"trackers"`
}

func (e *env) trackers(t *testing.T, query string) trackerList {
	t.Helper()
	status, out := e.call(t, http.MethodGet, "/v3/{project}/trackers"+query, "")
	if status != http.StatusOK {
		t.Fatalf("ListTrackers%s = %d %s", query, status, out)
	}
	var l trackerList
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func (e *env) mustCall(t *testing.T, method, path, body string, want int) []byte {
	t.Helper()
	status, out := e.call(t, method, path, body)
	if status != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, status, out, want)
	}
	return out
}

// The system tracker exists from the start, enabled (D4), and a data
// tracker round-trips what Terraform sends.
func TestTrackers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	e.buckets.add(transferBucket, e.acct.ID)

	e.expect(t, "list_trackers_default", http.MethodGet, "/v3/{project}/trackers?tracker_name=system", "")
	out := e.expect(t, "create_data_tracker", http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("data-1", trackedBucket, "READ", "WRITE"))
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &created); err != nil || created.ID == "" {
		t.Fatalf("create = %s", out)
	}
	e.expect(t, "list_trackers", http.MethodGet, "/v3/{project}/trackers", "")

	// Filters are exact.
	for q, want := range map[string]int{
		"?tracker_type=data": 1, "?tracker_type=system": 1, "?tracker_name=data-1": 1, "?tracker_name=Data-1": 0,
		"?tracker_name=data-1&tracker_type=system": 0,
	} {
		if got := len(e.trackers(t, q).Trackers); got != want {
			t.Errorf("ListTrackers%s = %d trackers, want %d", q, got, want)
		}
	}

	// PUT is a merge: a status-only body keeps the rest, and Terraform's
	// misspelt agency field is ignored.
	e.expect(t, "update_tracker", http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"data","tracker_name":"data-1","status":"disabled","aegncy_name":"cts_admin_trust",`+
			`"data_bucket":{"data_bucket_name":"`+trackedBucket+`","data_event":["READ","WRITE"]}}`)
	k := e.trackers(t, "?tracker_name=data-1").Trackers[0]
	obs := k["obs_info"].(map[string]any)
	if k["status"] != "disabled" || obs["bucket_name"] != transferBucket || obs["compress_type"] != "json" ||
		obs["bucket_lifecycle"] != float64(30) || obs["is_sort_by_service"] != false {
		t.Errorf("after a status PUT = %v", k)
	}

	// The system tracker, reset as Terraform's destroy does: empty
	// bucket and KMS ID turn them off, and it stays, disabled.
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"system","tracker_name":"system","status":"disabled","agency_name":"cts_admin_trust"}`, http.StatusOK)
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker", `{"tracker_name":"system","tracker_type":"system","is_lts_enabled":false,`+
		`"is_support_validate":false,"is_support_trace_files_encryption":false,"kms_id":"",`+
		`"obs_info":{"bucket_name":"","file_prefix_name":"","is_sort_by_service":false,"compress_type":"json"}}`, http.StatusOK)
	sys := e.trackers(t, "?tracker_name=system").Trackers[0]
	if sys["status"] != "disabled" || sys["obs_info"].(map[string]any)["bucket_name"] != "" {
		t.Errorf("reset system tracker = %v", sys)
	}

	// Deleting: the data tracker by name, then the system tracker.
	e.expect(t, "delete_tracker", http.MethodDelete, "/v3/{project}/trackers?tracker_name=data-1&tracker_type=data", "")
	e.expect(t, "delete_tracker_missing", http.MethodDelete, "/v3/{project}/trackers?tracker_name=data-1", "")
	e.mustCall(t, http.MethodDelete, "/v3/{project}/trackers?tracker_name=system&tracker_type=system", "", http.StatusNoContent)
	if l := e.trackers(t, "?tracker_name=system"); len(l.Trackers) != 0 {
		t.Errorf("after deleting the system tracker, list = %v", l.Trackers)
	}
	e.mustCall(t, http.MethodDelete, "/v3/{project}/trackers?tracker_type=system", "", http.StatusNotFound)
	// Created again, it is new.
	out = e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", `{"tracker_type":"system","tracker_name":"system"}`, http.StatusCreated)
	var again map[string]any
	if err := json.Unmarshal(out, &again); err != nil || again["status"] != "enabled" || again["id"] == sys["id"] {
		t.Errorf("recreated system tracker = %s", out)
	}
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", `{"tracker_type":"system","tracker_name":"system"}`, http.StatusBadRequest)
}

// Every project and region has its own system tracker.
func TestSystemTrackerPerProject(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	here := e.trackers(t, "").Trackers
	status, out := e.callIn(t, otherRegion, http.MethodGet, "/v3/{project}/trackers", "")
	var there trackerList
	if status != http.StatusOK || json.Unmarshal(out, &there) != nil {
		t.Fatalf("other region = %d %s", status, out)
	}
	if len(here) != 1 || len(there.Trackers) != 1 || here[0]["id"] == there.Trackers[0]["id"] {
		t.Errorf("system trackers: here %v, there %v", here, there.Trackers)
	}
	if again := e.trackers(t, "").Trackers; again[0]["id"] != here[0]["id"] || again[0]["create_time"] != here[0]["create_time"] {
		t.Error("the system tracker changes between reads")
	}
	if here[0]["project_id"] != testProject || here[0]["domain_id"] != e.acct.ID {
		t.Errorf("system tracker = %v", here[0])
	}
}

func TestTrackerErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	e.buckets.add("foreign-bucket", "f0000000000000000000000000000000")
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("taken", trackedBucket, "READ"), http.StatusCreated)

	data := func(name, bucket, events string) string {
		return `{"tracker_type":"data","tracker_name":"` + name + `","data_bucket":{"data_bucket_name":"` + bucket + `","data_event":` + events + `}}`
	}
	for _, c := range []struct {
		name, method, body, code string
	}{
		{"empty body", http.MethodPost, "", "CTS.0003"},
		{"bad type", http.MethodPost, `{"tracker_type":"api","tracker_name":"x"}`, "CTS.0202"},
		{"no type", http.MethodPost, `{"tracker_name":"x"}`, "CTS.0202"},
		{"bad data name", http.MethodPost, data("-bad", trackedBucket, `["READ"]`), "CTS.0203"},
		{"long data name", http.MethodPost, data(strings.Repeat("a", 33), trackedBucket, `["READ"]`), "CTS.0203"},
		{"system-trace", http.MethodPost, data("system-trace", trackedBucket, `["READ"]`), "CTS.0203"},
		{"system named other", http.MethodPost, `{"tracker_type":"system","tracker_name":"main"}`, "CTS.0204"},
		{"bad status", http.MethodPut, `{"tracker_type":"system","tracker_name":"system","status":"on"}`, "CTS.0205"},
		{"system with bucket", http.MethodPut, `{"tracker_type":"system","data_bucket":{"data_bucket_name":"b"}}`, "CTS.0206"},
		{"data named system", http.MethodPost, data("system", trackedBucket, `["READ"]`), "CTS.0207"},
		{"duplicate name", http.MethodPost, data("taken", trackedBucket, `["WRITE"]`), "CTS.0208"},
		{"bucket op taken", http.MethodPost, data("other", trackedBucket, `["READ","WRITE"]`), "CTS.0209"},
		{"empty bucket", http.MethodPost, data("other", "", `["READ"]`), "CTS.0210"},
		{"no data bucket", http.MethodPost, `{"tracker_type":"data","tracker_name":"other"}`, "CTS.0210"},
		{"missing bucket", http.MethodPost, data("other", "no-such-bucket", `["READ"]`), "CTS.0211"},
		{"foreign bucket", http.MethodPost, data("other", "foreign-bucket", `["READ"]`), "CTS.0211"},
		{"bucket changed", http.MethodPut, data("taken", "another-bucket", `["READ"]`), "CTS.0212"},
		{"transfer is tracked", http.MethodPost, `{"tracker_type":"data","tracker_name":"other","data_bucket":{"data_bucket_name":"` +
			trackedBucket + `","data_event":["WRITE"]},"obs_info":{"bucket_name":"` + trackedBucket + `"}}`, "CTS.0213"},
		{"unknown data tracker", http.MethodPut, data("nobody", trackedBucket, `["READ"]`), "CTS.0214"},
		{"bucket exists", http.MethodPut, `{"tracker_type":"system","obs_info":{"bucket_name":"` + trackedBucket + `","is_obs_created":true}}`, "CTS.0215"},
		{"bad prefix", http.MethodPut, `{"tracker_type":"system","obs_info":{"bucket_name":"abc","file_prefix_name":"a b"}}`, "CTS.0218"},
		{"no events", http.MethodPost, data("other", trackedBucket, `[]`), "CTS.0219"},
		{"encryption without key", http.MethodPut, `{"tracker_type":"system","is_support_trace_files_encryption":true}`, "CTS.0221"},
		{"bad event", http.MethodPost, data("other", trackedBucket, `["DELETE"]`), "CTS.0225"},
		{"bad bucket name", http.MethodPut, `{"tracker_type":"system","obs_info":{"bucket_name":"Bad_Bucket"}}`, "CTS.0231"},
		{"bad data bucket name", http.MethodPost, data("other", "B", `["READ"]`), "CTS.0231"},
		{"bad compress", http.MethodPut, `{"tracker_type":"system","obs_info":{"compress_type":"zip"}}`, "CTS.0003"},
		{"bad lifecycle", http.MethodPut, `{"tracker_type":"data","tracker_name":"taken","obs_info":{"bucket_lifecycle":7}}`, "CTS.0003"},
		{"bad agency", http.MethodPut, `{"tracker_type":"system","agency_name":"other"}`, "CTS.0003"},
		{"bad exclude", http.MethodPut, `{"tracker_type":"system","management_event_selector":{"exclude_service":["ECS"]}}`, "CTS.0003"},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, out := e.call(t, c.method, "/v3/{project}/tracker", c.body)
			var body struct {
				Code string `json:"error_code"`
			}
			_ = json.Unmarshal(out, &body)
			if body.Code != c.code || (status != http.StatusBadRequest && status != http.StatusNotFound) {
				t.Errorf("%s = %d %s, want %s", c.name, status, out, c.code)
			}
		})
	}
	e.expect(t, "create_tracker_invalid_type", http.MethodPost, "/v3/{project}/tracker", `{"tracker_type":"api","tracker_name":"x"}`)
	e.expect(t, "update_tracker_not_found", http.MethodPut, "/v3/{project}/tracker", data("nobody", trackedBucket, `["READ"]`))
	for _, q := range []string{"tracker_type=api"} {
		if status, _ := e.call(t, http.MethodGet, "/v3/{project}/trackers?"+q, ""); status != http.StatusBadRequest {
			t.Errorf("ListTrackers?%s = %d", q, status)
		}
		if status, _ := e.call(t, http.MethodDelete, "/v3/{project}/trackers?"+q, ""); status != http.StatusBadRequest {
			t.Errorf("DeleteTracker?%s = %d", q, status)
		}
	}
}

// is_obs_created makes the transfer bucket in WeiStack's OBS; a transfer
// bucket that goes missing is the tracker's error, noBucket.
func TestTransferBucket(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"system","obs_info":{"bucket_name":"made-by-cts","is_obs_created":true}}`, http.StatusOK)
	if !e.buckets.has("made-by-cts") {
		t.Fatal("is_obs_created made no bucket")
	}
	// Sending the same settings again is not a second creation.
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"system","obs_info":{"bucket_name":"made-by-cts","is_obs_created":true}}`, http.StatusOK)
	sys := e.trackers(t, "?tracker_name=system").Trackers[0]
	if sys["status"] != "enabled" || sys["obs_info"].(map[string]any)["is_obs_created"] != true {
		t.Errorf("system tracker = %v", sys)
	}
	e.buckets.remove("made-by-cts")
	sys = e.trackers(t, "?tracker_name=system").Trackers[0]
	if sys["status"] != "error" || sys["detail"] != "noBucket" {
		t.Errorf("with its bucket gone = %v", sys)
	}
	// A missing transfer bucket is accepted, as an error.
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","obs_info":{"bucket_name":"not-there"}}`, http.StatusOK)
	e.buckets.fail = true
	status, out := e.call(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"system","obs_info":{"bucket_name":"cannot-make","is_obs_created":true}}`)
	if status != http.StatusBadRequest || !strings.Contains(string(out), "CTS.0216") {
		t.Errorf("a failed creation = %d %s", status, out)
	}
}

// Data trackers count against cts.data_tracker; the limit in this test
// comes from a variable, as every quota test's does.
func TestTrackerQuota(t *testing.T) {
	t.Parallel()
	const limit = 2
	e := newEnvWith(t, envOptions{quotas: quota.For(map[quota.Key]int{quota.CTSDataTracker: limit})})
	for i := range limit + 1 {
		bucket := "bucket-" + strconv.Itoa(i)
		e.buckets.add(bucket, e.acct.ID)
		status, out := e.call(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("data-"+strconv.Itoa(i), bucket, "READ"))
		want := http.StatusCreated
		if i == limit {
			want = http.StatusBadRequest
			if !strings.Contains(string(out), "CTS.0200") {
				t.Errorf("over the limit: %s", out)
			}
			if d := e.lastDecision(t); d.By != audit.ByQuota || d.Detail != string(quota.CTSDataTracker) {
				t.Errorf("over the limit: the audit log says %+v", d)
			}
		}
		if status != want {
			t.Fatalf("tracker %d = %d %s", i, status, out)
		}
	}
	var q struct {
		Resources []quotaView `json:"resources"`
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodGet, "/v3/{project}/quotas", "", http.StatusOK), &q); err != nil {
		t.Fatal(err)
	}
	want := []quotaView{{"data_tracker", limit, limit}, {"system_tracker", 1, systemTrackerQuota}}
	if !slices.Equal(q.Resources, want) {
		t.Errorf("quotas = %v, want %v", q.Resources, want)
	}
}

func TestListQuotasShape(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "list_quotas", http.MethodGet, "/v3/{project}/quotas", "")
}

func TestCheckObsBuckets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add("bucket1", e.acct.ID)
	e.expect(t, "check_obs_buckets", http.MethodPost, "/v3/"+e.acct.ID+"/checkbucket",
		`{"buckets":[{"bucket_location":"ap-southeast-1","bucket_name":"bucket1","is_support_trace_files_encryption":false},`+
			`{"bucket_location":"ap-southeast-1","bucket_name":"bucket2","is_support_trace_files_encryption":false}]}`)
	for _, body := range []string{"", `{"buckets":[]}`, `{"buckets":[{"bucket_name":"bucket1"}]}`} {
		if status, out := e.call(t, http.MethodPost, "/v3/"+e.acct.ID+"/checkbucket", body); status != http.StatusBadRequest {
			t.Errorf("checkbucket %q = %d %s", body, status, out)
		}
	}
}

// D4: traces show only while the system tracker was enabled, and its
// own changes show on both sides. WeiStack's log keeps every event.
func TestSystemTrackerWindows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	step := func() { e.clock.Advance(time.Second) }
	visible := func() []string {
		var names []string
		for _, tr := range e.traces(t, url.Values{"limit": {"200"}}).Traces {
			if tr["service_type"] == "VPC" {
				names = append(names, tr["resource_name"].(string))
			}
		}
		slices.Reverse(names)
		return names
	}
	put := func(status string) {
		e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
			`{"tracker_type":"system","tracker_name":"system","status":"`+status+`"}`, http.StatusOK)
	}

	e.record(t, e.vpcEvent("before"))
	step()
	put("disabled")
	step()
	e.record(t, e.vpcEvent("while-disabled"))
	step()
	put("enabled")
	step()
	e.record(t, e.vpcEvent("enabled-again"))
	step()
	e.mustCall(t, http.MethodDelete, "/v3/{project}/trackers?tracker_type=system", "", http.StatusNoContent)
	step()
	e.record(t, e.vpcEvent("while-deleted"))
	step()
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", `{"tracker_type":"system","tracker_name":"system"}`, http.StatusCreated)
	step()
	e.record(t, e.vpcEvent("recreated"))

	if got, want := visible(), []string{"before", "enabled-again", "recreated"}; !slices.Equal(got, want) {
		t.Errorf("visible = %v, want %v", got, want)
	}
	// The tracker's own changes are traced, each side of the switch.
	var names []string
	for _, tr := range e.traces(t, url.Values{"limit": {"200"}, "resource_type": {"tracker"}}).Traces {
		names = append(names, tr["trace_name"].(string))
	}
	if want := []string{"createTracker", "deleteTracker", "updateTracker", "updateTracker"}; !slices.Equal(names, want) {
		t.Errorf("tracker traces = %v, want %v", names, want)
	}
	// The log itself has all five.
	all, _, err := e.log.Select(t.Context(), audit.Filter{Kinds: []string{audit.KindAPI}}, func(ev *audit.Event) bool { return ev.Op.Service == "VPC" })
	if err != nil || len(all) != 5 {
		t.Errorf("the log holds %d VPC events, %v", len(all), err)
	}
}

// trace_type=data shows a data tracker's bucket's object events of the
// operations it follows, while it is enabled, and only while it exists.
func TestDataTraces(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	e.buckets.add("other-bucket", e.acct.ID)
	obsEvent := func(bucket, key string, read bool) {
		ev := e.vpcEvent("")
		op, name := "PutObject", "PUT.OBJECT"
		if read {
			op, name = "GetObject", "GET.OBJECT"
		}
		ev.ProjectID = ""
		ev.Op = audit.Op{Service: "OBS", Operation: op, TraceName: name, ResourceType: "OBJECT",
			ResourceID: bucket + ":" + key, ResourceName: bucket + ":" + key, ReadOnly: read}
		e.record(t, ev)
		e.clock.Advance(time.Second)
	}
	data := func(name string) []string {
		q := url.Values{"trace_type": {"data"}, "limit": {"200"}, "from": {"0"}}
		if name != "" {
			q.Set("tracker_name", name)
		}
		var out []string
		for _, tr := range e.traces(t, q).Traces {
			if tr["trace_type"] != "ObsAPI" {
				t.Errorf("data trace type = %v", tr["trace_type"])
			}
			out = append(out, tr["resource_name"].(string))
		}
		slices.Reverse(out)
		return out
	}

	obsEvent(trackedBucket, "before", false)
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("reads", trackedBucket, "READ"), http.StatusCreated)
	e.clock.Advance(time.Second)
	obsEvent(trackedBucket, "read-1", true)
	obsEvent(trackedBucket, "write-1", false)
	obsEvent("other-bucket", "read-elsewhere", true)
	// Disabled, then following writes too.
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"data","tracker_name":"reads","status":"disabled"}`, http.StatusOK)
	e.clock.Advance(time.Second)
	obsEvent(trackedBucket, "read-disabled", true)
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker",
		`{"tracker_type":"data","tracker_name":"reads","status":"enabled","data_bucket":{"data_bucket_name":"`+trackedBucket+`","data_event":["READ","WRITE"]}}`,
		http.StatusOK)
	e.clock.Advance(time.Second)
	obsEvent(trackedBucket, "write-2", false)

	want := []string{trackedBucket + ":read-1", trackedBucket + ":write-2"}
	if got := data("reads"); !slices.Equal(got, want) {
		t.Errorf("data traces = %v, want %v", got, want)
	}
	if got := data(""); !slices.Equal(got, want) {
		t.Errorf("data traces of every tracker = %v, want %v", got, want)
	}
	if got := data("nobody"); len(got) != 0 {
		t.Errorf("an unknown tracker's = %v", got)
	}
	// The management list never shows them.
	if p := e.traces(t, url.Values{"service_type": {"OBS"}, "from": {"0"}}); len(p.Traces) != 0 {
		t.Errorf("management traces show data events: %v", p.names())
	}
	// Deleted, the tracker shows nothing.
	e.mustCall(t, http.MethodDelete, "/v3/{project}/trackers?tracker_name=reads", "", http.StatusNoContent)
	if got := data("reads"); len(got) != 0 {
		t.Errorf("after deletion = %v", got)
	}
}

// CTS traces itself: createTracker carries the tracker's ID and name,
// as Terraform's traces data source test relies on.
func TestTrackerTraces(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	out := e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("traced", trackedBucket, "WRITE"), http.StatusCreated)
	var k map[string]any
	if err := json.Unmarshal(out, &k); err != nil {
		t.Fatal(err)
	}
	p := e.traces(t, url.Values{"resource_id": {k["id"].(string)}, "resource_type": {"tracker"}})
	if len(p.Traces) != 1 {
		t.Fatalf("traces = %v", p.Traces)
	}
	tr := p.Traces[0]
	if tr["trace_name"] != "createTracker" || tr["resource_name"] != "traced" || tr["operation_id"] != "CreateTracker" ||
		tr["service_type"] != "CTS" || tr["code"] != "201" {
		t.Errorf("createTracker trace = %v", tr)
	}
}

// Trackers, windows and notifications survive a restart.
func TestPersistence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	key := []byte(strings.Repeat("k", vault.KeyLen))
	open := func() *store.Bolt {
		st, err := store.OpenBolt(path)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	e := newEnvWith(t, envOptions{store: st, key: key})
	e.buckets.add(trackedBucket, e.acct.ID)
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("kept", trackedBucket, "READ"), http.StatusCreated)
	e.mustCall(t, http.MethodPut, "/v3/{project}/tracker", `{"tracker_type":"system","status":"disabled"}`, http.StatusOK)
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications", noteBody("kept_note", ""), http.StatusCreated)
	before := e.trackers(t, "").Trackers
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st = open()
	t.Cleanup(func() { _ = st.Close() })
	again := newEnvWith(t, envOptions{store: st, key: key})
	after := again.trackers(t, "").Trackers
	if len(after) != 2 || after[0]["id"] != before[0]["id"] || after[0]["status"] != "disabled" || after[1]["tracker_name"] != "kept" {
		t.Errorf("after a restart = %v", after)
	}
	ws, err := again.svc.systemWindows(t.Context(), tenant{Region: testRegion, ProjectID: testProject})
	if err != nil || len(ws) != 1 || ws[0].Until == nil {
		t.Errorf("system windows after a restart = %+v, %v", ws, err)
	}
	if n := listNotes(t, again, "smn", ""); len(n) != 1 || n[0]["notification_name"] != "kept_note" {
		t.Errorf("notifications after a restart = %v", n)
	}
}

func TestReportResources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("reported", trackedBucket, "READ"), http.StatusCreated)
	out := e.mustCall(t, http.MethodGet, "/v3/{project}/trackers?tracker_name=reported", "", http.StatusOK)
	var l trackerList
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatal(err)
	}
	id := l.Trackers[0]["id"].(string)
	e.mustCall(t, http.MethodPost, "/v3/{project}/cts-tracker/"+id+"/tags/create", `{"tags":[{"key":"env","value":"test"}]}`, http.StatusOK)
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications", noteBody("reported_note", ""), http.StatusCreated)
	var got []string
	if err := e.svc.ReportResources(t.Context(), func(r inventory.Resource) error {
		got = append(got, r.Type.String()+" "+r.Name+" "+r.ProjectID+" "+r.Tags["env"])
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"cts.trackers system " + testProject + " ", "cts.trackers reported " + testProject + " test",
		"cts.notifications reported_note " + testProject + " "}
	if !slices.Equal(got, want) {
		t.Errorf("reported = %v, want %v", got, want)
	}
}
