package cts

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// notificationBody is a customized notification with a filter, sent to
// topic ("" for none, as Terraform sends without an SMN topic).
func noteBody(name, topic string) string {
	return `{"notification_name":"` + name + `","operation_type":"customized","agency_name":"cts_admin_trust",` +
		`"filter":{"is_support_filter":true,"rule":["code != 200","trace_rating = normal"],"condition":"OR"},` +
		`"operations":[{"service_type":"CTS","resource_type":"tracker","trace_names":["createTracker","deleteTracker"]}],` +
		`"notify_user_list":[{"user_group":"admin","user_list":["alice","bob"]}],"topic_id":"` + topic + `"}`
}

func listNotes(t *testing.T, e *env, typ, name string) []map[string]any {
	t.Helper()
	path := "/v3/{project}/notifications/" + typ
	if name != "" {
		path += "?notification_name=" + name
	}
	var l struct {
		Notifications []map[string]any `json:"notifications"`
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodGet, path, "", http.StatusOK), &l); err != nil {
		t.Fatal(err)
	}
	return l.Notifications
}

func TestNotifications(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	topic := "urn:smn:ap-southeast-1:" + testProject + ":alerts"
	out := e.expect(t, "create_notification", http.MethodPost, "/v3/{project}/notifications", noteBody("key_events", topic))
	var n map[string]any
	if err := json.Unmarshal(out, &n); err != nil {
		t.Fatal(err)
	}
	id := n["notification_id"].(string)
	// Without a topic, as Terraform creates one with no SMN topic; and
	// complete, with no operations and no filter.
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications",
		`{"notification_name":"no_topic","operation_type":"complete","topic_id":""}`, http.StatusCreated)
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications",
		`{"notification_name":"to_function","operation_type":"complete","topic_id":"urn:fss:ap-southeast-1:`+testProject+`:function:default:f"}`,
		http.StatusCreated)
	e.expect(t, "list_notifications", http.MethodGet, "/v3/{project}/notifications/smn?notification_name=no_topic", "")
	if got := listNotes(t, e, "smn", ""); len(got) != 2 {
		t.Errorf("smn notifications = %d, want 2", len(got))
	}
	if got := listNotes(t, e, "fun", ""); len(got) != 1 || got[0]["notification_type"] != "fun" {
		t.Errorf("fun notifications = %v", got)
	}
	if got := listNotes(t, e, "smn", "Key_events"); len(got) != 0 {
		t.Errorf("the name filter is not exact: %v", got)
	}

	// An update replaces the notification; with no filter sent, it has
	// none, as Terraform's plan expects.
	e.expect(t, "update_notification", http.MethodPut, "/v3/{project}/notifications",
		`{"notification_id":"`+id+`","notification_name":"key_events","operation_type":"complete","status":"disabled","topic_id":"`+topic+`"}`)
	got := listNotes(t, e, "smn", "key_events")[0]
	if got["status"] != "disabled" || got["filter"] != nil || len(got["operations"].([]any)) != 0 {
		t.Errorf("after the update = %v", got)
	}

	// Deleting several, unknown IDs included.
	e.expect(t, "delete_notification", http.MethodDelete, "/v3/{project}/notifications?notification_id="+id+",no-such-id", "")
	e.mustCall(t, http.MethodDelete, "/v3/{project}/notifications?notification_id=no-such-id", "", http.StatusNoContent)
	if got := listNotes(t, e, "smn", "key_events"); len(got) != 0 {
		t.Errorf("deleted notification listed: %v", got)
	}
}

func TestNotificationErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	out := e.mustCall(t, http.MethodPost, "/v3/{project}/notifications", noteBody("taken", ""), http.StatusCreated)
	var n map[string]any
	if err := json.Unmarshal(out, &n); err != nil {
		t.Fatal(err)
	}
	e.mustCall(t, http.MethodPost, "/v3/{project}/notifications", noteBody("other", ""), http.StatusCreated)
	id := n["notification_id"].(string)

	for _, c := range []struct{ name, method, body string }{
		{"empty", http.MethodPost, ""},
		{"no name", http.MethodPost, `{"operation_type":"complete"}`},
		{"bad name", http.MethodPost, `{"notification_name":"has-dash","operation_type":"complete"}`},
		{"long name", http.MethodPost, `{"notification_name":"` + strings.Repeat("n", 65) + `","operation_type":"complete"}`},
		{"bad type", http.MethodPost, `{"notification_name":"n","operation_type":"some"}`},
		{"customized without operations", http.MethodPost, `{"notification_name":"n","operation_type":"customized"}`},
		{"operation without trace names", http.MethodPost,
			`{"notification_name":"n","operation_type":"customized","operations":[{"service_type":"CTS","resource_type":"tracker","trace_names":[]}]}`},
		{"bad topic", http.MethodPost, `{"notification_name":"n","operation_type":"complete","topic_id":"alerts"}`},
		{"bad condition", http.MethodPost, `{"notification_name":"n","operation_type":"complete","filter":{"condition":"XOR","is_support_filter":true,"rule":["code = 200"]}}`},
		{"bad rule", http.MethodPost, `{"notification_name":"n","operation_type":"complete","filter":{"condition":"OR","is_support_filter":true,"rule":["user = bob"]}}`},
		{"bad rating", http.MethodPost, `{"notification_name":"n","operation_type":"complete","filter":{"condition":"OR","is_support_filter":true,"rule":["trace_rating = fine"]}}`},
		{"too many rules", http.MethodPost, `{"notification_name":"n","operation_type":"complete","filter":{"condition":"OR","is_support_filter":true,"rule":[` +
			strings.Repeat(`"code = 200",`, maxFilterRules) + `"code = 201"]}}`},
		{"bad agency", http.MethodPost, `{"notification_name":"n","operation_type":"complete","agency_name":"other"}`},
		{"duplicate name", http.MethodPost, noteBody("taken", "")},
		{"update unknown", http.MethodPut, `{"notification_id":"no-such-id","notification_name":"n","operation_type":"complete","status":"enabled"}`},
		{"update without status", http.MethodPut, `{"notification_id":"` + id + `","notification_name":"n","operation_type":"complete"}`},
		{"update to a taken name", http.MethodPut, `{"notification_id":"` + id + `","notification_name":"other","operation_type":"complete","status":"enabled"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, out := e.call(t, c.method, "/v3/{project}/notifications", c.body)
			if status != http.StatusBadRequest || !strings.Contains(string(out), `"CTS.0003"`) {
				t.Errorf("%s = %d %s", c.name, status, out)
			}
		})
	}
	e.expect(t, "create_notification_invalid", http.MethodPost, "/v3/{project}/notifications", `{"notification_name":"n","operation_type":"some"}`)
	if status, _ := e.call(t, http.MethodDelete, "/v3/{project}/notifications", ""); status != http.StatusBadRequest {
		t.Errorf("delete without IDs = %d", status)
	}
	if status, _ := e.call(t, http.MethodGet, "/v3/{project}/notifications/email", ""); status != http.StatusBadRequest {
		t.Errorf("list of an unknown type = %d", status)
	}
}

// A project holds at most maxNotifications.
func TestNotificationLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := range maxNotifications {
		e.mustCall(t, http.MethodPost, "/v3/{project}/notifications",
			`{"notification_name":"n`+strconv.Itoa(i)+`","operation_type":"complete"}`, http.StatusCreated)
	}
	status, out := e.call(t, http.MethodPost, "/v3/{project}/notifications", `{"notification_name":"one_more","operation_type":"complete"}`)
	if status != http.StatusBadRequest || !strings.Contains(string(out), "CTS.0003") {
		t.Errorf("over the limit = %d %s", status, out)
	}
}

func TestTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	sysID := e.trackers(t, "?tracker_name=system").Trackers[0]["id"].(string)
	out := e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("tagged", trackedBucket, "READ"), http.StatusCreated)
	var k map[string]any
	if err := json.Unmarshal(out, &k); err != nil {
		t.Fatal(err)
	}
	dataID := k["id"].(string)
	base := "/v3/{project}/cts-tracker/"

	e.expect(t, "batch_create_tags", http.MethodPost, base+sysID+"/tags/create", `{"tags":[{"key":"env","value":"prod"},{"key":"team","value":"ops"}]}`)
	e.mustCall(t, http.MethodPost, base+dataID+"/tags", `{"tag":{"key":"env","value":"test"}}`, http.StatusNoContent)
	e.mustCall(t, http.MethodPost, base+dataID+"/tags/create", `{"tags":[{"key":"owner","value":"alice"}]}`, http.StatusOK)
	e.expect(t, "list_resource_tags", http.MethodGet, base+sysID+"/tags", "")
	e.expect(t, "list_project_tags", http.MethodGet, base+"tags", "")
	e.expect(t, "filter_resources", http.MethodPost, base+"resource-instances/filter",
		`{"tags":[{"key":"env","values":["test"]}],"matches":[{"key":"resource_name","value":"tag"}],"limit":"10","offset":"0"}`)
	e.expect(t, "count_resources", http.MethodPost, base+"resource-instances/count", `{"tags":[{"key":"env","values":[]}]}`)

	// Project tags page by key.
	var page struct {
		Tags     []projectTag `json:"tags"`
		PageInfo struct {
			CurrentCount int    `json:"current_count"`
			NextMarker   string `json:"next_marker"`
		} `json:"page_info"`
	}
	var keys []string
	for marker := ""; ; {
		q := base + "tags?limit=1"
		if marker != "" {
			q += "&marker=" + marker
		}
		page.Tags, page.PageInfo.NextMarker = nil, ""
		if err := json.Unmarshal(e.mustCall(t, http.MethodGet, q, "", http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		for _, tg := range page.Tags {
			keys = append(keys, tg.Key)
		}
		if marker = page.PageInfo.NextMarker; marker == "" {
			break
		}
	}
	if !slices.Equal(keys, []string{"env", "owner", "team"}) {
		t.Errorf("paged keys = %v", keys)
	}
	// Untagged only, and the count.
	var count struct {
		TotalCount int `json:"total_count"`
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodPost, base+"resource-instances/count", `{"without_any_tag":true}`, http.StatusOK), &count); err != nil || count.TotalCount != 0 {
		t.Errorf("untagged = %v, %v", count, err)
	}

	// Deleting by key, by key and value (a value that differs keeps the
	// tag), and one by one.
	e.expect(t, "batch_delete_tags", http.MethodDelete, base+sysID+"/tags/delete", `{"tags":[{"key":"env","value":"prod"},{"key":"team","value":"other"}]}`)
	e.mustCall(t, http.MethodDelete, base+dataID+"/tags/owner", "", http.StatusNoContent)
	var tags struct {
		Tags []tag `json:"tags"`
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodGet, base+sysID+"/tags", "", http.StatusOK), &tags); err != nil ||
		!slices.Equal(tags.Tags, []tag{{Key: "team", Value: "ops"}}) {
		t.Errorf("system tags = %v, %v", tags.Tags, err)
	}
	if err := json.Unmarshal(e.mustCall(t, http.MethodGet, base+dataID+"/tags", "", http.StatusOK), &tags); err != nil ||
		!slices.Equal(tags.Tags, []tag{{Key: "env", Value: "test"}}) {
		t.Errorf("data tracker tags = %v, %v", tags.Tags, err)
	}

	// Errors: a bad key, too many tags, an unknown tracker.
	for _, c := range []struct {
		path, body string
		status     int
	}{
		{base + dataID + "/tags/create", `{"tags":[{"key":" spaced","value":"v"}]}`, http.StatusBadRequest},
		{base + dataID + "/tags/create", `{"tags":[{"key":"_sys_enterprise_project_id","value":"0"}]}`, http.StatusBadRequest},
		{base + dataID + "/tags/create", `{"tags":[{"key":"k","value":"a*b"}]}`, http.StatusBadRequest},
		{base + dataID + "/tags/create", `{"tags":[]}`, http.StatusBadRequest},
		{base + dataID + "/tags/create", `{"tags":[` + manyTags(maxTags) + `]}`, http.StatusBadRequest},
		{base + "no-such-tracker/tags/create", `{"tags":[{"key":"k","value":"v"}]}`, http.StatusNotFound},
		{base + dataID + "/tags", `{}`, http.StatusBadRequest},
		{base + "resource-instances/filter", `{"matches":[{"key":"id","value":"x"}]}`, http.StatusBadRequest},
		{base + "resource-instances/filter", `{"limit":0}`, http.StatusBadRequest},
	} {
		if status, out := e.call(t, http.MethodPost, c.path, c.body); status != c.status {
			t.Errorf("POST %s %s = %d %s, want %d", c.path, c.body, status, out, c.status)
		}
	}
	if status, _ := e.call(t, http.MethodGet, base+"no-such-tracker/tags", ""); status != http.StatusNotFound {
		t.Errorf("tags of an unknown tracker = %d", status)
	}
}

// manyTags is n distinct tags as JSON items.
func manyTags(n int) string {
	items := make([]string, 0, n)
	for i := range n {
		items = append(items, `{"key":"k`+strconv.Itoa(i)+`","value":"v"}`)
	}
	return strings.Join(items, ",")
}

// Under -iam=enforce a principal without CTS's permissions is refused
// with 403 CTS.0013 on every tracker, notification and tag route.
func TestTrackerEnforceDenial(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := chi.NewRouter()
	e.svc.Routes(r)
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v3/{project}/tracker"},
		{http.MethodPut, "/v3/{project}/tracker"},
		{http.MethodGet, "/v3/{project}/trackers"},
		{http.MethodDelete, "/v3/{project}/trackers"},
		{http.MethodGet, "/v3/{project}/quotas"},
		{http.MethodPost, "/v3/acct/checkbucket"},
		{http.MethodPost, "/v3/{project}/notifications"},
		{http.MethodPut, "/v3/{project}/notifications"},
		{http.MethodDelete, "/v3/{project}/notifications"},
		{http.MethodGet, "/v3/{project}/notifications/smn"},
		{http.MethodPost, "/v3/{project}/cts-tracker/t1/tags/create"},
		{http.MethodDelete, "/v3/{project}/cts-tracker/t1/tags/delete"},
		{http.MethodPost, "/v3/{project}/cts-tracker/t1/tags"},
		{http.MethodDelete, "/v3/{project}/cts-tracker/t1/tags/env"},
		{http.MethodGet, "/v3/{project}/cts-tracker/t1/tags"},
		{http.MethodGet, "/v3/{project}/cts-tracker/tags"},
		{http.MethodPost, "/v3/{project}/cts-tracker/resource-instances/filter"},
		{http.MethodPost, "/v3/{project}/cts-tracker/resource-instances/count"},
	} {
		status, out := denyCall(t, e, r, c.method, c.path)
		if status != http.StatusForbidden {
			t.Fatalf("%s %s = %d %s", c.method, c.path, status, out)
		}
		assertDenied(t, out)
	}
}
