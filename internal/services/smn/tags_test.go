package smn

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

func seedTagTopic(t *testing.T, e *env, name string) Topic {
	t.Helper()
	return seedTagTopicIn(t, e, testTenant, name)
}

func seedTagTopicIn(t *testing.T, e *env, tenant Tenant, name string) Topic {
	t.Helper()
	now := e.svc.nowMillis()
	tp := Topic{
		ID:                  e.svc.ids.Hex32(),
		Name:                name,
		EnterpriseProjectID: "0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := e.svc.topics(tenant).Create(t.Context(), name, tp); err != nil {
		t.Fatalf("seed topic %q: %v", name, err)
	}
	return tp
}

func TestTagGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Empty project tags before any topics exist.
	e.expect(t, "tag_project_list_empty", http.MethodGet, "/v2/{project}/smn_topic/tags", "")

	tpA := seedTagTopic(t, e, "alerts-prod")
	tpB := seedTagTopic(t, e, "alerts-staging")

	// Empty resource tags.
	e.expect(t, "tag_list_empty", http.MethodGet, "/v2/{project}/smn_topic/"+tpA.ID+"/tags", "")

	// CreateResourceTag + BatchCreate + ListResourceTags (sorted by key, including empty value).
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags",
		`{"tag":{"key":"env","value":"prod"}}`)
	e.expect(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"team","value":"platform"},{"key":"empty","value":""}]}`)
	e.expect(t, "tag_list", http.MethodGet, "/v2/{project}/smn_topic/"+tpA.ID+"/tags", "")

	// BatchDelete + DeleteResourceTag.
	e.expect(t, "tag_batch_delete", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/action",
		`{"action":"delete","tags":[{"key":"empty"}]}`)
	e.expect(t, "tag_delete", http.MethodDelete, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/team", "")

	// Add tags across both topics and verify ListProjectTags.
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags",
		`{"tag":{"key":"owner","value":"ops"}}`)
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tpB.ID+"/tags",
		`{"tag":{"key":"env","value":"staging"}}`)
	e.expect(t, "tag_project_list", http.MethodGet, "/v2/{project}/smn_topic/tags", "")

	// Error goldens: SMN.0006, SMN.0038, WeiStack.0400, WeiStack.0404, WeiStack.0501.
	const missingID = "ffffffffffffffffffffffffffffffff"
	nameHdr := map[string]string{"X-SMN-RESOURCEID-TYPE": "name"}

	e.expect(t, "tag_error_0400", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags", "{bad")
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags", `{}`)
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags", `{"tag":{"key":"","value":"v"}}`)
	e.expect(t, "tag_error_0006", http.MethodPost, "/v2/{project}/smn_topic/"+missingID+"/tags", `{"tag":{"key":"k","value":"v"}}`)
	e.expectHeaders(t, "tag_error_0006", http.MethodPost, "/v2/{project}/smn_topic/no-such-topic/tags",
		`{"tag":{"key":"k","value":"v"}}`, nameHdr)

	e.expect(t, "tag_error_0006", http.MethodGet, "/v2/{project}/smn_topic/"+missingID+"/tags", "")
	e.expectHeaders(t, "tag_error_0006", http.MethodGet, "/v2/{project}/smn_topic/no-such-topic/tags", "", nameHdr)

	e.expect(t, "tag_error_0400", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/action", "{bad")
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/action",
		`{"action":"invalid","tags":[{"key":"k","value":"v"}]}`)
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/action",
		`{"action":"create","tags":[]}`)
	e.expect(t, "tag_error_0006", http.MethodPost, "/v2/{project}/smn_topic/"+missingID+"/tags/action",
		`{"action":"create","tags":[{"key":"k","value":"v"}]}`)

	e.expect(t, "tag_error_0404", http.MethodDelete, "/v2/{project}/smn_topic/"+tpA.ID+"/tags/missing-key", "")
	e.expect(t, "tag_error_0006", http.MethodDelete, "/v2/{project}/smn_topic/"+missingID+"/tags/env", "")

	e.expect(t, "tag_error_0501", http.MethodGet, "/v2/{project}/smn_sms/tags", "")
}

func TestTrap06TopicTagsHeaderAndBatch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tp := seedTagTopic(t, e, "tf-topic")
	nameLower := map[string]string{"X-SMN-RESOURCEID-TYPE": "name"}
	nameUpper := map[string]string{"X-SMN-RESOURCEID-TYPE": "NAME"}
	namePadded := map[string]string{"X-SMN-RESOURCEID-TYPE": " Name "}

	// Passing topic name without the header must not match (404 SMN.0006).
	e.expect(t, "tag_error_0006", http.MethodGet, "/v2/{project}/smn_topic/"+tp.Name+"/tags", "")
	// Passing topic_id with X-SMN-RESOURCEID-TYPE: name must not match (404 SMN.0006).
	e.expectHeaders(t, "tag_error_0006", http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "", nameLower)

	// Create tags using topic name + X-SMN-RESOURCEID-TYPE: name (Terraform create pattern).
	e.expectHeaders(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"dev"},{"key":"app","value":"orders"}]}`, nameLower)

	// Read back via case-insensitive header NAME AND via topic_id without the header.
	status, rawByName := e.callHeaders(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.Name+"/tags", "", nameUpper)
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags(NAME) = %d %s, want 200", status, rawByName)
	}
	status, rawByID := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags(id) = %d %s, want 200", status, rawByID)
	}
	gotByName := decodeInto[listResourceTagsResponse](t, rawByName)
	gotByID := decodeInto[listResourceTagsResponse](t, rawByID)
	wantInitial := []resourceTagView{
		{Key: "app", Value: "orders"},
		{Key: "env", Value: "dev"},
	}
	if !reflect.DeepEqual(gotByName.Tags, wantInitial) || !reflect.DeepEqual(gotByID.Tags, wantInitial) {
		t.Fatalf("tags mismatch: byName=%+v, byID=%+v, want=%+v", gotByName.Tags, gotByID.Tags, wantInitial)
	}

	// Batch create overwrites existing keys.
	e.expectHeaders(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"prod"}]}`, namePadded)

	// Duplicate keys in a single batch body fail with 400 SMN.0038 (both create and delete).
	e.expectHeaders(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"create","tags":[{"key":"dup","value":"1"},{"key":"dup","value":"2"}]}`, nameLower)
	e.expectHeaders(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"delete","tags":[{"key":"dup"},{"key":"dup"}]}`, nameLower)

	// Batch delete of missing keys succeeds with 204.
	e.expectHeaders(t, "tag_batch_delete", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"delete","tags":[{"key":"does-not-exist","value":"ignored"}]}`, nameLower)

	// Terraform update pattern: delete all old tags, then create all new tags.
	e.expectHeaders(t, "tag_batch_delete", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"delete","tags":[{"key":"app","value":"orders"},{"key":"env","value":"prod"}]}`, nameLower)
	e.expectHeaders(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.Name+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"stage"},{"key":"tier","value":"api"}]}`, nameLower)

	status, rawFinal := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags(final) = %d %s, want 200", status, rawFinal)
	}
	gotFinal := decodeInto[listResourceTagsResponse](t, rawFinal)
	wantFinal := []resourceTagView{
		{Key: "env", Value: "stage"},
		{Key: "tier", Value: "api"},
	}
	if !reflect.DeepEqual(gotFinal.Tags, wantFinal) {
		t.Fatalf("final tags = %+v, want %+v", gotFinal.Tags, wantFinal)
	}
}

func TestTrap07ListResourceTagsNoRequestID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tp := seedTagTopic(t, e, "no-reqid-topic")
	assertOnlyTagsKey := func(label string, status int, raw []byte) {
		t.Helper()
		if status != http.StatusOK {
			t.Fatalf("%s = %d %s, want 200", label, status, raw)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("%s unmarshal %s: %v", label, raw, err)
		}
		if _, hasReqID := obj["request_id"]; hasReqID {
			t.Errorf("%s unexpectedly contains request_id: %s", label, raw)
		}
		if len(obj) != 1 {
			t.Errorf("%s keys = %v, want only [tags]", label, obj)
		}
		if _, hasTags := obj["tags"]; !hasTags {
			t.Errorf("%s missing tags key: %s", label, raw)
		}
	}

	st, raw := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	assertOnlyTagsKey("ListResourceTags(empty)", st, raw)

	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		`{"tag":{"key":"k","value":"v"}}`)

	st, raw = e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	assertOnlyTagsKey("ListResourceTags(non-empty)", st, raw)

	st, raw = e.call(t, http.MethodGet, "/v2/{project}/smn_topic/tags", "")
	assertOnlyTagsKey("ListProjectTags", st, raw)
}

func TestTagBatchOperationRename(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := seedTagTopic(t, e, "op-rename-topic")

	r := chi.NewRouter()
	e.svc.Routes(r)

	callWithInfo := func(body string) (int, string) {
		t.Helper()
		info := &reqctx.Info{RequestID: "0123456789abcdef0123456789abcdef", Service: "smn", Region: testRegion}
		req := httptest.NewRequest(
			http.MethodPost,
			"/v2/"+testProject+"/smn_topic/"+tp.ID+"/tags/action",
			strings.NewReader(body),
		)
		req.Host = testHost
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(reqctx.With(req.Context(), info)))
		return w.Code, info.Operation()
	}

	status, op := callWithInfo(`{"action":"create","tags":[{"key":"k1","value":"v1"}]}`)
	if status != http.StatusNoContent || op != "BatchCreateResourceTags" {
		t.Errorf("batch create = (%d, %q), want (204, %q)", status, op, "BatchCreateResourceTags")
	}

	status, op = callWithInfo(`{"action":"delete","tags":[{"key":"k1"}]}`)
	if status != http.StatusNoContent || op != "BatchDeleteResourceTags" {
		t.Errorf("batch delete = (%d, %q), want (204, %q)", status, op, "BatchDeleteResourceTags")
	}

	status, op = callWithInfo(`{"action":"unknown","tags":[{"key":"k1"}]}`)
	if status != http.StatusBadRequest || op != "BatchCreateOrDeleteResourceTags" {
		t.Errorf("batch unknown = (%d, %q), want (400, %q)", status, op, "BatchCreateOrDeleteResourceTags")
	}
}

func TestTagValidationAndLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := seedTagTopic(t, e, "limits-topic")

	// Rune-length boundaries from constants (never literals).
	maxKey := strings.Repeat("键", maxTagKeyLen)
	overKey := maxKey + "x"
	maxVal := strings.Repeat("值", maxTagValueLen)
	overVal := maxVal + "x"

	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		fmt.Sprintf(`{"tag":{"key":%q,"value":"ok"}}`, overKey))
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		fmt.Sprintf(`{"tag":{"key":"ok","value":%q}}`, overVal))
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags/action",
		fmt.Sprintf(`{"action":"create","tags":[{"key":%q,"value":"ok"}]}`, overKey))
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags/action",
		fmt.Sprintf(`{"action":"create","tags":[{"key":"ok","value":%q}]}`, overVal))
	e.expect(t, "tag_error_0038", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags/action",
		`{"action":"delete","tags":[{"key":""}]}`)

	// Exact max key and max value succeed; URL-escaped delete removes the Unicode key.
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		fmt.Sprintf(`{"tag":{"key":%q,"value":%q}}`, maxKey, maxVal))
	e.expect(t, "tag_delete", http.MethodDelete, "/v2/{project}/smn_topic/"+tp.ID+"/tags/"+url.PathEscape(maxKey), "")
	// Deleting the same key again returns 404 WeiStack.0404.
	e.expect(t, "tag_error_0404", http.MethodDelete, "/v2/{project}/smn_topic/"+tp.ID+"/tags/"+url.PathEscape(maxKey), "")

	// Empty value is allowed.
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		`{"tag":{"key":"blank-val","value":""}}`)
	e.expect(t, "tag_delete", http.MethodDelete, "/v2/{project}/smn_topic/"+tp.ID+"/tags/blank-val", "")

	// Fill up to maxTagsPerTopic tags.
	for i := range maxTagsPerTopic {
		status, out := e.call(t, http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
			fmt.Sprintf(`{"tag":{"key":"k-%02d","value":"v-%02d"}}`, i, i))
		if status != http.StatusNoContent {
			t.Fatalf("adding tag %d/%d = %d %s, want 204", i+1, maxTagsPerTopic, status, out)
		}
	}

	// Overwriting an existing key at capacity succeeds (both single and batch).
	e.expect(t, "tag_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		`{"tag":{"key":"k-00","value":"updated-single"}}`)
	e.expect(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"k-00","value":"updated-batch"}]}`)

	// Adding maxTagsPerTopic + 1 fails with 403 SMN.0075 (single and batch).
	e.expect(t, "tag_error_0075", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags",
		`{"tag":{"key":"overflow","value":"nope"}}`)
	e.expect(t, "tag_error_0075", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"k-00","value":"must-not-commit"},{"key":"overflow","value":"nope"}]}`)

	// Verify failed batch create was atomic (did not mutate k-00).
	status, raw := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags = %d %s", status, raw)
	}
	got := decodeInto[listResourceTagsResponse](t, raw)
	if len(got.Tags) != maxTagsPerTopic {
		t.Fatalf("tag count = %d, want %d", len(got.Tags), maxTagsPerTopic)
	}
	if got.Tags[0].Key != "k-00" || got.Tags[0].Value != "updated-batch" {
		t.Errorf("k-00 = %+v, want value updated-batch (failed batch must not partially apply)", got.Tags[0])
	}
}

func TestTagProjectTagsMergeAndSort(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tp1 := seedTagTopic(t, e, "topic-1")
	tp2 := seedTagTopic(t, e, "topic-2")
	tp3 := seedTagTopic(t, e, "topic-3")

	// Seed a topic in a different tenant to ensure project isolation.
	otherTenant := Tenant{Region: testRegion, ProjectID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	otherTopic := seedTagTopicIn(t, e, otherTenant, "other-topic")
	otherTopic.Tags = []Tag{{Key: "foreign", Value: "secret"}}
	if err := e.svc.topics(otherTenant).Put(t.Context(), otherTopic.Name, otherTopic); err != nil {
		t.Fatalf("put other tenant topic: %v", err)
	}

	e.expect(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp1.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"zebra","value":"z2"},{"key":"env","value":"prod"},{"key":"empty","value":""}]}`)
	e.expect(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp2.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"dev"},{"key":"env-extra","value":"one"},{"key":"zebra","value":"z1"}]}`)
	e.expect(t, "tag_batch_create", http.MethodPost, "/v2/{project}/smn_topic/"+tp3.ID+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"prod"},{"key":"empty","value":"non-empty"},{"key":"alpha","value":"a"}]}`)

	status, raw := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListProjectTags = %d %s, want 200", status, raw)
	}
	got := decodeInto[listProjectTagsResponse](t, raw)
	want := []projectTagView{
		{Key: "alpha", Values: []string{"a"}},
		{Key: "empty", Values: []string{"", "non-empty"}},
		{Key: "env", Values: []string{"dev", "prod"}},
		{Key: "env-extra", Values: []string{"one"}},
		{Key: "zebra", Values: []string{"z1", "z2"}},
	}
	if !reflect.DeepEqual(got.Tags, want) {
		t.Fatalf("ListProjectTags = %+v, want %+v", got.Tags, want)
	}
}

func TestTagUnsupportedResourceType(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	for _, resType := range []string{"smn_sms", "smn_application"} {
		e.expect(t, "tag_error_0501", http.MethodGet, "/v2/{project}/"+resType+"/tags", "")
		e.expect(t, "tag_error_0501", http.MethodPost, "/v2/{project}/"+resType+"/res1/tags",
			`{"tag":{"key":"k","value":"v"}}`)
		e.expect(t, "tag_error_0501", http.MethodGet, "/v2/{project}/"+resType+"/res1/tags", "")
		e.expect(t, "tag_error_0501", http.MethodDelete, "/v2/{project}/"+resType+"/res1/tags/k", "")
		e.expect(t, "tag_error_0501", http.MethodPost, "/v2/{project}/"+resType+"/res1/tags/action",
			`{"action":"create","tags":[{"key":"k","value":"v"}]}`)
	}
}
