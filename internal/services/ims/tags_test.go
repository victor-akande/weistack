package ims

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/vault"
)

func tagPath(project, suffix string) string {
	return "/v2/" + project + "/images" + suffix
}

func TestTagsGoldenLifecycle(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))

	// Empty project tags list and empty filter result before any private image exists.
	e.expect(t, "tag_list_images_empty", http.MethodGet, tagPath(testProject, "/tags"), "")
	e.expect(t, "tag_list_by_tags_filter_empty", http.MethodPost, tagPath(testProject, "/resource_instances/action"),
		`{"action": "filter"}`)

	img1 := e.mustCreateImage(t, "img-one")
	img2 := e.mustCreateImage(t, "img-two")

	// Empty tags on a fresh private image.
	e.expect(t, "tag_list_image_empty", http.MethodGet, tagPath(testProject, "/"+img1.ID+"/tags"), "")

	// Single tag add and list.
	e.expect(t, "tag_no_content", http.MethodPost, tagPath(testProject, "/"+img1.ID+"/tags"),
		`{"tag": {"key": "key0", "value": "value0"}}`)
	e.expect(t, "tag_no_content", http.MethodPost, tagPath(testProject, "/"+img1.ID+"/tags"),
		`{"tag": {"key": "key1", "value": "value1"}}`)
	e.expect(t, "tag_list_image", http.MethodGet, tagPath(testProject, "/"+img1.ID+"/tags"), "")

	// Delete a single tag; deleting a missing key is non-idempotent (404 IMG.0027 naming the key).
	e.expect(t, "tag_no_content", http.MethodDelete, tagPath(testProject, "/"+img1.ID+"/tags/key0"), "")
	out := e.expect(t, "error_image_not_found", http.MethodDelete, tagPath(testProject, "/"+img1.ID+"/tags/key0"), "")
	if !strings.Contains(string(out), "key0") {
		t.Errorf("missing tag delete error %s does not name key0", out)
	}
	e.expect(t, "tag_no_content", http.MethodDelete, tagPath(testProject, "/"+img1.ID+"/tags/key1"), "")

	// Batch create on img1 and img2.
	e.expect(t, "tag_no_content", http.MethodPost, tagPath(testProject, "/"+img1.ID+"/tags/action"),
		`{"action": "create", "tags": [{"key": "key1", "value": "value1"}, {"key": "key2", "value": "value1"}]}`)
	e.expect(t, "tag_no_content", http.MethodPost, tagPath(testProject, "/"+img2.ID+"/tags/action"),
		`{"action": "create", "tags": [{"key": "key1", "value": "value2"}, {"key": "key2", "value": "value2"}]}`)

	// Project-wide tags sorted by key with distinct values.
	e.expect(t, "tag_list_images", http.MethodGet, tagPath(testProject, "/tags"), "")

	// Filter and count by tags.
	e.expect(t, "tag_list_by_tags_filter", http.MethodPost, tagPath(testProject, "/resource_instances/action"), `{
		"action": "filter",
		"limit": "10",
		"offset": "0",
		"tags": [
			{"key": "key1", "values": ["value1"]},
			{"key": "key2", "values": ["value1", "value2"]}
		]
	}`)
	e.expect(t, "tag_list_by_tags_count", http.MethodPost, tagPath(testProject, "/resource_instances/action"), `{
		"action": "count",
		"tags": [
			{"key": "key1", "values": ["value1"]},
			{"key": "key2", "values": ["value1", "value2"]}
		]
	}`)

	// Batch delete (including an absent key, which succeeds).
	e.expect(t, "tag_no_content", http.MethodPost, tagPath(testProject, "/"+img1.ID+"/tags/action"),
		`{"action": "delete", "tags": [{"key": "key1", "value": "value1"}, {"key": "key2", "value": "value1"}, {"key": "absent", "value": "x"}]}`)
	e.expect(t, "tag_list_image_empty", http.MethodGet, tagPath(testProject, "/"+img1.ID+"/tags"), "")
}

func TestTagsStorageFormatAndOverwrite(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))

	// Create-time tags with key=value, key=v1=v2 (split on first '='), and bare key (value "").
	status, out := e.call(t, testProject, http.MethodPost, "/v2/cloudimages/action", fmt.Sprintf(
		`{"name": "fmt-img", "instance_id": %q, "tags": ["env=prod", "role=web=v1", "bare"]}`, serverID))
	if status != http.StatusOK {
		t.Fatalf("create image: %d %s", status, out)
	}
	job, err := e.svc.GetJob(t.Context(), testTenant, decodeInto[createImageResponse](t, out).JobID)
	if err != nil {
		t.Fatal(err)
	}
	imageID := job.Entities.ImageID
	e.settle(t)
	e.settle(t)

	status, out = e.call(t, testProject, http.MethodGet, tagPath(testProject, "/"+imageID+"/tags"), "")
	if status != http.StatusOK {
		t.Fatalf("ListImageTags: %d %s", status, out)
	}
	want := []TagKeyValue{
		{Key: "env", Value: "prod"},
		{Key: "role", Value: "web=v1"},
		{Key: "bare", Value: ""},
	}
	if got := decodeInto[listImageTagsResponse](t, out).Tags; !slices.Equal(got, want) {
		t.Fatalf("tags = %+v, want %+v", got, want)
	}

	// ListImagesTags reports [""] for a key-only tag.
	status, out = e.call(t, testProject, http.MethodGet, tagPath(testProject, "/tags"), "")
	if status != http.StatusOK {
		t.Fatalf("ListImagesTags: %d %s", status, out)
	}
	wantAll := []projectImageTag{
		{Key: "bare", Values: []string{""}},
		{Key: "env", Values: []string{"prod"}},
		{Key: "role", Values: []string{"web=v1"}},
	}
	gotAll := decodeInto[listImagesTagsResponse](t, out).Tags
	if len(gotAll) != len(wantAll) {
		t.Fatalf("ListImagesTags = %+v, want %+v", gotAll, wantAll)
	}
	for i := range wantAll {
		if gotAll[i].Key != wantAll[i].Key || !slices.Equal(gotAll[i].Values, wantAll[i].Values) {
			t.Errorf("ListImagesTags[%d] = %+v, want %+v", i, gotAll[i], wantAll[i])
		}
	}

	// Overwrite bare key and existing key in place (preserving order) and verify UpdatedAt advances.
	before, err := e.svc.GetImage(t.Context(), testTenant, imageID)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)

	status, out = e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+imageID+"/tags"),
		`{"tag": {"key": "bare", "value": "now-set"}}`)
	if status != http.StatusNoContent {
		t.Fatalf("overwrite bare: %d %s", status, out)
	}
	status, out = e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+imageID+"/tags"),
		`{"tag": {"key": "env", "value": "staging"}}`)
	if status != http.StatusNoContent {
		t.Fatalf("overwrite env: %d %s", status, out)
	}

	after, err := e.svc.GetImage(t.Context(), testTenant, imageID)
	if err != nil {
		t.Fatal(err)
	}
	if !time.Time(after.UpdatedAt).After(time.Time(before.UpdatedAt)) {
		t.Errorf("updated_at did not advance: before=%v after=%v", before.UpdatedAt, after.UpdatedAt)
	}
	wantRaw := []string{"env=staging", "role=web=v1", "bare=now-set"}
	if !slices.Equal(after.Tags, wantRaw) {
		t.Errorf("stored Tags = %v, want %v", after.Tags, wantRaw)
	}

	// Delete single tag preserves remaining order; deleting all leaves [] (never null).
	status, out = e.call(t, testProject, http.MethodDelete, tagPath(testProject, "/"+imageID+"/tags/role"), "")
	if status != http.StatusNoContent {
		t.Fatalf("delete role: %d %s", status, out)
	}
	after, _ = e.svc.GetImage(t.Context(), testTenant, imageID)
	if !slices.Equal(after.Tags, []string{"env=staging", "bare=now-set"}) {
		t.Errorf("stored Tags after delete = %v", after.Tags)
	}
	status, out = e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+imageID+"/tags/action"),
		`{"action": "delete", "tags": [{"key": "env"}, {"key": "bare"}]}`)
	if status != http.StatusNoContent {
		t.Fatalf("batch delete remaining: %d %s", status, out)
	}
	after, _ = e.svc.GetImage(t.Context(), testTenant, imageID)
	if after.Tags == nil || len(after.Tags) != 0 {
		t.Errorf("stored Tags after clearing = %#v, want non-nil empty slice", after.Tags)
	}
}

func TestTagsOwnershipAndProjectScope(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))
	e.svc.SetServers(fakeServers{
		testProject + "/" + serverID:  {ID: serverID, ImageID: ubuntuImageID},
		otherProject + "/" + serverID: {ID: serverID, ImageID: ubuntuImageID},
	})
	img := e.mustCreateImage(t, "mine")

	// Public images return 403 IMG.0047 on every single-image tag route.
	e.expect(t, "tag_error_forbidden", http.MethodPost, tagPath(testProject, "/"+ubuntuImageID+"/tags"),
		`{"tag": {"key": "k", "value": "v"}}`)
	e.expect(t, "tag_error_forbidden", http.MethodGet, tagPath(testProject, "/"+ubuntuImageID+"/tags"), "")
	e.expect(t, "tag_error_forbidden", http.MethodDelete, tagPath(testProject, "/"+ubuntuImageID+"/tags/k"), "")
	e.expect(t, "tag_error_forbidden", http.MethodPost, tagPath(testProject, "/"+ubuntuImageID+"/tags/action"),
		`{"action": "create", "tags": [{"key": "k", "value": "v"}]}`)
	e.expect(t, "tag_error_forbidden", http.MethodPost, tagPath(testProject, "/"+ubuntuImageID+"/tags/action"),
		`{"action": "delete", "tags": [{"key": "k"}]}`)

	// Missing image returns 404 IMG.0027 on every single-image tag route.
	e.expect(t, "error_image_not_found", http.MethodPost, tagPath(testProject, "/"+unknownID+"/tags"),
		`{"tag": {"key": "k", "value": "v"}}`)
	e.expect(t, "error_image_not_found", http.MethodGet, tagPath(testProject, "/"+unknownID+"/tags"), "")
	e.expect(t, "error_image_not_found", http.MethodDelete, tagPath(testProject, "/"+unknownID+"/tags/k"), "")
	e.expect(t, "error_image_not_found", http.MethodPost, tagPath(testProject, "/"+unknownID+"/tags/action"),
		`{"action": "create", "tags": [{"key": "k", "value": "v"}]}`)
	e.expect(t, "error_image_not_found", http.MethodPost, tagPath(testProject, "/"+unknownID+"/tags/action"),
		`{"action": "delete", "tags": [{"key": "k"}]}`)

	// Path {project_id} governs tenant even if X-Project-Id header is different or omitted.
	// Another project gets 404 IMG.0027 for testProject's private image.
	for _, tc := range []struct{ method, suffix, body string }{
		{http.MethodPost, "/" + img.ID + "/tags", `{"tag": {"key": "k", "value": "v"}}`},
		{http.MethodGet, "/" + img.ID + "/tags", ""},
		{http.MethodDelete, "/" + img.ID + "/tags/k", ""},
		{http.MethodPost, "/" + img.ID + "/tags/action", `{"action": "create", "tags": [{"key": "k", "value": "v"}]}`},
	} {
		status, out := e.call(t, testProject, tc.method, tagPath(otherProject, tc.suffix), tc.body)
		if status != http.StatusNotFound || !strings.Contains(string(out), "IMG.0027") {
			t.Errorf("%s otherProject path: %d %s, want 404 IMG.0027", tc.method, status, out)
		}
	}

	// Tag img using empty X-Project-Id header (path project_id must still resolve testProject).
	if status, out := e.call(t, "", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"),
		`{"tag": {"key": "scope", "value": "mine"}}`); status != http.StatusNoContent {
		t.Fatalf("tag without X-Project-Id header: %d %s", status, out)
	}

	// Create and tag a private image in otherProject; verify isolation in ListImagesTags and ListImageByTags.
	status, out := e.call(t, otherProject, http.MethodPost, "/v2/cloudimages/action", createBody("theirs"))
	if status != http.StatusOK {
		t.Fatalf("create otherProject image: %d %s", status, out)
	}
	otherJob, err := e.svc.GetJob(t.Context(), Tenant{Region: testRegion, ProjectID: otherProject}, decodeInto[createImageResponse](t, out).JobID)
	if err != nil {
		t.Fatal(err)
	}
	if status, out := e.call(t, "", http.MethodPost, tagPath(otherProject, "/"+otherJob.Entities.ImageID+"/tags"),
		`{"tag": {"key": "scope", "value": "theirs"}}`); status != http.StatusNoContent {
		t.Fatalf("tag otherProject image: %d %s", status, out)
	}

	status, out = e.call(t, "", http.MethodGet, tagPath(testProject, "/tags"), "")
	if status != http.StatusOK {
		t.Fatalf("ListImagesTags: %d %s", status, out)
	}
	gotTags := decodeInto[listImagesTagsResponse](t, out).Tags
	if len(gotTags) != 1 || gotTags[0].Key != "scope" || !slices.Equal(gotTags[0].Values, []string{"mine"}) {
		t.Errorf("testProject tags leaked or missing: %+v", gotTags)
	}

	status, out = e.call(t, "", http.MethodPost, tagPath(testProject, "/resource_instances/action"), `{"action": "filter"}`)
	if status != http.StatusOK {
		t.Fatalf("ListImageByTags: %d %s", status, out)
	}
	gotRes := decodeInto[listImageByTagsFilterResponse](t, out)
	if gotRes.TotalCount != 1 || len(gotRes.Resources) != 1 || gotRes.Resources[0].ResourceID != img.ID {
		t.Errorf("testProject filter leaked public or other project images: %+v", gotRes)
	}
}

func TestTagsValidationAndBoundaries(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))
	img := e.mustCreateImage(t, "bounds")

	// AddImageTag validation errors.
	addBad := []struct{ name, body string }{
		{"empty body", ``},
		{"malformed json", `{"tag":`},
		{"missing tag", `{}`},
		{"empty key", `{"tag": {"key": "", "value": "v"}}`},
		{"key over max", `{"tag": {"key": "` + strings.Repeat("k", maxTagKeyLen+1) + `", "value": "v"}}`},
		{"value over max", `{"tag": {"key": "k", "value": "` + strings.Repeat("v", maxTagValueLen+1) + `"}}`},
	}
	for _, tc := range addBad {
		t.Run("add_"+tc.name, func(t *testing.T) {
			e.expect(t, "error_invalid_request", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"), tc.body)
		})
	}

	// Exact boundary lengths for AddImageTag (and multi-byte UTF-8 runes).
	maxKey := strings.Repeat("k", maxTagKeyLen)
	maxVal := strings.Repeat("v", maxTagValueLen)
	if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"),
		fmt.Sprintf(`{"tag": {"key": %q, "value": %q}}`, maxKey, maxVal)); status != http.StatusNoContent {
		t.Fatalf("add exact max key/value: %d %s", status, out)
	}
	if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"),
		`{"tag": {"key": "empty-val", "value": ""}}`); status != http.StatusNoContent {
		t.Fatalf("add empty value: %d %s", status, out)
	}

	// Fill up to maxTagsPerImage.
	for i := 2; i < maxTagsPerImage; i++ {
		body := fmt.Sprintf(`{"tag": {"key": "k-%d", "value": "v-%d"}}`, i, i)
		if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"), body); status != http.StatusNoContent {
			t.Fatalf("fill tag %d: %d %s", i, status, out)
		}
	}
	// Overwriting an existing key at maxTagsPerImage still succeeds.
	if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"),
		`{"tag": {"key": "empty-val", "value": "updated"}}`); status != http.StatusNoContent {
		t.Fatalf("overwrite at maxTagsPerImage: %d %s", status, out)
	}
	// Adding one more tag past maxTagsPerImage fails (both single and batch).
	e.expect(t, "error_invalid_request", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"),
		`{"tag": {"key": "overflow", "value": "x"}}`)
	e.expect(t, "error_invalid_request", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"),
		`{"action": "create", "tags": [{"key": "overflow", "value": "x"}]}`)

	// BatchAddOrDeleteTags validation errors.
	batchBad := []struct{ name, body string }{
		{"empty body", ``},
		{"malformed json", `{"action":`},
		{"missing action", `{"tags": [{"key": "k", "value": "v"}]}`},
		{"uppercase create", `{"action": "CREATE", "tags": [{"key": "k", "value": "v"}]}`},
		{"uppercase delete", `{"action": "DELETE", "tags": [{"key": "k"}]}`},
		{"unknown action", `{"action": "update", "tags": [{"key": "k", "value": "v"}]}`},
		{"empty tags create", `{"action": "create", "tags": []}`},
		{"empty tags delete", `{"action": "delete", "tags": []}`},
		{"null tag entry", `{"action": "create", "tags": [null]}`},
		{"duplicate key create", `{"action": "create", "tags": [{"key": "a", "value": "1"}, {"key": "a", "value": "2"}]}`},
		{"duplicate key delete", `{"action": "delete", "tags": [{"key": "a"}, {"key": "a"}]}`},
		{"create empty key", `{"action": "create", "tags": [{"key": "", "value": "v"}]}`},
		{"create key over max", `{"action": "create", "tags": [{"key": "` + strings.Repeat("k", maxTagKeyLen+1) + `", "value": "v"}]}`},
		{"create val over max", `{"action": "create", "tags": [{"key": "k", "value": "` + strings.Repeat("v", maxTagValueLen+1) + `"}]}`},
		{"delete empty key", `{"action": "delete", "tags": [{"key": ""}]}`},
		{"delete key over max", `{"action": "delete", "tags": [{"key": "` + strings.Repeat("k", maxDeleteTagKeyLen+1) + `"}]}`},
		{"delete val over max", `{"action": "delete", "tags": [{"key": "k", "value": "` + strings.Repeat("v", maxDeleteTagValueLen+1) + `"}]}`},
	}
	for _, tc := range batchBad {
		t.Run("batch_"+tc.name, func(t *testing.T) {
			e.expect(t, "error_invalid_request", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), tc.body)
		})
	}

	// Batch delete accepts key up to maxDeleteTagKeyLen (> maxTagKeyLen) and value up to maxDeleteTagValueLen
	// without checking characters, and ignores absent keys.
	delKey := strings.Repeat("!", maxDeleteTagKeyLen)
	delVal := strings.Repeat("?", maxDeleteTagValueLen)
	if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"),
		fmt.Sprintf(`{"action": "delete", "tags": [{"key": %q, "value": %q}]}`, delKey, delVal)); status != http.StatusNoContent {
		t.Fatalf("batch delete max delete lengths: %d %s", status, out)
	}

	// ListImageByTags validation errors.
	makeManyKeys := func(n int) string {
		items := make([]string, n)
		for i := range n {
			items[i] = fmt.Sprintf(`{"key": "k%d", "values": ["v"]}`, i)
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	makeManyVals := func(n int) string {
		items := make([]string, n)
		for i := range n {
			items[i] = fmt.Sprintf(`"v%d"`, i)
		}
		return `[{"key": "k", "values": [` + strings.Join(items, ",") + `]}]`
	}

	filterBad := []struct{ name, body string }{
		{"empty body", ``},
		{"malformed json", `{"action":`},
		{"missing action", `{}`},
		{"uppercase filter", `{"action": "FILTER"}`},
		{"unknown action", `{"action": "list"}`},
		{"limit zero", `{"action": "filter", "limit": 0}`},
		{"limit negative", `{"action": "filter", "limit": -1}`},
		{"limit over max", fmt.Sprintf(`{"action": "filter", "limit": %d}`, maxTagFilterPage+1)},
		{"limit bad string", `{"action": "filter", "limit": "abc"}`},
		{"limit float", `{"action": "filter", "limit": 1.5}`},
		{"limit bool", `{"action": "filter", "limit": true}`},
		{"offset negative", `{"action": "filter", "offset": -1}`},
		{"offset negative string", `{"action": "filter", "offset": "-5"}`},
		{"offset bad string", `{"action": "filter", "offset": "abc"}`},
		{"offset float", `{"action": "filter", "offset": 2.5}`},
		{"tags null element", `{"action": "filter", "tags": [null]}`},
		{"tags empty key", `{"action": "filter", "tags": [{"key": "", "values": ["v"]}]}`},
		{"tags key over max", `{"action": "filter", "tags": [{"key": "` + strings.Repeat("k", maxFilterTagKeyLen+1) + `", "values": []}]}`},
		{"tags val over max", `{"action": "filter", "tags": [{"key": "k", "values": ["` + strings.Repeat("v", maxFilterTagValueLen+1) + `"]}]}`},
		{"tags too many keys", `{"action": "filter", "tags": ` + makeManyKeys(maxFilterTags+1) + `}`},
		{"tags too many vals", `{"action": "filter", "tags": ` + makeManyVals(maxFilterTagValues+1) + `}`},
		{"tags duplicate key", `{"action": "filter", "tags": [{"key": "k", "values": ["v1"]}, {"key": "k", "values": ["v2"]}]}`},
		{"tags duplicate val", `{"action": "filter", "tags": [{"key": "k", "values": ["v1", "v1"]}]}`},
		{"tags_any too many keys", `{"action": "filter", "tags_any": ` + makeManyKeys(maxFilterTags+1) + `}`},
		{"not_tags duplicate key", `{"action": "filter", "not_tags": [{"key": "k", "values": []}, {"key": "k", "values": []}]}`},
		{"not_tags_any too many vals", `{"action": "filter", "not_tags_any": ` + makeManyVals(maxFilterTagValues+1) + `}`},
		{"matches null", `{"action": "filter", "matches": [null]}`},
		{"matches bad key", `{"action": "filter", "matches": [{"key": "resource_id", "value": "x"}]}`},
		{"matches duplicate key", `{"action": "filter", "matches": [{"key": "resource_name", "value": "a"}, {"key": "resource_name", "value": "b"}]}`},
		{"matches value over max", `{"action": "filter", "matches": [{"key": "resource_name", "value": "` + strings.Repeat("a", maxMatchValueLen+1) + `"}]}`},
	}
	for _, tc := range filterBad {
		t.Run("filter_"+tc.name, func(t *testing.T) {
			e.expect(t, "error_invalid_request", http.MethodPost, tagPath(testProject, "/resource_instances/action"), tc.body)
		})
	}

	// Exact boundary filter values succeed.
	filterOK := []struct{ name, body string }{
		{"max limit", fmt.Sprintf(`{"action": "filter", "limit": %d}`, maxTagFilterPage)},
		{"max keys", `{"action": "filter", "tags": ` + makeManyKeys(maxFilterTags) + `}`},
		{"max vals", `{"action": "filter", "tags": ` + makeManyVals(maxFilterTagValues) + `}`},
		{"max filter key/val len", fmt.Sprintf(`{"action": "filter", "tags": [{"key": %q, "values": [%q]}]}`,
			strings.Repeat("k", maxFilterTagKeyLen), strings.Repeat("v", maxFilterTagValueLen))},
		{"max match len", fmt.Sprintf(`{"action": "filter", "matches": [{"key": "resource_name", "value": %q}]}`,
			strings.Repeat("m", maxMatchValueLen))},
		{"count ignores bad limit/offset", `{"action": "count", "limit": -99, "offset": "bad"}`},
	}
	for _, tc := range filterOK {
		t.Run("filter_ok_"+tc.name, func(t *testing.T) {
			if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/resource_instances/action"), tc.body); status != http.StatusOK {
				t.Fatalf("%s: %d %s", tc.name, status, out)
			}
		})
	}
}

func TestListImageByTagsFilteringAndPaging(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))

	createWithTags := func(name string, tags []TagKeyValue) Image {
		t.Helper()
		img := e.mustCreateImage(t, name)
		if len(tags) > 0 {
			body, err := json.Marshal(batchImageTagsRequest{Action: "create", Tags: func() []*TagKeyValue {
				out := make([]*TagKeyValue, len(tags))
				for i := range tags {
					out[i] = &tags[i]
				}
				return out
			}()})
			if err != nil {
				t.Fatal(err)
			}
			if status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), string(body)); status != http.StatusNoContent {
				t.Fatalf("tag %s: %d %s", name, status, out)
			}
		}
		return img
	}

	img1 := createWithTags("img-alpha", []TagKeyValue{{Key: "env", Value: "prod"}, {Key: "team", Value: "core"}})
	img2 := createWithTags("img-beta", []TagKeyValue{{Key: "env", Value: "staging"}, {Key: "team", Value: "core"}})
	img3 := createWithTags("img-gamma", []TagKeyValue{{Key: "env", Value: "prod"}, {Key: "team", Value: "edge"}})
	img4 := createWithTags("img-untagged", nil)

	queryIDs := func(body string) (int, []string) {
		t.Helper()
		status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/resource_instances/action"), body)
		if status != http.StatusOK {
			t.Fatalf("query %s: %d %s", body, status, out)
		}
		res := decodeInto[listImageByTagsFilterResponse](t, out)
		ids := make([]string, len(res.Resources))
		for i, r := range res.Resources {
			ids[i] = r.ResourceID
		}
		return res.TotalCount, ids
	}

	// tags: AND across keys, OR across values.
	if total, ids := queryIDs(`{"action": "filter", "tags": [{"key": "env", "values": ["prod"]}, {"key": "team", "values": ["core", "edge"]}]}`); total != 2 || !slices.Equal(ids, []string{img1.ID, img3.ID}) {
		t.Errorf("tags AND/OR = (%d, %v), want (2, [%s %s])", total, ids, img1.ID, img3.ID)
	}

	// tags: empty values matches any value for key.
	if total, ids := queryIDs(`{"action": "filter", "tags": [{"key": "team", "values": []}]}`); total != 3 || !slices.Equal(ids, []string{img1.ID, img2.ID, img3.ID}) {
		t.Errorf("tags empty values = (%d, %v), want 3", total, ids)
	}

	// tags_any: OR across keys.
	if total, ids := queryIDs(`{"action": "filter", "tags_any": [{"key": "env", "values": ["staging"]}, {"key": "team", "values": ["edge"]}]}`); total != 2 || !slices.Equal(ids, []string{img2.ID, img3.ID}) {
		t.Errorf("tags_any = (%d, %v), want (2, [%s %s])", total, ids, img2.ID, img3.ID)
	}

	// not_tags: exclude resources matching ALL keys (img1 has both env=prod and team=core; img2, img3, img4 kept).
	if total, ids := queryIDs(`{"action": "filter", "not_tags": [{"key": "env", "values": ["prod"]}, {"key": "team", "values": ["core"]}]}`); total != 3 || !slices.Equal(ids, []string{img2.ID, img3.ID, img4.ID}) {
		t.Errorf("not_tags = (%d, %v), want (3, [%s %s %s])", total, ids, img2.ID, img3.ID, img4.ID)
	}

	// not_tags_any: exclude resources matching ANY key (img1, img2, img3 match env=prod or team=core; only img4 kept).
	if total, ids := queryIDs(`{"action": "filter", "not_tags_any": [{"key": "env", "values": ["prod"]}, {"key": "team", "values": ["core"]}]}`); total != 1 || !slices.Equal(ids, []string{img4.ID}) {
		t.Errorf("not_tags_any = (%d, %v), want (1, [%s])", total, ids, img4.ID)
	}

	// without_any_tag: returns only untagged images and ignores tag filter fields.
	if total, ids := queryIDs(`{"action": "filter", "without_any_tag": true, "tags": [{"key": "env", "values": ["prod"]}]}`); total != 1 || !slices.Equal(ids, []string{img4.ID}) {
		t.Errorf("without_any_tag = (%d, %v), want (1, [%s])", total, ids, img4.ID)
	}

	// matches: exact resource_name match; substring does not match.
	if total, ids := queryIDs(`{"action": "filter", "matches": [{"key": "resource_name", "value": "img-beta"}]}`); total != 1 || !slices.Equal(ids, []string{img2.ID}) {
		t.Errorf("matches exact = (%d, %v), want (1, [%s])", total, ids, img2.ID)
	}
	if total, ids := queryIDs(`{"action": "filter", "matches": [{"key": "resource_name", "value": "img-"}]}`); total != 0 || len(ids) != 0 {
		t.Errorf("matches substring = (%d, %v), want empty", total, ids)
	}

	// Paging with integer limit/offset and string limit/offset.
	if total, ids := queryIDs(`{"action": "filter", "limit": 1, "offset": 1, "tags": [{"key": "team", "values": []}]}`); total != 3 || !slices.Equal(ids, []string{img2.ID}) {
		t.Errorf("int paging = (%d, %v), want (3, [%s])", total, ids, img2.ID)
	}
	if total, ids := queryIDs(`{"action": "filter", "limit": "2", "offset": "1", "tags": [{"key": "team", "values": []}]}`); total != 3 || !slices.Equal(ids, []string{img2.ID, img3.ID}) {
		t.Errorf("string paging = (%d, %v), want (3, [%s %s])", total, ids, img2.ID, img3.ID)
	}
	if total, ids := queryIDs(`{"action": "filter", "limit": 10, "offset": 10}`); total != 4 || len(ids) != 0 {
		t.Errorf("high offset = (%d, %v), want total=4, len=0", total, ids)
	}

	// Verify count returns only {"total_count": n} without resources.
	status, out := e.call(t, testProject, http.MethodPost, tagPath(testProject, "/resource_instances/action"),
		`{"action": "count", "without_any_tag": true}`)
	if status != http.StatusOK {
		t.Fatalf("count: %d %s", status, out)
	}
	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 || raw["total_count"] != float64(1) {
		t.Errorf("count raw = %v, want only total_count=1", raw)
	}

	// Verify default page size equals defaultTagFilterPage when more images exist.
	for i := 4; i < defaultTagFilterPage+2; i++ {
		e.mustCreateImage(t, fmt.Sprintf("img-extra-%d", i))
	}
	if total, ids := queryIDs(`{"action": "filter"}`); total != defaultTagFilterPage+2 || len(ids) != defaultTagFilterPage {
		t.Errorf("default page = (%d, len=%d), want (%d, len=%d)", total, len(ids), defaultTagFilterPage+2, defaultTagFilterPage)
	}
}

type staticIMSTagGrants struct {
	doc string
}

func (g staticIMSTagGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policydoc.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{
		Sources: []policydoc.Source{{Name: "ims-tag-test", Policy: p}},
	}, nil
}

func allowIMSActionsPolicy(actions ...string) string {
	quoted := make([]string, len(actions))
	for i, a := range actions {
		quoted[i] = fmt.Sprintf("%q", a)
	}
	return fmt.Sprintf(`{"Version": "5.0", "Statement": [{"Effect": "Allow", "Action": [%s]}]}`, strings.Join(quoted, ", "))
}

func TestTagsAuthorization(t *testing.T) {
	t.Parallel()
	e := withServers(newEnv(t))
	img := e.mustCreateImage(t, "authz-img")

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	e.svc.Routes(r)

	do := func(provider authz.Provider, method, path, body string) (int, []byte) {
		t.Helper()
		gate := authz.NewGate(authz.GateOptions{
			Principal: identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "tester"},
			Account:   acct.ID,
			Provider:  provider,
			Sealer:    vlt,
			Log:       log,
		})
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rd)
		req.Host = testHost
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		info := &reqctx.Info{RequestID: "req-1", Service: "ims", Region: testRegion}
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code, w.Body.Bytes()
	}

	// Readonly policy: all 3 read routes succeed (200); all write routes (including both batch actions) get 403.
	readOnly := staticIMSTagGrants{doc: allowIMSActionsPolicy(
		"ims:images:showImageTags",
		"ims:images:listImageTags",
		"ims:images:listImagesByTag",
	)}
	for _, tc := range []struct{ op, method, path, body string }{
		{"ListImageTags", http.MethodGet, tagPath(testProject, "/"+img.ID+"/tags"), ""},
		{"ListImagesTags", http.MethodGet, tagPath(testProject, "/tags"), ""},
		{"ListImageByTags", http.MethodPost, tagPath(testProject, "/resource_instances/action"), `{"action": "filter"}`},
	} {
		if code, out := do(readOnly, tc.method, tc.path, tc.body); code != http.StatusOK {
			t.Errorf("readonly %s = %d %s, want 200", tc.op, code, out)
		}
	}
	for _, tc := range []struct{ op, method, path, body string }{
		{"AddImageTag", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"), `{"tag": {"key": "k", "value": "v"}}`},
		{"BatchCreate", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), `{"action": "create", "tags": [{"key": "k", "value": "v"}]}`},
		{"BatchDelete", http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), `{"action": "delete", "tags": [{"key": "k"}]}`},
		{"DeleteImageTag", http.MethodDelete, tagPath(testProject, "/"+img.ID+"/tags/k"), ""},
	} {
		if code, out := do(readOnly, tc.method, tc.path, tc.body); code != http.StatusForbidden {
			t.Errorf("readonly %s = %d %s, want 403", tc.op, code, out)
		}
	}

	// Write policies allow their matching operations.
	setTags := staticIMSTagGrants{doc: allowIMSActionsPolicy("ims:images:setTags")}
	if code, out := do(setTags, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags"), `{"tag": {"key": "k1", "value": "v1"}}`); code != http.StatusNoContent {
		t.Errorf("setTags AddImageTag = %d %s, want 204", code, out)
	}

	batchPolicy := staticIMSTagGrants{doc: allowIMSActionsPolicy("ims:images:setOrDeleteTags")}
	if code, out := do(batchPolicy, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), `{"action": "create", "tags": [{"key": "k2", "value": "v2"}]}`); code != http.StatusNoContent {
		t.Errorf("setOrDeleteTags batch create = %d %s, want 204", code, out)
	}
	if code, out := do(batchPolicy, http.MethodPost, tagPath(testProject, "/"+img.ID+"/tags/action"), `{"action": "delete", "tags": [{"key": "k2"}]}`); code != http.StatusNoContent {
		t.Errorf("setOrDeleteTags batch delete = %d %s, want 204", code, out)
	}

	deletePolicy := staticIMSTagGrants{doc: allowIMSActionsPolicy("ims:images:deleteTags")}
	if code, out := do(deletePolicy, http.MethodDelete, tagPath(testProject, "/"+img.ID+"/tags/k1"), ""); code != http.StatusNoContent {
		t.Errorf("deleteTags DeleteImageTag = %d %s, want 204", code, out)
	}
}
