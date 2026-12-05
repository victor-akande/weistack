package rds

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

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/vault"
)

func TestTagsGoldenLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Empty project tags list before any instance exists.
	e.expect(t, "tag_list_project_empty", http.MethodGet, "/tags", "")

	id1 := e.active(t, "name", `"db-alpha"`)
	id2 := e.active(t, "name", `"db-beta"`)

	// Another project's instance and tags must never leak into this project's tag queries.
	otherNet := e.makeNetwork(t, Tenant{Region: testRegion, ProjectID: otherProject}, "192.168.2.0/24")
	status, out := e.callAs(t, otherProject, http.MethodPost, "/instances", e.bodyIn(otherNet,
		"name", `"other-db"`,
		"tags", `[{"key": "foreign", "value": "secret"}]`,
	))
	if status != http.StatusAccepted {
		t.Fatalf("create in other project: %d %s", status, out)
	}

	// Fresh instance has empty tags list (never null).
	e.expect(t, "tag_list_instance_empty", http.MethodGet, "/instances/"+id1+"/tags", "")

	// Batch create tags and verify response and list output (tag_type: "user").
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id1+"/tags/action",
		`{"action": "create", "tags": [{"key": "env", "value": "prod"}, {"key": "team", "value": "core"}]}`)
	raw := e.expect(t, "tag_list_instance", http.MethodGet, "/instances/"+id1+"/tags", "")
	for _, tg := range decodeInto[listInstanceTagsResponse](t, raw).Tags {
		if tg.TagType != "user" {
			t.Errorf("ListInstanceTags tag %q tag_type = %q, want %q", tg.Key, tg.TagType, "user")
		}
	}

	// Overwrite existing key on id1 and tag id2 with overlapping and new keys.
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id1+"/tags/action",
		`{"action": "create", "tags": [{"key": "env", "value": "staging"}]}`)
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id2+"/tags/action",
		`{"action": "create", "tags": [{"key": "tier", "value": "1"}, {"key": "env", "value": "prod"}, {"key": "team", "value": "core"}]}`)

	// Project tags aggregate across instances: sorted keys, distinct values, no cross-project leak.
	e.expect(t, "tag_list_project", http.MethodGet, "/tags", "")

	// Tags added via the tag API are visible in GET /instances and filterable via ?tags=.
	if v := e.view(t, id1); !slices.Equal(v.Tags, []Tag{{Key: "env", Value: "staging"}, {Key: "team", Value: "core"}}) {
		t.Errorf("view(id1).Tags = %+v, want env=staging, team=core", v.Tags)
	}
	status, out = e.call(t, http.MethodGet, "/instances?tags=env=staging", "")
	if status != http.StatusOK {
		t.Fatalf("list ?tags=env=staging: %d %s", status, out)
	}
	filtered := decodeInto[listInstancesResponse](t, out)
	if filtered.TotalCount != 1 || filtered.Instances[0].ID != id1 {
		t.Errorf("list ?tags=env=staging = %+v, want only %s", filtered, id1)
	}
	status, out = e.call(t, http.MethodGet, "/instances?tags=team=core", "")
	if status != http.StatusOK {
		t.Fatalf("list ?tags=team=core: %d %s", status, out)
	}
	if got := decodeInto[listInstancesResponse](t, out).TotalCount; got != 2 {
		t.Errorf("list ?tags=team=core total_count = %d, want 2", got)
	}

	// Batch delete removes matching keys; absent keys succeed without error.
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id1+"/tags/action",
		`{"action": "delete", "tags": [{"key": "env"}, {"key": "team", "value": "core"}, {"key": "absent"}]}`)
	e.expect(t, "tag_list_instance_empty", http.MethodGet, "/instances/"+id1+"/tags", "")
	if v := e.view(t, id1); len(v.Tags) != 0 {
		t.Errorf("view(id1).Tags after delete = %+v, want empty", v.Tags)
	}

	// Tags can be added and removed while an instance is still in BUILD status.
	buildingID, _ := e.mustCreate(t, e.body("name", `"db-building"`))
	if inst := e.instance(t, buildingID); inst.Status != StatusBuild {
		t.Fatalf("expected BUILD status, got %s", inst.Status)
	}
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+buildingID+"/tags/action",
		`{"action": "create", "tags": [{"key": "env", "value": "prod"}, {"key": "team", "value": "core"}]}`)
	e.expect(t, "tag_list_instance", http.MethodGet, "/instances/"+buildingID+"/tags", "")
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+buildingID+"/tags/action",
		`{"action": "delete", "tags": [{"key": "env"}, {"key": "team"}]}`)
	e.expect(t, "tag_list_instance_empty", http.MethodGet, "/instances/"+buildingID+"/tags", "")
}

func TestTagValidationAndLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.active(t, "name", `"db-limits"`)

	missingID := "00000000000000000000000000000000in01"
	e.expect(t, "error_dbs_200002", http.MethodGet, "/instances/"+missingID+"/tags", "")
	e.expect(t, "error_dbs_200002", http.MethodPost, "/instances/"+missingID+"/tags/action",
		`{"action": "create", "tags": [{"key": "k", "value": "v"}]}`)
	e.expect(t, "error_dbs_200002", http.MethodPost, "/instances/"+missingID+"/tags/action",
		`{"action": "delete", "tags": [{"key": "k"}]}`)
	if status, _ := e.callAs(t, otherProject, http.MethodGet, "/instances/"+id+"/tags", ""); status != http.StatusNotFound {
		t.Errorf("other project ListInstanceTags = %d, want 404", status)
	}
	if status, _ := e.callAs(t, otherProject, http.MethodPost, "/instances/"+id+"/tags/action",
		`{"action": "create", "tags": [{"key": "k", "value": "v"}]}`); status != http.StatusNotFound {
		t.Errorf("other project BatchTagAddAction = %d, want 404", status)
	}

	maxKey := strings.Repeat("键", maxTagKeyLen)
	overKey := maxKey + "x"
	maxVal := strings.Repeat("值", maxTagValueLen)
	overVal := maxVal + "x"

	batchBad := []struct {
		name string
		body string
	}{
		{"empty body", ``},
		{"malformed json", `{"action":`},
		{"missing action", `{"tags": [{"key": "k", "value": "v"}]}`},
		{"empty action", `{"action": "", "tags": [{"key": "k", "value": "v"}]}`},
		{"uppercase create", `{"action": "CREATE", "tags": [{"key": "k", "value": "v"}]}`},
		{"uppercase delete", `{"action": "DELETE", "tags": [{"key": "k"}]}`},
		{"unknown action", `{"action": "foo", "tags": [{"key": "k", "value": "v"}]}`},
		{"missing tags on create", `{"action": "create"}`},
		{"empty tags on create", `{"action": "create", "tags": []}`},
		{"empty tags on delete", `{"action": "delete", "tags": []}`},
		{"empty key on create", `{"action": "create", "tags": [{"key": "", "value": "v"}]}`},
		{"leading space key on create", `{"action": "create", "tags": [{"key": " k", "value": "v"}]}`},
		{"trailing space key on create", `{"action": "create", "tags": [{"key": "k ", "value": "v"}]}`},
		{"space only key on create", `{"action": "create", "tags": [{"key": "   ", "value": "v"}]}`},
		{"sys prefix key on create", `{"action": "create", "tags": [{"key": "_sys_x", "value": "v"}]}`},
		{"overlong key on create", fmt.Sprintf(`{"action": "create", "tags": [{"key": %q, "value": "v"}]}`, overKey)},
		{"overlong value on create", fmt.Sprintf(`{"action": "create", "tags": [{"key": "k", "value": %q}]}`, overVal)},
		{"duplicate key on create", `{"action": "create", "tags": [{"key": "dup", "value": "1"}, {"key": "dup", "value": "2"}]}`},
		{"empty key on delete", `{"action": "delete", "tags": [{"key": ""}]}`},
		{"leading space key on delete", `{"action": "delete", "tags": [{"key": " k"}]}`},
		{"trailing space key on delete", `{"action": "delete", "tags": [{"key": "k "}]}`},
		{"sys prefix key on delete", `{"action": "delete", "tags": [{"key": "_sys_x"}]}`},
		{"overlong key on delete", fmt.Sprintf(`{"action": "delete", "tags": [{"key": %q}]}`, overKey)},
		{"overlong value on delete", fmt.Sprintf(`{"action": "delete", "tags": [{"key": "k", "value": %q}]}`, overVal)},
		{"duplicate key on delete", `{"action": "delete", "tags": [{"key": "dup"}, {"key": "dup"}]}`},
	}
	for _, tc := range batchBad {
		t.Run("batch_"+tc.name, func(t *testing.T) {
			e.expect(t, "error_dbs_200001", http.MethodPost, "/instances/"+id+"/tags/action", tc.body)
		})
	}

	// Create-time validation shares the exact same rules and limits.
	overLimitTags := make([]Tag, maxTags+1)
	for i := range overLimitTags {
		overLimitTags[i] = Tag{Key: fmt.Sprintf("k-%02d", i), Value: "v"}
	}
	overLimitJSON, err := json.Marshal(overLimitTags)
	if err != nil {
		t.Fatal(err)
	}
	createBad := []struct {
		name string
		tags string
	}{
		{"empty key", `[{"key": "", "value": "v"}]`},
		{"leading space key", `[{"key": " k", "value": "v"}]`},
		{"trailing space key", `[{"key": "k ", "value": "v"}]`},
		{"overlong unicode key", fmt.Sprintf(`[{"key": %q, "value": "v"}]`, overKey)},
		{"overlong unicode value", fmt.Sprintf(`[{"key": "k", "value": %q}]`, overVal)},
		{"exceeds maxTags", string(overLimitJSON)},
	}
	for _, tc := range createBad {
		t.Run("create_"+tc.name, func(t *testing.T) {
			e.expect(t, "error_dbs_200001", http.MethodPost, "/instances",
				e.body("name", `"db-bad"`, "tags", tc.tags))
		})
	}

	// Exact rune boundaries, internal spaces, and empty values are accepted.
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id+"/tags/action",
		fmt.Sprintf(`{"action": "create", "tags": [{"key": %q, "value": %q}, {"key": "with space", "value": ""}]}`, maxKey, maxVal))

	// Fill up to exact maxTags (2 already present).
	fill := make([]Tag, 0, maxTags-2)
	for i := 2; i < maxTags; i++ {
		fill = append(fill, Tag{Key: fmt.Sprintf("k-%02d", i), Value: fmt.Sprintf("v-%02d", i)})
	}
	fillBody, err := json.Marshal(batchTagsRequest{Action: "create", Tags: fill})
	if err != nil {
		t.Fatal(err)
	}
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id+"/tags/action", string(fillBody))

	// Overwriting an existing key when already at maxTags succeeds.
	e.expect(t, "tag_batch_ok", http.MethodPost, "/instances/"+id+"/tags/action",
		`{"action": "create", "tags": [{"key": "with space", "value": "updated"}]}`)

	// Adding a new key beyond maxTags (mixed with an existing key update) fails atomically.
	e.expect(t, "error_dbs_200001", http.MethodPost, "/instances/"+id+"/tags/action",
		fmt.Sprintf(`{"action": "create", "tags": [{"key": "with space", "value": "must-not-apply"}, {"key": "overflow-%d", "value": "x"}]}`, maxTags+1))

	// Verify count is still maxTags and the existing key was not mutated by the failed batch.
	status, out := e.call(t, http.MethodGet, "/instances/"+id+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListInstanceTags: %d %s", status, out)
	}
	got := decodeInto[listInstanceTagsResponse](t, out).Tags
	if len(got) != maxTags {
		t.Fatalf("len(tags) = %d, want %d", len(got), maxTags)
	}
	if got[0].Key != maxKey || got[0].Value != maxVal || got[1].Key != "with space" || got[1].Value != "updated" {
		t.Errorf("first two tags = %+v, want maxKey/maxVal and with space=updated", got[:2])
	}
}

type staticGrants struct{ grants authz.Grants }

func (g staticGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return g.grants, nil
}

func mustPolicySources(t *testing.T, allowActions ...string) []policy.Source {
	t.Helper()
	if len(allowActions) == 0 {
		return nil
	}
	raw, err := json.Marshal(map[string]any{
		"Version": "5.0",
		"Statement": []map[string]any{{
			"Effect": "Allow",
			"Action": allowActions,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return []policy.Source{{Name: "test-policy", Policy: p}}
}

func TestTagAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.active(t, "name", `"db-authz"`)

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

	send := func(t *testing.T, sources []policy.Source, method, path, body string) (int, *authz.Gate, *reqctx.Info) {
		t.Helper()
		gate := authz.NewGate(authz.GateOptions{
			Principal: identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "tester"},
			Account:   acct.ID,
			Provider:  staticGrants{grants: authz.Grants{Sources: sources}},
			Sealer:    vlt,
			Log:       log,
		})
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "/v3/"+testProject+path, rd)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		info := &reqctx.Info{RequestID: "r", Service: "rds", Region: testRegion}
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code, gate, info
	}

	createBody := `{"action": "create", "tags": [{"key": "env", "value": "prod"}]}`
	deleteBody := `{"action": "delete", "tags": [{"key": "env"}]}`

	// Policy allowing only rds:instance:createTag: create succeeds, delete gets 403.
	createOnly := mustPolicySources(t, "rds:instance:createTag")
	code, gate, info := send(t, createOnly, http.MethodPost, "/instances/"+id+"/tags/action", createBody)
	if code != http.StatusOK || !gate.Consulted() || info.Operation() != "BatchTagAddAction" {
		t.Errorf("createOnly on create: status=%d consulted=%v op=%q, want 200/true/BatchTagAddAction", code, gate.Consulted(), info.Operation())
	}
	code, gate, info = send(t, createOnly, http.MethodPost, "/instances/"+id+"/tags/action", deleteBody)
	if code != http.StatusForbidden || !gate.Consulted() || info.Operation() != "BatchTagDelAction" {
		t.Errorf("createOnly on delete: status=%d consulted=%v op=%q, want 403/true/BatchTagDelAction", code, gate.Consulted(), info.Operation())
	}

	// Policy allowing only rds:instance:deleteTag: delete succeeds, create gets 403.
	deleteOnly := mustPolicySources(t, "rds:instance:deleteTag")
	code, gate, info = send(t, deleteOnly, http.MethodPost, "/instances/"+id+"/tags/action", deleteBody)
	if code != http.StatusOK || !gate.Consulted() || info.Operation() != "BatchTagDelAction" {
		t.Errorf("deleteOnly on delete: status=%d consulted=%v op=%q, want 200/true/BatchTagDelAction", code, gate.Consulted(), info.Operation())
	}
	code, gate, info = send(t, deleteOnly, http.MethodPost, "/instances/"+id+"/tags/action", createBody)
	if code != http.StatusForbidden || !gate.Consulted() || info.Operation() != "BatchTagAddAction" {
		t.Errorf("deleteOnly on create: status=%d consulted=%v op=%q, want 403/true/BatchTagAddAction", code, gate.Consulted(), info.Operation())
	}

	// Readonly policy (rds:instance:get, rds:tag:list): reads succeed, both batch writes get 403.
	readonly := mustPolicySources(t, "rds:instance:get", "rds:tag:list")
	if code, _, _ = send(t, readonly, http.MethodGet, "/instances/"+id+"/tags", ""); code != http.StatusOK {
		t.Errorf("readonly ListInstanceTags = %d, want 200", code)
	}
	if code, _, _ = send(t, readonly, http.MethodGet, "/tags", ""); code != http.StatusOK {
		t.Errorf("readonly ListProjectTags = %d, want 200", code)
	}
	if code, _, _ = send(t, readonly, http.MethodPost, "/instances/"+id+"/tags/action", createBody); code != http.StatusForbidden {
		t.Errorf("readonly batch create = %d, want 403", code)
	}
	if code, _, _ = send(t, readonly, http.MethodPost, "/instances/"+id+"/tags/action", deleteBody); code != http.StatusForbidden {
		t.Errorf("readonly batch delete = %d, want 403", code)
	}

	// No grants: even empty/invalid body consults the gate and returns 403 before validation.
	for _, body := range []string{`{}`, `{`, createBody, deleteBody} {
		code, gate, _ = send(t, nil, http.MethodPost, "/instances/"+id+"/tags/action", body)
		if !gate.Consulted() || code != http.StatusForbidden {
			t.Errorf("no-grants body %q: status=%d consulted=%v, want 403/true", body, code, gate.Consulted())
		}
	}
}

// TestManagedTagConditions exercises the RDS actions that expose tag keys.
// The routes are intentionally used through the service router so a future
// change that bypasses Rule H cannot be hidden by a unit-only lookup test.
func TestManagedTagConditions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.active(t, "name", `"db-managed-tags"`)
	if _, err := e.svc.instances(testTenant).Update(t.Context(), id, func(inst *Instance) error {
		inst.Tags = []Tag{{Key: "env", Value: "prod"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	send := func(t *testing.T, doc, method, path, body string) int {
		t.Helper()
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
		parsed, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: acct.ID, UserID: "u", UserName: "tester"}, Account: acct.ID,
			Provider: staticGrants{grants: authz.Grants{Sources: []policy.Source{{Name: "managed-tags", Policy: parsed}}}}, ResourceTags: e.svc.TagLookups(), Sealer: vlt, Log: log})
		req := httptest.NewRequest(method, "/v3/"+testProject+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		info := &reqctx.Info{RequestID: "managed-tags", Service: "rds", Region: testRegion}
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		r := chi.NewRouter()
		e.svc.Routes(r)
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code
	}

	allow := func(action, value string) string {
		return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/env":%q}}}]}`, action, value)
	}
	for _, tc := range []struct {
		name, action, method, path, body string
		want                             int
	}{
		{"restart matching", "rds:instance:restart", http.MethodPost, "/instances/" + id + "/action", `{"restart":{}}`, http.StatusAccepted},
		{"restart nonmatching", "rds:instance:restart", http.MethodPost, "/instances/" + id + "/action", `{"restart":{}}`, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := "prod"
			if strings.Contains(tc.name, "nonmatching") {
				value = "staging"
			}
			if got := send(t, allow(tc.action, value), tc.method, tc.path, tc.body); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}

	// R3-2: an overwrite presents the old and new values to authorization.
	if got := send(t, allow("rds:instance:createTag", "prod"), http.MethodPost, "/instances/"+id+"/tags/action", `{"action":"create","tags":[{"key":"env","value":"staging"}]}`); got != http.StatusOK {
		t.Fatalf("overwrite = %d, want %d", got, http.StatusOK)
	}
	if got := send(t, allow("rds:instance:deleteTag", "prod"), http.MethodPost, "/instances/"+id+"/tags/action", `{"action":"delete","tags":[{"key":"env","value":"decoy"}]}`); got != http.StatusForbidden {
		t.Fatalf("delete with decoy = %d, want %d", got, http.StatusForbidden)
	}
}
