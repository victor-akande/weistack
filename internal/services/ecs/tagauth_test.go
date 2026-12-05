package ecs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const tagTestAccount = "acct"

type staticTagGrants struct {
	doc string
}

func (g staticTagGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policydoc.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{
		Sources: []policydoc.Source{{Name: "ecs-tag-test", Policy: p}},
	}, nil
}

type tagRig struct {
	e *env
	r chi.Router
}

func newTagRig(t *testing.T, st store.Store) *tagRig {
	t.Helper()
	e := newEnvWith(t, st, "")
	r := chi.NewRouter()
	e.svc.Routes(r)
	return &tagRig{e: e, r: r}
}

func (g *tagRig) do(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: tagTestAccount, UserID: "u1", UserName: "tester"},
		Account:      tagTestAccount,
		Provider:     staticTagGrants{doc: doc},
		ResourceTags: g.e.svc.TagLookups(),
		ProjectOf:    func(string, string) string { return testProject },
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), rd)
	req.Host = testHost
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "ecs", Region: testRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func allowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

func allowAllDenyIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ecs:*:*"]},
		{"Effect":"Deny","Action":[%q],"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllECS = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ecs:*:*"]}]}`

func storedTagsOf(t *testing.T, e *env, id string) []ServerTag {
	t.Helper()
	tags, err := e.svc.GetServerTags(t.Context(), testTenant, id)
	if err != nil {
		t.Fatalf("GetServerTags(%s): %v", id, err)
	}
	return tags
}

// batchCreateServerTags and batchDeleteServerTags: g:RequestTag and
// g:TagKeys, and g:ResourceTag is absent (not listed in the table).
func TestTagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"team","value":"x"}]`)
	tagsAction := serversPath + "/" + id + "/tags/action"

	// g:RequestTag on batchCreateServerTags.
	devOnly := allowIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:RequestTag/stage", "dev")
	if c, out, _ := g.do(t, devOnly, http.MethodPost, tagsAction, `{"action":"create","tags":[{"key":"stage","value":"dev"}]}`); c != http.StatusNoContent {
		t.Errorf("batchCreateServerTags stage=dev = %d %s", c, out)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, tagsAction, `{"action":"create","tags":[{"key":"stage","value":"prod"}]}`); c != http.StatusForbidden {
		t.Errorf("batchCreateServerTags stage=prod = %d", c)
	}

	// g:ResourceTag is not supported on batchCreateServerTags / batchDeleteServerTags:
	// an Allow conditioned on it grants nothing.
	byTeamCreate := allowIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, byTeamCreate, http.MethodPost, tagsAction, `{"action":"create","tags":[{"key":"owner","value":"a"}]}`); c != http.StatusForbidden {
		t.Errorf("batchCreateServerTags with g:ResourceTag = %d, want 403", c)
	}
	byTeamDelete := allowIf("ecs:cloudServers:batchDeleteServerTags", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, byTeamDelete, http.MethodPost, tagsAction, `{"action":"delete","tags":[{"key":"stage"}]}`); c != http.StatusForbidden {
		t.Errorf("batchDeleteServerTags with g:ResourceTag = %d, want 403", c)
	}

	// g:TagKeys on batchCreateServerTags and batchDeleteServerTags.
	onlyOwnerCreate := allowIf("ecs:cloudServers:batchCreateServerTags", "ForAllValues:StringEquals", "g:TagKeys", "owner")
	if c, out, _ := g.do(t, onlyOwnerCreate, http.MethodPost, tagsAction, `{"action":"create","tags":[{"key":"owner","value":"a"}]}`); c != http.StatusNoContent {
		t.Errorf("batchCreateServerTags owner = %d %s", c, out)
	}
	onlyStageDelete := allowIf("ecs:cloudServers:batchDeleteServerTags", "ForAllValues:StringEquals", "g:TagKeys", "stage")
	if c, _, _ := g.do(t, onlyStageDelete, http.MethodPost, tagsAction, `{"action":"delete","tags":[{"key":"owner"}]}`); c != http.StatusForbidden {
		t.Errorf("batchDeleteServerTags owner under stage-only = %d", c)
	}
	if c, out, _ := g.do(t, onlyStageDelete, http.MethodPost, tagsAction, `{"action":"delete","tags":[{"key":"stage"}]}`); c != http.StatusNoContent {
		t.Errorf("batchDeleteServerTags stage = %d %s", c, out)
	}

	// What was authorized is what is stored.
	want := []ServerTag{{Key: "team", Value: "x"}, {Key: "owner", Value: "a"}}
	if got := storedTagsOf(t, g.e, id); !slices.Equal(got, want) {
		t.Errorf("stored tags = %v, want %v", got, want)
	}
}

// All 12 remaining ECS actions look up the instance's tags through
// ECS's TagLookups.
func TestTagConditionsOnServerActions(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	sx := g.e.mustServer(t, n, "name", `"sx"`, "server_tags", `[{"key":"team","value":"x"}]`)
	sy := g.e.mustServer(t, n, "name", `"sy"`, "server_tags", `[{"key":"team","value":"y"}]`)
	volID := g.e.seedVolume(t, "", "ap-southeast-1a", 50, false)

	check := func(action, method, pathX, pathY, body string, wantOK int) {
		t.Helper()
		doc := allowIf(action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, doc, method, pathY, body); c != http.StatusForbidden {
			t.Errorf("%s on team=y = %d, want 403", action, c)
		}
		if c, out, _ := g.do(t, doc, method, pathX, body); c != wantOK {
			t.Errorf("%s on team=x = %d %s, want %d", action, c, out, wantOK)
		}
	}

	// Attach a volume first (also tests attach).
	attachBody := fmt.Sprintf(`{"volumeAttachment":{"volumeId":%q,"device":"/dev/vdb"}}`, volID)
	check("ecs:cloudServers:attach", http.MethodPost, serversPath+"/"+sx+"/attachvolume", serversPath+"/"+sy+"/attachvolume", attachBody, http.StatusOK)
	g.e.settle(t)

	// Basic server and block-device operations.
	check("ecs:cloudServers:showServer", http.MethodGet, serversPath+"/"+sx, serversPath+"/"+sy, "", http.StatusOK)
	check("ecs:cloudServers:updateServer", http.MethodPut, serversPath+"/"+sx, serversPath+"/"+sy, `{"server":{"name":"sx2"}}`, http.StatusOK)
	check("ecs:cloudServers:listServerVolumeAttachments", http.MethodGet, serversPath+"/"+sx+"/block_device", serversPath+"/"+sy+"/block_device", "", http.StatusOK)
	check("ecs:cloudServers:showServerBlockDevice", http.MethodGet, serversPath+"/"+sx+"/block_device/"+volID, serversPath+"/"+sy+"/block_device/"+volID, "", http.StatusOK)
	check("ecs:cloudServers:updateServerBlockDevice", http.MethodPut, serversPath+"/"+sx+"/block_device/"+volID, serversPath+"/"+sy+"/block_device/"+volID, `{"block_device":{"delete_on_termination":true}}`, http.StatusOK)
	check("ecs:cloudServers:detachVolume", http.MethodDelete, serversPath+"/"+sx+"/detachvolume/"+volID, serversPath+"/"+sy+"/detachvolume/"+volID, "", http.StatusOK)
	g.e.settle(t)

	// Power and resize operations.
	checkBatch := func(action, kind, typ string, wantOK int) {
		t.Helper()
		doc := allowIf(action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, doc, http.MethodPost, actionPath, actionBody(kind, typ, sy)); c != http.StatusForbidden {
			t.Errorf("%s on team=y = %d, want 403", action, c)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, actionPath, actionBody(kind, typ, sx)); c != wantOK {
			t.Errorf("%s on team=x = %d %s, want %d", action, c, out, wantOK)
		}
	}
	checkBatch("ecs:cloudServers:reboot", "reboot", "SOFT", http.StatusOK)
	g.e.settle(t)
	checkBatch("ecs:cloudServers:stop", "os-stop", "", http.StatusOK)
	g.e.settle(t)
	checkBatch("ecs:cloudServers:start", "os-start", "", http.StatusOK)
	g.e.settle(t)
	check("ecs:cloudServers:resize", http.MethodPost, serversPath+"/"+sx+"/resize", serversPath+"/"+sy+"/resize", `{"resize":{"flavorRef":"s6.xlarge.2","mode":"withStopServer"}}`, http.StatusOK)
	g.e.settle(t)

	// Delete runs last.
	docDel := allowIf("ecs:cloudServers:deleteServers", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, docDel, http.MethodPost, serversPath+"/delete", fmt.Sprintf(`{"servers":[{"id":%q}]}`, sy)); c != http.StatusForbidden {
		t.Errorf("ecs:cloudServers:deleteServers on team=y = %d, want 403", c)
	}
	if c, out, _ := g.do(t, docDel, http.MethodPost, serversPath+"/delete", fmt.Sprintf(`{"servers":[{"id":%q}]}`, sx)); c != http.StatusOK {
		t.Errorf("ecs:cloudServers:deleteServers on team=x = %d %s, want 200", c, out)
	}
}

// Creates: g:RequestTag and g:TagKeys for both server_tags and tags
// ("key.value" / bare "key"). A denied create leaves no resource, and
// the tags authorized are those stored.
func TestTagConditionsOnCreatesDeniedLeavesNothing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	ctx := t.Context()
	countServers := func() int {
		l, err := g.e.svc.servers(testTenant).List(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}

	doc := allowIf("ecs:cloudServers:createServers", "StringEquals", "g:RequestTag/env", "dev")
	before := countServers()
	if c, _, _ := g.do(t, doc, http.MethodPost, serversPath, n.serverBody("server_tags", `[{"key":"env","value":"prod"}]`)); c != http.StatusForbidden {
		t.Errorf("env=prod = %d", c)
	}
	if c, _, _ := g.do(t, doc, http.MethodPost, "/v1.1/{project}/cloudservers", n.serverBody()); c != http.StatusForbidden {
		t.Errorf("no tags on v1.1 = %d", c)
	}
	if got := countServers(); got != before {
		t.Errorf("denied create left a server: %d, want %d", got, before)
	}

	// Allowed with server_tags.
	c, out, _ := g.do(t, doc, http.MethodPost, serversPath, n.serverBody("server_tags", `[{"key":"env","value":"dev"}]`))
	if c != http.StatusOK {
		t.Fatalf("server_tags env=dev = %d %s", c, out)
	}
	id1 := decodeInto[createServersResponse](t, []byte(out)).ServerIDs[0]
	if got := storedTagsOf(t, g.e, id1); !slices.Equal(got, []ServerTag{{Key: "env", Value: "dev"}}) {
		t.Errorf("stored %v, authorized env=dev", got)
	}

	// Allowed with older tags form ("key.value" and bare "key") on v1.1.
	c, out, _ = g.do(t, doc, http.MethodPost, "/v1.1/{project}/cloudservers", n.serverBody("tags", `["env.dev", "bare"]`))
	if c != http.StatusOK {
		t.Fatalf("v1.1 tags env.dev = %d %s", c, out)
	}
	id2 := decodeInto[createServersResponse](t, []byte(out)).ServerIDs[0]
	if got := storedTagsOf(t, g.e, id2); !slices.Equal(got, []ServerTag{{Key: "env", Value: "dev"}, {Key: "bare", Value: ""}}) {
		t.Errorf("stored %v, authorized env=dev and bare", got)
	}

	// Bare key has HasValue: true with empty value.
	bareDoc := allowIf("ecs:cloudServers:createServers", "StringEquals", "g:RequestTag/bare", "")
	if c, out, _ := g.do(t, bareDoc, http.MethodPost, serversPath, n.serverBody("tags", `["bare"]`)); c != http.StatusOK {
		t.Errorf("bare key with empty value = %d %s", c, out)
	}

	// g:TagKeys denies an extra key.
	keysDoc := allowIf("ecs:cloudServers:createServers", "ForAllValues:StringEquals", "g:TagKeys", "env")
	if c, _, _ := g.do(t, keysDoc, http.MethodPost, serversPath, n.serverBody("tags", `["env.a", "team.b"]`)); c != http.StatusForbidden {
		t.Errorf("extra key = %d, want 403", c)
	}
}

// Q7: a delete presents the value stored, whatever value the request
// sends; a key not stored is presented by key only.
func TestTagConditionsQ7DeletePresentsStoredValue(t *testing.T) {
	t.Parallel()
	stored := []string{"env=prod", "bare"}
	got := deleteRequestTags(stored, []ServerTag{{Key: "env", Value: "decoy"}, {Key: "bare", Value: "decoy"}, {Key: "gone"}})
	want := []authz.RequestTag{
		{Key: "env", Value: "prod", HasValue: true},
		{Key: "bare", Value: "", HasValue: true},
		{Key: "gone"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Q7: presented %+v, want %+v", got, want)
	}

	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"env","value":"prod"}]`)
	doc := allowAllDenyIf("ecs:cloudServers:batchDeleteServerTags", "StringEquals", "g:RequestTag/env", "prod")
	if c, _, _ := g.do(t, doc, http.MethodPost, serversPath+"/"+id+"/tags/action", `{"action":"delete","tags":[{"key":"env","value":"decoy"}]}`); c != http.StatusForbidden {
		t.Errorf("Q7: batch delete with decoy value = %d, want 403", c)
	}
	if tags := storedTagsOf(t, g.e, id); !slices.Equal(tags, []ServerTag{{Key: "env", Value: "prod"}}) {
		t.Errorf("Q7: tags changed after denied delete: %v", tags)
	}
}

// R3-2: an overwrite presents the value it replaces as well as the new
// one, so a Deny on the old value fires and an Allow must hold for both.
func TestTagConditionsR3_2OverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"env","value":"prod"}]`)
	path := serversPath + "/" + id + "/tags/action"
	toDev := `{"action":"create","tags":[{"key":"env","value":"dev"}]}`

	if c, _, _ := g.do(t, allowAllDenyIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:RequestTag/env", "prod"), http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Deny env=prod = %d", c)
	}
	devOnly := allowIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Allow env=dev = %d", c)
	}
	if got := storedTagsOf(t, g.e, id); !slices.Equal(got, []ServerTag{{Key: "env", Value: "prod"}}) {
		t.Errorf("R3-2: tags after denied overwrites = %v", got)
	}
	// The same value is presented once: an Allow for it holds.
	prodOnly := allowIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:RequestTag/env", "prod")
	if c, out, _ := g.do(t, prodOnly, http.MethodPost, path, `{"action":"create","tags":[{"key":"env","value":"prod"}]}`); c != http.StatusNoContent {
		t.Errorf("env=prod->prod under Allow env=prod = %d %s", c, out)
	}
}

// R3-3: a tag write on a server that does not exist is checked as
// Missing: true (403 when denied, 404 when allowed).
func TestTagConditionsR3_3MissingServerIs403(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	missing := "11111111-2222-4333-8444-555555555555"
	path := serversPath + "/" + missing + "/tags/action"
	body := `{"action":"create","tags":[{"key":"k","value":"v"}]}`
	if c, _, _ := g.do(t, "", http.MethodPost, path, body); c != http.StatusForbidden {
		t.Errorf("R3-3: tag on missing server with no perms = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllECS, http.MethodPost, path, body); c != http.StatusNotFound {
		t.Errorf("tag on missing server allowed = %d, want 404", c)
	}
}

// Rule H: a body that cannot be decoded, or exceeds a count limit, is
// still checked (with no tags) before its 400.
func TestTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n)
	tagsPath := serversPath + "/" + id + "/tags/action"

	many := make([]ServerTag, maxTags+1)
	for i := range many {
		many[i] = ServerTag{Key: fmt.Sprintf("k%d", i), Value: "v"}
	}
	overTags, _ := json.Marshal(map[string]any{"action": "create", "tags": many})
	overCreate, _ := json.Marshal(map[string]any{"server": map[string]any{"name": "s", "server_tags": many}})

	for name, tc := range map[string]struct{ path, body string }{
		"create undecodable":     {serversPath, `[`},
		"create missing server":  {serversPath, `{}`},
		"create over maxTags":    {serversPath, string(overCreate)},
		"tag write empty tags":   {tagsPath, `{"action":"create","tags":[]}`},
		"tag action {}":          {tagsPath, `{}`},
		"tag action undecodable": {tagsPath, `[`},
		"tag action unknown":     {tagsPath, `{"action":"bogus"}`},
		"tag write over maxTags": {tagsPath, string(overTags)},
	} {
		c, _, gate := g.do(t, "", http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllECS, http.MethodPost, tc.path, tc.body); c != http.StatusBadRequest {
			t.Errorf("%s allowed = %d %s", name, c, out)
		}
	}
}

type failingGetStore struct {
	store.Store
	err error
}

func (f failingGetStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if scope.Kind == kindServer {
		return store.Record{}, f.err
	}
	return f.Store.Get(ctx, scope, id)
}

// TagLookups resolve from the URN alone, leave Checked() unchanged, and
// refuse the request on store error.
func TestTagLookupsFromURNAndErrorRefuses(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"team","value":"x"}]`)

	lookups := g.e.svc.TagLookups()
	ctx := context.Background()
	u := authz.URN{Service: "ecs", Region: testRegion, Account: tagTestAccount, Type: "instance", Path: id, ProjectID: testProject}
	f := lookups[authz.SourceOf(u)]
	if f == nil {
		t.Fatalf("no lookup for %v", authz.SourceOf(u))
	}
	tags, found, err := f(ctx, u)
	if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}}) {
		t.Errorf("lookup = %v %v %v", tags, found, err)
	}
	for _, path := range []string{"11111111-2222-4333-8444-555555555555", ""} {
		u.Path = path
		if tags, found, err := f(ctx, u); err != nil || found || tags != nil {
			t.Errorf("lookup %q = %v %v %v", path, tags, found, err)
		}
	}
	u.Path, u.ProjectID = id, otherProject
	if _, found, err := f(ctx, u); err != nil || found {
		t.Errorf("lookup in another project = %v %v", found, err)
	}

	c, _, gate := g.do(t, allowIf("ecs:cloudServers:showServer", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, serversPath+"/"+id, "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"ecs:cloudServers:showServer"}) {
		t.Errorf("showServer with lookup = %d, Checked() = %v", c, gate.Checked())
	}

	// Lookup error refuses the request (500).
	errRig := newTagRig(t, failingGetStore{Store: store.NewMemory(), err: errors.New("boom")})
	if c, _, _ := errRig.do(t, allowIf("ecs:cloudServers:showServer", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, serversPath+"/"+id, ""); c != http.StatusInternalServerError {
		t.Errorf("showServer on lookup error = %d, want 500", c)
	}
}

type casHook struct {
	store.Store
	mu     sync.Mutex
	before func()
}

func (c *casHook) set(f func()) {
	c.mu.Lock()
	c.before = f
	c.mu.Unlock()
}

func (c *casHook) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.mu.Lock()
	f := c.before
	c.before = nil
	c.mu.Unlock()
	if f != nil {
		f()
	}
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

// R3-5: the check runs on the version the write replaces. A concurrent
// write between check and act makes Update run again, and the check
// with it, on the new tags.
func TestTagConditionsR3_5CheckOnVersionWritten(t *testing.T) {
	t.Parallel()
	hook := &casHook{Store: store.NewMemory()}
	g := newTagRig(t, hook)
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"env","value":"dev"}]`)

	doc := allowIf("ecs:cloudServers:batchCreateServerTags", "StringEquals", "g:RequestTag/env", "dev")
	hook.set(func() {
		if err := g.e.svc.AddServerTags(t.Context(), testTenant, id, []ServerTag{{Key: "env", Value: "prod"}}); err != nil {
			t.Errorf("concurrent AddServerTags: %v", err)
		}
	})
	c, _, gate := g.do(t, doc, http.MethodPost, serversPath+"/"+id+"/tags/action", `{"action":"create","tags":[{"key":"env","value":"dev"}]}`)
	if c != http.StatusForbidden {
		t.Errorf("R3-5: write after env became prod = %d, want 403", c)
	}
	if got := gate.Checked(); !slices.Equal(got, []string{"ecs:cloudServers:batchCreateServerTags", "ecs:cloudServers:batchCreateServerTags"}) {
		t.Errorf("R3-5: checks = %v, want one per version", got)
	}
	if got := storedTagsOf(t, g.e, id); !slices.Equal(got, []ServerTag{{Key: "env", Value: "prod"}}) {
		t.Errorf("R3-5: tags = %v", got)
	}
}

// Q1: a classic (1.1) policy with a tag condition sees no tags.
func TestTagConditionsQ1ClassicSeesNoTags(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := g.e.mustServer(t, n, "server_tags", `[{"key":"team","value":"x"}]`)
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["ecs:cloudServers:showServer"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`
	if c, _, _ := g.do(t, classic, http.MethodGet, serversPath+"/"+id, ""); c != http.StatusForbidden {
		t.Errorf("Q1: classic Allow on team=x = %d, want 403", c)
	}
	if c, out, _ := g.do(t, allowIf("ecs:cloudServers:showServer", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, serversPath+"/"+id, ""); c != http.StatusOK {
		t.Errorf("5.0 Allow on team=x = %d %s", c, out)
	}
}

// Every action ECS covers is in the tag-key table, with the keys tested.
func TestTagKeysCoveredAreInTable(t *testing.T) {
	t.Parallel()
	for _, a := range TagKeysCovered {
		tk := actions.TagKeysOf(a)
		if len(tk.ResourceTag) == 0 && !tk.RequestTag && !tk.Keys {
			t.Errorf("%s has no tag keys", a)
		}
	}
}
