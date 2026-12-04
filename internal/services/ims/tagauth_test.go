package ims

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
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys on IMS's routes (#178). Cases that guard a design
// review finding are named after it.

const tagTestAccount = "acct"

type tagRig struct {
	e *env
	r chi.Router
}

func newTagRig(t *testing.T, st store.Store) *tagRig {
	t.Helper()
	e := withServers(newEnvWith(t, st, ""))
	r := chi.NewRouter()
	e.svc.Routes(r)
	return &tagRig{e: e, r: r}
}

func (g *tagRig) do(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	return g.doWithLookups(t, g.e.svc.TagLookups(), doc, method, path, body)
}

func (g *tagRig) doWithLookups(t *testing.T, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: tagTestAccount, UserID: "u1", UserName: "tester"},
		Account:      tagTestAccount,
		Provider:     staticIMSTagGrants{doc: doc},
		ResourceTags: lookups,
		ProjectOf:    func(string, string) string { return testProject },
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Host = testHost
	req.Header.Set("X-Project-Id", testProject)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "ims", Region: testRegion}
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
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ims:*:*"]},
		{"Effect":"Deny","Action":[%q],"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllIMS = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ims:*:*"]}]}`

func mustCreateImageWithTags(t *testing.T, e *env, name string, tags ...string) Image {
	t.Helper()
	job, err := e.svc.CreateImage(t.Context(), testTenant, CreateImageOption{
		Name:       name,
		InstanceID: serverID,
		Tags:       tags,
	})
	if err != nil {
		t.Fatalf("CreateImage(%s): %v", name, err)
	}
	e.settle(t)
	e.settle(t)
	img, err := e.svc.GetImage(t.Context(), testTenant, job.Entities.ImageID)
	if err != nil {
		t.Fatalf("GetImage(%s): %v", job.Entities.ImageID, err)
	}
	return img
}

func storedTagsOf(t *testing.T, e *env, id string) []string {
	t.Helper()
	img, err := e.svc.GetImage(t.Context(), testTenant, id)
	if err != nil {
		t.Fatalf("GetImage(%s): %v", id, err)
	}
	return img.Tags
}

func setImageTags(t *testing.T, e *env, id string, tags ...string) {
	t.Helper()
	if err := e.svc.updatePrivateImageTags(t.Context(), testTenant, id, func([]string) ([]string, error) {
		return tags, nil
	}); err != nil {
		t.Fatalf("setting tags of %s: %v", id, err)
	}
}

// Tag writes: setTags (g:ResourceTag, g:RequestTag, g:TagKeys),
// setOrDeleteTags (g:RequestTag, g:TagKeys), deleteTags (g:ResourceTag,
// g:RequestTag, g:TagKeys).
func TestTagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	ix := mustCreateImageWithTags(t, g.e, "ix", "team=x")
	iy := mustCreateImageWithTags(t, g.e, "iy", "team=y")

	tagsPath := func(id string) string { return "/v2/" + testProject + "/images/" + id + "/tags" }
	body := `{"tag":{"key":"env","value":"dev"}}`

	// ims:images:setTags: g:ResourceTag and g:RequestTag.
	byTeam := allowIf("ims:images:setTags", "StringEquals", "g:ResourceTag/team", "x")
	if c, out, _ := g.do(t, byTeam, http.MethodPost, tagsPath(ix.ID), body); c != http.StatusNoContent {
		t.Errorf("setTags on team=x = %d %s", c, out)
	}
	if c, _, _ := g.do(t, byTeam, http.MethodPost, tagsPath(iy.ID), body); c != http.StatusForbidden {
		t.Errorf("setTags on team=y = %d", c)
	}
	devOnly := allowIf("ims:images:setTags", "StringEquals", "g:RequestTag/stage", "dev")
	if c, out, _ := g.do(t, devOnly, http.MethodPost, tagsPath(iy.ID), `{"tag":{"key":"stage","value":"dev"}}`); c != http.StatusNoContent {
		t.Errorf("setTags stage=dev = %d %s", c, out)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, tagsPath(iy.ID), `{"tag":{"key":"stage2","value":"prod"}}`); c != http.StatusForbidden {
		t.Errorf("setTags without stage=dev = %d", c)
	}

	// ims:images:setOrDeleteTags: g:RequestTag and g:TagKeys (no g:ResourceTag in table).
	batchAllow := allowIf("ims:images:setOrDeleteTags", "StringEquals", "g:RequestTag/owner", "a")
	if c, out, _ := g.do(t, batchAllow, http.MethodPost, tagsPath(ix.ID)+"/action", `{"action":"create","tags":[{"key":"owner","value":"a"}]}`); c != http.StatusNoContent {
		t.Errorf("setOrDeleteTags create owner=a = %d %s", c, out)
	}
	if c, _, _ := g.do(t, batchAllow, http.MethodPost, tagsPath(ix.ID)+"/action", `{"action":"create","tags":[{"key":"owner","value":"b"}]}`); c != http.StatusForbidden {
		t.Errorf("setOrDeleteTags create owner=b = %d", c)
	}
	batchDelEnv := allowIf("ims:images:setOrDeleteTags", "ForAllValues:StringEquals", "g:TagKeys", "env")
	if c, out, _ := g.do(t, batchDelEnv, http.MethodPost, tagsPath(ix.ID)+"/action", `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusNoContent {
		t.Errorf("setOrDeleteTags delete env = %d %s", c, out)
	}
	if c, _, _ := g.do(t, batchDelEnv, http.MethodPost, tagsPath(ix.ID)+"/action", `{"action":"delete","tags":[{"key":"owner"}]}`); c != http.StatusForbidden {
		t.Errorf("setOrDeleteTags delete owner under env-only = %d", c)
	}

	// ims:images:deleteTags: g:TagKeys, g:RequestTag, and g:ResourceTag.
	onlyOwner := allowIf("ims:images:deleteTags", "ForAllValues:StringEquals", "g:TagKeys", "owner")
	if c, _, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(ix.ID)+"/team", ""); c != http.StatusForbidden {
		t.Errorf("deleteTags of team under owner-only = %d", c)
	}
	if c, out, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(ix.ID)+"/owner", ""); c != http.StatusNoContent {
		t.Errorf("deleteTags of owner = %d %s", c, out)
	}
	delByTeam := allowIf("ims:images:deleteTags", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, delByTeam, http.MethodDelete, tagsPath(iy.ID)+"/stage", ""); c != http.StatusForbidden {
		t.Errorf("deleteTags on team=y = %d", c)
	}

	// What was authorized is what is stored.
	if got := storedTagsOf(t, g.e, ix.ID); !slices.Equal(got, []string{"team=x"}) {
		t.Errorf("team=x tags = %v", got)
	}
	if got := storedTagsOf(t, g.e, iy.ID); !slices.Equal(got, []string{"team=y", "stage=dev"}) {
		t.Errorf("team=y tags = %v", got)
	}
}

// Routes whose path names the image find its tags through IMS's lookup.
func TestTagConditionsOnPathResources(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	ix := mustCreateImageWithTags(t, g.e, "px", "team=x")
	iy := mustCreateImageWithTags(t, g.e, "py", "team=y")

	routes := []struct {
		action, method, x, y, body string
		ok                         int
	}{
		{"ims:images:showImageTags", http.MethodGet, "/v2/" + testProject + "/images/" + ix.ID + "/tags", "/v2/" + testProject + "/images/" + iy.ID + "/tags", "", http.StatusOK},
		{"ims:images:updateImage", http.MethodPatch, "/v2/cloudimages/" + ix.ID, "/v2/cloudimages/" + iy.ID, `[{"op":"replace","path":"/name","value":"px2"}]`, http.StatusOK},
		{"ims:images:deleteImage", http.MethodDelete, "/v2/images/" + ix.ID, "/v2/images/" + iy.ID, "", http.StatusNoContent},
	}
	for _, rt := range routes {
		doc := allowIf(rt.action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, doc, rt.method, rt.y, rt.body); c != http.StatusForbidden {
			t.Errorf("%s on team=y = %d", rt.action, c)
		}
		if c, out, _ := g.do(t, doc, rt.method, rt.x, rt.body); c != rt.ok {
			t.Errorf("%s on team=x = %d %s", rt.action, c, out)
		}
	}
}

// ims:serverImages:create: g:RequestTag and g:TagKeys of the body's
// tags (including bare "key" -> {key, "", HasValue: true} and
// image_tags). A denied create leaves no image, and the tags
// authorized are those stored.
func TestTagConditionsOnCreateImageDeniedLeavesNothing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	countImages := func() int {
		t.Helper()
		l, err := g.e.svc.privateImages(testTenant).List(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}

	doc := allowIf("ims:serverImages:create", "StringEquals", "g:RequestTag/env", "dev")
	before := countImages()
	if c, _, _ := g.do(t, doc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"ip","instance_id":%q,"tags":["env=prod"]}`, serverID)); c != http.StatusForbidden {
		t.Errorf("env=prod = %d", c)
	}
	if c, _, _ := g.do(t, doc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"in","instance_id":%q}`, serverID)); c != http.StatusForbidden {
		t.Errorf("no tags = %d", c)
	}
	if n := countImages(); n != before {
		t.Errorf("a denied create left an image: %d, want %d", n, before)
	}

	c, out, _ := g.do(t, doc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"id","instance_id":%q,"tags":["env=dev"]}`, serverID))
	if c != http.StatusOK {
		t.Fatalf("env=dev = %d %s", c, out)
	}
	job, err := g.e.svc.GetJob(t.Context(), testTenant, decodeInto[createImageResponse](t, []byte(out)).JobID)
	if err != nil {
		t.Fatal(err)
	}
	if got := storedTagsOf(t, g.e, job.Entities.ImageID); !slices.Equal(got, []string{"env=dev"}) {
		t.Errorf("stored %v, authorized env=dev", got)
	}

	// image_tags form.
	c, out, _ = g.do(t, doc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"id2","instance_id":%q,"image_tags":[{"key":"env","value":"dev"}]}`, serverID))
	if c != http.StatusOK {
		t.Fatalf("image_tags env=dev = %d %s", c, out)
	}
	job2, err := g.e.svc.GetJob(t.Context(), testTenant, decodeInto[createImageResponse](t, []byte(out)).JobID)
	if err != nil {
		t.Fatal(err)
	}
	if got := storedTagsOf(t, g.e, job2.Entities.ImageID); !slices.Equal(got, []string{"env=dev"}) {
		t.Errorf("stored %v, authorized env=dev", got)
	}

	// Bare "key" stores "" -> {k, "", HasValue: true}, so g:RequestTag/k == "" matches.
	bareDoc := allowIf("ims:serverImages:create", "StringEquals", "g:RequestTag/bare", "")
	c, out, _ = g.do(t, bareDoc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"ib","instance_id":%q,"tags":["bare"]}`, serverID))
	if c != http.StatusOK {
		t.Fatalf("bare tag = %d %s", c, out)
	}
	if c, _, _ := g.do(t, bareDoc, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"ib2","instance_id":%q,"tags":["bare=nonempty"]}`, serverID)); c != http.StatusForbidden {
		t.Errorf("bare=nonempty under bare==\"\" = %d", c)
	}

	keys := allowIf("ims:serverImages:create", "ForAllValues:StringEquals", "g:TagKeys", "env")
	if c, _, _ := g.do(t, keys, http.MethodPost, "/v2/cloudimages/action",
		fmt.Sprintf(`{"name":"ik","instance_id":%q,"tags":["env=a","team=b"]}`, serverID)); c != http.StatusForbidden {
		t.Errorf("an extra key = %d", c)
	}
}

// R3-3: a tag write on a missing image, under a tag-conditioned Allow,
// is refused (403), not reported missing (404); with an unconditioned
// Allow it is 404.
func TestTagConditionsR3_3MissingImageIs403(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	missing := "11111111-2222-4333-8444-555555555555"
	tagDoc := allowIf("ims:images:setTags", "StringEquals", "g:ResourceTag/team", "x")
	tagBody := `{"tag":{"key":"k","value":"v"}}`
	path := "/v2/" + testProject + "/images/" + missing + "/tags"
	if c, _, _ := g.do(t, tagDoc, http.MethodPost, path, tagBody); c != http.StatusForbidden {
		t.Errorf("R3-3: tag on missing image = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllIMS, http.MethodPost, path, tagBody); c != http.StatusNotFound {
		t.Errorf("tag on missing image, allowed = %d, want 404", c)
	}
}

// Q7: a delete presents the value stored, whatever value the request
// sends; a key not stored is presented by key only. Both
// setOrDeleteTags and deleteTags supply g:RequestTag and g:TagKeys.
func TestTagConditionsQ7DeletePresentsStoredValue(t *testing.T) {
	t.Parallel()
	stored := []string{"env=prod"}
	got := deleteRequestTags(stored, []string{"env", "gone"})
	want := []authz.RequestTag{{Key: "env", Value: "prod", HasValue: true}, {Key: "gone"}}
	if !slices.Equal(got, want) {
		t.Errorf("Q7: presented %+v, want %+v", got, want)
	}

	g := newTagRig(t, store.NewMemory())
	img := mustCreateImageWithTags(t, g.e, "q7", "env=prod", "team=x")
	tagsPath := "/v2/" + testProject + "/images/" + img.ID + "/tags"

	// Batch delete with decoy value "dev": Deny on stored value "prod" fires.
	denyProd := allowAllDenyIf("ims:images:setOrDeleteTags", "StringEquals", "g:RequestTag/env", "prod")
	if c, _, _ := g.do(t, denyProd, http.MethodPost, tagsPath+"/action", `{"action":"delete","tags":[{"key":"env","value":"dev"}]}`); c != http.StatusForbidden {
		t.Errorf("Q7: batch delete with decoy value under Deny env=prod = %d", c)
	}
	// Path-key delete: Allow on stored value "prod" succeeds; decoy Allow "dev" fails.
	allowProd := allowIf("ims:images:deleteTags", "StringEquals", "g:RequestTag/env", "prod")
	allowDev := allowIf("ims:images:deleteTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, allowDev, http.MethodDelete, tagsPath+"/env", ""); c != http.StatusForbidden {
		t.Errorf("Q7: path delete under Allow env=dev = %d", c)
	}
	if c, out, _ := g.do(t, allowProd, http.MethodDelete, tagsPath+"/env", ""); c != http.StatusNoContent {
		t.Errorf("Q7: path delete under Allow env=prod = %d %s", c, out)
	}
	if tags := storedTagsOf(t, g.e, img.ID); !slices.Equal(tags, []string{"team=x"}) {
		t.Errorf("Q7: remaining tags = %v", tags)
	}
}

// R3-2: an overwrite presents the value it replaces as well as the new
// one, so a Deny on the old value fires and an Allow must hold for both.
func TestTagConditionsR3_2OverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	img := mustCreateImageWithTags(t, g.e, "r32", "env=prod")
	path := "/v2/" + testProject + "/images/" + img.ID + "/tags"
	toDev := `{"tag":{"key":"env","value":"dev"}}`
	if c, _, _ := g.do(t, allowAllDenyIf("ims:images:setTags", "StringEquals", "g:RequestTag/env", "prod"), http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Deny env=prod = %d", c)
	}
	devOnly := allowIf("ims:images:setTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Allow env=dev = %d", c)
	}
	batchDevOnly := allowIf("ims:images:setOrDeleteTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, batchDevOnly, http.MethodPost, path+"/action", `{"action":"create","tags":[{"key":"env","value":"dev"}]}`); c != http.StatusForbidden {
		t.Errorf("R3-2: batch env=prod->dev under Allow env=dev = %d", c)
	}
	if got := storedTagsOf(t, g.e, img.ID); !slices.Equal(got, []string{"env=prod"}) {
		t.Errorf("R3-2: tags after denied overwrites = %v", got)
	}
	setImageTags(t, g.e, img.ID, "env=dev")
	if c, out, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusNoContent {
		t.Errorf("env=dev->dev under Allow env=dev = %d %s", c, out)
	}
}

// Q5: env and ENV both stored give g:ResourceTag/env two values, so an
// Allow on env=dev does not apply.
func TestTagConditionsQ5CaseVariantKeys(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	both := mustCreateImageWithTags(t, g.e, "q5", "env=dev", "ENV=prod")
	one := mustCreateImageWithTags(t, g.e, "q5b", "env=dev")
	doc := allowIf("ims:images:setTags", "StringEquals", "g:ResourceTag/env", "dev")
	body := `{"tag":{"key":"k","value":"v"}}`
	if c, _, _ := g.do(t, doc, http.MethodPost, "/v2/"+testProject+"/images/"+both.ID+"/tags", body); c != http.StatusForbidden {
		t.Errorf("Q5: env=dev and ENV=prod = %d", c)
	}
	if c, out, _ := g.do(t, doc, http.MethodPost, "/v2/"+testProject+"/images/"+one.ID+"/tags", body); c != http.StatusNoContent {
		t.Errorf("env=dev alone = %d %s", c, out)
	}
}

// R1-2 style: the lookup resolves an image from its URN alone and only
// reads; a lookup error refuses; a lookup leaves Checked() unchanged.
func TestTagLookupsFromURN(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	img := mustCreateImageWithTags(t, g.e, "lookup", "team=x", "bare")
	lookups := g.e.svc.TagLookups()
	ctx := context.Background()
	u := authz.URN{Service: "ims", Region: testRegion, Account: tagTestAccount, Type: "image", Path: img.ID, ProjectID: testProject}
	f := lookups[authz.SourceOf(u)]
	if f == nil {
		t.Fatalf("no lookup for %v", authz.SourceOf(u))
	}
	tags, found, err := f(ctx, u)
	if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}, {Key: "bare", Value: ""}}) {
		t.Errorf("lookup: %v %v %v", tags, found, err)
	}
	for _, path := range []string{"11111111-2222-4333-8444-555555555555", "not-a-uuid", ""} {
		u.Path = path
		if tags, found, err := f(ctx, u); err != nil || found || tags != nil {
			t.Errorf("lookup %q: %v %v %v", path, tags, found, err)
		}
	}
	u.Path, u.ProjectID = img.ID, otherProject
	if _, found, err := f(ctx, u); err != nil || found {
		t.Errorf("lookup in another project: %v %v", found, err)
	}

	c, _, gate := g.do(t, allowIf("ims:images:showImageTags", "StringEquals", "g:ResourceTag/team", "x"),
		http.MethodGet, "/v2/"+testProject+"/images/"+img.ID+"/tags", "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"ims:images:showImageTags"}) {
		t.Errorf("showImageTags with a lookup = %d, Checked() = %v", c, gate.Checked())
	}

	// Lookup error refuses the request.
	errLookups := map[authz.TagSource]authz.TagLookup{
		tagSourceImage: func(context.Context, authz.URN) ([]authz.Tag, bool, error) {
			return nil, false, errors.New("boom")
		},
	}
	if c, _, _ := g.doWithLookups(t, errLookups, allowIf("ims:images:showImageTags", "StringEquals", "g:ResourceTag/team", "x"),
		http.MethodGet, "/v2/"+testProject+"/images/"+img.ID+"/tags", ""); c != http.StatusInternalServerError {
		t.Errorf("lookup error = %d, want 500", c)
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
// write between the check and the act makes the update run again, and
// the check with it, on the new tags.
func TestTagConditionsR3_5CheckOnVersionWritten(t *testing.T) {
	t.Parallel()
	hook := &casHook{Store: store.NewMemory()}
	g := newTagRig(t, hook)
	img := mustCreateImageWithTags(t, g.e, "r35", "env=dev")
	doc := allowIf("ims:images:setTags", "StringEquals", "g:ResourceTag/env", "dev")
	path := "/v2/" + testProject + "/images/" + img.ID + "/tags"

	hook.set(func() { setImageTags(t, g.e, img.ID, "env=prod") })
	c, _, gate := g.do(t, doc, http.MethodPost, path, `{"tag":{"key":"team","value":"x"}}`)
	if c != http.StatusForbidden {
		t.Errorf("R3-5: write after env became prod = %d", c)
	}
	if got := gate.Checked(); !slices.Equal(got, []string{"ims:images:setTags", "ims:images:setTags"}) {
		t.Errorf("R3-5: checks = %v, want one per version", got)
	}
	if got := storedTagsOf(t, g.e, img.ID); !slices.Equal(got, []string{"env=prod"}) {
		t.Errorf("R3-5: tags = %v", got)
	}
}

// Q1: a classic (1.1) policy with a tag condition sees no tags.
func TestTagConditionsQ1ClassicSeesNoTags(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	img := mustCreateImageWithTags(t, g.e, "q1", "env=dev")
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["ims:images:setTags"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev"]}}}]}`
	if c, _, _ := g.do(t, classic, http.MethodPost, "/v2/"+testProject+"/images/"+img.ID+"/tags", `{"tag":{"key":"k","value":"v"}}`); c != http.StatusForbidden {
		t.Errorf("Q1: classic Allow on env=dev = %d", c)
	}
	if c, out, _ := g.do(t, allowIf("ims:images:setTags", "StringEquals", "g:ResourceTag/env", "dev"), http.MethodPost,
		"/v2/"+testProject+"/images/"+img.ID+"/tags", `{"tag":{"key":"k","value":"v"}}`); c != http.StatusNoContent {
		t.Errorf("5.0 Allow on env=dev = %d %s", c, out)
	}
}

// Rule H: a body that cannot be decoded or has an invalid action is
// still checked (with no tags) before its 400.
func TestTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	img := mustCreateImageWithTags(t, g.e, "rh")
	tagsPath := "/v2/" + testProject + "/images/" + img.ID + "/tags"
	for name, tc := range map[string]struct{ path, body string }{
		"create image undecodable": {"/v2/cloudimages/action", `[`},
		"setTags undecodable":      {tagsPath, `{"tag":`},
		"setTags without tag":      {tagsPath, `{}`},
		"batch undecodable":        {tagsPath + "/action", `{"action":`},
		"batch invalid action":     {tagsPath + "/action", `{"action":"bad"}`},
	} {
		c, _, gate := g.do(t, "", http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllIMS, http.MethodPost, tc.path, tc.body); c != http.StatusBadRequest {
			t.Errorf("%s allowed = %d %s", name, c, out)
		}
	}
}

// Every action IMS covers is in the tag-key table, with the keys tested.
func TestTagKeysCoveredAreInTable(t *testing.T) {
	t.Parallel()
	for _, a := range TagKeysCovered {
		tk := actions.TagKeysOf(a)
		if len(tk.ResourceTag) == 0 && !tk.RequestTag && !tk.Keys {
			t.Errorf("%s has no tag keys", a)
		}
	}
}
