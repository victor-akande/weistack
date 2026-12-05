package eip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// Tag condition keys on EIP's routes (#178).

const eipTagTestAccount = "acct"

type eipStaticTagGrants struct {
	doc string
}

func (g eipStaticTagGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policydoc.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{
		Sources: []policydoc.Source{{Name: "eip-tag-test", Policy: p}},
	}, nil
}

type eipTagRig struct {
	svc    *Service
	vpcSvc *vpc.Service
	engine *lifecycle.Engine
	clock  *lifecycle.FakeClock
	r      chi.Router
}

func newEIPTagRig(t *testing.T, st store.Store) *eipTagRig {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(tagTestEpoch)
	engine := lifecycle.New(lifecycle.Options{Delay: tagTestDelay, Clock: clock, Logger: log})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = st.Close()
	})

	gen := ids.NewSeeded(17)
	vpcSvc, err := vpc.New(vpc.Deps{Store: st, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("vpc.New: %v", err)
	}
	ports := &v3PortStub{
		ports: map[string]vpc.Port{
			pipPortID1: {
				ID:          pipPortID1,
				SubnetID:    v3SubnetID1,
				IP:          "192.168.0.10",
				MAC:         "fa:16:3e:00:00:01",
				DeviceID:    v3DeviceID1,
				DeviceOwner: "compute:ap-southeast-1a",
			},
		},
	}
	eipSvc, err := New(Deps{
		Store:  st,
		Engine: engine,
		IDs:    gen,
		Logger: log,
		Ports:  ports,
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatalf("eip.New: %v", err)
	}
	vpcSvc.Extend(eipSvc)

	r := chi.NewRouter()
	vpcSvc.Routes(r)
	return &eipTagRig{svc: eipSvc, vpcSvc: vpcSvc, engine: engine, clock: clock, r: r}
}

func (g *eipTagRig) settle(t *testing.T) {
	t.Helper()
	g.clock.Advance(tagTestDelay)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.engine.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}
}

func (g *eipTagRig) do(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: eipTagTestAccount, UserID: "u1", UserName: "tester"},
		Account:      eipTagTestAccount,
		Provider:     eipStaticTagGrants{doc: doc},
		ResourceTags: g.vpcSvc.TagLookups(),
		ProjectOf:    func(string, string) string { return tagTestProject },
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Host = tagTestHost
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "vpc", Region: tagTestRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func eipV1Path(p string) string  { return "/v1/" + tagTestProject + p }
func eipV20Path(p string) string { return "/v2.0/" + tagTestProject + p }
func eipV3Path(p string) string  { return "/v3/" + tagTestProject + "/eip" + p }

func allowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

func allowAllDenyIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["eip:*:*"]},
		{"Effect":"Deny","Action":[%q],"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllEIP = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["eip:*:*"]}]}`

func mustPublicIP(t *testing.T, g *eipTagRig, alias string, tags ...tag) publicIP {
	t.Helper()
	name := "bw-" + alias
	size := 5
	pip, err := g.svc.createPublicIP(t.Context(), tagTestTenant, createPublicIPRequest{
		PublicIP:  &createPublicIPOption{Type: "5_bgp", Alias: &alias},
		Bandwidth: &createPublicIPBandwidthOption{ShareType: ShareTypePer, Name: &name, Size: &size},
	})
	if err != nil {
		t.Fatalf("createPublicIP(%s): %v", alias, err)
	}
	if len(tags) > 0 {
		setPublicIPTags(t, g.svc, pip.ID, tags...)
		pip.Tags = tags
	}
	return pip
}

func mustSharedBandwidth(t *testing.T, g *eipTagRig, name string) bandwidth {
	t.Helper()
	bw, err := g.svc.CreateSharedBandwidth(t.Context(), tagTestTenant, createSharedBandwidthOption{
		Name: name,
		Size: 10,
	})
	if err != nil {
		t.Fatalf("CreateSharedBandwidth(%s): %v", name, err)
	}
	return bw
}

func storedPublicIPTags(t *testing.T, svc *Service, id string) []tag {
	t.Helper()
	tags, err := svc.showPublicIPTags(t.Context(), tagTestTenant, id)
	if err != nil {
		t.Fatalf("showPublicIPTags(%s): %v", id, err)
	}
	return tags
}

func setPublicIPTags(t *testing.T, svc *Service, id string, tags ...tag) {
	t.Helper()
	if _, err := svc.publicips(tagTestTenant).Update(t.Context(), id, func(pip *publicIP) error {
		pip.Tags = slices.Clone(tags)
		return nil
	}); err != nil {
		t.Fatalf("setting tags of %s: %v", id, err)
	}
}

func TestTagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	px := mustPublicIP(t, g, "px", tag{Key: "team", Value: "x"})
	py := mustPublicIP(t, g, "py", tag{Key: "team", Value: "y"})
	g.settle(t)

	tagsPath := func(id string) string { return eipV20Path("/publicips/" + id + "/tags") }
	create, del := "eip:publicIps:createTags", "eip:publicIps:deleteTags"
	body := `{"tag":{"key":"env","value":"dev"}}`

	// g:ResourceTag on createTags, single and batch.
	byTeam := allowIf(create, "StringEquals", "g:ResourceTag/team", "x")
	if c, out, _ := g.do(t, byTeam, http.MethodPost, tagsPath(px.ID), body); c != http.StatusNoContent {
		t.Errorf("%s on team=x = %d %s", create, c, out)
	}
	if c, _, _ := g.do(t, byTeam, http.MethodPost, tagsPath(py.ID), body); c != http.StatusForbidden {
		t.Errorf("%s on team=y = %d", create, c)
	}
	batch := `{"action":"create","tags":[{"key":"owner","value":"a"}]}`
	if c, out, _ := g.do(t, byTeam, http.MethodPost, tagsPath(px.ID)+"/action", batch); c != http.StatusNoContent {
		t.Errorf("batch %s on team=x = %d %s", create, c, out)
	}
	if c, _, _ := g.do(t, byTeam, http.MethodPost, tagsPath(py.ID)+"/action", batch); c != http.StatusForbidden {
		t.Errorf("batch %s on team=y = %d", create, c)
	}

	// g:RequestTag on createTags.
	devOnly := allowIf(create, "StringEquals", "g:RequestTag/stage", "dev")
	if c, out, _ := g.do(t, devOnly, http.MethodPost, tagsPath(py.ID), `{"tag":{"key":"stage","value":"dev"}}`); c != http.StatusNoContent {
		t.Errorf("%s stage=dev = %d %s", create, c, out)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, tagsPath(py.ID), `{"tag":{"key":"stage2","value":"prod"}}`); c != http.StatusForbidden {
		t.Errorf("%s without stage=dev = %d", create, c)
	}

	// g:TagKeys on deleteTags, single and batch.
	onlyOwner := allowIf(del, "ForAllValues:StringEquals", "g:TagKeys", "owner")
	if c, _, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(px.ID)+"/env", ""); c != http.StatusForbidden {
		t.Errorf("%s of env under owner-only = %d", del, c)
	}
	if c, out, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(px.ID)+"/owner", ""); c != http.StatusNoContent {
		t.Errorf("%s of owner = %d %s", del, c, out)
	}
	if c, _, _ := g.do(t, onlyOwner, http.MethodPost, tagsPath(px.ID)+"/action", `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusForbidden {
		t.Errorf("batch %s of env under owner-only = %d", del, c)
	}

	// g:ResourceTag on deleteTags.
	delByTeam := allowIf(del, "StringEquals", "g:ResourceTag/team", "x")
	if c, out, _ := g.do(t, delByTeam, http.MethodPost, tagsPath(px.ID)+"/action", `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusNoContent {
		t.Errorf("batch %s on team=x = %d %s", del, c, out)
	}
	if c, _, _ := g.do(t, delByTeam, http.MethodDelete, tagsPath(py.ID)+"/stage", ""); c != http.StatusForbidden {
		t.Errorf("%s on team=y = %d", del, c)
	}

	// What was authorized is what is stored.
	if got := storedPublicIPTags(t, g.svc, px.ID); !slices.Equal(got, []tag{{Key: "team", Value: "x"}}) {
		t.Errorf("team=x tags = %v", got)
	}
	if got := storedPublicIPTags(t, g.svc, py.ID); !slices.Equal(got, []tag{{Key: "team", Value: "y"}, {Key: "stage", Value: "dev"}}) {
		t.Errorf("team=y tags = %v", got)
	}
}

func TestTagConditionsOnPathResources(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	px := mustPublicIP(t, g, "px", tag{Key: "team", Value: "x"})
	py := mustPublicIP(t, g, "py", tag{Key: "team", Value: "y"})
	bw := mustSharedBandwidth(t, g, "bw-shared")
	g.settle(t)

	type route struct {
		action, method, x, y, body string
		ok                         int
	}
	routes := []route{
		{"eip:publicIps:get", http.MethodGet, eipV1Path("/publicips/" + px.ID), eipV1Path("/publicips/" + py.ID), "", http.StatusOK},
		{"eip:publicIps:get", http.MethodGet, eipV3Path("/publicips/" + px.ID), eipV3Path("/publicips/" + py.ID), "", http.StatusOK},
		{"eip:publicIps:update", http.MethodPut, eipV1Path("/publicips/" + px.ID), eipV1Path("/publicips/" + py.ID), `{"publicip":{"alias":"px2"}}`, http.StatusOK},
		{"eip:publicIps:update", http.MethodPut, eipV3Path("/publicips/" + px.ID), eipV3Path("/publicips/" + py.ID), `{"publicip":{"alias":"px3"}}`, http.StatusOK},
		{"eip:publicIps:associateInstance", http.MethodPost, eipV3Path("/publicips/" + px.ID + "/associate-instance"), eipV3Path("/publicips/" + py.ID + "/associate-instance"), fmt.Sprintf(`{"publicip":{"associate_instance_type":"PORT","associate_instance_id":%q}}`, pipPortID1), http.StatusOK},
		{"eip:publicIps:disassociateInstance", http.MethodPost, eipV3Path("/publicips/" + px.ID + "/disassociate-instance"), eipV3Path("/publicips/" + py.ID + "/disassociate-instance"), "", http.StatusOK},
		{"eip:publicIps:delete", http.MethodDelete, eipV1Path("/publicips/" + px.ID), eipV1Path("/publicips/" + py.ID), "", http.StatusNoContent},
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

	// Bandwidths have no tags in WeiStack: g:ResourceTag/team=x fails (403),
	// while StringEqualsIfExists holds (200/204).
	bwRoutes := []struct {
		action, method, path, body string
		ok                         int
	}{
		{"eip:bandwidths:get", http.MethodGet, eipV1Path("/bandwidths/" + bw.ID), "", http.StatusOK},
		{"eip:bandwidths:update", http.MethodPut, eipV1Path("/bandwidths/" + bw.ID), `{"bandwidth":{"name":"bw2"}}`, http.StatusOK},
		{"eip:bandwidths:update", http.MethodPut, eipV20Path("/bandwidths/" + bw.ID), `{"bandwidth":{"name":"bw3"}}`, http.StatusOK},
		{"eip:bandwidths:insertPublicIps", http.MethodPost, eipV20Path("/bandwidths/" + bw.ID + "/insert"), fmt.Sprintf(`{"bandwidth":{"publicip_info":[{"publicip_id":%q}]}}`, py.ID), http.StatusOK},
		{"eip:bandwidths:removePublicIps", http.MethodPost, eipV20Path("/bandwidths/" + bw.ID + "/remove"), fmt.Sprintf(`{"bandwidth":{"charge_mode":"bandwidth","size":5,"publicip_info":[{"publicip_id":%q}]}}`, py.ID), http.StatusNoContent},
		{"eip:bandwidths:delete", http.MethodDelete, eipV20Path("/bandwidths/" + bw.ID), "", http.StatusNoContent},
	}
	for _, rt := range bwRoutes {
		denyDoc := allowIf(rt.action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, denyDoc, rt.method, rt.path, rt.body); c != http.StatusForbidden {
			t.Errorf("%s with g:ResourceTag/team=x = %d, want 403", rt.action, c)
		}
		allowDoc := allowIf(rt.action, "StringEqualsIfExists", "g:ResourceTag/team", "x")
		if c, out, _ := g.do(t, allowDoc, rt.method, rt.path, rt.body); c != rt.ok {
			t.Errorf("%s with StringEqualsIfExists = %d %s", rt.action, c, out)
		}
	}
}

func TestTagConditionsR3_3MissingIs403(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	missing := "11111111-2222-4333-8444-555555555555"
	createDoc := allowIf("eip:publicIps:createTags", "StringEquals", "g:ResourceTag/team", "x")
	deleteDoc := allowIf("eip:publicIps:deleteTags", "StringEquals", "g:ResourceTag/team", "x")
	tagBody := `{"tag":{"key":"k","value":"v"}}`

	for _, id := range []string{missing, "not-a-uuid"} {
		if c, _, _ := g.do(t, createDoc, http.MethodPost, eipV20Path("/publicips/"+id+"/tags"), tagBody); c != http.StatusForbidden {
			t.Errorf("R3-3: create tag on missing %q = %d, want 403", id, c)
		}
		if c, _, _ := g.do(t, allowAllEIP, http.MethodPost, eipV20Path("/publicips/"+id+"/tags"), tagBody); c != http.StatusNotFound {
			t.Errorf("create tag on missing %q, allowed = %d, want 404", id, c)
		}
		if c, _, _ := g.do(t, deleteDoc, http.MethodDelete, eipV20Path("/publicips/"+id+"/tags/k"), ""); c != http.StatusForbidden {
			t.Errorf("R3-3: delete tag on missing %q = %d, want 403", id, c)
		}
		if c, _, _ := g.do(t, allowAllEIP, http.MethodDelete, eipV20Path("/publicips/"+id+"/tags/k"), ""); c != http.StatusNotFound {
			t.Errorf("delete tag on missing %q, allowed = %d, want 404", id, c)
		}
	}
}

func TestTagConditionsQ7DeletePresentsStoredValue(t *testing.T) {
	t.Parallel()
	stored := []tag{{Key: "env", Value: "prod"}}
	got := deleteRequestTags(stored, []string{"env", "gone"})
	want := []authz.RequestTag{{Key: "env", Value: "prod", HasValue: true}, {Key: "gone"}}
	if !slices.Equal(got, want) {
		t.Errorf("Q7: presented %+v, want %+v", got, want)
	}

	g := newEIPTagRig(t, store.NewMemory())
	pip := mustPublicIP(t, g, "q7", tag{Key: "env", Value: "prod"})
	doc := allowIf("eip:publicIps:deleteTags", "ForAllValues:StringEquals", "g:TagKeys", "env")
	c, out, _ := g.do(t, doc, http.MethodPost, eipV20Path("/publicips/"+pip.ID+"/tags/action"), `{"action":"delete","tags":[{"key":"env","value":"decoy"}]}`)
	if c != http.StatusNoContent {
		t.Fatalf("Q7: batch delete with decoy value = %d %s", c, out)
	}
	if tags := storedPublicIPTags(t, g.svc, pip.ID); len(tags) != 0 {
		t.Errorf("Q7: decoy delete left %v", tags)
	}
}

func TestTagConditionsR3_2OverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	pip := mustPublicIP(t, g, "r32", tag{Key: "env", Value: "prod"})
	path := eipV20Path("/publicips/" + pip.ID + "/tags")
	toDev := `{"tag":{"key":"env","value":"dev"}}`

	if c, _, _ := g.do(t, allowAllDenyIf("eip:publicIps:createTags", "StringEquals", "g:RequestTag/env", "prod"), http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Deny env=prod = %d", c)
	}
	devOnly := allowIf("eip:publicIps:createTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Allow env=dev = %d", c)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path+"/action", `{"action":"create","tags":[{"key":"env","value":"dev"}]}`); c != http.StatusForbidden {
		t.Errorf("R3-2: batch env=prod->dev under Allow env=dev = %d", c)
	}
	if got := storedPublicIPTags(t, g.svc, pip.ID); !slices.Equal(got, []tag{{Key: "env", Value: "prod"}}) {
		t.Errorf("R3-2: tags after denied overwrites = %v", got)
	}

	setPublicIPTags(t, g.svc, pip.ID, tag{Key: "env", Value: "dev"})
	if c, out, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusNoContent {
		t.Errorf("env=dev->dev under Allow env=dev = %d %s", c, out)
	}
}

func TestTagConditionsQ5CaseVariantKeys(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	both := mustPublicIP(t, g, "q5-both", tag{Key: "env", Value: "dev"}, tag{Key: "ENV", Value: "prod"})
	one := mustPublicIP(t, g, "q5-one", tag{Key: "env", Value: "dev"})
	doc := allowIf("eip:publicIps:createTags", "StringEquals", "g:ResourceTag/env", "dev")
	body := `{"tag":{"key":"k","value":"v"}}`

	if c, _, _ := g.do(t, doc, http.MethodPost, eipV20Path("/publicips/"+both.ID+"/tags"), body); c != http.StatusForbidden {
		t.Errorf("Q5: env=dev and ENV=prod = %d", c)
	}
	if c, out, _ := g.do(t, doc, http.MethodPost, eipV20Path("/publicips/"+one.ID+"/tags"), body); c != http.StatusNoContent {
		t.Errorf("env=dev alone = %d %s", c, out)
	}
}

func TestTagLookupsFromURN(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	pip := mustPublicIP(t, g, "lookup-pip", tag{Key: "team", Value: "x"})
	bw := mustSharedBandwidth(t, g, "lookup-bw")

	lookups := g.vpcSvc.TagLookups()
	ctx := context.Background()

	// publicip lookup
	pipURN := authz.URN{Service: "vpc", Region: tagTestRegion, Account: eipTagTestAccount, Type: "publicip", Path: pip.ID, ProjectID: tagTestProject}
	pipLookup := lookups[authz.SourceOf(pipURN)]
	if pipLookup == nil {
		t.Fatalf("no lookup for %v", authz.SourceOf(pipURN))
	}
	tags, found, err := pipLookup(ctx, pipURN)
	if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}}) {
		t.Errorf("publicip lookup: %v %v %v", tags, found, err)
	}

	// bandwidth lookup (exists with no tags)
	bwURN := authz.URN{Service: "vpc", Region: tagTestRegion, Account: eipTagTestAccount, Type: "bandwidth", Path: bw.ID, ProjectID: tagTestProject}
	bwLookup := lookups[authz.SourceOf(bwURN)]
	if bwLookup == nil {
		t.Fatalf("no lookup for %v", authz.SourceOf(bwURN))
	}
	tags, found, err = bwLookup(ctx, bwURN)
	if err != nil || !found || len(tags) != 0 {
		t.Errorf("bandwidth lookup: %v %v %v", tags, found, err)
	}

	for _, tc := range []struct {
		name string
		f    authz.TagLookup
		u    authz.URN
	}{
		{"publicip", pipLookup, pipURN},
		{"bandwidth", bwLookup, bwURN},
	} {
		for _, path := range []string{"11111111-2222-4333-8444-555555555555", "not-a-uuid", ""} {
			u := tc.u
			u.Path = path
			if gotTags, gotFound, gotErr := tc.f(ctx, u); gotErr != nil || gotFound || gotTags != nil {
				t.Errorf("%s %q: %v %v %v", tc.name, path, gotTags, gotFound, gotErr)
			}
		}
		u := tc.u
		u.ProjectID = "ffffffffffffffffffffffffffffffff"
		if _, gotFound, gotErr := tc.f(ctx, u); gotErr != nil || gotFound {
			t.Errorf("%s in another project: %v %v", tc.name, gotFound, gotErr)
		}
	}

	// Lookup leaves Checked() unchanged.
	c, _, gate := g.do(t, allowIf("eip:publicIps:get", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, eipV1Path("/publicips/"+pip.ID), "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"eip:publicIps:get"}) {
		t.Errorf("get with lookup = %d, Checked() = %v", c, gate.Checked())
	}
}

type failingGetStore struct {
	store.Store
	failKind string
	armed    *bool
}

func (f failingGetStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if f.armed != nil && *f.armed && scope.Kind == f.failKind {
		return store.Record{}, errors.New("boom")
	}
	return f.Store.Get(ctx, scope, id)
}

func TestTagLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		kind   string
		action string
		path   func(pipID, bwID string) string
	}{
		{"publicip", kindPublicIP, "eip:publicIps:get", func(pipID, _ string) string { return eipV1Path("/publicips/" + pipID) }},
		{"bandwidth", kindBandwidth, "eip:bandwidths:get", func(_, bwID string) string { return eipV1Path("/bandwidths/" + bwID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			armed := false
			g := newEIPTagRig(t, failingGetStore{Store: store.NewMemory(), failKind: tc.kind, armed: &armed})
			pip := mustPublicIP(t, g, "err-pip", tag{Key: "team", Value: "x"})
			bw := mustSharedBandwidth(t, g, "err-bw")
			armed = true
			doc := allowIf(tc.action, "StringEquals", "g:ResourceTag/team", "x")
			if c, out, _ := g.do(t, doc, http.MethodGet, tc.path(pip.ID, bw.ID), ""); c != http.StatusInternalServerError {
				t.Errorf("%s lookup error = %d %s, want 500", tc.name, c, out)
			}
		})
	}
}

type eipCASHook struct {
	store.Store
	mu     sync.Mutex
	before func()
}

func (c *eipCASHook) set(f func()) {
	c.mu.Lock()
	c.before = f
	c.mu.Unlock()
}

func (c *eipCASHook) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.mu.Lock()
	f := c.before
	c.before = nil
	c.mu.Unlock()
	if f != nil {
		f()
	}
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func TestTagConditionsR3_5CheckOnVersionWritten(t *testing.T) {
	t.Parallel()
	hook := &eipCASHook{Store: store.NewMemory()}
	g := newEIPTagRig(t, hook)
	pip := mustPublicIP(t, g, "r35", tag{Key: "env", Value: "dev"})
	doc := allowIf("eip:publicIps:createTags", "StringEquals", "g:ResourceTag/env", "dev")
	path := eipV20Path("/publicips/" + pip.ID + "/tags")

	hook.set(func() { setPublicIPTags(t, g.svc, pip.ID, tag{Key: "env", Value: "prod"}) })
	c, _, gate := g.do(t, doc, http.MethodPost, path, `{"tag":{"key":"team","value":"x"}}`)
	if c != http.StatusForbidden {
		t.Errorf("R3-5: write after env became prod = %d", c)
	}
	if got := gate.Checked(); !slices.Equal(got, []string{"eip:publicIps:createTags", "eip:publicIps:createTags"}) {
		t.Errorf("R3-5: checks = %v, want one per version", got)
	}
	if got := storedPublicIPTags(t, g.svc, pip.ID); !slices.Equal(got, []tag{{Key: "env", Value: "prod"}}) {
		t.Errorf("R3-5: tags = %v", got)
	}
}

func TestTagConditionsQ1ClassicSeesNoTags(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	pip := mustPublicIP(t, g, "q1", tag{Key: "env", Value: "dev"})
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["eip:publicIps:createTags"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev"]}}}]}`
	if c, _, _ := g.do(t, classic, http.MethodPost, eipV20Path("/publicips/"+pip.ID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); c != http.StatusForbidden {
		t.Errorf("Q1: classic Allow on env=dev = %d", c)
	}
	if c, out, _ := g.do(t, allowIf("eip:publicIps:createTags", "StringEquals", "g:ResourceTag/env", "dev"), http.MethodPost,
		eipV20Path("/publicips/"+pip.ID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); c != http.StatusNoContent {
		t.Errorf("5.0 Allow on env=dev = %d %s", c, out)
	}
}

func TestTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newEIPTagRig(t, store.NewMemory())
	pip := mustPublicIP(t, g, "rh")
	path := eipV20Path("/publicips/" + pip.ID + "/tags")

	for name, tc := range map[string]struct{ path, body string }{
		"batch undecodable":  {path + "/action", `{"action":`},
		"batch bad action":   {path + "/action", `{"action":"bad","tags":[{"key":"k","value":"v"}]}`},
		"single undecodable": {path, `{"tag":`},
		"single without tag": {path, `{}`},
	} {
		c, _, gate := g.do(t, "", http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllEIP, http.MethodPost, tc.path, tc.body); c != http.StatusBadRequest {
			t.Errorf("%s allowed = %d %s", name, c, out)
		}
	}
}

func TestTagKeysCoveredAreInTable(t *testing.T) {
	t.Parallel()
	for _, a := range TagKeysCovered {
		tk := actions.TagKeysOf(a)
		if len(tk.ResourceTag) == 0 && !tk.RequestTag && !tk.Keys {
			t.Errorf("%s has no tag keys", a)
		}
	}
}
