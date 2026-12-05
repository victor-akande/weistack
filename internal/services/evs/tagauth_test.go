package evs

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
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys on EVS's routes (#178).

const (
	tagTestAccount = "acct"
	tagTestHost    = "evs." + region + ".myhuaweicloud.com"
)

type staticTagGrants struct {
	doc string
}

func (g staticTagGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policy.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{Sources: []policy.Source{{Name: "test", Policy: p}}}, nil
}

type tagRig struct {
	svc    *Service
	r      chi.Router
	store  store.Store
	clock  *lifecycle.FakeClock
	engine *lifecycle.Engine
}

func newTagRig(t *testing.T, st store.Store) *tagRig {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(time.Date(2026, 11, 10, 9, 30, 0, 0, time.UTC))
	engine := lifecycle.New(lifecycle.Options{Delay: 2 * time.Second, Clock: clock, Logger: log})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = st.Close()
	})
	svc, err := New(Deps{Store: st, Engine: engine, IDs: ids.NewSeeded(1), Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	svc.Routes(r)
	return &tagRig{svc: svc, r: r, store: st, clock: clock, engine: engine}
}

func (g *tagRig) do(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: tagTestAccount, UserID: "u1", UserName: "tester"},
		Account:      tagTestAccount,
		Provider:     staticTagGrants{doc: doc},
		ResourceTags: g.svc.TagLookups(),
		ProjectOf:    func(string, string) string { return project },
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
	info := &reqctx.Info{RequestID: "req-1", Service: "evs", Region: region}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func v2Path(p string) string  { return "/v2/" + project + p }
func v21Path(p string) string { return "/v2.1/" + project + p }

func allowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

func allowAllDenyIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["evs:*:*"]},
		{"Effect":"Deny","Action":[%q],"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllEVS = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["evs:*:*"]}]}`

var tagTestTenant = Tenant{Region: region, ProjectID: project}

func seedVolume(t *testing.T, g *tagRig, id, name string, tags map[string]string) {
	t.Helper()
	v := volume{
		ID:               id,
		Name:             name,
		Status:           statusAvailable,
		VolumeType:       "GPSSD",
		SizeGB:           20,
		AvailabilityZone: "ap-southeast-1a",
		Tags:             tags,
		Attachments:      []attachment{},
		CreatedAt:        "2026-01-02T03:04:05.000000",
		UpdatedAt:        "2026-01-02T03:04:05.000000",
	}
	if err := g.svc.volumes(tagTestTenant).Create(t.Context(), id, v); err != nil {
		t.Fatalf("Create volume %s: %v", id, err)
	}
}

func seedSnapshot(t *testing.T, g *tagRig, id, volID, name string) {
	t.Helper()
	sn := snapshot{
		ID:               id,
		Name:             name,
		Status:           statusAvailable,
		VolumeID:         volID,
		SizeGB:           20,
		VolumeType:       "GPSSD",
		AvailabilityZone: "ap-southeast-1a",
		CreatedAt:        "2026-01-02T03:04:05.000000",
		UpdatedAt:        "2026-01-02T03:04:05.000000",
	}
	if err := g.svc.snapshots(tagTestTenant).Create(t.Context(), id, sn); err != nil {
		t.Fatalf("Create snapshot %s: %v", id, err)
	}
}

func storedVolumeTags(t *testing.T, g *tagRig, id string) map[string]string {
	t.Helper()
	v, err := g.svc.volumes(tagTestTenant).Get(t.Context(), id)
	if err != nil {
		t.Fatalf("Get volume %s: %v", id, err)
	}
	return v.Tags
}

func TestTagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	vx := "11111111-1111-4111-8111-111111111111"
	vy := "22222222-2222-4222-8222-222222222222"
	seedVolume(t, g, vx, "vx", map[string]string{"team": "x"})
	seedVolume(t, g, vy, "vy", map[string]string{"team": "y"})

	actionPath := func(id string) string { return v2Path("/cloudvolumes/" + id + "/tags/action") }

	// g:ResourceTag on tagResource.
	byTeam := allowIf("evs:volumes:tagResource", "StringEquals", "g:ResourceTag/team", "x")
	createBody := `{"action":"create","tags":[{"key":"env","value":"dev"}]}`
	if c, out, _ := g.do(t, byTeam, http.MethodPost, actionPath(vx), createBody); c != http.StatusNoContent {
		t.Errorf("tagResource on team=x = %d %s", c, out)
	}
	if c, _, _ := g.do(t, byTeam, http.MethodPost, actionPath(vy), createBody); c != http.StatusForbidden {
		t.Errorf("tagResource on team=y = %d", c)
	}

	// g:RequestTag on tagResource.
	devOnly := allowIf("evs:volumes:tagResource", "StringEquals", "g:RequestTag/stage", "dev")
	if c, out, _ := g.do(t, devOnly, http.MethodPost, actionPath(vy), `{"action":"create","tags":[{"key":"stage","value":"dev"}]}`); c != http.StatusNoContent {
		t.Errorf("tagResource stage=dev = %d %s", c, out)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, actionPath(vy), `{"action":"create","tags":[{"key":"stage2","value":"prod"}]}`); c != http.StatusForbidden {
		t.Errorf("tagResource without stage=dev = %d", c)
	}

	// g:TagKeys on tagResource & unTagResource.
	onlyOwnerCreate := allowIf("evs:volumes:tagResource", "ForAllValues:StringEquals", "g:TagKeys", "owner")
	if c, out, _ := g.do(t, onlyOwnerCreate, http.MethodPost, actionPath(vx), `{"action":"create","tags":[{"key":"owner","value":"a"}]}`); c != http.StatusNoContent {
		t.Errorf("tagResource owner = %d %s", c, out)
	}
	onlyOwnerDel := allowIf("evs:volumes:unTagResource", "ForAllValues:StringEquals", "g:TagKeys", "owner")
	if c, _, _ := g.do(t, onlyOwnerDel, http.MethodPost, actionPath(vx), `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusForbidden {
		t.Errorf("unTagResource env under owner-only = %d", c)
	}
	if c, out, _ := g.do(t, onlyOwnerDel, http.MethodPost, actionPath(vx), `{"action":"delete","tags":[{"key":"owner"}]}`); c != http.StatusNoContent {
		t.Errorf("unTagResource owner = %d %s", c, out)
	}

	// g:ResourceTag on unTagResource.
	delByTeam := allowIf("evs:volumes:unTagResource", "StringEquals", "g:ResourceTag/team", "x")
	if c, out, _ := g.do(t, delByTeam, http.MethodPost, actionPath(vx), `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusNoContent {
		t.Errorf("unTagResource on team=x = %d %s", c, out)
	}
	if c, _, _ := g.do(t, delByTeam, http.MethodPost, actionPath(vy), `{"action":"delete","tags":[{"key":"stage"}]}`); c != http.StatusForbidden {
		t.Errorf("unTagResource on team=y = %d", c)
	}

	// What was authorized is what is stored.
	if got := storedVolumeTags(t, g, vx); len(got) != 1 || got["team"] != "x" {
		t.Errorf("team=x tags = %v", got)
	}
	if got := storedVolumeTags(t, g, vy); len(got) != 2 || got["team"] != "y" || got["stage"] != "dev" {
		t.Errorf("team=y tags = %v", got)
	}
}

func TestTagConditionsOnPathResources(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	vx := "11111111-1111-4111-8111-111111111111"
	vy := "22222222-2222-4222-8222-222222222222"
	seedVolume(t, g, vx, "vx", map[string]string{"team": "x"})
	seedVolume(t, g, vy, "vy", map[string]string{"team": "y"})

	sx := "33333333-3333-4333-8333-333333333333"
	seedSnapshot(t, g, sx, vx, "sx")

	type route struct {
		action, method, x, y, body string
		ok                         int
	}
	routes := []route{
		{"evs:volumes:get", http.MethodGet, v2Path("/cloudvolumes/" + vx), v2Path("/cloudvolumes/" + vy), "", http.StatusOK},
		{"evs:volumes:update", http.MethodPut, v2Path("/cloudvolumes/" + vx), v2Path("/cloudvolumes/" + vy), `{"volume":{"name":"vx2"}}`, http.StatusOK},
		{"evs:volumes:resize", http.MethodPost, v21Path("/cloudvolumes/" + vx + "/action"), v21Path("/cloudvolumes/" + vy + "/action"), `{"os-extend":{"new_size":30}}`, http.StatusAccepted},
		{"evs:volumes:listTagsForResource", http.MethodGet, v2Path("/cloudvolumes/" + vx + "/tags"), v2Path("/cloudvolumes/" + vy + "/tags"), "", http.StatusOK},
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

	// Delete volume (use a fresh available volume since resize put vx into extending).
	vxDel := "44444444-4444-4444-8444-444444444444"
	seedVolume(t, g, vxDel, "vxDel", map[string]string{"team": "x"})
	delDoc := allowIf("evs:volumes:delete", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, delDoc, http.MethodDelete, v2Path("/cloudvolumes/"+vy), ""); c != http.StatusForbidden {
		t.Errorf("evs:volumes:delete on team=y = %d", c)
	}
	if c, out, _ := g.do(t, delDoc, http.MethodDelete, v2Path("/cloudvolumes/"+vxDel), ""); c != http.StatusOK {
		t.Errorf("evs:volumes:delete on team=x = %d %s", c, out)
	}

	// Snapshot path routes: snapshots have no tags in EVS, so a positive
	// g:ResourceTag condition is absent (403) while StringNotEqualsIfExists
	// holds (200/202) and resource matching works.
	snapRoutes := []struct {
		action, method, path, body string
		ok                         int
	}{
		{"evs:snapshots:get", http.MethodGet, v2Path("/cloudsnapshots/" + sx), "", http.StatusOK},
		{"evs:snapshots:update", http.MethodPut, v2Path("/cloudsnapshots/" + sx), `{"snapshot":{"name":"sx2"}}`, http.StatusOK},
		{"evs:snapshots:delete", http.MethodDelete, v2Path("/cloudsnapshots/" + sx), "", http.StatusAccepted},
	}
	for _, rt := range snapRoutes {
		posDoc := allowIf(rt.action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, posDoc, rt.method, rt.path, rt.body); c != http.StatusForbidden {
			t.Errorf("%s with g:ResourceTag/team=x = %d, want 403", rt.action, c)
		}
		ifExistsDoc := allowIf(rt.action, "StringNotEqualsIfExists", "g:ResourceTag/team", "x")
		if c, out, _ := g.do(t, ifExistsDoc, rt.method, rt.path, rt.body); c != rt.ok {
			t.Errorf("%s with IfExists = %d %s", rt.action, c, out)
		}
	}
}

func TestTagConditionsOnCreatesAndRollback(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	ctx := t.Context()

	countVolumes := func() int {
		l, err := g.svc.volumes(tagTestTenant).List(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	countSnapshots := func() int {
		l, err := g.svc.snapshots(tagTestTenant).List(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}

	t.Run("evs:volumes:create", func(t *testing.T) {
		doc := allowIf("evs:volumes:create", "StringEquals", "g:RequestTag/env", "dev")
		before := countVolumes()
		if c, _, _ := g.do(t, doc, http.MethodPost, v21Path("/cloudvolumes"),
			`{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10,"tags":{"env":"prod"}}}`); c != http.StatusForbidden {
			t.Errorf("env=prod = %d", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, v21Path("/cloudvolumes"),
			`{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10}}`); c != http.StatusForbidden {
			t.Errorf("no tags = %d", c)
		}
		if n := countVolumes(); n != before {
			t.Errorf("denied create left a volume: %d, want %d", n, before)
		}

		c, out, _ := g.do(t, doc, http.MethodPost, v21Path("/cloudvolumes"),
			`{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10,"tags":{"env":"dev"}}}`)
		if c != http.StatusAccepted {
			t.Fatalf("env=dev = %d %s", c, out)
		}
		var resp createVolumeResponse
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatal(err)
		}
		if got := storedVolumeTags(t, g, resp.VolumeIDs[0]); len(got) != 1 || got["env"] != "dev" {
			t.Errorf("stored %v, want env=dev", got)
		}

		keysDoc := allowIf("evs:volumes:create", "ForAllValues:StringEquals", "g:TagKeys", "env")
		if c, _, _ := g.do(t, keysDoc, http.MethodPost, v21Path("/cloudvolumes"),
			`{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10,"tags":{"env":"a","team":"b"}}}`); c != http.StatusForbidden {
			t.Errorf("extra key = %d", c)
		}
	})

	vx := "55555555-5555-4555-8555-555555555555"
	vy := "66666666-6666-4666-8666-666666666666"
	seedVolume(t, g, vx, "vx", map[string]string{"team": "x"})
	seedVolume(t, g, vy, "vy", map[string]string{"team": "y"})

	t.Run("evs:snapshots:create", func(t *testing.T) {
		doc := allowIf("evs:snapshots:create", "StringEquals", "g:ResourceTag/team", "x")
		before := countSnapshots()
		if c, _, _ := g.do(t, doc, http.MethodPost, v2Path("/cloudsnapshots"),
			fmt.Sprintf(`{"snapshot":{"volume_id":%q,"name":"sn-y"}}`, vy)); c != http.StatusForbidden {
			t.Errorf("in team=y volume = %d", c)
		}
		if n := countSnapshots(); n != before {
			t.Errorf("denied create left a snapshot: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, v2Path("/cloudsnapshots"),
			fmt.Sprintf(`{"snapshot":{"volume_id":%q,"name":"sn-x"}}`, vx))
		if c != http.StatusAccepted {
			t.Fatalf("in team=x volume = %d %s", c, out)
		}
	})

	t.Run("evs:snapshots:rollback", func(t *testing.T) {
		sx := "77777777-7777-4777-8777-777777777777"
		sy := "88888888-8888-4888-8888-888888888888"
		seedSnapshot(t, g, sx, vx, "sn-x")
		seedSnapshot(t, g, sy, vy, "sn-y")

		// Policy allows snapshot resource unconditionally and volume resource only when team=x.
		doc := `{"Version":"5.0","Statement":[
			{"Effect":"Allow","Action":["evs:snapshots:rollback"],"Resource":["evs:*:*:snapshot:*"]},
			{"Effect":"Allow","Action":["evs:snapshots:rollback"],"Resource":["evs:*:*:volume:*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}
		]}`
		if c, _, _ := g.do(t, doc, http.MethodPost, v2Path("/cloudsnapshots/"+sy+"/rollback"),
			fmt.Sprintf(`{"rollback":{"volume_id":%q}}`, vy)); c != http.StatusForbidden {
			t.Errorf("rollback to team=y volume = %d", c)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, v2Path("/cloudsnapshots/"+sx+"/rollback"),
			fmt.Sprintf(`{"rollback":{"volume_id":%q}}`, vx)); c != http.StatusAccepted {
			t.Errorf("rollback to team=x volume = %d %s", c, out)
		}
	})
}

func TestTagConditionsR3_3MissingParentIs403(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	missing := "99999999-9999-4999-8999-999999999999"

	snapBody := fmt.Sprintf(`{"snapshot":{"volume_id":%q,"name":"sn"}}`, missing)
	snapDoc := allowIf("evs:snapshots:create", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, snapDoc, http.MethodPost, v2Path("/cloudsnapshots"), snapBody); c != http.StatusForbidden {
		t.Errorf("R3-3: snapshot on missing volume = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllEVS, http.MethodPost, v2Path("/cloudsnapshots"), snapBody); c != http.StatusNotFound {
		t.Errorf("snapshot on missing volume, allowed = %d, want 404", c)
	}

	tagDoc := allowIf("evs:volumes:tagResource", "StringEquals", "g:ResourceTag/team", "x")
	tagBody := `{"action":"create","tags":[{"key":"k","value":"v"}]}`
	if c, _, _ := g.do(t, tagDoc, http.MethodPost, v2Path("/cloudvolumes/"+missing+"/tags/action"), tagBody); c != http.StatusForbidden {
		t.Errorf("R3-3: tag on missing volume = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllEVS, http.MethodPost, v2Path("/cloudvolumes/"+missing+"/tags/action"), tagBody); c != http.StatusNotFound {
		t.Errorf("tag on missing volume, allowed = %d, want 404", c)
	}
}

func TestTagConditionsQ7DeletePresentsStoredValue(t *testing.T) {
	t.Parallel()
	stored := map[string]string{"env": "prod"}
	got := deleteRequestTags(stored, []volumeTag{{Key: "env", Value: "decoy"}, {Key: "gone", Value: "x"}})
	want := []authz.RequestTag{{Key: "env", Value: "prod", HasValue: true}, {Key: "gone"}}
	if !slices.Equal(got, want) {
		t.Errorf("Q7: presented %+v, want %+v", got, want)
	}

	g := newTagRig(t, store.NewMemory())
	id := "11111111-1111-4111-8111-111111111111"
	seedVolume(t, g, id, "q7", map[string]string{"env": "prod"})
	doc := allowIf("evs:volumes:unTagResource", "ForAllValues:StringEquals", "g:TagKeys", "env")
	c, out, _ := g.do(t, doc, http.MethodPost, v2Path("/cloudvolumes/"+id+"/tags/action"),
		`{"action":"delete","tags":[{"key":"env","value":"decoy"}]}`)
	if c != http.StatusNoContent {
		t.Fatalf("Q7: batch delete with decoy value = %d %s", c, out)
	}
	if tags := storedVolumeTags(t, g, id); len(tags) != 0 {
		t.Errorf("Q7: decoy delete left %v", tags)
	}
}

func TestTagConditionsR3_2OverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	id := "11111111-1111-4111-8111-111111111111"
	seedVolume(t, g, id, "r32", map[string]string{"env": "prod"})
	path := v2Path("/cloudvolumes/" + id + "/tags/action")
	toDev := `{"action":"create","tags":[{"key":"env","value":"dev"}]}`

	if c, _, _ := g.do(t, allowAllDenyIf("evs:volumes:tagResource", "StringEquals", "g:RequestTag/env", "prod"), http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Deny env=prod = %d", c)
	}
	devOnly := allowIf("evs:volumes:tagResource", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Allow env=dev = %d", c)
	}
	if got := storedVolumeTags(t, g, id); len(got) != 1 || got["env"] != "prod" {
		t.Errorf("R3-2: tags after denied overwrites = %v", got)
	}

	// Same value is presented once: Allow holds.
	if _, err := g.svc.volumes(tagTestTenant).Update(t.Context(), id, func(v *volume) error {
		v.Tags = map[string]string{"env": "dev"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if c, out, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusNoContent {
		t.Errorf("env=dev->dev under Allow env=dev = %d %s", c, out)
	}
}

type failingStore struct {
	store.Store
	failGet bool
}

func (f *failingStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if f.failGet {
		return store.Record{}, errors.New("injected store read error")
	}
	return f.Store.Get(ctx, scope, id)
}

func TestTagLookupsFromURNAndErrorRefuses(t *testing.T) {
	t.Parallel()
	fs := &failingStore{Store: store.NewMemory()}
	g := newTagRig(t, fs)
	vid := "11111111-1111-4111-8111-111111111111"
	sid := "22222222-2222-4222-8222-222222222222"
	seedVolume(t, g, vid, "v", map[string]string{"team": "x"})
	seedSnapshot(t, g, sid, vid, "s")

	lookups := g.svc.TagLookups()
	ctx := context.Background()

	volLookup := lookups[authz.TagSource{Service: "evs", Type: "volume"}]
	if volLookup == nil {
		t.Fatal("missing volume lookup")
	}
	tags, found, err := volLookup(ctx, authz.URN{Service: "evs", Region: region, Account: tagTestAccount, Type: "volume", Path: vid, ProjectID: project})
	if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}}) {
		t.Errorf("volume lookup = %v %v %v", tags, found, err)
	}
	if tags, found, err := volLookup(ctx, authz.URN{Service: "evs", Region: region, Account: tagTestAccount, Type: "volume", Path: "", ProjectID: project}); err != nil || found || tags != nil {
		t.Errorf("empty path volume lookup = %v %v %v", tags, found, err)
	}

	snapLookup := lookups[authz.TagSource{Service: "evs", Type: "snapshot"}]
	if snapLookup == nil {
		t.Fatal("missing snapshot lookup")
	}
	tags, found, err = snapLookup(ctx, authz.URN{Service: "evs", Region: region, Account: tagTestAccount, Type: "snapshot", Path: sid, ProjectID: project})
	if err != nil || !found || tags != nil {
		t.Errorf("snapshot lookup = %v %v %v", tags, found, err)
	}

	// Lookup leaves Checked() unchanged.
	c, _, gate := g.do(t, allowIf("evs:volumes:get", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, v2Path("/cloudvolumes/"+vid), "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"evs:volumes:get"}) {
		t.Errorf("get with lookup = %d, Checked() = %v", c, gate.Checked())
	}

	// Lookup error refuses the request (500), never reads as untagged.
	fs.failGet = true
	if c, _, _ := g.do(t, allowIf("evs:volumes:get", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, v2Path("/cloudvolumes/"+vid), ""); c != http.StatusInternalServerError {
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

func TestTagConditionsR3_5CheckOnVersionWritten(t *testing.T) {
	t.Parallel()
	hook := &casHook{Store: store.NewMemory()}
	g := newTagRig(t, hook)
	id := "11111111-1111-4111-8111-111111111111"
	seedVolume(t, g, id, "r35", map[string]string{"env": "dev"})
	doc := allowIf("evs:volumes:tagResource", "StringEquals", "g:ResourceTag/env", "dev")

	hook.set(func() {
		_, _ = g.svc.volumes(tagTestTenant).Update(t.Context(), id, func(v *volume) error {
			v.Tags = map[string]string{"env": "prod"}
			return nil
		})
	})
	c, _, gate := g.do(t, doc, http.MethodPost, v2Path("/cloudvolumes/"+id+"/tags/action"),
		`{"action":"create","tags":[{"key":"team","value":"x"}]}`)
	if c != http.StatusForbidden {
		t.Errorf("R3-5: write after env became prod = %d", c)
	}
	if got := gate.Checked(); !slices.Equal(got, []string{"evs:volumes:tagResource", "evs:volumes:tagResource"}) {
		t.Errorf("R3-5: checks = %v, want one per version", got)
	}
}

func TestTagConditionsQ1ClassicSeesNoTags(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	id := "11111111-1111-4111-8111-111111111111"
	seedVolume(t, g, id, "q1", map[string]string{"env": "dev"})
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["evs:volumes:tagResource"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev"]}}}]}`
	body := `{"action":"create","tags":[{"key":"k","value":"v"}]}`
	if c, _, _ := g.do(t, classic, http.MethodPost, v2Path("/cloudvolumes/"+id+"/tags/action"), body); c != http.StatusForbidden {
		t.Errorf("Q1: classic Allow on env=dev = %d", c)
	}
	if c, out, _ := g.do(t, allowIf("evs:volumes:tagResource", "StringEquals", "g:ResourceTag/env", "dev"),
		http.MethodPost, v2Path("/cloudvolumes/"+id+"/tags/action"), body); c != http.StatusNoContent {
		t.Errorf("5.0 Allow on env=dev = %d %s", c, out)
	}
}

func TestTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	vid := "11111111-1111-4111-8111-111111111111"
	sid := "22222222-2222-4222-8222-222222222222"
	seedVolume(t, g, vid, "rh", nil)
	seedSnapshot(t, g, sid, vid, "rh-sn")

	many := make(map[string]string, maxTagsPerVolume+1)
	for i := range maxTagsPerVolume + 1 {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	overVol, _ := json.Marshal(map[string]any{
		"volume": map[string]any{
			"availability_zone": "ap-southeast-1a",
			"volume_type":       "GPSSD",
			"size":              10,
			"tags":              many,
		},
	})

	for name, tc := range map[string]struct{ path, body string }{
		"volume create undecodable":    {v21Path("/cloudvolumes"), `[`},
		"volume create over tag count": {v21Path("/cloudvolumes"), string(overVol)},
		"snapshot create undecodable":  {v2Path("/cloudsnapshots"), `[`},
		"snapshot create empty":        {v2Path("/cloudsnapshots"), `{}`},
		"rollback undecodable":         {v2Path("/cloudsnapshots/" + sid + "/rollback"), `[`},
		"rollback empty":               {v2Path("/cloudsnapshots/" + sid + "/rollback"), `{}`},
		"batch tags empty tags":        {v2Path("/cloudvolumes/" + vid + "/tags/action"), `{"action":"create","tags":[]}`},
		"batch tags undecodable":       {v2Path("/cloudvolumes/" + vid + "/tags/action"), `[`},
		"batch tags empty object":      {v2Path("/cloudvolumes/" + vid + "/tags/action"), `{}`},
		"batch tags unknown action":    {v2Path("/cloudvolumes/" + vid + "/tags/action"), `{"action":"bogus","tags":[]}`},
	} {
		c, _, gate := g.do(t, "", http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllEVS, http.MethodPost, tc.path, tc.body); c != http.StatusBadRequest {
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
