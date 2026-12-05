package elb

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
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const elbTagTestAccount = "acct"

type elbStaticGrants struct {
	doc string
}

func (g elbStaticGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policydoc.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{Sources: []policydoc.Source{{Name: "elb-tag-test", Policy: p}}}, nil
}

type elbTagRig struct {
	e *lbEnv
	r chi.Router
}

func newELBTagRig(t *testing.T) *elbTagRig {
	t.Helper()
	e := newLBEnv(t)
	r := chi.NewRouter()
	e.svc.Routes(r)
	return &elbTagRig{e: e, r: r}
}

func (g *elbTagRig) do(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: elbTagTestAccount, UserID: "u1", UserName: "tester"},
		Account:      elbTagTestAccount,
		Provider:     elbStaticGrants{doc: doc},
		ResourceTags: g.e.svc.TagLookups(),
		ProjectOf:    func(string, string) string { return lbTestProject },
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Host = lbTestHost
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "elb", Region: lbTestRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func elbV3Path(p string) string { return "/v3/" + lbTestProject + "/elb" + p }

func elbAllowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllELB = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["elb:*:*"]}]}`

func mustELBLB(t *testing.T, e *lbEnv, name string, tags ...tag) loadBalancer {
	t.Helper()
	lb, err := e.svc.createLoadBalancer(t.Context(), lbTestTenant, createLoadBalancerInput{
		Name:                 name,
		VIPSubnetCIDRID:      e.neutronSubnetID,
		L4FlavorID:           e.l4SmallID,
		L7FlavorID:           e.l7SmallID,
		AvailabilityZoneList: []string{"ap-southeast-1a"},
		Tags:                 tags,
	})
	if err != nil {
		t.Fatalf("createLoadBalancer(%s): %v", name, err)
	}
	return lb
}

func mustELBListener(t *testing.T, e *lbEnv, lbID, name string, port int, tags ...tag) listener {
	t.Helper()
	lsn, err := e.svc.createListener(t.Context(), lbTestTenant, createListenerInput{
		LoadBalancerID:  lbID,
		Name:            name,
		Protocol:        "HTTP",
		ProtocolPort:    &port,
		PortRangesValid: true,
		Tags:            tags,
	})
	if err != nil {
		t.Fatalf("createListener(%s): %v", name, err)
	}
	return lsn
}

func mustELBL7Policy(t *testing.T, e *lbEnv, lsnID, name string) l7PolicyDetail {
	t.Helper()
	pol, err := e.svc.l7CreatePolicy(t.Context(), lbTestTenant, l7CreatePolicyInput{
		ListenerID: lsnID,
		Name:       name,
		Action:     "FIXED_RESPONSE",
		FixedResponseConfig: &l7FixedResponseConfigInput{
			StatusCode: strPtr("200"),
		},
	})
	if err != nil {
		t.Fatalf("l7CreatePolicy(%s): %v", name, err)
	}
	return pol
}

func strPtr(s string) *string { return &s }

// Path-based actions: elb:loadbalancers:{show,update,delete} and
// elb:listeners:{show,update,delete} find resource tags via TagLookups.
func TestELBTagConditionsOnPathResources(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	lbX := mustELBLB(t, g.e, "lb-x", tag{Key: "team", Value: "x"})
	lbY := mustELBLB(t, g.e, "lb-y", tag{Key: "team", Value: "y"})
	lsnX := mustELBListener(t, g.e, lbX.ID, "lsn-x", 80, tag{Key: "team", Value: "x"})
	lsnY := mustELBListener(t, g.e, lbY.ID, "lsn-y", 81, tag{Key: "team", Value: "y"})

	type route struct {
		action, method, x, y, body string
		ok                         int
	}
	routes := []route{
		{"elb:loadbalancers:show", http.MethodGet, elbV3Path("/loadbalancers/" + lbX.ID), elbV3Path("/loadbalancers/" + lbY.ID), "", http.StatusOK},
		{"elb:loadbalancers:update", http.MethodPut, elbV3Path("/loadbalancers/" + lbX.ID), elbV3Path("/loadbalancers/" + lbY.ID), `{"loadbalancer":{"name":"lb-x2"}}`, http.StatusOK},
		{"elb:listeners:show", http.MethodGet, elbV3Path("/listeners/" + lsnX.ID), elbV3Path("/listeners/" + lsnY.ID), "", http.StatusOK},
		{"elb:listeners:update", http.MethodPut, elbV3Path("/listeners/" + lsnX.ID), elbV3Path("/listeners/" + lsnY.ID), `{"listener":{"name":"lsn-x2"}}`, http.StatusOK},
		// Delete listeners before loadbalancers.
		{"elb:listeners:delete", http.MethodDelete, elbV3Path("/listeners/" + lsnX.ID), elbV3Path("/listeners/" + lsnY.ID), "", http.StatusNoContent},
	}
	for _, rt := range routes {
		doc := elbAllowIf(rt.action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, doc, rt.method, rt.y, rt.body); c != http.StatusForbidden {
			t.Errorf("%s on team=y = %d, want 403", rt.action, c)
		}
		if c, out, _ := g.do(t, doc, rt.method, rt.x, rt.body); c != rt.ok {
			t.Errorf("%s on team=x = %d %s, want %d", rt.action, c, out, rt.ok)
		}
	}

	// elb:loadbalancers:delete after listener lsnX is deleted.
	delDoc := elbAllowIf("elb:loadbalancers:delete", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, delDoc, http.MethodDelete, elbV3Path("/loadbalancers/"+lbY.ID), ""); c != http.StatusForbidden {
		t.Errorf("elb:loadbalancers:delete on team=y = %d, want 403", c)
	}
	if c, out, _ := g.do(t, delDoc, http.MethodDelete, elbV3Path("/loadbalancers/"+lbX.ID), ""); c != http.StatusNoContent {
		t.Errorf("elb:loadbalancers:delete on team=x = %d %s, want 204", c, out)
	}
}

// Rule H actions: creates and elb:l7policies:update.
func TestELBTagConditionsOnRuleHActions(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	ctx := t.Context()

	count := func(t *testing.T, fn func() (int, error)) int {
		t.Helper()
		n, err := fn()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	lbsCount := func() (int, error) { l, err := g.e.svc.loadBalancers(lbTestTenant).List(ctx, nil); return len(l), err }
	lsnsCount := func() (int, error) { l, err := g.e.svc.listeners(lbTestTenant).List(ctx, nil); return len(l), err }
	poolsCount := func() (int, error) { l, err := g.e.svc.pools(lbTestTenant).List(ctx, nil); return len(l), err }
	polsCount := func() (int, error) { l, err := g.e.svc.l7Policies(lbTestTenant).List(ctx, nil); return len(l), err }

	t.Run("elb:loadbalancers:create", func(t *testing.T) {
		doc := elbAllowIf("elb:loadbalancers:create", "StringEquals", "g:RequestTag/env", "dev")
		mkBody := func(name, tagsJSON string) string {
			return fmt.Sprintf(`{"loadbalancer":{"name":%q,"vip_subnet_cidr_id":%q,"l4_flavor_id":%q,"l7_flavor_id":%q,"availability_zone_list":["ap-southeast-1a"]%s}}`,
				name, g.e.neutronSubnetID, g.e.l4SmallID, g.e.l7SmallID, tagsJSON)
		}
		before := count(t, lbsCount)
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/loadbalancers"), mkBody("lb-p", `,"tags":[{"key":"env","value":"prod"}]`)); c != http.StatusForbidden {
			t.Errorf("env=prod = %d, want 403", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/loadbalancers"), mkBody("lb-n", "")); c != http.StatusForbidden {
			t.Errorf("no tags = %d, want 403", c)
		}
		if n := count(t, lbsCount); n != before {
			t.Errorf("denied create left a loadbalancer: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, elbV3Path("/loadbalancers"), mkBody("lb-d", `,"tags":[{"key":"env","value":"dev"}]`))
		if c != http.StatusCreated {
			t.Fatalf("env=dev = %d %s", c, out)
		}
		id := lbDecodeInto[loadBalancerResponse](t, []byte(out)).Loadbalancer.ID
		stored, err := g.e.svc.loadBalancers(lbTestTenant).Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(stored.Tags, []tag{{Key: "env", Value: "dev"}}) {
			t.Errorf("stored tags = %v, want env=dev", stored.Tags)
		}
		keysDoc := elbAllowIf("elb:loadbalancers:create", "ForAllValues:StringEquals", "g:TagKeys", "env")
		if c, _, _ := g.do(t, keysDoc, http.MethodPost, elbV3Path("/loadbalancers"), mkBody("lb-k", `,"tags":[{"key":"env","value":"a"},{"key":"team","value":"b"}]`)); c != http.StatusForbidden {
			t.Errorf("extra tag key = %d, want 403", c)
		}
	})

	t.Run("elb:listeners:create", func(t *testing.T) {
		lbX := mustELBLB(t, g.e, "lsn-lb-x", tag{Key: "team", Value: "x"})
		lbY := mustELBLB(t, g.e, "lsn-lb-y", tag{Key: "team", Value: "y"})
		mkBody := func(lbID string, port int, tagsJSON string) string {
			return fmt.Sprintf(`{"listener":{"loadbalancer_id":%q,"name":"lsn","protocol":"HTTP","protocol_port":%d%s}}`, lbID, port, tagsJSON)
		}
		doc := elbAllowIf("elb:listeners:create", "StringEquals", "g:ResourceTag/team", "x")
		before := count(t, lsnsCount)
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/listeners"), mkBody(lbY.ID, 80, `,"tags":[{"key":"env","value":"dev"}]`)); c != http.StatusForbidden {
			t.Errorf("in team=y LB = %d, want 403", c)
		}
		if n := count(t, lsnsCount); n != before {
			t.Errorf("denied create left a listener: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, elbV3Path("/listeners"), mkBody(lbX.ID, 80, `,"tags":[{"key":"env","value":"dev"}]`))
		if c != http.StatusCreated {
			t.Fatalf("in team=x LB = %d %s", c, out)
		}
		id := lbDecodeInto[listenerEnvelope](t, []byte(out)).Listener.ID
		stored, err := g.e.svc.listeners(lbTestTenant).Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if stored.LoadBalancerID != lbX.ID || !slices.Equal(stored.Tags, []tag{{Key: "env", Value: "dev"}}) {
			t.Errorf("stored listener = %+v", stored)
		}
		reqDoc := elbAllowIf("elb:listeners:create", "StringEquals", "g:RequestTag/env", "prod")
		if c, _, _ := g.do(t, reqDoc, http.MethodPost, elbV3Path("/listeners"), mkBody(lbX.ID, 81, `,"tags":[{"key":"env","value":"dev"}]`)); c != http.StatusForbidden {
			t.Errorf("env=dev under env=prod = %d, want 403", c)
		}
	})

	t.Run("elb:pools:create", func(t *testing.T) {
		lbX := mustELBLB(t, g.e, "pool-lb-x", tag{Key: "team", Value: "x"})
		lbY := mustELBLB(t, g.e, "pool-lb-y", tag{Key: "team", Value: "y"})
		lsnX := mustELBListener(t, g.e, lbX.ID, "pool-lsn-x", 80, tag{Key: "team", Value: "x"})
		lsnY := mustELBListener(t, g.e, lbY.ID, "pool-lsn-y", 81, tag{Key: "team", Value: "y"})
		// Listener with team=x on LB with team=y: both listener and LB must satisfy team=x.
		lsnMixed := mustELBListener(t, g.e, lbY.ID, "pool-lsn-mixed", 82, tag{Key: "team", Value: "x"})

		doc := elbAllowIf("elb:pools:create", "StringEquals", "g:ResourceTag/team", "x")
		before := count(t, poolsCount)
		byLB := func(lbID string) string {
			return fmt.Sprintf(`{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":%q}}`, lbID)
		}
		byLsn := func(lsnID string) string {
			return fmt.Sprintf(`{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","listener_id":%q}}`, lsnID)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), byLB(lbY.ID)); c != http.StatusForbidden {
			t.Errorf("on team=y LB = %d, want 403", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), byLsn(lsnY.ID)); c != http.StatusForbidden {
			t.Errorf("on team=y listener = %d, want 403", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), byLsn(lsnMixed.ID)); c != http.StatusForbidden {
			t.Errorf("on team=x listener with team=y LB = %d, want 403", c)
		}
		// R5-8: no listener or loadbalancer presented -> g:ResourceTag is absent, so conditioned Allow refuses.
		noParent := `{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN"}}`
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), noParent); c != http.StatusForbidden {
			t.Errorf("with no listener or LB = %d, want 403", c)
		}
		if n := count(t, poolsCount); n != before {
			t.Errorf("denied create left a pool: %d, want %d", n, before)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), byLB(lbX.ID)); c != http.StatusCreated {
			t.Errorf("on team=x LB = %d %s", c, out)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, elbV3Path("/pools"), byLsn(lsnX.ID)); c != http.StatusCreated {
			t.Errorf("on team=x listener = %d %s", c, out)
		}
	})

	t.Run("elb:l7policies:create", func(t *testing.T) {
		lbX := mustELBLB(t, g.e, "l7c-lb-x")
		lsnX := mustELBListener(t, g.e, lbX.ID, "l7c-lsn-x", 80, tag{Key: "team", Value: "x"})
		lsnY := mustELBListener(t, g.e, lbX.ID, "l7c-lsn-y", 81, tag{Key: "team", Value: "y"})
		doc := elbAllowIf("elb:l7policies:create", "StringEquals", "g:ResourceTag/team", "x")
		mkBody := func(lsnID string) string {
			return fmt.Sprintf(`{"l7policy":{"listener_id":%q,"action":"FIXED_RESPONSE","fixed_response_config":{"status_code":"200"}}}`, lsnID)
		}
		before := count(t, polsCount)
		if c, _, _ := g.do(t, doc, http.MethodPost, elbV3Path("/l7policies"), mkBody(lsnY.ID)); c != http.StatusForbidden {
			t.Errorf("on team=y listener = %d, want 403", c)
		}
		if n := count(t, polsCount); n != before {
			t.Errorf("denied create left an l7policy: %d, want %d", n, before)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, elbV3Path("/l7policies"), mkBody(lsnX.ID)); c != http.StatusCreated {
			t.Errorf("on team=x listener = %d %s", c, out)
		}
	})

	t.Run("elb:l7policies:update", func(t *testing.T) {
		lbX := mustELBLB(t, g.e, "l7u-lb-x")
		lsnX := mustELBListener(t, g.e, lbX.ID, "l7u-lsn-x", 80, tag{Key: "team", Value: "x"})
		lsnY := mustELBListener(t, g.e, lbX.ID, "l7u-lsn-y", 81, tag{Key: "team", Value: "y"})
		polX := mustELBL7Policy(t, g.e, lsnX.ID, "pol-x")
		polY := mustELBL7Policy(t, g.e, lsnY.ID, "pol-y")
		doc := elbAllowIf("elb:l7policies:update", "StringEquals", "g:ResourceTag/team", "x")
		body := `{"l7policy":{"name":"pol-updated"}}`
		if c, _, _ := g.do(t, doc, http.MethodPut, elbV3Path("/l7policies/"+polY.Policy.ID), body); c != http.StatusForbidden {
			t.Errorf("on team=y listener's policy = %d, want 403", c)
		}
		if c, out, _ := g.do(t, doc, http.MethodPut, elbV3Path("/l7policies/"+polX.Policy.ID), body); c != http.StatusOK {
			t.Errorf("on team=x listener's policy = %d %s", c, out)
		}
	})
}

// R3-3: missing parents are checked as Missing (403 under tag-conditioned
// Allow, 404 under unconditioned Allow).
func TestELBTagConditionsMissingParentIs403(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	missing := "11111111-2222-4333-8444-555555555555"

	cases := []struct {
		action, method, path, body string
	}{
		{"elb:listeners:create", http.MethodPost, elbV3Path("/listeners"), fmt.Sprintf(`{"listener":{"loadbalancer_id":%q,"name":"l","protocol":"HTTP","protocol_port":80}}`, missing)},
		{"elb:pools:create", http.MethodPost, elbV3Path("/pools"), fmt.Sprintf(`{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","listener_id":%q}}`, missing)},
		{"elb:pools:create", http.MethodPost, elbV3Path("/pools"), fmt.Sprintf(`{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":%q}}`, missing)},
		{"elb:l7policies:create", http.MethodPost, elbV3Path("/l7policies"), fmt.Sprintf(`{"l7policy":{"listener_id":%q,"action":"FIXED_RESPONSE","fixed_response_config":{"status_code":"200"}}}`, missing)},
		{"elb:l7policies:update", http.MethodPut, elbV3Path("/l7policies/" + missing), `{"l7policy":{"name":"x"}}`},
	}
	for _, tc := range cases {
		doc := elbAllowIf(tc.action, "StringEquals", "g:ResourceTag/team", "x")
		if c, _, _ := g.do(t, doc, tc.method, tc.path, tc.body); c != http.StatusForbidden {
			t.Errorf("%s with missing parent = %d, want 403", tc.action, c)
		}
		if c, _, _ := g.do(t, allowAllELB, tc.method, tc.path, tc.body); c != http.StatusNotFound {
			t.Errorf("%s with missing parent, allowed = %d, want 404", tc.action, c)
		}
	}
}

// Q1: classic (1.1) policy sees no tags.
func TestELBTagConditionsClassicHiding(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	lb := mustELBLB(t, g.e, "q1-lb", tag{Key: "team", Value: "x"})
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["elb:loadbalancers:show"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`
	if c, _, _ := g.do(t, classic, http.MethodGet, elbV3Path("/loadbalancers/"+lb.ID), ""); c != http.StatusForbidden {
		t.Errorf("classic Allow on team=x = %d, want 403", c)
	}
	if c, out, _ := g.do(t, elbAllowIf("elb:loadbalancers:show", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, elbV3Path("/loadbalancers/"+lb.ID), ""); c != http.StatusOK {
		t.Errorf("5.0 Allow on team=x = %d %s, want 200", c, out)
	}
}

// Rule H: undecodable or over-count bodies are still checked before 400.
func TestELBTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	many := make([]tag, maxTags+1)
	for i := range many {
		many[i] = tag{Key: fmt.Sprintf("k%d", i), Value: "v"}
	}
	manyJSON, _ := json.Marshal(many)
	cases := map[string]struct {
		method, path, body string
	}{
		"lb undecodable":    {http.MethodPost, elbV3Path("/loadbalancers"), `[`},
		"lb over tag count": {http.MethodPost, elbV3Path("/loadbalancers"), fmt.Sprintf(`{"loadbalancer":{"name":"lb","vip_subnet_cidr_id":%q,"tags":%s}}`, g.e.neutronSubnetID, manyJSON)},
		"lsn undecodable":   {http.MethodPost, elbV3Path("/listeners"), `[`},
		"lsn over count":    {http.MethodPost, elbV3Path("/listeners"), fmt.Sprintf(`{"listener":{"name":"l","tags":%s}}`, manyJSON)},
		"pool undecodable":  {http.MethodPost, elbV3Path("/pools"), `[`},
		"l7c undecodable":   {http.MethodPost, elbV3Path("/l7policies"), `[`},
		"l7u undecodable":   {http.MethodPut, elbV3Path("/l7policies/00000000-0000-4000-8000-000000000000"), `[`},
	}
	for name, tc := range cases {
		c, _, gate := g.do(t, "", tc.method, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllELB, tc.method, tc.path, tc.body); c != http.StatusBadRequest {
			t.Errorf("%s allowed = %d %s, want 400", name, c, out)
		}
	}
}

type failingGetStore struct {
	store.Store
	fail bool
}

func (s *failingGetStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if s.fail {
		return store.Record{}, errors.New("store read failure")
	}
	return s.Store.Get(ctx, scope, id)
}

// TagLookups resolve from URN alone, leave Checked() unchanged, and
// refuse on lookup error.
func TestELBTagLookups(t *testing.T) {
	t.Parallel()
	g := newELBTagRig(t)
	lb := mustELBLB(t, g.e, "lk-lb", tag{Key: "team", Value: "x"})
	lsn := mustELBListener(t, g.e, lb.ID, "lk-lsn", 80, tag{Key: "team", Value: "x"})

	lookups := g.e.svc.TagLookups()
	ctx := context.Background()
	for typ, id := range map[string]string{"loadbalancer": lb.ID, "listener": lsn.ID} {
		u := authz.URN{Service: "elb", Region: lbTestRegion, Account: elbTagTestAccount, Type: typ, Path: id, ProjectID: lbTestProject}
		f := lookups[authz.SourceOf(u)]
		if f == nil {
			t.Fatalf("no lookup for %v", authz.SourceOf(u))
		}
		tags, found, err := f(ctx, u)
		if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}}) {
			t.Errorf("%s: %v %v %v", typ, tags, found, err)
		}
		for _, path := range []string{"11111111-2222-4333-8444-555555555555", ""} {
			u.Path = path
			if tags, found, err := f(ctx, u); err != nil || found || tags != nil {
				t.Errorf("%s %q: %v %v %v", typ, path, tags, found, err)
			}
		}
		u.Path, u.ProjectID = id, lbTestProjectB
		if _, found, err := f(ctx, u); err != nil || found {
			t.Errorf("%s in another project: %v %v", typ, found, err)
		}
	}

	// Lookup leaves Checked() unchanged.
	c, _, gate := g.do(t, elbAllowIf("elb:loadbalancers:show", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, elbV3Path("/loadbalancers/"+lb.ID), "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"elb:loadbalancers:show"}) {
		t.Errorf("show lb with lookup = %d, Checked() = %v", c, gate.Checked())
	}

	// Lookup error refuses the request (500).
	fs := &failingGetStore{Store: g.e.store, fail: true}
	origStore := g.e.svc.store
	g.e.svc.store = fs
	t.Cleanup(func() { g.e.svc.store = origStore })
	c, _, _ = g.do(t, elbAllowIf("elb:loadbalancers:show", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, elbV3Path("/loadbalancers/"+lb.ID), "")
	if c != http.StatusInternalServerError {
		t.Errorf("lookup error status = %d, want 500", c)
	}
}

func TestELBTagKeysCoveredAreInTable(t *testing.T) {
	t.Parallel()
	for _, a := range TagKeysCovered {
		tk := actions.TagKeysOf(a)
		if len(tk.ResourceTag) == 0 && !tk.RequestTag && !tk.Keys {
			t.Errorf("%s has no tag keys", a)
		}
	}
}
