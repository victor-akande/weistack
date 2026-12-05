package vpc

import (
	"context"
	"encoding/json"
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

// Tag condition keys on VPC's routes (#178). Cases that guard a design
// review finding are named after it.

const tagTestAccount = "acct"

// tagRig drives the VPC routes under -iam=enforce: each request gets a
// gate whose principal holds one policy, with VPC's own tag lookups.
type tagRig struct {
	e *env
	r chi.Router
}

func newTagRig(t *testing.T, st store.Store) *tagRig {
	t.Helper()
	e := newEnvWithStore(t, st)
	r := chi.NewRouter()
	e.svc.Routes(r)
	return &tagRig{e: e, r: r}
}

// do sends a request as a principal holding doc (none when empty).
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
	req := httptest.NewRequest(method, path, rd)
	req.Host = testHost
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "vpc", Region: testRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func v1Path(p string) string  { return "/v1/" + testProject + p }
func v20Path(p string) string { return "/v2.0/" + testProject + p }
func v3Path(p string) string  { return "/v3/" + testProject + "/vpc" + p }

// allowIf is a 5.0 policy allowing action when the condition holds.
func allowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

// allowAllDenyIf allows every VPC action and denies action when the
// condition holds.
func allowAllDenyIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]},
		{"Effect":"Deny","Action":[%q],"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const allowAllVPC = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]}]}`

func mustVPC(t *testing.T, e *env, name, cidr string, tags ...string) VPC {
	t.Helper()
	opt := CreateVPCOption{Name: ptr(name), CIDR: ptr(cidr)}
	if len(tags) > 0 {
		opt.Tags = &tags
	}
	v, err := e.svc.CreateVPC(t.Context(), testTenant, opt)
	if err != nil {
		t.Fatalf("CreateVPC(%s): %v", name, err)
	}
	return v
}

func mustSubnet(t *testing.T, e *env, vpcID, name, cidr, gw string, tags ...string) Subnet {
	t.Helper()
	opt := CreateSubnetOption{Name: name, CIDR: cidr, GatewayIP: gw, VPCID: vpcID}
	if len(tags) > 0 {
		opt.Tags = &tags
	}
	sn, err := e.svc.CreateSubnet(t.Context(), testTenant, opt)
	if err != nil {
		t.Fatalf("CreateSubnet(%s): %v", name, err)
	}
	return sn
}

func mustGroup(t *testing.T, e *env, name string, tags ...Tag) SecurityGroupInfo {
	t.Helper()
	g, err := e.svc.CreateSecurityGroup(t.Context(), testTenant, CreateSecurityGroupOption{Name: name, Tags: &tags}, false)
	if err != nil {
		t.Fatalf("CreateSecurityGroup(%s): %v", name, err)
	}
	return g
}

// tagged is one tag family with a resource tagged team=x and one tagged
// team=y.
type tagged struct {
	fam    tagFamily
	prefix string
	x, y   string
}

func taggedFamilies(t *testing.T, e *env) []tagged {
	t.Helper()
	vx := mustVPC(t, e, "vx", "10.0.0.0/16", "team*x")
	vy := mustVPC(t, e, "vy", "10.1.0.0/16", "team*y")
	sx := mustSubnet(t, e, vx.ID, "sx", "10.0.1.0/24", "10.0.1.1", "team*x")
	sy := mustSubnet(t, e, vx.ID, "sy", "10.0.2.0/24", "10.0.2.1", "team*y")
	gx := mustGroup(t, e, "gx", Tag{"team", "x"})
	gy := mustGroup(t, e, "gy", Tag{"team", "y"})
	e.settle(t)
	return []tagged{
		{e.svc.vpcTags(), "/vpcs", vx.ID, vy.ID},
		{e.svc.subnetTags(), "/subnets", sx.ID, sy.ID},
		{e.svc.secGroupTags(), "/security-groups", gx.ID, gy.ID},
	}
}

func storedTagsOf(t *testing.T, fam tagFamily, id string) []Tag {
	t.Helper()
	tags, err := fam.show(t.Context(), testTenant, id)
	if err != nil {
		t.Fatalf("show tags of %s: %v", id, err)
	}
	return tags
}

func setTags(t *testing.T, fam tagFamily, id string, tags ...Tag) {
	t.Helper()
	if err := fam.mutate(t.Context(), testTenant, id, func([]Tag) ([]Tag, error) { return tags, nil }); err != nil {
		t.Fatalf("setting tags of %s: %v", id, err)
	}
}

// Each tag write's action: g:ResourceTag of the path's resource,
// g:RequestTag of the tags written, g:TagKeys of the keys.
func TestTagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	for _, f := range taggedFamilies(t, g.e) {
		t.Run(f.fam.resourceType, func(t *testing.T) {
			tagsPath := func(id string) string { return v20Path(f.prefix + "/" + id + "/tags") }
			create, del := f.fam.createAction, f.fam.deleteAction
			body := `{"tag":{"key":"env","value":"dev"}}`

			// g:ResourceTag on createTags, single and batch.
			byTeam := allowIf(create, "StringEquals", "g:ResourceTag/team", "x")
			if c, out, _ := g.do(t, byTeam, http.MethodPost, tagsPath(f.x), body); c != http.StatusNoContent {
				t.Errorf("%s on team=x = %d %s", create, c, out)
			}
			if c, _, _ := g.do(t, byTeam, http.MethodPost, tagsPath(f.y), body); c != http.StatusForbidden {
				t.Errorf("%s on team=y = %d", create, c)
			}
			batch := `{"action":"create","tags":[{"key":"owner","value":"a"}]}`
			if c, out, _ := g.do(t, byTeam, http.MethodPost, tagsPath(f.x)+"/action", batch); c != http.StatusNoContent {
				t.Errorf("batch %s on team=x = %d %s", create, c, out)
			}
			if c, _, _ := g.do(t, byTeam, http.MethodPost, tagsPath(f.y)+"/action", batch); c != http.StatusForbidden {
				t.Errorf("batch %s on team=y = %d", create, c)
			}

			// g:RequestTag on createTags.
			devOnly := allowIf(create, "StringEquals", "g:RequestTag/stage", "dev")
			if c, out, _ := g.do(t, devOnly, http.MethodPost, tagsPath(f.y), `{"tag":{"key":"stage","value":"dev"}}`); c != http.StatusNoContent {
				t.Errorf("%s stage=dev = %d %s", create, c, out)
			}
			if c, _, _ := g.do(t, devOnly, http.MethodPost, tagsPath(f.y), `{"tag":{"key":"stage2","value":"prod"}}`); c != http.StatusForbidden {
				t.Errorf("%s without stage=dev = %d", create, c)
			}

			// g:TagKeys on deleteTags, single and batch.
			onlyOwner := allowIf(del, "ForAllValues:StringEquals", "g:TagKeys", "owner")
			if c, _, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(f.x)+"/env", ""); c != http.StatusForbidden {
				t.Errorf("%s of env under owner-only = %d", del, c)
			}
			if c, out, _ := g.do(t, onlyOwner, http.MethodDelete, tagsPath(f.x)+"/owner", ""); c != http.StatusNoContent {
				t.Errorf("%s of owner = %d %s", del, c, out)
			}
			if c, _, _ := g.do(t, onlyOwner, http.MethodPost, tagsPath(f.x)+"/action", `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusForbidden {
				t.Errorf("batch %s of env under owner-only = %d", del, c)
			}

			// g:ResourceTag on deleteTags.
			delByTeam := allowIf(del, "StringEquals", "g:ResourceTag/team", "x")
			if c, out, _ := g.do(t, delByTeam, http.MethodPost, tagsPath(f.x)+"/action", `{"action":"delete","tags":[{"key":"env"}]}`); c != http.StatusNoContent {
				t.Errorf("batch %s on team=x = %d %s", del, c, out)
			}
			if c, _, _ := g.do(t, delByTeam, http.MethodDelete, tagsPath(f.y)+"/stage", ""); c != http.StatusForbidden {
				t.Errorf("%s on team=y = %d", del, c)
			}

			// What was authorized is what is stored.
			if got := storedTagsOf(t, f.fam, f.x); !slices.Equal(got, []Tag{{"team", "x"}}) {
				t.Errorf("team=x tags = %v", got)
			}
			if got := storedTagsOf(t, f.fam, f.y); !slices.Equal(got, []Tag{{"team", "y"}, {"stage", "dev"}}) {
				t.Errorf("team=y tags = %v", got)
			}
		})
	}
}

// Routes whose path names the resource find its tags through VPC's
// lookups.
func TestTagConditionsOnPathResources(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	fams := taggedFamilies(t, g.e)
	vx, sx, sy, gx, gy := fams[0].x, fams[1].x, fams[1].y, fams[2].x, fams[2].y
	type route struct {
		action, method, x, y, body string
		ok                         int
	}
	routes := []route{
		{"vpc:vpcs:get", http.MethodGet, v1Path("/vpcs/" + vx), v1Path("/vpcs/" + fams[0].y), "", http.StatusOK},
		{"vpc:vpcs:update", http.MethodPut, v1Path("/vpcs/" + vx), v1Path("/vpcs/" + fams[0].y), `{"vpc":{"description":"d"}}`, http.StatusOK},
		{"vpc:subnets:get", http.MethodGet, v1Path("/subnets/" + sx), v1Path("/subnets/" + sy), "", http.StatusOK},
		{"vpc:subnets:update", http.MethodPut, v1Path("/vpcs/" + vx + "/subnets/" + sx), v1Path("/vpcs/" + vx + "/subnets/" + sy), `{"subnet":{"name":"sx2"}}`, http.StatusOK},
		{"vpc:subnets:delete", http.MethodDelete, v1Path("/vpcs/" + vx + "/subnets/" + sx), v1Path("/vpcs/" + vx + "/subnets/" + sy), "", http.StatusNoContent},
		{"vpc:securityGroups:get", http.MethodGet, v3Path("/security-groups/" + gx), v3Path("/security-groups/" + gy), "", http.StatusOK},
		{"vpc:securityGroups:update", http.MethodPut, v3Path("/security-groups/" + gx), v3Path("/security-groups/" + gy), `{"security_group":{"name":"gx2"}}`, http.StatusOK},
		{"vpc:securityGroups:delete", http.MethodDelete, v3Path("/security-groups/" + gx), v3Path("/security-groups/" + gy), "", http.StatusNoContent},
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
	// The VPC goes last: its subnet is gone.
	doc := allowIf("vpc:vpcs:delete", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, doc, http.MethodDelete, v1Path("/vpcs/"+fams[0].y), ""); c != http.StatusForbidden {
		t.Errorf("vpc:vpcs:delete on team=y = %d", c)
	}
	if err := g.e.svc.DeleteSubnet(t.Context(), testTenant, vx, sy); err != nil {
		t.Fatalf("DeleteSubnet: %v", err)
	}
	if c, out, _ := g.do(t, doc, http.MethodDelete, v1Path("/vpcs/"+vx), ""); c != http.StatusNoContent {
		t.Errorf("vpc:vpcs:delete on team=x = %d %s", c, out)
	}
}

// Creates: g:RequestTag and g:TagKeys of the body's tags, and
// g:ResourceTag of the parent the body names. A denied create leaves no
// resource, and the tags authorized are those stored.
func TestTagConditionsOnCreatesDeniedLeavesNothing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	e := g.e
	ctx := t.Context()
	count := func(t *testing.T, list func() (int, error)) int {
		t.Helper()
		n, err := list()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	vpcs := func() (int, error) { l, err := e.svc.vpcs(testTenant).List(ctx, nil); return len(l), err }
	subnets := func() (int, error) { l, err := e.svc.subnets(testTenant).List(ctx, nil); return len(l), err }
	groups := func() (int, error) { l, err := e.svc.secGroups(testTenant).List(ctx, nil); return len(l), err }
	rules := func() (int, error) { l, err := e.svc.secGroupRules(testTenant).List(ctx, nil); return len(l), err }

	t.Run("vpc:vpcs:create", func(t *testing.T) {
		doc := allowIf("vpc:vpcs:create", "StringEquals", "g:RequestTag/env", "dev")
		before := count(t, vpcs)
		if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/vpcs"), `{"vpc":{"name":"vp","cidr":"10.9.0.0/16","tags":["env*prod"]}}`); c != http.StatusForbidden {
			t.Errorf("env=prod = %d", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/vpcs"), `{"vpc":{"name":"vn","cidr":"10.9.0.0/16"}}`); c != http.StatusForbidden {
			t.Errorf("no tags = %d", c)
		}
		if n := count(t, vpcs); n != before {
			t.Errorf("a denied create left a VPC: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, v1Path("/vpcs"), `{"vpc":{"name":"vd","cidr":"10.9.0.0/16","tags":["env*dev"]}}`)
		if c != http.StatusOK {
			t.Fatalf("env=dev = %d %s", c, out)
		}
		id := decodeInto[vpcResponse](t, []byte(out)).VPC.ID
		if got := storedTagsOf(t, e.svc.vpcTags(), id); !slices.Equal(got, []Tag{{"env", "dev"}}) {
			t.Errorf("stored %v, authorized env=dev", got)
		}
		keys := allowIf("vpc:vpcs:create", "ForAllValues:StringEquals", "g:TagKeys", "env")
		if c, _, _ := g.do(t, keys, http.MethodPost, v1Path("/vpcs"), `{"vpc":{"name":"vk","cidr":"10.8.0.0/16","tags":["env*a","team*b"]}}`); c != http.StatusForbidden {
			t.Errorf("an extra key = %d", c)
		}
	})

	t.Run("vpc:subnets:create", func(t *testing.T) {
		vx := mustVPC(t, e, "sub-x", "10.20.0.0/16", "team*x")
		vy := mustVPC(t, e, "sub-y", "10.21.0.0/16", "team*y")
		e.settle(t)
		doc := allowIf("vpc:subnets:create", "StringEquals", "g:ResourceTag/team", "x")
		body := func(vpc, cidr, gw string) string {
			return fmt.Sprintf(`{"subnet":{"name":"s","cidr":%q,"gateway_ip":%q,"vpc_id":%q,"tags":["env*dev"]}}`, cidr, gw, vpc)
		}
		before := count(t, subnets)
		if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/subnets"), body(vy.ID, "10.21.1.0/24", "10.21.1.1")); c != http.StatusForbidden {
			t.Errorf("in a team=y VPC = %d", c)
		}
		if n := count(t, subnets); n != before {
			t.Errorf("a denied create left a subnet: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, v1Path("/subnets"), body(vx.ID, "10.20.1.0/24", "10.20.1.1"))
		if c != http.StatusOK {
			t.Fatalf("in a team=x VPC = %d %s", c, out)
		}
		id := decodeInto[subnetResponse](t, []byte(out)).Subnet.ID
		if got := storedTagsOf(t, e.svc.subnetTags(), id); !slices.Equal(got, []Tag{{"env", "dev"}}) {
			t.Errorf("stored %v, authorized env=dev", got)
		}
		reqDoc := allowIf("vpc:subnets:create", "StringEquals", "g:RequestTag/env", "prod")
		if c, _, _ := g.do(t, reqDoc, http.MethodPost, v1Path("/subnets"), body(vx.ID, "10.20.2.0/24", "10.20.2.1")); c != http.StatusForbidden {
			t.Errorf("env=dev under env=prod only = %d", c)
		}
		devDoc := allowIf("vpc:subnets:create", "StringEquals", "g:RequestTag/env", "dev")
		if c, out, _ := g.do(t, devDoc, http.MethodPost, v1Path("/subnets"), body(vx.ID, "10.20.3.0/24", "10.20.3.1")); c != http.StatusOK {
			t.Errorf("R5-5: env=dev under env=dev = %d %s", c, out)
		}
	})

	t.Run("vpc:securityGroups:create", func(t *testing.T) {
		doc := allowIf("vpc:securityGroups:create", "StringEquals", "g:RequestTag/env", "dev")
		// Listing creates the default group: count after it exists.
		if _, err := e.svc.ListSecurityGroups(ctx, testTenant, ListSecurityGroupsFilter{}); err != nil {
			t.Fatal(err)
		}
		before := count(t, groups)
		if c, _, _ := g.do(t, doc, http.MethodPost, v3Path("/security-groups"), `{"security_group":{"name":"gp","tags":[{"key":"env","value":"prod"}]}}`); c != http.StatusForbidden {
			t.Errorf("v3 env=prod = %d", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/security-groups"), `{"security_group":{"name":"g1"}}`); c != http.StatusForbidden {
			t.Errorf("v1, which takes no tags = %d", c)
		}
		if n := count(t, groups); n != before {
			t.Errorf("a denied create left a group: %d, want %d", n, before)
		}
		c, out, _ := g.do(t, doc, http.MethodPost, v3Path("/security-groups"), `{"security_group":{"name":"gd","tags":[{"key":"env","value":"dev"}]}}`)
		if c != http.StatusCreated {
			t.Fatalf("v3 env=dev = %d %s", c, out)
		}
		id := decodeInto[securityGroupResponse](t, []byte(out)).SecurityGroup.ID
		if got := storedTagsOf(t, e.svc.secGroupTags(), id); !slices.Equal(got, []Tag{{"env", "dev"}}) {
			t.Errorf("stored %v, authorized env=dev", got)
		}
		if c, out, _ := g.do(t, allowAllVPC, http.MethodPost, v1Path("/security-groups"), `{"security_group":{"name":"g1"}}`); c != http.StatusOK {
			t.Errorf("v1 allowed = %d %s", c, out)
		}
	})

	t.Run("vpc:securityGroupRules:create", func(t *testing.T) {
		gx := mustGroup(t, e, "rx", Tag{"team", "x"})
		gy := mustGroup(t, e, "ry", Tag{"team", "y"})
		doc := allowIf("vpc:securityGroupRules:create", "StringEquals", "g:ResourceTag/team", "x")
		v3 := func(id string) string {
			return fmt.Sprintf(`{"security_group_rule":{"security_group_id":%q,"direction":"ingress","protocol":"tcp","multiport":"22","remote_ip_prefix":"10.0.0.0/8"}}`, id)
		}
		v1 := func(id string) string {
			return fmt.Sprintf(`{"security_group_rule":{"security_group_id":%q,"direction":"ingress","protocol":"tcp","port_range_min":23,"port_range_max":23,"remote_ip_prefix":"10.0.0.0/8"}}`, id)
		}
		before := count(t, rules)
		if c, _, _ := g.do(t, doc, http.MethodPost, v3Path("/security-group-rules"), v3(gy.ID)); c != http.StatusForbidden {
			t.Errorf("v3 in a team=y group = %d", c)
		}
		if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/security-group-rules"), v1(gy.ID)); c != http.StatusForbidden {
			t.Errorf("v1 in a team=y group = %d", c)
		}
		if n := count(t, rules); n != before {
			t.Errorf("a denied create left a rule: %d, want %d", n, before)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, v3Path("/security-group-rules"), v3(gx.ID)); c != http.StatusCreated {
			t.Errorf("v3 in a team=x group = %d %s", c, out)
		}
		if c, out, _ := g.do(t, doc, http.MethodPost, v1Path("/security-group-rules"), v1(gx.ID)); c != http.StatusOK {
			t.Errorf("v1 in a team=x group = %d %s", c, out)
		}
		// A group that does not exist is absent: 403, not 404 (R3-3).
		if c, _, _ := g.do(t, doc, http.MethodPost, v3Path("/security-group-rules"), v3("no-such-group")); c != http.StatusForbidden {
			t.Errorf("R3-3: in a missing group = %d", c)
		}
	})
}

// R3-3: a subnet in a VPC that does not exist, under a tag-conditioned
// Allow, is refused (403), not reported missing (404); with an
// unconditioned Allow it is the 404 it was.
func TestTagConditionsR3_3MissingParentIs403(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	missing := "11111111-2222-4333-8444-555555555555"
	body := fmt.Sprintf(`{"subnet":{"name":"s","cidr":"10.0.1.0/24","gateway_ip":"10.0.1.1","vpc_id":%q}}`, missing)
	doc := allowIf("vpc:subnets:create", "StringEquals", "g:ResourceTag/team", "x")
	if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/subnets"), body); c != http.StatusForbidden {
		t.Errorf("R3-3: subnet in a missing VPC = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllVPC, http.MethodPost, v1Path("/subnets"), body); c != http.StatusNotFound {
		t.Errorf("subnet in a missing VPC, allowed = %d, want 404", c)
	}
	// The same for a tag write on a resource that does not exist.
	tagDoc := allowIf("vpc:vpcs:createTags", "StringEquals", "g:ResourceTag/team", "x")
	tagBody := `{"tag":{"key":"k","value":"v"}}`
	if c, _, _ := g.do(t, tagDoc, http.MethodPost, v20Path("/vpcs/"+missing+"/tags"), tagBody); c != http.StatusForbidden {
		t.Errorf("R3-3: tag on a missing VPC = %d, want 403", c)
	}
	if c, _, _ := g.do(t, allowAllVPC, http.MethodPost, v20Path("/vpcs/"+missing+"/tags"), tagBody); c != http.StatusNotFound {
		t.Errorf("tag on a missing VPC, allowed = %d, want 404", c)
	}
	if c, _, _ := g.do(t, allowAllVPC, http.MethodPost, v20Path("/vpcs/not-a-uuid/tags"), tagBody); c != http.StatusBadRequest {
		t.Errorf("tag on a malformed VPC ID, allowed = %d, want 400", c)
	}
}

// Q7: a delete presents the value stored, whatever value the request
// sends; a key not stored is presented by key only. VPC's deleteTags
// supplies g:TagKeys but not g:RequestTag, so the values are checked on
// what the handler presents.
func TestTagConditionsQ7DeletePresentsStoredValue(t *testing.T) {
	t.Parallel()
	stored := []Tag{{"env", "prod"}}
	got := deleteRequestTags(stored, []string{"env", "gone"})
	want := []authz.RequestTag{{Key: "env", Value: "prod", HasValue: true}, {Key: "gone"}}
	if !slices.Equal(got, want) {
		t.Errorf("Q7: presented %+v, want %+v", got, want)
	}

	g := newTagRig(t, store.NewMemory())
	v := mustVPC(t, g.e, "q7", "10.0.0.0/16", "env*prod")
	doc := allowIf("vpc:vpcs:deleteTags", "ForAllValues:StringEquals", "g:TagKeys", "env")
	c, out, _ := g.do(t, doc, http.MethodPost, v20Path("/vpcs/"+v.ID+"/tags/action"), `{"action":"delete","tags":[{"key":"env","value":"decoy"}]}`)
	if c != http.StatusNoContent {
		t.Fatalf("Q7: batch delete with a decoy value = %d %s", c, out)
	}
	if tags := storedTagsOf(t, g.e.svc.vpcTags(), v.ID); len(tags) != 0 {
		t.Errorf("Q7: the decoy delete left %v", tags)
	}
}

// R3-2: an overwrite presents the value it replaces as well as the new
// one, so a Deny on the old value fires and an Allow must hold for both.
func TestTagConditionsR3_2OverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	v := mustVPC(t, g.e, "r32", "10.0.0.0/16", "env*prod")
	path := v20Path("/vpcs/" + v.ID + "/tags")
	toDev := `{"tag":{"key":"env","value":"dev"}}`
	if c, _, _ := g.do(t, allowAllDenyIf("vpc:vpcs:createTags", "StringEquals", "g:RequestTag/env", "prod"), http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Deny env=prod = %d", c)
	}
	devOnly := allowIf("vpc:vpcs:createTags", "StringEquals", "g:RequestTag/env", "dev")
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusForbidden {
		t.Errorf("R3-2: env=prod->dev under Allow env=dev = %d", c)
	}
	if c, _, _ := g.do(t, devOnly, http.MethodPost, path+"/action", `{"action":"create","tags":[{"key":"env","value":"dev"}]}`); c != http.StatusForbidden {
		t.Errorf("R3-2: batch env=prod->dev under Allow env=dev = %d", c)
	}
	if got := storedTagsOf(t, g.e.svc.vpcTags(), v.ID); !slices.Equal(got, []Tag{{"env", "prod"}}) {
		t.Errorf("R3-2: tags after denied overwrites = %v", got)
	}
	// The same value is presented once: an Allow for it holds.
	setTags(t, g.e.svc.vpcTags(), v.ID, Tag{"env", "dev"})
	if c, out, _ := g.do(t, devOnly, http.MethodPost, path, toDev); c != http.StatusNoContent {
		t.Errorf("env=dev->dev under Allow env=dev = %d %s", c, out)
	}
}

// Q5: env and ENV both stored give g:ResourceTag/env two values, so an
// Allow on env=dev does not apply.
func TestTagConditionsQ5CaseVariantKeys(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	both := mustVPC(t, g.e, "q5", "10.0.0.0/16", "env*dev", "ENV*prod")
	one := mustVPC(t, g.e, "q5b", "10.1.0.0/16", "env*dev")
	doc := allowIf("vpc:vpcs:createTags", "StringEquals", "g:ResourceTag/env", "dev")
	body := `{"tag":{"key":"k","value":"v"}}`
	if c, _, _ := g.do(t, doc, http.MethodPost, v20Path("/vpcs/"+both.ID+"/tags"), body); c != http.StatusForbidden {
		t.Errorf("Q5: env=dev and ENV=prod = %d", c)
	}
	if c, out, _ := g.do(t, doc, http.MethodPost, v20Path("/vpcs/"+one.ID+"/tags"), body); c != http.StatusNoContent {
		t.Errorf("env=dev alone = %d %s", c, out)
	}
}

// R1-2 style: the lookups resolve a resource from its URN alone (the
// project the gate resolved for the URN's account), not from a request,
// and only read; a lookup leaves Checked() as the route made it.
func TestTagLookupsFromURN(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	fams := taggedFamilies(t, g.e)
	lookups := g.e.svc.TagLookups()
	ctx := context.Background() // no request scope at all
	for i, typ := range []string{"vpc", "subnet", "securityGroup"} {
		u := authz.URN{Service: "vpc", Region: testRegion, Account: tagTestAccount, Type: typ, Path: fams[i].x, ProjectID: testProject}
		f := lookups[authz.SourceOf(u)]
		if f == nil {
			t.Fatalf("no lookup for %v", authz.SourceOf(u))
		}
		tags, found, err := f(ctx, u)
		if err != nil || !found || !slices.Equal(tags, []authz.Tag{{Key: "team", Value: "x"}}) {
			t.Errorf("%s: %v %v %v", typ, tags, found, err)
		}
		for _, path := range []string{"11111111-2222-4333-8444-555555555555", "not-a-uuid", ""} {
			u.Path = path
			if tags, found, err := f(ctx, u); err != nil || found || tags != nil {
				t.Errorf("%s %q: %v %v %v", typ, path, tags, found, err)
			}
		}
		// Another project (as for another region's or account's) finds nothing.
		u.Path, u.ProjectID = fams[i].x, "ffffffffffffffffffffffffffffffff"
		if _, found, err := f(ctx, u); err != nil || found {
			t.Errorf("%s in another project: %v %v", typ, found, err)
		}
	}

	c, _, gate := g.do(t, allowIf("vpc:vpcs:get", "StringEquals", "g:ResourceTag/team", "x"), http.MethodGet, v1Path("/vpcs/"+fams[0].x), "")
	if c != http.StatusOK || !slices.Equal(gate.Checked(), []string{"vpc:vpcs:get"}) {
		t.Errorf("get with a lookup = %d, Checked() = %v", c, gate.Checked())
	}
}

// A lookup source registered twice, by VPC and an extension, is a
// programming error caught at start-up.
func TestTagLookupsDuplicateSourcePanics(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.Extend(dupLookupExt{})
	defer func() {
		if recover() == nil {
			t.Error("a duplicate tag source did not panic")
		}
	}()
	e.svc.TagLookups()
}

type dupLookupExt struct{}

func (dupLookupExt) RoutesV1(chi.Router)  {}
func (dupLookupExt) RoutesV20(chi.Router) {}
func (dupLookupExt) Routes(chi.Router)    {}
func (dupLookupExt) Quotas(context.Context, Tenant) ([]QuotaResource, error) {
	return nil, nil
}
func (dupLookupExt) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{{Service: "vpc", Type: "vpc"}: nil}
}

// casHook runs before once before the next compare-and-swap: a write
// that lands between a tag write's check and its act.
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
	v := mustVPC(t, g.e, "r35", "10.0.0.0/16", "env*dev")
	fam := g.e.svc.vpcTags()
	doc := allowIf("vpc:vpcs:createTags", "StringEquals", "g:ResourceTag/env", "dev")
	path := v20Path("/vpcs/" + v.ID + "/tags")

	hook.set(func() { setTags(t, fam, v.ID, Tag{"env", "prod"}) })
	c, _, gate := g.do(t, doc, http.MethodPost, path, `{"tag":{"key":"team","value":"x"}}`)
	if c != http.StatusForbidden {
		t.Errorf("R3-5: write after env became prod = %d", c)
	}
	if got := gate.Checked(); !slices.Equal(got, []string{"vpc:vpcs:createTags", "vpc:vpcs:createTags"}) {
		t.Errorf("R3-5: checks = %v, want one per version", got)
	}
	if got := storedTagsOf(t, fam, v.ID); !slices.Equal(got, []Tag{{"env", "prod"}}) {
		t.Errorf("R3-5: tags = %v", got)
	}

}

// Q1: a classic (1.1) policy with a tag condition sees no tags.
func TestTagConditionsQ1ClassicSeesNoTags(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	v := mustVPC(t, g.e, "q1", "10.0.0.0/16", "env*dev")
	classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:createTags"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev"]}}}]}`
	if c, _, _ := g.do(t, classic, http.MethodPost, v20Path("/vpcs/"+v.ID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); c != http.StatusForbidden {
		t.Errorf("Q1: classic Allow on env=dev = %d", c)
	}
	if c, out, _ := g.do(t, allowIf("vpc:vpcs:createTags", "StringEquals", "g:ResourceTag/env", "dev"), http.MethodPost,
		v20Path("/vpcs/"+v.ID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); c != http.StatusNoContent {
		t.Errorf("5.0 Allow on env=dev = %d %s", c, out)
	}
}

// Rule H: a body that cannot be decoded, or exceeds a count limit, is
// still checked (with no tags) before its 400.
func TestTagConditionsRuleHChecksBeforeRefusing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	v := mustVPC(t, g.e, "rh", "10.0.0.0/16")
	path := v20Path("/vpcs/" + v.ID + "/tags")
	many := make([]map[string]string, maxBatchTags+1)
	for i := range many {
		many[i] = map[string]string{"key": fmt.Sprintf("k%d", i), "value": "v"}
	}
	over, _ := json.Marshal(map[string]any{"action": "create", "tags": many})
	for name, tc := range map[string]struct{ path, body string }{
		"batch over the count":   {path + "/action", string(over)},
		"batch undecodable":      {path + "/action", `{"action":`},
		"single undecodable":     {path, `{"tag":`},
		"single without a tag":   {path, `{}`},
		"vpc create undecodable": {v1Path("/vpcs"), `[`},
		"subnet create empty":    {v1Path("/subnets"), `{}`},
		"rule create empty":      {v3Path("/security-group-rules"), `{}`},
	} {
		c, _, gate := g.do(t, "", http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden || len(gate.Checked()) == 0 {
			t.Errorf("%s with no permissions = %d, checked %v", name, c, gate.Checked())
		}
		if c, out, _ := g.do(t, allowAllVPC, http.MethodPost, tc.path, tc.body); c != http.StatusBadRequest {
			t.Errorf("%s allowed = %d %s", name, c, out)
		}
	}
}

// Every action VPC covers is in the tag-key table, with the keys tested.
func TestTagKeysCoveredAreInTable(t *testing.T) {
	t.Parallel()
	for _, a := range TagKeysCovered {
		tk := actions.TagKeysOf(a)
		if len(tk.ResourceTag) == 0 && !tk.RequestTag && !tk.Keys {
			t.Errorf("%s has no tag keys", a)
		}
	}
}

// R5-2 (R3-1 end to end): vpc:vpcs:create and vpc:securityGroups:create
// list no type for g:ResourceTag, so a tag-confined Allow grants neither.
func TestTagConditionsR3_1CreateWithoutResourceTagKeys(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	doc := allowIf("vpc:*:*", "StringEquals", "g:ResourceTag/env", "dev")
	if c, _, _ := g.do(t, doc, http.MethodPost, v1Path("/vpcs"), `{"vpc":{"name":"v","cidr":"10.9.0.0/16","tags":["env*dev"]}}`); c != http.StatusForbidden {
		t.Errorf("R3-1: vpcs:create under a g:ResourceTag Allow = %d", c)
	}
	if c, _, _ := g.do(t, doc, http.MethodPost, v3Path("/security-groups"), `{"security_group":{"name":"sg","tags":[{"key":"env","value":"dev"}]}}`); c != http.StatusForbidden {
		t.Errorf("R3-1: securityGroups:create under a g:ResourceTag Allow = %d", c)
	}
}

// R5-5: g:TagKeys holds the keys as sent, so StringEquals on "env"
// refuses ENV and StringEqualsIgnoreCase allows it.
func TestTagConditionsTagKeysKeepCase(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	body := `{"vpc":{"name":"v","cidr":"10.9.0.0/16","tags":["ENV*dev"]}}`
	exact := allowIf("vpc:vpcs:create", "ForAllValues:StringEquals", "g:TagKeys", "env")
	if c, _, _ := g.do(t, exact, http.MethodPost, v1Path("/vpcs"), body); c != http.StatusForbidden {
		t.Errorf("ENV under StringEquals env = %d", c)
	}
	folded := allowIf("vpc:vpcs:create", "ForAllValues:StringEqualsIgnoreCase", "g:TagKeys", "env")
	if c, out, _ := g.do(t, folded, http.MethodPost, v1Path("/vpcs"), body); c != http.StatusOK {
		t.Errorf("ENV under StringEqualsIgnoreCase env = %d %s", c, out)
	}
}
