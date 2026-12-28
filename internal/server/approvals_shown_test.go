package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// Whatever changes the digest must change what a person reads. A field
// added to Request or Identity fails here until it is in both.
func TestEverythingBoundIsShown(t *testing.T) {
	t.Parallel()
	base := func() approval.Request {
		return approval.Request{
			Identity: approval.Identity{AccountID: "a", AgencyID: "g", UserID: "u", Lineage: []string{"x/y/z"}, RootKey: "K", RootUserID: "u"},
			Service:  "obs", Region: "r", Method: "PUT", Path: "/p", Bucket: "b", RawQuery: "a=1&a=2",
			Header: http.Header{"X-Obs-Copy-Source": {"/s/1", "/s/2"}, "X-Subject-Token": {"t"}, "X-Auth-Token": {"t"}}, Body: []byte(`{"password":"a","n":1}`),
		}
	}
	changes := map[string][]func(*approval.Request){
		"Service": {func(r *approval.Request) { r.Service = "x" }}, "Region": {func(r *approval.Request) { r.Region = "x" }},
		"Method": {func(r *approval.Request) { r.Method = "POST" }}, "Path": {func(r *approval.Request) { r.Path = "/%70" }},
		"Bucket":   {func(r *approval.Request) { r.Bucket = "x" }},
		"RawQuery": {func(r *approval.Request) { r.RawQuery = "a=2&a=1" }, func(r *approval.Request) { r.RawQuery = "a=1&%61=2" }},
		"Header": {
			func(r *approval.Request) { r.Header["X-Obs-Copy-Source"] = []string{"/s/2", "/s/1"} },
			func(r *approval.Request) { r.Header.Set("X-New", "") },
			func(r *approval.Request) { r.Header.Set("X-Subject-Token", "other") },
			func(r *approval.Request) { r.Header.Set("X-Auth-Token", "other") },
		},
		"Body": {
			func(r *approval.Request) { r.Body = []byte(`{"password":"b","n":1}`) },
			func(r *approval.Request) { r.Body = []byte("<Delete><Key>1</Key></Delete>") },
			func(r *approval.Request) { r.Body = []byte("\x00") }, func(r *approval.Request) { r.Body = nil },
		},
		"ByToken":             {func(r *approval.Request) { r.ByToken = true }},
		"Identity.AccountID":  {func(r *approval.Request) { r.Identity.AccountID = "x" }},
		"Identity.AgencyID":   {func(r *approval.Request) { r.Identity.AgencyID = "x" }},
		"Identity.UserID":     {func(r *approval.Request) { r.Identity.UserID = "x" }},
		"Identity.Lineage":    {func(r *approval.Request) { r.Identity.Lineage = nil }},
		"Identity.RootKey":    {func(r *approval.Request) { r.Identity.RootKey = "x" }},
		"Identity.RootUserID": {func(r *approval.Request) { r.Identity.RootUserID = "x" }},
		"Identity.Session":    {func(r *approval.Request) { r.Identity.Session[0]++ }},
	}
	names := func(typ reflect.Type, prefix string) (out []string) {
		for i := range typ.NumField() {
			if n := prefix + typ.Field(i).Name; n != "Identity" {
				out = append(out, n)
			}
		}
		return out
	}
	fields := append(names(reflect.TypeFor[approval.Request](), ""), names(reflect.TypeFor[approval.Identity](), "Identity.")...)
	shown := func(r approval.Request) string {
		b, err := json.Marshal(detailsOf(approval.Approval{Request: r, Headers: r.ShownHeaders()}))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if text := shown(base()); strings.Contains(text, `"t"`) || strings.Contains(text, `"password":"a"`) {
		t.Errorf("a secret is shown: %s", text)
	}
	// A session made from a password's token has its root key, and signs.
	one, two := base(), base()
	one.Identity.RootKey, two.Identity.RootKey = identity.RootPassword, identity.RootPassword
	two.Header.Set("X-Auth-Token", "other")
	if one.Digest() == two.Digest() {
		t.Error("a signed request's X-Auth-Token is not bound")
	}
	if one.ByToken, two.ByToken = true, true; one.Digest() != two.Digest() {
		t.Error("the token that a request signs in with is bound: a new one asks again")
	}
	for _, f := range fields {
		if len(changes[f]) == 0 {
			t.Errorf("%s: no change is tested", f)
		}
		for i, change := range changes[f] {
			r := base()
			change(&r)
			if r.Digest() == base().Digest() {
				t.Errorf("%s %d is not bound", f, i)
			}
			if shown(r) == shown(base()) {
				t.Errorf("%s %d is bound and not shown", f, i)
			}
		}
	}
}

// Headers a service reads must be bound. It fails on one that the digest
// leaves out, unless it is listed with the reason why that is safe.
func TestServicesReadOnlyBoundHeaders(t *testing.T) {
	t.Parallel()
	safe := map[string]string{
		"X-Amz-Content-Sha256": "an upload in signed chunks is refused, and any other value is only the signature's",
	}
	read := 0
	err := filepath.WalkDir("../services", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || len(c.Args) != 1 {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Get" && sel.Sel.Name != "Values" {
				return true
			}
			h, ok := sel.X.(*ast.SelectorExpr)
			lit, isLit := c.Args[0].(*ast.BasicLit)
			if !ok || h.Sel.Name != "Header" || !isLit {
				return true
			}
			name, _ := strconv.Unquote(lit.Value)
			name = http.CanonicalHeaderKey(name)
			read++
			if len(approval.Request{Header: http.Header{name: {"x"}}}.ShownHeaders()) == 0 && safe[name] == "" {
				t.Errorf("%s reads %s, which an approval does not bind", p, name)
			}
			return true
		})
		return nil
	})
	if err != nil || read == 0 {
		t.Fatalf("%d headers read: %v", read, err)
	}
}

func TestEveryTargetKindIsDecided(t *testing.T) {
	t.Parallel()
	for _, a := range actions.All() {
		if a.Resource == "" {
			continue
		}
		service, _, _ := strings.Cut(a.Name, ":")
		k := service + ":" + a.Resource
		_, no := noTargetKinds[k]
		if _, ok := targetKinds[k]; ok == no {
			t.Errorf("%s: put it into targetKinds or noTargetKinds", k)
		}
	}
	for _, m := range []map[string]bool{keysOf(creates), keysOf(notApprovable), keysOf(listed)} {
		for name := range m {
			if _, ok := actions.Lookup(name); !ok {
				t.Errorf("no action %s", name)
			}
		}
	}
	for name := range notApprovable {
		if _, ok := creates[name]; ok {
			t.Errorf("%s is in creates and in notApprovable", name)
		}
	}
	for name, names := range creates {
		if names == "" {
			t.Errorf("%s: say what else its request names, and how", name)
		}
	}
}

func keysOf(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// routeOf is the context of a request whose route has these parameters:
// name, value, name, value.
func routeOf(kv ...string) context.Context {
	rc := chi.NewRouteContext()
	for i := 0; i < len(kv); i += 2 {
		rc.URLParams.Add(kv[i], kv[i+1])
	}
	return context.WithValue(context.Background(), chi.RouteCtxKey, rc)
}

func TestLookUpGoesByType(t *testing.T) {
	t.Parallel()
	snap := inventory.Snapshot{Resources: []inventory.Resource{
		{Type: inventory.OBSBuckets, ID: "orders", Name: "orders", RegionID: "r", Created: time.Unix(1, 0)},
		{Type: inventory.KPSKeypairs, ID: "orders", Name: "orders", AccountID: "a", RegionID: "r", Created: time.Unix(2, 0)},
		{Type: inventory.CSMSSecrets, ID: "s-1", Name: "orders", AccountID: "a", RegionID: "r", Created: time.Unix(3, 0)},
		{Type: inventory.IAMAgencies, ID: "g-1", Name: "orders", AccountID: "a", RegionID: inventory.GlobalRegion, Created: time.Unix(4, 0)},
	}}
	for urn, want := range map[string]int64{
		"obs:::bucket:orders": 1, "kps:r:a:SSHKeyPair:orders": 2, "csms:r:a:secretName:orders": 3, "iam::a:agency:team/orders": 4,
		"kms:r:a:KeyId:orders": 0, "iam::b:agency:orders": 0,
	} {
		got, err := pinTargets(context.Background(), snap, "a", []approval.Target{{Action: "a:b:c", URN: urn}})
		if want == 0 {
			if !errors.Is(err, approval.ErrMissing) {
				t.Errorf("%q: %+v %v, want missing", urn, got, err)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0].Created.Unix() != want {
			t.Errorf("%q: %+v %v", urn, got, err)
		}
	}
}

// A resource made again under the same name, whatever its type, is
// another target; one that is gone is none.
func TestMadeAgainIsAnotherTarget(t *testing.T) {
	t.Parallel()
	at := func(k targetKind, n int64) inventory.Snapshot {
		r := inventory.Resource{Type: k.Type, ID: "x", Name: "x", AccountID: "a", RegionID: "r", Created: time.Unix(0, n)}
		if k.ByName {
			r.ID = fmt.Sprint("id-", n)
		}
		if k.In != (inventory.Type{}) {
			r.Relations = []inventory.Ref{{Relation: inventory.IsContainedIn, Type: k.In, ID: "holder"}}
		}
		return inventory.Snapshot{Resources: []inventory.Resource{r}}
	}
	for kind, k := range targetKinds {
		service, typ, _ := strings.Cut(kind, ":")
		path := "x"
		if k.In != (inventory.Type{}) {
			path = "holder/x" // as its routes have it: TestURNsThatNameTheirHolder
		}
		ts := []approval.Target{{Action: "a:b:c", URN: service + ":r:a:" + typ + ":" + path}}
		one, err1 := pinTargets(context.Background(), at(k, 1), "a", ts)
		two, err2 := pinTargets(context.Background(), at(k, 2), "a", ts)
		if err1 != nil || err2 != nil || !one[0].Found {
			t.Fatalf("%s: %+v %v %v", kind, one, err1, err2)
		}
		if reflect.DeepEqual(one, two) {
			t.Errorf("%s: made again, and still the same target", kind)
		}
		if _, err := pinTargets(context.Background(), inventory.Snapshot{}, "a", ts); !errors.Is(err, approval.ErrMissing) {
			t.Errorf("%s: gone: %v", kind, err)
		}
	}
}

// A pool's member is found by its own ID, and only in that pool.
func TestMemberIsFoundInItsPool(t *testing.T) {
	t.Parallel()
	snap := inventory.Snapshot{Resources: []inventory.Resource{
		{Type: inventory.ELBPools, ID: "p1", AccountID: "a", RegionID: "r"},
		{Type: inventory.ELBPools, ID: "p2", AccountID: "a", RegionID: "r"},
		{Type: inventory.ELBMembers, ID: "m1", AccountID: "a", RegionID: "r", Relations: []inventory.Ref{{Relation: inventory.IsContainedIn, Type: inventory.ELBPools, ID: "p1"}}},
	}}
	for path, want := range map[string]error{
		"p1/m1": nil, "p2/m1": approval.ErrMissing, "p1/m2": approval.ErrMissing, "/m1": approval.ErrMissing,
		"m1": approval.ErrMissing, "p1/": approval.ErrMissing, "p1/m1/m1": approval.ErrMissing,
	} {
		got, err := pinTargets(context.Background(), snap, "a", []approval.Target{{Action: "elb:members:delete", URN: "elb:r:a:member:" + path}})
		if !errors.Is(err, want) || err == nil && (len(got) != 1 || got[0].ID != "m1") {
			t.Errorf("%q: %+v, %v, want %v", path, got, err, want)
		}
	}
}

// What is not tied to one resource that exists cannot be approved.
func TestUnclearTargetFailsClosed(t *testing.T) {
	t.Parallel()
	secret := func(id, project string) inventory.Resource {
		return inventory.Resource{Type: inventory.CSMSSecrets, ID: id, Name: "db", AccountID: "a", RegionID: "r", ProjectID: project}
	}
	snap := inventory.Snapshot{Resources: []inventory.Resource{
		secret("s-1", "p1"), secret("s-2", "p2"),
		{Type: inventory.IAMGroups, ID: "g-1", Name: "ops", AccountID: "a"}, {Type: inventory.IAMUsers, ID: "u-1", Name: "ann", AccountID: "a"},
		{Type: inventory.IAMUsers, ID: "u-2", Name: "bob", AccountID: "b"}, {Type: inventory.IAMAgencies, ID: "g-2", Name: "ops", AccountID: "b"},
		{Type: inventory.OBSBuckets, ID: "b", Name: "b", RegionID: "r"},
		{Type: inventory.SMNTopics, ID: "t", Name: "alerts", AccountID: "a", RegionID: "r"},
		{Type: inventory.NATSNATRules, ID: "s", AccountID: "a", RegionID: "r"},
		{Type: inventory.EIPPublicIPs, ID: "e-1", Name: "203.0.113.10", AccountID: "a", RegionID: "r"},
	}}
	object := approval.Target{Action: "obs:object:deleteObject", URN: "obs:::object:b/k"}
	current := approval.Target{For: object.Action, Of: object.URN, Effect: approval.EffectDeleted, Hash: "1"}
	for name, tt := range map[string]struct {
		ctx  context.Context
		ts   []approval.Target
		want error
		ids  string
	}{
		"two projects":             {routeOf(), []approval.Target{{Action: "csms:secret:delete", URN: "csms:r:a:secretName:db"}}, approval.ErrUnclear, ""},
		"the call's own project":   {routeOf("project_id", "p2"), []approval.Target{{Action: "csms:secret:delete", URN: "csms:r:a:secretName:db"}}, nil, "s-2"},
		"an unknown type":          {routeOf(), []approval.Target{{Action: "a:b:c", URN: "new:r:a:thing:x"}}, approval.ErrUnclear, ""},
		"a type with no reason":    {routeOf(), []approval.Target{{Action: "a:b:c", URN: "smn:r:a:application:x"}}, approval.ErrUnclear, ""},
		"an object":                {routeOf(), []approval.Target{object}, approval.ErrUnclear, ""},
		"an object, pinned":        {routeOf(), []approval.Target{object, current}, nil, ",,b"},
		"another object's pin":     {routeOf(), []approval.Target{object, {For: object.Action, Of: "obs:::object:b/other", Hash: "1"}}, approval.ErrUnclear, ""},
		"a name in the body":       {routeOf("project_id", "p1"), []approval.Target{{Action: "kps:SSHKeyPair:exportPrivateKey"}}, approval.ErrUnclear, ""},
		"a name in the query":      {routeOf("project_id", "p1"), []approval.Target{{Action: "cts:tracker:delete"}}, approval.ErrUnclear, ""},
		"every resource":           {routeOf("project_id", "p1"), []approval.Target{{Action: "vpc:vpcs:list", URN: "vpc:r:a:vpc:*"}}, approval.ErrUnclear, ""},
		"every parent, beside one": {routeOf("project_id", "p2"), []approval.Target{{Action: "csms:secret:delete", URN: "csms:r:a:secretName:db"}, {Action: "csms:secret:delete", URN: "csms:r:a:secretName:*"}}, nil, "s-2,"},
		"no route":                 {context.Background(), []approval.Target{{Action: "iam:users:delete"}}, approval.ErrUnclear, ""},
		"an unknown parameter":     {routeOf("user_id", "u-1", "colour", "red"), []approval.Target{{Action: "iam:users:delete"}}, approval.ErrUnclear, ""},
		"an ID in the route":       {routeOf("user_id", "u-1"), []approval.Target{{Action: "iam:users:delete"}}, nil, "u-1"},
		"two IDs in the route":     {routeOf("group_id", "g-1", "user_id", "u-1"), []approval.Target{{Action: "iam:groups:addUser"}}, nil, "g-1,u-1"},
		"another account's ID":     {routeOf("user_id", "u-2"), []approval.Target{{Action: "iam:users:delete"}}, approval.ErrMissing, ""},
		"another account's too":    {routeOf("group_id", "g-1", "user_id", "u-2"), []approval.Target{{Action: "iam:groups:addUser"}}, approval.ErrMissing, ""},
		"no account, theirs":       {routeOf(), []approval.Target{{Action: "iam:users:delete", URN: "iam:::user:bob"}}, approval.ErrMissing, ""},
		"no account, mine":         {routeOf(), []approval.Target{{Action: "iam:users:delete", URN: "iam:::user:ann"}}, nil, "u-1"},
		"a foreign agency":         {routeOf(), []approval.Target{{Action: "sts:agencies:assume", URN: "iam::b:agency:ops"}}, nil, "g-2"},
		"a foreign one of nothing": {routeOf(), []approval.Target{{Action: "sts:agencies:assume", URN: "iam::b:agency:off"}}, nil, ""},
		"my own agency of nothing": {routeOf(), []approval.Target{{Action: "sts:agencies:assume", URN: "iam::a:agency:off"}}, approval.ErrMissing, ""},
		"an ID of nothing":         {routeOf("group_id", "g-1", "user_id", "u-9"), []approval.Target{{Action: "iam:groups:addUser"}}, approval.ErrMissing, ""},
		"something new":            {routeOf("project_id", "p1"), []approval.Target{{Action: "vpc:vpcs:create", URN: "vpc:r:a:vpc:*"}}, nil, ""},
		"something new, by name":   {routeOf(), []approval.Target{{Action: "obs:bucket:createBucket", URN: "obs:::bucket:new"}}, nil, ""},
		"a name, pinned by hash":   {routeOf("project_id", "p1"), []approval.Target{{Action: "kps:SSHKeyPair:bind"}, {For: "kps:SSHKeyPair:bind", Hash: "1"}}, nil, ","},
		"a key pair bind":          {routeOf(), []approval.Target{{Action: "kps:SSHKeyPair:bind", URN: "kps:r:a:SSHKeyPair:k"}}, approval.ErrUnclear, ""},
		"a publish, pinned":        {routeOf(), []approval.Target{{Action: "smn:topic:publish", URN: "smn:r:a:topic:t"}, {For: "smn:topic:publish", Of: "smn:r:a:topic:t", URN: "smn:r:a:topic:t", Effect: approval.EffectUses, ID: "t", Hash: "1"}}, nil, "t,t"},
		"a publish, unpinned":      {routeOf(), []approval.Target{{Action: "smn:topic:publish", URN: "smn:r:a:topic:t"}, {For: "smn:topic:publish", Of: "smn:r:a:topic:t"}}, approval.ErrUnclear, ""},
		"a publish, missing topic": {routeOf(), []approval.Target{{Action: "smn:topic:publish", URN: "smn:r:a:topic:missing"}}, approval.ErrMissing, ""},
		"a NAT rule, pinned":       {routeOf(), []approval.Target{{Action: "nat:snatRules:update", URN: "nat:r:a:snatRule:s"}, {Action: "eip:publicIps:associateInstance", For: "nat:snatRules:update", Of: "nat:r:a:snatRule:s", URN: "vpc:r:a:publicip:e-1", Effect: approval.EffectAttached, ID: "e-1"}}, nil, "s,e-1"},
		"a NAT rule, unpinned":     {routeOf(), []approval.Target{{Action: "nat:snatRules:update", URN: "nat:r:a:snatRule:s"}, {Action: "eip:publicIps:associateInstance", For: "nat:snatRules:update", Of: "nat:r:a:snatRule:s"}}, approval.ErrUnclear, ""},
		"a NAT rule, missing":      {routeOf(), []approval.Target{{Action: "nat:snatRules:update", URN: "nat:r:a:snatRule:missing"}}, approval.ErrMissing, ""},
		"a dependent, by hash":     {routeOf(), []approval.Target{{For: "a:b:c", URN: "new:r:a:thing:x", Hash: "1"}}, nil, ""},
		"a dependent, not pinned":  {routeOf(), []approval.Target{{For: "a:b:c", Hash: ""}}, approval.ErrUnclear, ""},
		"a dependent":              {routeOf(), []approval.Target{{For: "a:b:c", URN: "iam::a:user:ann"}}, nil, "u-1"},
		"a dependent of nothing":   {routeOf(), []approval.Target{{For: "a:b:c", URN: "iam::a:user:bob"}}, approval.ErrMissing, ""},
		"a refused one":            {routeOf(), []approval.Target{{Action: object.Action, URN: object.URN, Refused: true}}, nil, ""},
	} {
		got, err := pinTargets(tt.ctx, snap, "a", tt.ts)
		var ids []string
		for _, g := range got {
			ids = append(ids, g.ID)
		}
		if !errors.Is(err, tt.want) || err == nil && strings.Join(ids, ",") != tt.ids {
			t.Errorf("%s: %v %v, want %v %v", name, ids, err, tt.ids, tt.want)
		}
	}
}

// An unnamed read-only check stays part of a call only next to at least one
// pinned target of the same call. Any other unnamed check stays ErrUnclear.
func TestReadOnlyUnnamedTargetLimits(t *testing.T) {
	t.Parallel()
	snap := inventory.Snapshot{Resources: []inventory.Resource{
		{Type: inventory.KMSKeys, ID: "k-1", Name: "key1", AccountID: "a", RegionID: "r", Created: time.Unix(1, 0)},
		{Type: inventory.KPSKeypairs, ID: "kp-1", Name: "kp-1", AccountID: "a", RegionID: "r", Created: time.Unix(2, 0)},
		{Type: inventory.OBSBuckets, ID: "b", Name: "b", RegionID: "r", Created: time.Unix(3, 0)},
	}}
	pinnedKey := approval.Target{Action: "kms:cmk:createDataKey", URN: "kms:r:a:KeyId:k-1"}
	listKMS := approval.Target{Action: "kms:cmk:list", URN: "kms:r:a:KeyId:*"}
	readKMS := approval.Target{Action: "kms:cmk:get", URN: "kms:r:a:KeyId:*"}
	createKP := approval.Target{Action: "kps:SSHKeyPair:create", URN: "kps:r:a:SSHKeyPair:kp-new"}

	for name, tt := range map[string]struct {
		ts        []approval.Target
		want      error
		wantCount int
	}{
		"list next to create and pinned key": {
			ts: []approval.Target{createKP, pinnedKey, listKMS}, wantCount: 3,
		},
		"list before pinned key": {
			ts: []approval.Target{listKMS, pinnedKey}, wantCount: 2,
		},
		"read next to pinned key": {
			ts: []approval.Target{pinnedKey, readKMS}, wantCount: 2,
		},
		"list empty urn next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "kms:cmk:list"}}, wantCount: 2,
		},
		"list alone": {
			ts: []approval.Target{listKMS}, want: approval.ErrUnclear,
		},
		"two lists with no pinned target": {
			ts: []approval.Target{listKMS, {Action: "vpc:vpcs:list", URN: "vpc:r:a:vpc:*"}}, want: approval.ErrUnclear,
		},
		"list next to create only": {
			ts: []approval.Target{createKP, listKMS}, want: approval.ErrUnclear,
		},
		"list next to wildcard create only": {
			ts: []approval.Target{{Action: "vpc:vpcs:create", URN: "vpc:r:a:vpc:*"}, listKMS}, want: approval.ErrUnclear,
		},
		"list next to refused target only": {
			ts: []approval.Target{{Action: "kms:cmk:createDataKey", URN: "kms:r:a:KeyId:k-1", Refused: true}, listKMS}, want: approval.ErrUnclear,
		},
		"write unnamed next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "kps:SSHKeyPair:delete", URN: "kps:r:a:SSHKeyPair:*"}}, want: approval.ErrUnclear,
		},
		"tagging unnamed next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "kms:cmk:createTags", URN: "kms:r:a:KeyId:*"}}, want: approval.ErrUnclear,
		},
		"permission unnamed next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "iam:policies:attachUserPolicyV5"}}, want: approval.ErrUnclear,
		},
		"unknown unnamed action next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "unknown:thing:list", URN: "unknown:r:a:thing:*"}}, want: approval.ErrUnclear,
		},
		"dependent read-only unnamed without hash": {
			ts: []approval.Target{pinnedKey, {For: "kps:SSHKeyPair:create", Action: "kms:cmk:list", URN: "kms:r:a:KeyId:*"}}, want: approval.ErrUnclear,
		},
		"read naming missing key next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "kms:cmk:get", URN: "kms:r:a:KeyId:missing"}}, want: approval.ErrMissing,
		},
		"read unpinned obs object next to pinned key": {
			ts: []approval.Target{pinnedKey, {Action: "obs:object:getObject", URN: "obs:::object:b/k"}}, want: approval.ErrUnclear,
		},
	} {
		got, err := pinTargets(routeOf("project_id", "p1"), snap, "a", tt.ts)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v (got %+v)", name, err, tt.want, got)
			continue
		}
		if err == nil {
			if len(got) != tt.wantCount {
				t.Errorf("%s: len(got) = %d, want %d (%+v)", name, len(got), tt.wantCount, got)
			}
		}
	}
}

// obs:bucket:putEncryptionConfiguration on a bucket that does not exist yet is
// approvable only alongside obs:bucket:createBucket of the exact same URN.
func TestOBSCreateBucketEncryptionCoTarget(t *testing.T) {
	t.Parallel()
	snap := inventory.Snapshot{Resources: []inventory.Resource{
		{Type: inventory.OBSBuckets, ID: "existing", Name: "existing", RegionID: "r", Created: time.Unix(1, 0)},
	}}
	createNew := approval.Target{Action: "obs:bucket:createBucket", URN: "obs:::bucket:new-bkt"}
	putEncNew := approval.Target{Action: "obs:bucket:putEncryptionConfiguration", URN: "obs:::bucket:new-bkt"}

	for name, tt := range map[string]struct {
		ts        []approval.Target
		want      error
		wantCount int
	}{
		"create and putEncryption same URN": {
			ts: []approval.Target{createNew, putEncNew}, wantCount: 2,
		},
		"putEncryption before create same URN": {
			ts: []approval.Target{putEncNew, createNew}, wantCount: 2,
		},
		"putEncryption alone on missing bucket": {
			ts: []approval.Target{putEncNew}, want: approval.ErrMissing,
		},
		"putEncryption on different bucket URN": {
			ts: []approval.Target{createNew, {Action: "obs:bucket:putEncryptionConfiguration", URN: "obs:::bucket:other-bkt"}}, want: approval.ErrMissing,
		},
		"putEncryption with refused createBucket": {
			ts: []approval.Target{{Action: "obs:bucket:createBucket", URN: "obs:::bucket:new-bkt", Refused: true}, putEncNew}, want: approval.ErrMissing,
		},
		"dependent putEncryption on new bucket": {
			ts: []approval.Target{createNew, {For: "obs:bucket:createBucket", Action: "obs:bucket:putEncryptionConfiguration", URN: "obs:::bucket:new-bkt"}}, want: approval.ErrMissing,
		},
		"other bucket action beside createBucket": {
			ts: []approval.Target{createNew, {Action: "obs:bucket:deleteBucket", URN: "obs:::bucket:new-bkt"}}, want: approval.ErrMissing,
		},
		"wildcard putEncryption beside wildcard createBucket": {
			ts: []approval.Target{{Action: "obs:bucket:createBucket", URN: "obs:::bucket:*"}, {Action: "obs:bucket:putEncryptionConfiguration", URN: "obs:::bucket:*"}}, want: approval.ErrUnclear,
		},
		"putEncryption on existing bucket alone": {
			ts: []approval.Target{{Action: "obs:bucket:putEncryptionConfiguration", URN: "obs:::bucket:existing"}}, wantCount: 1,
		},
	} {
		got, err := pinTargets(routeOf(), snap, "a", tt.ts)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v (got %+v)", name, err, tt.want, got)
			continue
		}
		if err == nil && len(got) != tt.wantCount {
			t.Errorf("%s: len(got) = %d, want %d (%+v)", name, len(got), tt.wantCount, got)
		}
	}
}
