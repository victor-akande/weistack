package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// Tag condition keys at the gate (#178). Each case names the design
// review finding it guards, where there is one.

// tagWorld is a gate whose principal holds doc, with lookups that
// count their calls.
type tagWorld struct {
	t     *testing.T
	doc   string
	tags  map[string][]Tag // by URN
	err   error
	calls []URN
	gate  *Gate
}

func newTagWorld(t *testing.T, doc string) *tagWorld {
	w := &tagWorld{t: t, doc: doc, tags: map[string][]Tag{}}
	lookup := func(_ context.Context, u URN) ([]Tag, bool, error) {
		w.calls = append(w.calls, u)
		if w.err != nil {
			return nil, false, w.err
		}
		urn := u.Service + ":" + u.Region + ":" + u.Account + ":" + u.Type + ":" + u.Path
		tags, ok := w.tags[urn]
		return tags, ok, nil
	}
	w.gate = NewGate(GateOptions{
		Principal: identity.Principal{UserID: "u1", UserName: "alice", AccountID: "acct"},
		Account:   "acct", Provider: &fakeProvider{grants: Grants{Sources: mustPolicy(t, doc)}}, Now: time.Now(),
		ResourceTags: map[TagSource]TagLookup{
			{"vpc", "vpc"}: lookup, {"vpc", "subnet"}: lookup, {"vpc", "publicip"}: lookup, {"kms", "keyid"}: lookup,
		},
		ProjectOf: func(account, region string) string { return account + "-" + region },
	})
	return w
}

// do runs one checking handler as service svc and returns the status.
func (w *tagWorld) do(svc string, check func(r *http.Request) error) int {
	h := chi.NewRouter()
	h.Use(Service(ServiceOptions{Name: svc, Style: apierr.StyleFlat}))
	h.With(Defer()).Post("/v1/{project_id}/x", func(rw http.ResponseWriter, r *http.Request) {
		if err := check(r); err != nil {
			apierr.Write(rw, r, apierr.StyleFlat, err)
			return
		}
		rw.WriteHeader(http.StatusOK)
	})
	return serve(h, w.gate, http.MethodPost, "/v1/proj/x").Code
}

const allowTeamX = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*","eip:*:*","obs:*:*","kms:*:*"],"Resource":["*"],
	"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`

func TestGateLooksUpParentTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	w.tags["vpc:ap-southeast-1:acct:vpc:v1"] = []Tag{{"team", "x"}}
	w.tags["vpc:ap-southeast-1:acct:vpc:v2"] = []Tag{{"Team", "y"}}
	create := func(vpc string) func(*http.Request) error {
		return func(r *http.Request) error {
			return CheckRequest(r, "vpc:subnets:create", Request{Resources: []Resource{{Type: "vpc", Path: vpc}, {Type: "subnet", Path: "*"}}})
		}
	}
	if c := w.do("vpc", create("v1")); c != http.StatusOK {
		t.Errorf("subnet in a team=x VPC = %d", c)
	}
	if c := w.do("vpc", create("v2")); c != http.StatusForbidden {
		t.Errorf("subnet in a Team=y VPC = %d", c)
	}
	if c := w.do("vpc", create("gone")); c != http.StatusForbidden {
		t.Errorf("subnet in a missing VPC = %d (R3-3: not found is absent, so 403)", c)
	}
	// The new subnet ("*") is never looked up.
	for _, u := range w.calls {
		if u.Type == "subnet" {
			t.Errorf("looked up the new subnet: %+v", u)
		}
	}
	if !slices.Equal(w.gate.Checked(), []string{"vpc:subnets:create", "vpc:subnets:create", "vpc:subnets:create"}) {
		t.Errorf("lookups changed Checked(): %v", w.gate.Checked())
	}
}

// R2-1: EIP's routes declare vpc, so its URNs are vpc:…:publicip and
// its lookup is found by the URN, not by the action's eip: prefix.
func TestGateEIPUnderVPCURNs(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	w.tags["vpc:ap-southeast-1:acct:publicip:e1"] = []Tag{{"team", "x"}}
	w.tags["vpc:ap-southeast-1:acct:publicip:e2"] = []Tag{{"team", "y"}}
	get := func(id string) func(*http.Request) error {
		return func(r *http.Request) error {
			return Check(r, "eip:publicIps:get", Resource{Type: "publicip", Path: id})
		}
	}
	if c := w.do("vpc", get("e1")); c != http.StatusOK {
		t.Errorf("R2-1: team=x EIP = %d", c)
	}
	if c := w.do("vpc", get("e2")); c != http.StatusForbidden {
		t.Errorf("R2-1: team=y EIP = %d", c)
	}
}

// R1-2: a dependency check finds the KMS key from its URN although its
// scope has no project.
func TestGateDependencyLooksUpByURN(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*","kms:*:*"]},
		{"Effect":"Deny","Action":["kms:cmk:createDataKey"],"Condition":{"StringEquals":{"g:ResourceTag/class":["secret"]}}}]}`)
	key := "kms:ap-southeast-1:acct:KeyId:k1"
	w.tags["kms:ap-southeast-1:acct:KeyId:k1"] = []Tag{{"class", "secret"}}
	c := w.do("obs", func(r *http.Request) error {
		return CheckDependency(r, "kms", "kms:cmk:createDataKey", Resource{URN: key})
	})
	if c != http.StatusForbidden {
		t.Errorf("R1-2: Deny on the key's tag through OBS = %d", c)
	}
	if len(w.calls) != 1 || w.calls[0].Path != "k1" || w.calls[0].Account != "acct" {
		t.Errorf("lookups = %+v", w.calls)
	}
}

// C-2: a resource of another account is refused, never looked up.
func TestGateRefusesAnotherAccountsResource(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	c := w.do("obs", func(r *http.Request) error {
		return CheckDependency(r, "kms", "kms:cmk:createDataKey", Resource{URN: "kms:ap-southeast-1:other:KeyId:k1"})
	})
	if c != http.StatusForbidden || len(w.calls) != 0 {
		t.Errorf("C-2: another account's key = %d, lookups %v", c, w.calls)
	}
	// A parent the handler names by URN, in the request's region and
	// path project but another account: refused before the path's
	// project could be borrowed for it.
	c = w.do("vpc", func(r *http.Request) error {
		return CheckRequest(r, "vpc:subnets:create", Request{Resources: []Resource{{URN: "vpc:ap-southeast-1:other:vpc:v9"}, {Type: "subnet", Path: "*"}}})
	})
	if c != http.StatusForbidden || len(w.calls) != 0 {
		t.Errorf("C-2: another account's parent = %d, lookups %v", c, w.calls)
	}
}

// Review 2 #7: a lookup error refuses; it never reads as untagged.
func TestGateLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]},
		{"Effect":"Deny","Action":["vpc:vpcs:delete"],"Condition":{"StringEquals":{"g:ResourceTag/keep":["true"]}}}]}`)
	w.err = errors.New("store down")
	c := w.do("vpc", func(r *http.Request) error { return Check(r, "vpc:vpcs:delete", Resource{Type: "vpc", Path: "v1"}) })
	if c != http.StatusInternalServerError {
		t.Errorf("lookup error = %d", c)
	}
}

// R2-17: lookups per check are bounded.
func TestGateBoundsLookups(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	res := make([]Resource, MaxTagLookups+1)
	for i := range res {
		res[i] = Resource{Type: "vpc", Path: "v" + strconv.Itoa(i)}
	}
	c := w.do("vpc", func(r *http.Request) error { return Check(r, "vpc:vpcs:delete", res...) })
	if c != http.StatusForbidden || len(w.calls) != MaxTagLookups {
		t.Errorf("R2-17: %d resources = %d after %d lookups", len(res), c, len(w.calls))
	}
}

// R3-5: tags the handler read under its lock are used as given; the gate
// does not call back into the locked service.
func TestGateUsesHandlerTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	c := w.do("vpc", func(r *http.Request) error {
		return CheckRequest(r, "vpc:vpcs:deleteTags", Request{
			Resources: []Resource{{Type: "vpc", Path: "v1", Tags: []Tag{{"team", "x"}}, HasTags: true}},
			Tags:      []RequestTag{{Key: "team", Value: "x", HasValue: true}},
		})
	})
	if c != http.StatusOK || len(w.calls) != 0 {
		t.Errorf("handler tags = %d, lookups %v", c, w.calls)
	}
}

// Request tags: g:RequestTag only for keys with values, g:TagKeys for all,
// and only for actions that list them.
func TestGateRequestTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],
		"Condition":{"StringEquals":{"g:RequestTag/team":["x"]},"ForAllValues:StringEquals":{"g:TagKeys":["team"]}}}]}`)
	tags := func(ts ...RequestTag) func(*http.Request) error {
		return func(r *http.Request) error {
			return CheckRequest(r, "vpc:vpcs:create", Request{Resources: []Resource{{Type: "vpc", Path: "*"}}, Tags: ts})
		}
	}
	if c := w.do("vpc", tags(RequestTag{Key: "team", Value: "x", HasValue: true})); c != http.StatusOK {
		t.Errorf("team=x = %d", c)
	}
	if c := w.do("vpc", tags(RequestTag{Key: "team", Value: "x", HasValue: true}, RequestTag{Key: "env", Value: "p", HasValue: true})); c != http.StatusForbidden {
		t.Errorf("an extra key = %d", c)
	}
	if c := w.do("vpc", tags(RequestTag{Key: "TEAM", Value: "x", HasValue: true}, RequestTag{Key: "team", Value: "y", HasValue: true})); c != http.StatusForbidden {
		t.Errorf("Q5: TEAM=x and team=y = %d", c)
	}
	if c := w.do("vpc", tags()); c != http.StatusForbidden {
		t.Errorf("no tags = %d (the key is absent)", c)
	}
}

// R5-2 (R3-1 at the gate): an action that lists no type for
// g:ResourceTag leaves the key absent for every resource, so a
// tag-confined Allow does not grant it.
func TestGateActionWithoutResourceTagKeys(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	for _, name := range []string{"vpc:vpcs:create", "vpc:securityGroups:create"} {
		c := w.do("vpc", func(r *http.Request) error {
			return CheckRequest(r, name, Request{Resources: []Resource{{Type: "vpc", Path: "*"}, {Type: "securitygroup", Path: "*"}}})
		})
		if c != http.StatusForbidden {
			t.Errorf("R3-1: %s under a team=x Allow = %d", name, c)
		}
	}
	if len(w.calls) != 0 {
		t.Errorf("looked up tags for an action without g:ResourceTag: %v", w.calls)
	}
}

// R5-1: a resource the gate names from the request is looked up in the
// path's project, which need not be the account's own one in the
// region; a resource named by URN uses the account's.
func TestGateLooksUpInThePathsProject(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	w.do("vpc", func(r *http.Request) error { return Check(r, "vpc:vpcs:get", Resource{Type: "vpc", Path: "v1"}) })
	w.do("obs", func(r *http.Request) error {
		return CheckDependency(r, "kms", "kms:cmk:createDataKey", Resource{URN: "kms:ap-southeast-1:acct:KeyId:k1"})
	})
	// A parent the handler names by URN, in the request's region: the
	// path's project too (a NAT rule's subnet).
	w.do("vpc", func(r *http.Request) error {
		return CheckRequest(r, "vpc:subnets:create", Request{Resources: []Resource{{URN: "vpc:ap-southeast-1:acct:vpc:v9"}, {Type: "subnet", Path: "*"}}})
	})
	// The same in another region: the account's project there.
	w.do("vpc", func(r *http.Request) error {
		return CheckRequest(r, "vpc:subnets:create", Request{Resources: []Resource{{URN: "vpc:eu-west-0:acct:vpc:v9"}, {Type: "subnet", Path: "*"}}})
	})
	want := []string{"proj", "acct-ap-southeast-1", "proj", "acct-eu-west-0"}
	if len(w.calls) != len(want) {
		t.Fatalf("R5-1: lookups = %+v", w.calls)
	}
	for i, p := range want {
		if w.calls[i].ProjectID != p {
			t.Errorf("R5-1: lookup %d (%s) in project %q, want %q", i, w.calls[i].Path, w.calls[i].ProjectID, p)
		}
	}
}

// R5-4: lookups are cached for one check only, so a check that runs
// again in the same request (inside a store update) sees new tags.
func TestGateRecheckSeesNewTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]},
		{"Effect":"Deny","Action":["vpc:vpcs:delete"],"Condition":{"StringEquals":{"g:ResourceTag/keep":["true"]}}}]}`)
	urn := "vpc:ap-southeast-1:acct:vpc:v1"
	c := w.do("vpc", func(r *http.Request) error {
		if err := Check(r, "vpc:vpcs:delete", Resource{Type: "vpc", Path: "v1"}); err != nil {
			return err
		}
		w.tags[urn] = []Tag{{"keep", "true"}}
		return Check(r, "vpc:vpcs:delete", Resource{Type: "vpc", Path: "v1"})
	})
	if c != http.StatusForbidden || len(w.calls) != 2 {
		t.Errorf("R5-4: re-check after a retag = %d after %d lookups", c, len(w.calls))
	}
}

// R5-8: when the request presents no resource of a type the action
// lists (an optional parent left out), the keys are absent, not out of
// play, so a tag-conditioned Allow fails.
func TestGateNoListedResourceIsAbsent(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["elb:*:*"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`)
	c := w.do("elb", func(r *http.Request) error {
		return CheckRequest(r, "elb:pools:create", Request{Resources: []Resource{{Type: "pool", Path: "*"}}})
	})
	if c != http.StatusForbidden {
		t.Errorf("R5-8: pool with no listener or load balancer = %d", c)
	}
}

// #219: a denial on request tags says which tags the policy saw, or that
// it saw none; one that does not read them says nothing of tags.
func TestDenialShowsRequestTags(t *testing.T) {
	t.Parallel()
	const doc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],
		"Condition":{"StringEquals":{"g:RequestTag/team":["x"]}}}]}`
	denialOf := func(doc, action string, tags ...RequestTag) *Denial {
		var got *Denial
		g := NewGate(GateOptions{
			Principal: identity.Principal{UserID: "u1", UserName: "alice", AccountID: "acct"},
			Account:   "acct", Provider: &fakeProvider{grants: Grants{Sources: mustPolicy(t, doc)}}, Now: time.Now(),
		})
		h := chi.NewRouter()
		h.Use(Service(ServiceOptions{Name: "vpc", Style: apierr.StyleFlat, Deny: func(d *Denial) *apierr.Error {
			got = d
			return Forbidden(d)
		}}))
		h.With(Defer()).Post("/v1/{project_id}/x", func(rw http.ResponseWriter, r *http.Request) {
			if err := CheckRequest(r, action, Request{Resources: []Resource{{Type: "vpc", Path: "*"}}, Tags: tags}); err != nil {
				apierr.Write(rw, r, apierr.StyleFlat, err)
			}
		})
		serve(h, g, http.MethodPost, "/v1/proj/x")
		return got
	}

	d := denialOf(doc, "vpc:vpcs:create", RequestTag{Key: "Team", Value: "secret-y", HasValue: true})
	if d == nil || d.RequestTags == nil || !slices.Equal(d.RequestTags.Keys, []string{"team"}) || d.RequestTags.None != "" {
		t.Fatalf("a wrong value: %+v", d)
	}
	// C-045-1: never a value, which may be the resource's stored one.
	if raw, _ := json.Marshal(d.RequestTags); strings.Contains(string(raw), "secret-y") {
		t.Fatalf("the explanation shows a tag value: %+v", d.RequestTags)
	}
	if d := denialOf(doc, "vpc:vpcs:create"); d == nil || d.RequestTags == nil || d.RequestTags.None != noRequestTags {
		t.Fatalf("no tags: %+v", d)
	}
	// A policy that does not read request tags: nothing about them.
	if d := denialOf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:get"]}]}`, "vpc:vpcs:create",
		RequestTag{Key: "team", Value: "x", HasValue: true}); d == nil || d.RequestTags != nil {
		t.Fatalf("a policy without tag conditions: %+v", d)
	}
	// Bounded: request text is capped, and never split inside a rune.
	many := make([]RequestTag, maxSeenTags+5)
	for i := range many {
		many[i] = RequestTag{Key: fmt.Sprintf("k%03d", i) + strings.Repeat("é", maxSeenTagBytes), Value: "v", HasValue: true}
	}
	d = denialOf(doc, "vpc:vpcs:create", many...)
	if d == nil || d.RequestTags == nil || !d.RequestTags.Truncated || len(d.RequestTags.Keys) != maxSeenTags {
		t.Fatalf("many tags: %+v", d)
	}
	for _, k := range d.RequestTags.Keys {
		if len(k) > maxSeenTagBytes || !utf8.ValidString(k) {
			t.Fatalf("a key of %d bytes, valid UTF-8 %v", len(k), utf8.ValidString(k))
		}
	}
}
