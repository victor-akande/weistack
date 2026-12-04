package policy

import (
	"fmt"
	"testing"
)

// Tag condition keys (#178). Each case names the design review finding
// it guards, where there is one (.handoff review IDs R*, C*).

const (
	tagVPC    = "vpc:r1:acct:vpc:v1"
	tagSubnet = "vpc:r1:acct:subnet:*"
)

func v5(stmts string) string { return `{"Version":"5.0","Statement":[` + stmts + `]}` }

// subnetCreate is vpc:subnets:create in VPC v1, tagged as given: the
// action lists g:ResourceTag for the VPC only, so the new subnet is out
// of play.
func subnetCreate(vpcTags map[string][]string) Request {
	r := Request{
		Action:    "vpc:subnets:create",
		Resources: []string{tagVPC, tagSubnet},
		Keys:      map[string][]string{},
		OutOfPlay: map[string]bool{tagSubnet: true},
	}
	if vpcTags != nil {
		r.ResourceKeys = map[string]map[string][]string{tagVPC: vpcTags}
	}
	return r
}

func team(v ...string) map[string][]string {
	return map[string][]string{"g:resourcetag/team": v}
}

func TestTagAllowOnParentWithStarResource(t *testing.T) {
	t.Parallel()
	allow := sources(t, v5(`{"Effect":"Allow","Action":["vpc:subnets:create"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`))
	if !Evaluate(subnetCreate(team("x")), allow).Allowed {
		t.Error("allow in a VPC tagged team=x: denied")
	}
	if Evaluate(subnetCreate(team("y")), allow).Allowed {
		t.Error("allow in a VPC tagged team=y: allowed")
	}
	if Evaluate(subnetCreate(nil), allow).Allowed {
		t.Error("allow in an untagged VPC: allowed")
	}
}

func TestTagDenyUnlessOnParent(t *testing.T) {
	t.Parallel()
	srcs := sources(t,
		v5(`{"Effect":"Allow","Action":["vpc:*:*"]}`),
		v5(`{"Effect":"Deny","Action":["vpc:subnets:create"],"Resource":["*"],
			"Condition":{"StringNotEquals":{"g:ResourceTag/team":["x"]}}}`))
	if !Evaluate(subnetCreate(team("x")), srcs).Allowed {
		t.Error("deny unless team=x, VPC team=x: denied (the out-of-play subnet must not trigger the Deny)")
	}
	d := Evaluate(subnetCreate(team("y")), srcs)
	if d.Allowed || !d.Explicit || !d.OnTags {
		t.Errorf("deny unless team=x, VPC team=y: %+v", d)
	}
}

// R3-1: an action that lists g:ResourceTag for no type has no resource
// out of play: the key is absent, so a tag-confined Allow grants nothing
// (no retagging another team's server).
func TestTagActionWithoutResourceTagHasKeyAbsent(t *testing.T) {
	t.Parallel()
	allow := sources(t, v5(`{"Effect":"Allow","Action":["ecs:*:*"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`))
	req := Request{Action: "ecs:cloudServers:batchCreateServerTags", Resources: []string{"ecs:r1:acct:instance:i1"}, Keys: map[string][]string{}}
	if Evaluate(req, allow).Allowed {
		t.Error("R3-1: a tag-confined Allow granted an action without g:ResourceTag")
	}
	// No resource at all: absent too.
	if Evaluate(Request{Action: "ecs:cloudServers:list", Keys: map[string][]string{}}, allow).Allowed {
		t.Error("R3-1: a tag-confined Allow granted a request on no resource")
	}
}

// Q5 A and R3-2: a key with several values must satisfy an Allow with
// every value and a Deny with any one.
func TestTagAmbiguousKey(t *testing.T) {
	t.Parallel()
	vpcGet := func(vals ...string) Request {
		return Request{
			Action: "vpc:vpcs:get", Resources: []string{tagVPC}, Keys: map[string][]string{},
			ResourceKeys: map[string]map[string][]string{tagVPC: {"g:resourcetag/env": vals}},
		}
	}
	allowDev := sources(t, v5(`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev"]}}}`))
	if !Evaluate(vpcGet("dev"), allowDev).Allowed {
		t.Error("env=dev: denied")
	}
	if Evaluate(vpcGet("dev", "prod"), allowDev).Allowed {
		t.Error("Q5: env=dev and ENV=prod passed an Allow for dev only")
	}
	allowBoth := sources(t, v5(`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/env":["dev","prod"]}}}`))
	if !Evaluate(vpcGet("dev", "prod"), allowBoth).Allowed {
		t.Error("an Allow naming both values denied the ambiguous key")
	}
	notProd := sources(t, v5(`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Resource":["*"],
		"Condition":{"StringNotEquals":{"g:ResourceTag/env":["prod"]}}}`))
	if Evaluate(vpcGet("dev", "prod"), notProd).Allowed {
		t.Error("Q5: a negated Allow passed with one forbidden value")
	}

	all := `{"Effect":"Allow","Action":["vpc:*:*"]}`
	for _, deny := range []string{
		`{"Effect":"Deny","Action":["vpc:vpcs:get"],"Condition":{"StringEquals":{"g:ResourceTag/env":["prod"]}}}`,
		`{"Effect":"Deny","Action":["vpc:vpcs:get"],"Condition":{"StringNotEquals":{"g:ResourceTag/env":["dev"]}}}`,
	} {
		if Evaluate(vpcGet("dev", "prod"), sources(t, v5(all+","+deny))).Allowed {
			t.Errorf("Q5: a Deny did not fire on one of two values: %s", deny)
		}
	}
}

// R3-2: an overwrite presents the replaced value and the new one, so a
// Deny on the old value fires, and an Allow must hold for both.
func TestTagOverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	req := Request{Action: "vpc:vpcs:createTags", Resources: []string{tagVPC},
		Keys: map[string][]string{"g:requesttag/env": {"prod", "dev"}, "g:tagkeys": {"env"}}}
	srcs := sources(t,
		v5(`{"Effect":"Allow","Action":["vpc:*:*"]}`),
		v5(`{"Effect":"Deny","Action":["vpc:vpcs:createTags","vpc:vpcs:deleteTags"],
			"Condition":{"StringEquals":{"g:RequestTag/env":["prod"]}}}`))
	if Evaluate(req, srcs).Allowed {
		t.Error("R3-2: overwriting env=prod escaped a Deny on prod")
	}
	allowDev := sources(t, v5(`{"Effect":"Allow","Action":["vpc:vpcs:createTags"],
		"Condition":{"StringEquals":{"g:RequestTag/env":["dev"]}}}`))
	if Evaluate(req, allowDev).Allowed {
		t.Error("R3-2: an Allow for dev only allowed changing prod to dev")
	}
}

// Q5 A: a variable on an ambiguous key makes an Allow inapplicable and a
// Deny apply, in a condition value or a resource.
func TestTagAmbiguousVariable(t *testing.T) {
	t.Parallel()
	req := Request{Action: "vpc:vpcs:get", Resources: []string{tagVPC}, Keys: map[string][]string{"g:username": {"x"}},
		ResourceKeys: map[string]map[string][]string{tagVPC: {"g:resourcetag/owner": {"x", "y"}}}}
	for _, allow := range []string{
		`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Condition":{"StringEquals":{"g:UserName":["${g:ResourceTag/owner}"]}}}`,
		`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Resource":["vpc:*:*:vpc:${g:ResourceTag/owner}"]}`,
	} {
		if Evaluate(req, sources(t, v5(allow))).Allowed {
			t.Errorf("an Allow applied through an ambiguous variable: %s", allow)
		}
	}
	all := `{"Effect":"Allow","Action":["vpc:*:*"]}`
	for _, deny := range []string{
		`{"Effect":"Deny","Action":["vpc:vpcs:get"],"Condition":{"StringNotEquals":{"g:UserName":["${g:ResourceTag/owner}"]}}}`,
		`{"Effect":"Deny","Action":["vpc:vpcs:get"],"Resource":["vpc:*:*:vpc:${g:ResourceTag/owner}"]}`,
	} {
		if Evaluate(req, sources(t, v5(all+","+deny))).Allowed {
			t.Errorf("a Deny through an ambiguous variable did not apply: %s", deny)
		}
	}
}

// R3-4: out of play is decided first. A Deny whose g:ResourceTag
// condition is out of play does not apply, whatever an ambiguous request
// tag says.
func TestTagOutOfPlayBeforeAmbiguity(t *testing.T) {
	t.Parallel()
	req := subnetCreate(team("x"))
	req.Keys["g:requesttag/env"] = []string{"dev", "prod"}
	srcs := sources(t,
		v5(`{"Effect":"Allow","Action":["vpc:*:*"]}`),
		v5(`{"Effect":"Deny","Action":["vpc:subnets:create"],"Resource":["vpc:*:*:subnet:*"],
			"Condition":{"StringEquals":{"g:ResourceTag/team":["x"],"g:RequestTag/env":["prod"]}}}`))
	if !Evaluate(req, srcs).Allowed {
		t.Error("R3-4: a Deny with an out-of-play condition applied to the subnet")
	}
}

// Q1 A: classic policies do not see tag keys.
func TestTagClassicPoliciesDoNotSeeTags(t *testing.T) {
	t.Parallel()
	req := Request{Action: "vpc:vpcs:get", Resources: []string{tagVPC},
		Keys:         map[string][]string{"g:tagkeys": {"team"}},
		ResourceKeys: map[string]map[string][]string{tagVPC: team("x")}}
	allow := sources(t, `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:get"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`)
	if Evaluate(req, allow).Allowed {
		t.Error("a classic policy saw g:ResourceTag")
	}
	deny := sources(t, `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]},
		{"Effect":"Deny","Action":["vpc:vpcs:get"],"Condition":{"Null":{"g:TagKeys":["false"]}}}]}`)
	if !Evaluate(req, deny).Allowed {
		t.Error("a classic policy saw g:TagKeys")
	}
}

// Keys are per resource: one resource's tags never satisfy a condition
// on another (review 1: keys by URN).
func TestTagKeysArePerResource(t *testing.T) {
	t.Parallel()
	a, b := "vpc:r1:acct:vpc:a", "vpc:r1:acct:vpc:b"
	req := Request{Action: "vpc:vpcs:get", Resources: []string{a, b}, Keys: map[string][]string{},
		ResourceKeys: map[string]map[string][]string{a: team("x"), b: team("y")}}
	allow := sources(t, v5(`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`))
	if Evaluate(req, allow).Allowed {
		t.Error("b's request passed on a's tags")
	}
}

// With a key absent, each operator family behaves as documented.
func TestTagAbsentKey(t *testing.T) {
	t.Parallel()
	req := Request{Action: "vpc:vpcs:get", Resources: []string{tagVPC}, Keys: map[string][]string{}}
	for op, want := range map[string]bool{
		"StringEquals": false, "StringNotEquals": true, "StringEqualsIfExists": true,
		"ForAnyValue:StringEquals": false, "ForAllValues:StringEquals": false,
	} {
		doc := v5(fmt.Sprintf(`{"Effect":"Allow","Action":["vpc:vpcs:get"],"Condition":{%q:{"g:ResourceTag/team":["x"]}}}`, op))
		if got := Evaluate(req, sources(t, doc)).Allowed; got != want {
			t.Errorf("%s with the key absent: allowed %v, want %v", op, got, want)
		}
	}
}

func TestNeedsTagKeys(t *testing.T) {
	t.Parallel()
	for doc, want := range map[string][2]bool{
		v5(`{"Effect":"Allow","Action":["vpc:*:*"]}`):                                                                                       {false, false},
		v5(`{"Effect":"Allow","Action":["vpc:*:*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`):                             {true, false},
		v5(`{"Effect":"Allow","Action":["vpc:*:*"],"Condition":{"ForAnyValue:StringEquals":{"g:TagKeys":["x"]}}}`):                          {false, true},
		v5(`{"Effect":"Allow","Action":["vpc:*:*"],"Condition":{"StringEquals":{"g:UserName":["${g:RequestTag/o}"]}}}`):                     {false, true},
		v5(`{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["vpc:*:*:vpc:${g:ResourceTag/id}"]}`):                                        {true, false},
		`{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`: {false, false},
	} {
		res, req := mustParse(t, doc).NeedsTagKeys()
		if res != want[0] || req != want[1] {
			t.Errorf("%s: NeedsTagKeys = %v, %v; want %v", doc, res, req, want)
		}
	}
}
