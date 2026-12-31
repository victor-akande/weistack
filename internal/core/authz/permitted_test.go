package authz

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/policy"
)

// Statements on vpc:vpcs:list, for building 5.0 policies.
const (
	allowAll   = `{"Effect":"Allow","Action":["vpc:*:*"]}`
	allowOne   = `{"Effect":"Allow","Action":["vpc:vpcs:list"],"Resource":["vpc:*:*:vpc:one"]}`
	allowOnTag = `{"Effect":"Allow","Action":["vpc:vpcs:list"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`
	denyHard   = `{"Effect":"Deny","Action":["vpc:vpcs:list"]}`
	denyOnTag  = `{"Effect":"Deny","Action":["vpc:vpcs:list"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}`
	denyOnKeys = `{"Effect":"Deny","Action":["vpc:*:*"],"Condition":{"ForAnyValue:StringEquals":{"g:TagKeys":["secret"]}}}`
	// denyUnlessTag applies when the tag is absent, so it decides a
	// request on no particular resource.
	denyUnlessTag = `{"Effect":"Deny","Action":["vpc:vpcs:list"],"Condition":{"StringNotEquals":{"g:ResourceTag/team":["x"]}}}`
	denyOne       = `{"Effect":"Deny","Action":["vpc:vpcs:list"],"Resource":["vpc:*:*:vpc:two"]}`
)

var listVPCs = policy.Request{Action: "vpc:vpcs:list"}

// policies parses each non-empty group of statements as one 5.0 policy.
func policies(t *testing.T, groups ...[]string) []policy.Source {
	t.Helper()
	out := make([]policy.Source, 0, len(groups))
	for _, g := range groups {
		if len(g) == 0 {
			continue
		}
		p, err := policy.Parse([]byte(`{"Version":"5.0","Statement":[` + strings.Join(g, ",") + `]}`))
		if err != nil {
			t.Fatalf("parse %v: %v", g, err)
		}
		out = append(out, policy.Source{Name: "p", Policy: p})
	}
	return out
}

func TestPermissionWithTagDenies(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		groups [][]string
		want   Permission
	}{
		// The cases of the issue: a tag Deny that decides.
		{"no statement", [][]string{{}}, Denied},
		{"only a deciding tag deny", [][]string{{denyUnlessTag}}, Denied},
		{"hard deny, then deciding tag deny", [][]string{{allowAll, denyHard, denyUnlessTag}}, Denied},
		{"deciding tag deny, then hard deny", [][]string{{allowAll, denyUnlessTag, denyHard}}, Denied},
		{"allow and a deciding tag deny", [][]string{{allowAll, denyUnlessTag}}, Depends},
		// A Deny that does not decide on no resource may still refuse.
		{"only a tag deny", [][]string{{denyOnTag}}, Denied},
		{"only a tag-keys deny", [][]string{{denyOnKeys}}, Denied},
		{"allow and a tag deny", [][]string{{allowAll, denyOnTag}}, Depends},
		{"hard deny, then tag deny", [][]string{{allowAll, denyHard, denyOnTag}}, Denied},
		{"tag deny, then hard deny", [][]string{{allowAll, denyOnTag, denyHard}}, Denied},
		{"tag deny and hard deny in two policies", [][]string{{allowAll, denyOnTag}, {denyHard}}, Denied},
		{"allow on one resource and a tag deny", [][]string{{allowOne, denyOnTag}}, Depends},
		{"deny on one resource does not surely apply", [][]string{{allowAll, denyOnTag, denyOne}}, Depends},
	}
	for _, c := range cases {
		if got := permission(listVPCs, policies(t, c.groups...)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// A Deny on a disk's encryption or key depends on the request, as one on
// tags does (#195).
func TestPermissionWithDiskKeyDenies(t *testing.T) {
	t.Parallel()
	const (
		all  = `{"Effect":"Allow","Action":["evs:*:*"]}`
		deny = `{"Effect":"Deny","Action":["evs:volumes:create"],"Condition":{"StringNotEquals":{"evs:KmsKeyId":["k"]}}}`
	)
	create := policy.Request{Action: "evs:volumes:create"}
	if got := permission(create, policies(t, []string{all, deny})); got != Depends {
		t.Errorf("allow and a deny unless one key: %s, want %s", got, Depends)
	}
	if got := permission(create, policies(t, []string{deny})); got != Denied {
		t.Errorf("only the deny: %s, want %s", got, Denied)
	}
}

// rank orders permissions from the narrowest.
func rank(p Permission) int {
	switch p {
	case Denied:
		return 0
	case Depends:
		return 1
	}
	return 2
}

// TestPermissionIsOrderFreeAndDenyMonotone checks, over random sets of
// statements, that the answer does not depend on their order or on how
// they are split into policies, and that adding a Deny never widens it.
func TestPermissionIsOrderFreeAndDenyMonotone(t *testing.T) {
	t.Parallel()
	pool := []string{allowAll, allowOne, allowOnTag, denyHard, denyOnTag, denyUnlessTag, denyOnKeys, denyOne}
	denies := []string{denyHard, denyOnTag, denyUnlessTag, denyOnKeys, denyOne}
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		var set []string
		for _, s := range pool {
			if r.IntN(2) == 0 {
				set = append(set, s)
			}
		}
		want := permission(listVPCs, policies(t, set))
		for range 4 {
			shuffled := append([]string(nil), set...)
			r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
			cut := r.IntN(len(shuffled) + 1)
			if got := permission(listVPCs, policies(t, shuffled[:cut], shuffled[cut:])); got != want {
				t.Fatalf("%v: %s; reordered %v | %v: %s", set, want, shuffled[:cut], shuffled[cut:], got)
			}
		}
		d := denies[r.IntN(len(denies))]
		withDeny := append(append([]string(nil), set...), d)
		if got := permission(listVPCs, policies(t, withDeny)); rank(got) > rank(want) {
			t.Fatalf("%v: %s; adding %s widened it to %s", set, want, d, got)
		}
	}
}
