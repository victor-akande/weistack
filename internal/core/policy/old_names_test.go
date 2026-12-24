package policy

import "testing"

// TestOldChildNamesOnlyRestrict: releases before v0.7.1 named an ELB
// pool's member and a forwarding policy's rule by its own ID, without its
// parent's. A statement in that form still refuses what it refused, and
// allows nothing.
func TestOldChildNamesOnlyRestrict(t *testing.T) {
	t.Parallel()
	const everything = `{"Effect":"Allow","Action":["*:*:*"]}`
	urn := func(service, typ, path string) string { return service + ":ap-southeast-1:acct:" + typ + ":" + path }
	st := func(effect, element, resource string) string {
		return `{"Effect":"` + effect + `","Action":["*:*:*"],"` + element + `":["` + resource + `"]}`
	}
	for _, typ := range []string{"member", "l7rule"} {
		for _, tc := range []struct {
			name, statements string
			x, y             bool // whether child X of a parent, and its other child Y, are allowed
		}{
			{"old Deny Resource", everything + "," + st("Deny", "Resource", "elb:*:*:"+typ+":x"), false, true},
			{"old Allow NotResource", st("Allow", "NotResource", "elb:*:*:"+typ+":x"), false, true},
			{"old Allow Resource", st("Allow", "Resource", "elb:*:*:"+typ+":x"), false, false},
			{"old Deny NotResource", everything + "," + st("Deny", "NotResource", "elb:*:*:"+typ+":x"), false, false},

			{"new Deny Resource", everything + "," + st("Deny", "Resource", "elb:*:*:"+typ+":parent/x"), false, true},
			{"new Allow NotResource", st("Allow", "NotResource", "elb:*:*:"+typ+":parent/x"), false, true},
			{"new Allow Resource", st("Allow", "Resource", "elb:*:*:"+typ+":parent/x"), true, false},
			{"new Deny NotResource", everything + "," + st("Deny", "NotResource", "elb:*:*:"+typ+":parent/x"), true, false},
			{"another parent's", everything + "," + st("Deny", "Resource", "elb:*:*:"+typ+":other/x"), true, true},

			{"every Deny Resource", everything + "," + st("Deny", "Resource", "elb:*:*:"+typ+":*"), false, false},
			{"every Allow NotResource", st("Allow", "NotResource", "elb:*:*:"+typ+":*"), false, false},
			{"every Allow Resource", st("Allow", "Resource", "elb:*:*:"+typ+":*"), true, true},
			{"every Deny NotResource", everything + "," + st("Deny", "NotResource", "elb:*:*:"+typ+":*"), true, true},

			{"another account's", everything + "," + st("Deny", "Resource", "elb:*:other:"+typ+":x"), true, true},
			{"another type's", everything + "," + st("Deny", "Resource", "elb:*:*:pool:x"), true, true},
			{"a variable", everything + "," + st("Deny", "Resource", "elb:*:*:"+typ+":${g:UserName}"), false, true},
		} {
			p, err := Parse([]byte(`{"Version":"5.0","Statement":[` + tc.statements + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]bool{"parent/x": tc.x, "parent/y": tc.y} {
				req := Request{Action: "elb:members:update", Resources: []string{urn("elb", typ, path)}, Keys: map[string][]string{"g:username": {"x"}}}
				if got := Evaluate(req, []Source{{Policy: p}}).Allowed; got != want {
					t.Errorf("%s, %s: %s allowed = %v, want %v", typ, tc.name, path, got, want)
				}
			}
		}
	}

	// Classic policies have no NotResource; their Deny does the same.
	classic, err := Parse([]byte(`{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["elb:*:*"]},{"Effect":"Deny","Action":["elb:*:*"],"Resource":["elb:*:*:member:x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	// Other types and services keep to their names.
	deny, err := Parse([]byte(`{"Version":"5.0","Statement":[` + everything + "," + st("Deny", "Resource", "obs:*:*:member:x") + "," + st("Deny", "Resource", "elb:*:*:pool:x") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p    *Policy
		urn  string
		want bool
	}{
		{classic, urn("elb", "member", "parent/x"), false},
		{classic, urn("elb", "member", "parent/y"), true},
		{deny, urn("obs", "member", "parent/x"), true},
		{deny, urn("elb", "pool", "parent/x"), true},
	} {
		if got := Evaluate(Request{Action: "elb:members:update", Resources: []string{tc.urn}}, []Source{{Policy: tc.p}}).Allowed; got != tc.want {
			t.Errorf("%s allowed = %v, want %v", tc.urn, got, tc.want)
		}
	}
}
