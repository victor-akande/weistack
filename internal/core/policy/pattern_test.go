package policy

import (
	"encoding/json"
	"fmt"
	"testing"
)

// allows is the evaluator's answer to one Allow statement.
func allows(t *testing.T, action, resource string, req Request) bool {
	t.Helper()
	res, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	return Evaluate(req, sources(t, fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":[%s]}]}`, action, res))).Allowed
}

var (
	patternNames = []string{
		"rds:r:acct:instance:db1", "RDS:r:acct:Instance:db1", "rds:r:acct:instance:DB1", "rds:r2:acct:instance:db1", "rds:r:other:instance:db1",
		"rds:r:acct:backup:db1", "rds:r:acct:instance:", "rds:r:acct:instance:*", "rds:r:acct:instance:a:b", "obs:::object:b/dir/key", "obs:::bucket:b",
		"elb:r:acct:member:pool/m1", "", "*", "rds", "rds:r:acct:instance", "::::",
	}
	resourcePatterns = []string{
		"*", "rds:*:*:instance:*", "rds:r:acct:instance:db1", "rds:r:acct:instance:db?", "RDS:*:acct:INSTANCE:d*1", "rds:?:*:*:*", "rds:*:*:instance:a:*",
		"obs:::object:b/*", "obs:*:*:object:*/key", "elb:*:*:member:m1", "elb:*:*:member:*/m1", "rds::acct:instance:db1", "*:*:*:*:*", "r?s:*:*:*:*",
	}
)

// Approval rules match with these; they must say what a policy says.
func TestMatchURNIsThePolicys(t *testing.T) {
	t.Parallel()
	matched := 0
	for _, p := range resourcePatterns {
		for _, name := range patternNames {
			want := allows(t, "*:*:*", p, Request{Action: "rds:instance:restart", Resources: []string{name}})
			if got := MatchURN(p, name); got != want {
				t.Errorf("MatchURN(%q, %q) = %v, and a policy says %v", p, name, got, want)
			}
			if want {
				matched++
			}
		}
	}
	if matched == 0 || matched == len(resourcePatterns)*len(patternNames) {
		t.Errorf("%d matches: the inputs tell nothing apart", matched)
	}
	if MatchURN("rds:r", "rds:r") || MatchURN("", "") {
		t.Error("something that is no pattern matches")
	}
}

func TestGlobIsThePolicys(t *testing.T) {
	t.Parallel()
	names := []string{"rds:instance:restart", "rds:instance:delete", "iam::createaccesskey", "ecs:cloudservers:deleteservers"}
	for _, p := range []string{"*", "*:*:*", "rds:*", "rds:*:*", "rds:instance:restart", "rds:instance:re?tart", "rds:instance:restar", "rds:instance:restart?", "*:*:delete*", "iam:*:create*", "iam::*"} {
		for _, name := range names {
			doc := fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q]}]}`, p)
			if _, err := Parse([]byte(doc)); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			want := Evaluate(Request{Action: name}, sources(t, doc)).Allowed
			if got := Glob(p, name); got != want {
				t.Errorf("Glob(%q, %q) = %v, and a policy says %v", p, name, got, want)
			}
		}
	}
	if Glob("RDS:*", "rds:instance:restart") {
		t.Error("Glob ignores case")
	}
}

func TestValidURNIsThePolicys(t *testing.T) {
	t.Parallel()
	for _, p := range append([]string{"rds:*:*:instance", "", "x", ":r:a:t:p", "**", "rds:::t:p:q"}, resourcePatterns...) {
		res, _ := json.Marshal(p)
		_, err := ParseNew([]byte(fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"],"Resource":[%s]}]}`, res)))
		if got := ValidURN(p); got != (err == nil) {
			t.Errorf("ValidURN(%q) = %v, and a new policy: %v", p, got, err)
		}
	}
}

// NamesNone is true of what a policy sees as no particular resource, and
// of "all of them", which a pattern on one of them does not cover.
func TestNamesNone(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"": true, "*": true, "rds": true, "rds:r:acct:instance": true,
		"rds:r:acct:instance:": true, "rds:r:acct:instance:*": true, "rds:r:acct:instance:**": true,
		"rds:r:acct:instance:db1": false, "rds:r:acct:instance:db*": false, "rds:r:acct:instance:*:x": false, "obs:::object:b/*": false,
	} {
		if got := NamesNone(name); got != want {
			t.Errorf("NamesNone(%q) = %v", name, got)
		}
	}
	for _, name := range patternNames {
		if _, isURN := splitURN(name); !isURN && !NamesNone(name) {
			t.Errorf("%q is no URN, and names a resource", name)
		}
		if NamesNone(name) && allows(t, "*:*:*", "*:*:*:*:db1", Request{Action: "rds:instance:restart", Resources: []string{name}}) {
			t.Errorf("%q names none, and a pattern on one covers it", name)
		}
	}
}

func TestMayMatchURN(t *testing.T) {
	t.Parallel()
	for _, p := range resourcePatterns {
		for _, name := range patternNames {
			if MatchURN(p, name) && !MayMatchURN(p, name) {
				t.Errorf("%q covers %q, and may not match it", p, name)
			}
		}
	}
	for _, tt := range []struct {
		pattern, name string
		want          bool
	}{
		{"elb:*:*:member:pool/m1", "elb:r:a:member:pool/*", true}, {"elb:*:*:member:p?ol/m*", "elb:r:a:member:pool/*", true},
		{"elb:*:*:member:*m1", "elb:r:a:member:pool/*", true}, {"elb:*:*:member:p*1", "elb:r:a:member:pool/*", true},
		{"elb:*:*:member:other/m1", "elb:r:a:member:pool/*", false}, {"elb:*:*:member:pool", "elb:r:a:member:pool/*", false},
		{"elb:*:b:member:pool/m1", "elb:r:a:member:pool/*", false}, {"elb:*:*:l7rule:pool/m1", "elb:r:a:member:pool/*", false},
		{"e*:*:*:member:pool/m1", "elb:r:a:member:pool/*", false}, {"elb:*:*:member:pool/m1", "elb:r:a:member:pool/m*", false},
		{"no pattern", "elb:r:a:member:pool/*", false}, {"elb:*:*:member:pool/m1", "pool/*", false},
	} {
		if got := MayMatchURN(tt.pattern, tt.name); got != tt.want {
			t.Errorf("MayMatchURN(%q, %q) = %v", tt.pattern, tt.name, got)
		}
	}
}
