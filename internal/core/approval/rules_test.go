package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// rulesFile is a file with one rule, with the fields given after its id
// and actions.
func rulesFile(more string) string {
	return `{"version":1,"rules":[{"id":"a","actions":["rds:*"]` + more + `}]}`
}

func TestRulesFileRefusals(t *testing.T) {
	t.Parallel()
	withID := func(id string) string {
		b, _ := json.Marshal(id)
		return fmt.Sprintf(`{"version":1,"rules":[{"id":%s,"actions":["rds:*"]}]}`, b)
	}
	for name, tt := range map[string]struct{ in, want string }{
		"no JSON":                  {`version: 1`, "one JSON document"},
		"nothing":                  {``, "one JSON document"},
		"two documents":            {`{"version":1,"rules":[]} {}`, "one JSON document"},
		"a stray bracket":          {`{"version":1,"rules":[]}]`, "one JSON document"},
		"no version":               {`{"rules":[]}`, "version 0"},
		"a later version":          {`{"version":2,"rules":[]}`, "version 2"},
		"no rules":                 {`{"version":1}`, `"rules" is missing`},
		"null rules":               {`{"version":1,"rules":null}`, `"rules" is missing`},
		"another type":             {`{"version":1,"rules":{}}`, "the rules:"},
		"an unknown field":         {`{"version":1,"rules":[],"x":1}`, "unknown field"},
		"an unknown rule field":    {rulesFile(`,"action":["rds:*"]`), "unknown field"},
		"a repeated field":         {`{"version":1,"rules":[],"Rules":[]}`, "repeat a field"},
		"a repeated rule field":    {rulesFile(`,"actions":["ecs:*"]`), "repeat a field"},
		"no id":                    {`{"version":1,"rules":[{"actions":["rds:*"]}]}`, "rule 1: id"},
		"an upper-case id":         {withID("A"), "rule 1: id"},
		"an id that starts with -": {withID("-a"), "rule 1: id"},
		"a long id":                {withID(strings.Repeat("a", 65)), "rule 1: id"},
		"an id with a line end":    {withID("a\n"), "rule 1: id"},
		"an id used twice":         {`{"version":1,"rules":[{"id":"a","actions":["rds:*"]},{"id":"a","actions":["ecs:*"]}]}`, "used twice"},
		"another tier":             {rulesFile(`,"tier":"low"`), `tier "low"`},
		"no actions":               {`{"version":1,"rules":[{"id":"a"}]}`, "actions is empty"},
		"empty actions":            {`{"version":1,"rules":[{"id":"a","actions":[]}]}`, "actions is empty"},
		"an unknown action":        {`{"version":1,"rules":[{"id":"a","actions":["rds:*","rds:nothing"]}]}`, `"rds:nothing" matches no action`},
		"empty resources":          {rulesFile(`,"resources":[]`), "left out, not empty"},
		"a resource of four parts": {rulesFile(`,"resources":["rds:r:a:instance"]`), "resources:"},
		"no resource service":      {rulesFile(`,"resources":[":r:a:instance:x"]`), "resources:"},
		"a service with a *":       {rulesFile(`,"resources":["*:*:*:instance:x"]`), "resources:"},
		"a service with a ?":       {rulesFile(`,"resources":["rd?:*:*:instance:x"]`), "resources:"},
		"a bad second resource":    {rulesFile(`,"resources":["*","x"]`), "resources:"},
		"empty principals":         {rulesFile(`,"principals":[]`), "left out, not empty"},
		"an unknown principal":     {rulesFile(`,"principals":["group:ops"]`), "principals:"},
		"a principal of no kind":   {rulesFile(`,"principals":["alice"]`), "principals:"},
		"a principal of no name":   {rulesFile(`,"principals":["user:"]`), "principals:"},
	} {
		rs, err := ParseRules([]byte(tt.in))
		if err == nil || rs != nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
	_, err := ParseRules([]byte(rulesFile(`,"tier":"high"`)))
	if !errors.Is(err, ErrHighTier) || err.Error() != `rule a: tier "high" is not available in this version: use "standard", or leave tier out` {
		t.Errorf("the high tier: %v", err)
	}
	for name, in := range map[string]string{
		"no rules": `{"version":1,"rules":[]}`, "a long id": withID(strings.Repeat("a", 64)), "the tier": rulesFile(`,"tier":"standard"`),
		"everything": rulesFile(`,"resources":["*","rds:*:*:instance:prod-?*"],"principals":["agent:*","agency:ops","user:al?ce"]`),
	} {
		if _, err := ParseRules([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRulesFileLimits(t *testing.T) {
	t.Parallel()
	list := func(n int, item func(int) string) string {
		var s []string
		for i := range n {
			s = append(s, item(i))
		}
		return "[" + strings.Join(s, ",") + "]"
	}
	rules := func(n int) string {
		return `{"version":1,"rules":` + list(n, func(i int) string { return fmt.Sprintf(`{"id":"r%d","actions":["rds:*"]}`, i) }) + `}`
	}
	patterns := func(field, item string) func(int) string {
		return func(n int) string {
			l := list(n, func(int) string { return item })
			if field == "actions" {
				return `{"version":1,"rules":[{"id":"a","actions":` + l + `}]}`
			}
			return rulesFile(`,"` + field + `":` + l)
		}
	}
	padded := func(n int) string {
		s := rulesFile("")
		return s + strings.Repeat(" ", n-len(s))
	}
	for name, tt := range map[string]struct {
		limit int
		file  func(int) string
	}{
		"bytes": {MaxRulesBytes, padded}, "rules": {MaxRules, rules}, "actions": {MaxRulePatterns, patterns("actions", `"rds:*"`)},
		"resources": {MaxRulePatterns, patterns("resources", `"*"`)}, "principals": {MaxRulePatterns, patterns("principals", `"user:a"`)},
	} {
		if _, err := ParseRules([]byte(tt.file(tt.limit))); err != nil {
			t.Errorf("%s, at the limit: %v", name, err)
		}
		if _, err := ParseRules([]byte(tt.file(tt.limit + 1))); err == nil || !strings.Contains(err.Error(), fmt.Sprint(tt.limit)) {
			t.Errorf("%s, one more: %v", name, err)
		}
	}
}

func TestRulesMatchActions(t *testing.T) {
	t.Parallel()
	all := actions.All()
	i := slices.IndexFunc(all, func(a actions.Action) bool { return len(a.Aliases) > 0 && a.Aliases[0] != a.Name })
	if i < 0 {
		t.Fatal("no action has an alias")
	}
	a := all[i]
	for pattern, want := range map[string]bool{
		a.Name: true, a.Aliases[0]: true, "*": true, a.Name[:len(a.Name)-1] + "?": true,
		a.Name + "x": false, a.Name[:len(a.Name)-1]: false, strings.ToUpper(a.Name): true, strings.ToLower(a.Aliases[0]): true,
	} {
		rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{pattern}}}}
		if got := len(rs.Match(alice, a, "")) == 1; got != want {
			t.Errorf("%s on %s: %v", pattern, a.Name, got)
		}
	}
	rs := &Rules{Rules: []Rule{{ID: "z", Actions: []string{"*"}}, {ID: "no", Actions: []string{"x"}}, {ID: "b", Actions: []string{a.Name}}}}
	if got := rs.Match(alice, a, ""); !slices.Equal(got, []string{"z", "b"}) {
		t.Errorf("rules %v, want the file's order", got)
	}
	if got := (*Rules)(nil).Match(alice, a, ""); got != nil {
		t.Errorf("no rules match %v", got)
	}
}

// A check that names no resource, or all of them, can reach the one that
// a rule protects.
func TestRulesMatchResources(t *testing.T) {
	t.Parallel()
	a := actions.MustLookup(delAction)
	rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{delAction}, Resources: []string{"rds:*:acct:instance:prod-*", "rds:*:*:instance:db?"}}}}
	for urn, want := range map[string]bool{
		"rds:r:acct:instance:prod-1": true, "RDS:r:acct:INSTANCE:prod-1": true, "rds:r:any:instance:db1": true,
		"rds:r:other:instance:prod-1": false, "rds:r:acct:instance:dev": false, "rds:r:acct:instance:PROD-1": false, "rds:r:acct:backup:prod-1": false,
		"": true, "*": true, "rds:r:acct": true, "rds:r:acct:instance:": true, "rds:r:acct:instance:*": true, "rds:r:acct:instance:**": true,
	} {
		if got := len(rs.Match(alice, a, urn)) == 1; got != want {
			t.Errorf("%q: %v", urn, got)
		}
	}
}

func TestRulesMatchPrincipals(t *testing.T) {
	t.Parallel()
	via := func(p identity.Principal, names ...string) identity.Principal {
		p.Via = &identity.Lineage{}
		for _, n := range names {
			p.Via.Links = append(p.Via.Links, identity.Link{AccountID: "acct", AgencyID: "id-" + n, AgencyName: n})
		}
		return p
	}
	ops := identity.Principal{Temporary: true, AgencyID: "g", AgencyName: "ops", RootUser: "alice"}
	agent := ops
	agent.AgencyName = "weistack-agent-dev"
	agentUser := identity.Principal{UserName: "weistack-agent-dev", RootUser: "weistack-agent-dev"}
	agentKey := ops
	agentKey.RootUser = "weistack-agent-dev"
	old := ops
	old.RootUser = ""
	for _, tt := range []struct {
		name string
		p    identity.Principal
		yes  []string
		no   []string
	}{
		{"a user", alice, []string{"user:alice", "user:a*"}, []string{"user:bob", "agency:alice", "agency:*", "agent:*"}},
		{"an agency", ops, []string{"agency:ops", "agency:o?s", "user:alice"}, []string{"agency:dev", "user:ops", "agent:ops", "agent:*"}},
		{"two hops before", via(ops, "first", "second"), []string{"agency:first", "agency:second", "agency:ops"}, []string{"agency:third", "agency:id-first"}},
		{"an agent's session", agent, []string{"agent:dev", "agent:*", "agency:weistack-agent-dev"}, []string{"agent:ops", "agent:weistack-agent-dev"}},
		{"an agent before", via(ops, "weistack-agent-dev"), []string{"agent:dev"}, []string{"agent:prod"}},
		{"an agent's user", agentUser, []string{"agent:dev", "user:weistack-agent-dev"}, []string{"agency:*"}},
		{"an agent's key at the root", agentKey, []string{"agent:dev", "agency:ops"}, []string{"agent:prod"}},
		{"a session of unknown root", old, []string{"user:alice", "user:bob", "user:*", "agency:ops"}, []string{"agent:dev", "agency:dev"}},
		{"nobody", identity.Principal{}, nil, []string{"user:*", "agency:*", "agent:*"}},
	} {
		for want, patterns := range map[bool][]string{true: tt.yes, false: tt.no} {
			for _, x := range patterns {
				rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{"*"}, Principals: []string{"agency:nobody", x}}}}
				if got := len(rs.Match(tt.p, actions.MustLookup(delAction), "")) == 1; got != want {
					t.Errorf("%s, %s: %v", tt.name, x, got)
				}
			}
		}
	}
}

// A request on all members of a pool reaches the one that a rule names.
func TestRulesMatchAPartOfAll(t *testing.T) {
	t.Parallel()
	a := actions.MustLookup("elb:members:list")
	rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{"elb:members:*"}, Resources: []string{"elb:*:*:member:pool1/m1"}}}}
	for urn, want := range map[string]bool{
		"elb:r:acct:member:pool1/*": true, "elb:r:acct:member:pool1/m1": true, "elb:r:acct:member:*": true,
		"elb:r:acct:member:pool2/*": false, "elb:r:acct:member:pool1/m2": false, "elb:r:acct:pool:pool1/*": false,
	} {
		if got := len(rs.Match(alice, a, urn)) == 1; got != want {
			t.Errorf("%s: %v", urn, got)
		}
	}
}

// A rule holds for an action exactly when a policy's Action would.
func TestRulesMatchActionsAsPoliciesDo(t *testing.T) {
	t.Parallel()
	all := actions.All()
	patterns := []string{"*:*Delete*", "*:*:DELETE*", "*:*:delete*", "VPC:*:*", "vpc:vpcs:Delete", "*:*:*", "ecs:cloudServers:delete", "rds:instance:?elete*"}
	for _, a := range all {
		patterns = append(patterns, a.Name)
		if len(a.Aliases) > 0 {
			patterns = append(patterns, strings.ToUpper(a.Aliases[0]))
		}
	}
	matched := 0
	for _, x := range patterns {
		doc, _ := json.Marshal(map[string]any{"Version": "1.1", "Statement": []any{map[string]any{"Effect": "Allow", "Action": []string{x}}}})
		pol, err := policy.Parse(doc)
		if err != nil {
			t.Fatalf("%s: %v", x, err)
		}
		src := []policy.Source{{Name: "p", Policy: pol}}
		rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{x}}}}
		for _, a := range all {
			want := policy.Evaluate(policy.Request{Action: a.Name, Aliases: a.Aliases}, src).Allowed
			if got := len(rs.Match(alice, a, "")) == 1; got != want {
				t.Errorf("%s on %s: a rule %v, a policy %v", x, a.Name, got, want)
			}
			if want {
				matched++
			}
		}
	}
	if matched < len(all) {
		t.Errorf("%d matches: the patterns tell nothing", matched)
	}
	rs := &Rules{Rules: []Rule{{ID: "x", Actions: []string{"*:*Delete*"}}}}
	if len(rs.Match(alice, actions.MustLookup("vpc:vpcs:delete"), "")) != 1 {
		t.Error("*:*Delete* misses vpc:vpcs:delete")
	}
}
