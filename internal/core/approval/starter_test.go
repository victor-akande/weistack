package approval

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
)

func TestStarter(t *testing.T) {
	t.Parallel()

	raw := StarterJSON()
	parsed, err := ParseRules(raw)
	if err != nil {
		t.Fatalf("ParseRules(StarterJSON()): %v", err)
	}
	wantActions := []string{
		"ecs:cloudServers:deleteServers",
		"rds:instance:deleteInstance",
		"rds:backup:delete",
		"obs:bucket:deleteBucket",
		"evs:volumes:delete",
		"evs:snapshots:delete",
		"iam:agencies:delete",
		"iam:agencies:deleteV5",
		"iam:users:delete",
		"iam:users:deleteUserV5",
		"kms:cmk:scheduleKeyDeletion",
		"csms:secret:delete",
		"iam:agencies:update",
		"iam:agencies:updateV5",
		"iam:agencies:updateTrustPolicyV5",
	}
	var got []string
	for _, r := range parsed.Rules {
		if r.Tier != "" && r.Tier != TierStandard {
			t.Errorf("starter rule %s has tier %q", r.ID, r.Tier)
		}
		for _, a := range r.Actions {
			if _, ok := actions.Lookup(a); !ok {
				t.Errorf("starter action %q is not in the catalogue", a)
			}
			got = append(got, a)
		}
	}
	slices.Sort(got)
	slices.Sort(wantActions)
	if !slices.Equal(got, wantActions) {
		t.Fatalf("starter actions = %v, want %v", got, wantActions)
	}
	note := StarterNote()
	if !strings.Contains(note, "15 actions") {
		t.Errorf("StarterNote does not count 15 actions: %q", note)
	}
	if !strings.Contains(note, "Every upload then waits for a person, and one over 16 KiB is refused.") {
		t.Errorf("StarterNote does not say what a rule on objects costs: %q", note)
	}
}

func TestAnalyzeNotCovered(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		first   string
		second  string
		wantSub string
	}{
		{"object overwrite", "obs:object:deleteObject", "obs:object:putObject", "overwriting. obs:object:putObject replaces an object without asking"},
		{"bind vs create server", "kps:SSHKeyPair:bind", "ecs:cloudServers:createServers", "new servers. ecs:cloudServers:createServers puts a key pair on a server without asking"},
		{"key pair delete vs ECS route", "kps:SSHKeyPair:delete", "ecs:serverKeypairs:delete", "the ECS route. ecs:serverKeypairs:delete deletes a key pair without asking"},
		{"volume create vs create server", "evs:volumes:create", "ecs:cloudServers:createServers", "what comes with a server. ecs:cloudServers:createServers makes disks, EIPs and bandwidths without asking"},
		{"eip create vs create server", "eip:publicIps:create", "ecs:cloudServers:createServers", "what comes with a server. ecs:cloudServers:createServers makes disks, EIPs and bandwidths without asking"},
		{"eip create vs create elb", "eip:publicIps:create", "elb:loadbalancers:create", "what comes with a load balancer. elb:loadbalancers:create makes an EIP and a bandwidth without asking"},
		{"sg rule create vs sg create", "vpc:securityGroupRules:create", "vpc:securityGroups:create", "a new group's own rules. vpc:securityGroups:create makes them without asking"},
		{"smn publish vs rms config", "smn:topic:publish", "rms:trackerConfig:put", "messages from Config. rms:trackerConfig:put sets where they go, and they are sent without asking"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			onlyFirst := &Rules{Version: 1, Rules: []Rule{{ID: "r", Actions: []string{tc.first}}}}
			a := Analyze(onlyFirst, AnalyzeOptions{})
			if !a.StrictFailed() {
				t.Fatal("expected StrictFailed with missing second action")
			}
			if !slices.ContainsFunc(a.Rules[0].DoesNotCover, func(n RuleNotice) bool {
				return n.Action == tc.second && strings.Contains(n.Text, tc.wantSub)
			}) {
				t.Fatalf("DoesNotCover = %+v, want %s (%q)", a.Rules[0].DoesNotCover, tc.second, tc.wantSub)
			}

			// Adding the second action in the same scope clears it.
			both := &Rules{Version: 1, Rules: []Rule{
				{ID: "r1", Actions: []string{tc.first}},
				{ID: "r2", Actions: []string{tc.second}},
			}}
			a2 := Analyze(both, AnalyzeOptions{})
			if slices.ContainsFunc(a2.Rules[0].DoesNotCover, func(n RuleNotice) bool { return n.Action == tc.second }) {
				t.Fatalf("still reported %s after covering it: %+v", tc.second, a2.Rules[0].DoesNotCover)
			}

			// Covering the second action only for a narrower principal does NOT clear it.
			narrow := &Rules{Version: 1, Rules: []Rule{
				{ID: "r1", Actions: []string{tc.first}},
				{ID: "r2", Actions: []string{tc.second}, Principals: []string{"agent:dev"}},
			}}
			a3 := Analyze(narrow, AnalyzeOptions{})
			if !slices.ContainsFunc(a3.Rules[0].DoesNotCover, func(n RuleNotice) bool { return n.Action == tc.second }) {
				t.Fatalf("narrow principal rule should not clear %s", tc.second)
			}
		})
	}
}

func TestAnalyzeNoticesAndBaseline(t *testing.T) {
	t.Parallel()

	rs := &Rules{
		Version: 1,
		Rules: []Rule{
			{ID: "objects", Actions: []string{"obs:object:deleteObject"}},
			{ID: "disks", Actions: []string{"evs:volumes:delete"}},
			{ID: "limited", Actions: []string{"obs:bucket:deleteBucket"}, Resources: []string{"obs:*:*:bucket:prod-*"}, Principals: []string{"agent:*"}},
		},
	}
	a := Analyze(rs, AnalyzeOptions{
		Baseline:     Starter(),
		BaselineName: "the starter",
		WhyNotApprovable: func(action string) string {
			if action == "obs:object:deleteObject" {
				return "WeiStack cannot tell whether it is still the same object"
			}
			return ""
		},
		TakesAlong: []Taken{
			{Action: "ecs:cloudServers:deleteServers", Also: []string{"evs:volumes:delete"}, Always: true},
		},
		AlsoHolds: []Taken{
			{Action: "ecs:cloudServers:deleteServers", Also: []string{"evs:volumes:delete"}, Always: true},
			{Action: "cts:tracker:update", Also: []string{"obs:bucket:createBucket"}},
		},
	})

	if len(a.Rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(a.Rules))
	}
	// objects: does_not_cover + cannot_be_approved
	if got := a.Rules[0].CannotBeApproved; len(got) != 1 || got[0].Text != "obs:object:deleteObject, because WeiStack cannot tell whether it is still the same object. Only the administrator can make this call" {
		t.Fatalf("cannot_be_approved = %+v", got)
	}
	// disks: also_refuses + also_holds_back
	if got := a.Rules[1].AlsoRefuses; len(got) != 1 || got[0].Text != "ecs:cloudServers:deleteServers, always (evs:volumes:delete), because WeiStack cannot list them for a person. Only the administrator can make this call" {
		t.Fatalf("also_refuses = %+v", got)
	}
	if got := a.Rules[1].AlsoHoldsBack; len(got) != 1 || got[0].Text != "ecs:cloudServers:deleteServers, always, because a server's system disk goes with it (evs:volumes:delete)" {
		t.Fatalf("also_holds_back = %+v", got)
	}
	// limited: warning on OBS bucket delete, partly covered, narrower than starter
	if !a.Rules[2].SomeResources || !a.Rules[2].SomePrincipals {
		t.Fatalf("expected SomeResources and SomePrincipals on limited rule: %+v", a.Rules[2])
	}
	if !slices.Contains(a.Rules[2].Warnings, "Terraform reports a refused bucket delete as done") {
		t.Fatalf("missing bucket delete warning: %v", a.Rules[2].Warnings)
	}
	if a.Coverage.Covered != 2 || a.Coverage.Partly != 1 || a.Coverage.Covered+a.Coverage.Partly+a.Coverage.Not != a.Coverage.Total {
		t.Fatalf("coverage = %+v", a.Coverage)
	}
	if a.Baseline == nil || !slices.Contains(a.Baseline.Narrower, "obs:bucket:deleteBucket") || !slices.Contains(a.Baseline.Missing, "rds:instance:deleteInstance") {
		t.Fatalf("baseline = %+v", a.Baseline)
	}
	if !a.StrictFailed() {
		t.Fatal("expected StrictFailed")
	}

	// Starter against itself passes -strict (none of its 15 actions trigger does_not_cover).
	sa := Analyze(Starter(), AnalyzeOptions{Baseline: Starter(), BaselineName: "the starter"})
	if sa.StrictFailed() {
		t.Fatalf("starter against itself failed strict: baseline=%+v rules=%+v", sa.Baseline, sa.Rules)
	}
}

// A rule for some resources only does not cover the rest.
func TestAnalyzeLooksAtResources(t *testing.T) {
	t.Parallel()
	const object, bucket = "obs:object:deleteObject", "obs:bucket:deleteBucket"
	some := []string{"obs:*:*:object:prod/*"}
	notCovered := func(second Rule) bool {
		second.ID, second.Actions = "r2", []string{"obs:object:putObject"}
		a := Analyze(&Rules{Version: 1, Rules: []Rule{{ID: "r1", Actions: []string{object}}, second}}, AnalyzeOptions{})
		return len(a.Rules[0].DoesNotCover) == 1
	}
	if !notCovered(Rule{Resources: some}) || notCovered(Rule{}) {
		t.Error("does not cover: the resources make no difference")
	}
	base := &Rules{Version: 1, Rules: []Rule{{ID: "b", Actions: []string{bucket}}}}
	for _, tt := range []struct {
		r      Rule
		failed bool
	}{
		{Rule{}, false}, {Rule{Resources: []string{"obs:*:*:bucket:prod-*"}}, true}, {Rule{Principals: []string{"agent:*"}}, true},
	} {
		tt.r.ID, tt.r.Actions = "r", []string{bucket}
		a := Analyze(&Rules{Version: 1, Rules: []Rule{tt.r}}, AnalyzeOptions{Baseline: base, BaselineName: "b"})
		if a.StrictFailed() != tt.failed || len(a.Baseline.Missing) != 0 {
			t.Errorf("%+v: strict failed %v, want %v; %+v", tt.r, a.StrictFailed(), tt.failed, a.Baseline)
		}
	}
}

func TestAnalyzeWarnings(t *testing.T) {
	t.Parallel()

	rs := &Rules{
		Version: 1,
		Rules: []Rule{
			{ID: "tags", Actions: []string{"rds:instance:delete*"}},
			{ID: "badres", Actions: []string{"rds:instance:deleteInstance"}, Resources: []string{"obs:*:*:bucket:x"}},
			{ID: "reads", Actions: []string{"rds:instance:get"}},
		},
	}
	a := Analyze(rs, AnalyzeOptions{})
	if !slices.ContainsFunc(a.Rules[0].Warnings, func(w string) bool { return strings.Contains(w, "also matches tag actions") }) {
		t.Errorf("expected tag wildcard warning, got %v", a.Rules[0].Warnings)
	}
	if !slices.ContainsFunc(a.Rules[0].Warnings, func(w string) bool { return strings.Contains(w, "terraform apply loop") }) {
		t.Errorf("expected terraform loop warning, got %v", a.Rules[0].Warnings)
	}
	if !slices.ContainsFunc(a.Rules[1].Warnings, func(w string) bool { return strings.Contains(w, "does not match the resource type") }) {
		t.Errorf("expected resource type warning, got %v", a.Rules[1].Warnings)
	}
	if !slices.ContainsFunc(a.Rules[2].Warnings, func(w string) bool { return strings.Contains(w, "read or list") }) {
		t.Errorf("expected read/list warning, got %v", a.Rules[2].Warnings)
	}
}

func TestAnalyzeWarnsAboutPrincipals(t *testing.T) {
	t.Parallel()

	some := Rule{ID: "some", Actions: []string{"rds:instance:deleteInstance"}, Principals: []string{"agent:*"}}
	everyone := Rule{ID: "everyone", Actions: some.Actions}
	iam := Rule{ID: "iam", Actions: givesIdentity}
	iamForSome, iamOnSome, iamButOne := iam, iam, iam
	iamForSome.Principals = some.Principals
	iamOnSome.Resources = []string{"iam:*:*:user:dev-*"}
	iamButOne.Actions = givesIdentity[1:]

	for _, tt := range []struct {
		name  string
		rules []Rule
		want  bool
	}{
		{"some callers", []Rule{some}, true},
		{"everyone", []Rule{everyone}, false},
		{"IAM held for everyone", []Rule{some, iam}, false},
		{"all of IAM held for everyone", []Rule{some, {ID: "iam", Actions: []string{"iam:*"}}}, false},
		{"IAM held for some callers", []Rule{some, iamForSome}, true},
		{"IAM held on some resources", []Rule{some, iamOnSome}, true},
		{"one IAM action not held", []Rule{some, iamButOne}, true},
		{"users by any name", []Rule{{ID: "users", Actions: some.Actions, Principals: []string{"agent:*", "user:*"}}}, false},
		{"users by some names", []Rule{{ID: "users", Actions: some.Actions, Principals: []string{"user:a*"}}}, true},
		{"agencies by any name", []Rule{{ID: "agencies", Actions: some.Actions, Principals: []string{"agency:*", "agent:*"}}}, true},
	} {
		a := Analyze(&Rules{Version: 1, Rules: tt.rules}, AnalyzeOptions{})
		if got := slices.Contains(a.Rules[0].Warnings, SomePrincipalsWarning); got != tt.want {
			t.Errorf("%s: warned %v, want %v", tt.name, got, tt.want)
		}
	}

	// Each rule is looked at, not only the first.
	a := Analyze(&Rules{Version: 1, Rules: []Rule{everyone, some}}, AnalyzeOptions{})
	if slices.Contains(a.Rules[0].Warnings, SomePrincipalsWarning) || !slices.Contains(a.Rules[1].Warnings, SomePrincipalsWarning) {
		t.Errorf("everyone, then some callers: %q, %q", a.Rules[0].Warnings, a.Rules[1].Warnings)
	}

	for _, r := range Analyze(Starter(), AnalyzeOptions{}).Rules {
		if slices.Contains(r.Warnings, SomePrincipalsWarning) {
			t.Errorf("the starter's rule %s is warned about", r.ID)
		}
	}
}

// The rule in docs/approvals.md that ends the warning does so, needs each
// of its patterns, and holds no read or list.
func TestDocumentedIdentityRule(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../docs/approvals.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "```json\n{\n  \"id\": \"identities\"")
	text, _, ok := strings.Cut(after, "```")
	var held Rule
	if err := json.Unmarshal([]byte(`{"id":"identities"`+text), &held); !ok || err != nil {
		t.Fatalf("no rule identities in docs/approvals.md: %v", err)
	}
	some := Rule{ID: "some", Actions: []string{"rds:instance:deleteInstance"}, Principals: []string{"agent:*"}}
	warned := func(patterns []string) bool {
		a := Analyze(&Rules{Version: 1, Rules: []Rule{some, {ID: held.ID, Actions: patterns}}}, AnalyzeOptions{})
		return slices.Contains(a.Rules[0].Warnings, SomePrincipalsWarning)
	}
	if warned(held.Actions) {
		t.Error("the documented rule does not end the warning")
	}
	for i, p := range held.Actions {
		if !warned(slices.Delete(slices.Clone(held.Actions), i, i+1)) {
			t.Errorf("%s is not needed", p)
		}
	}
	for _, a := range actions.All() {
		if ruleMatchesAction(held, a) && !isChanging(a) {
			t.Errorf("the documented rule holds %s, which changes nothing", a.Name)
		}
	}
}

// Every IAM action that changes something either gives an identity, or is
// listed here with the reason why it does not.
func TestGivesIdentityIsComplete(t *testing.T) {
	t.Parallel()

	const (
		removes = "what it removes can do nothing any more"
		unused  = "nobody has what it makes until another action gives it"
		lineage = "the session keeps its caller's lineage"
		label   = "it changes no right and no credential"
	)
	givesNone := map[string]string{
		"iam:users:delete":                         removes,
		"iam:users:deleteUserV5":                   removes,
		"iam::deleteAccessKey":                     removes,
		"iam:credentials:deleteCredentialV5":       removes,
		"iam:agencies:delete":                      removes,
		"iam:agencies:deleteV5":                    removes,
		"iam:agencies:deleteServiceLinkedAgencyV5": removes,
		"iam:policies:deleteV5":                    "a policy in use cannot be deleted",
		"iam:policies:deleteVersionV5":             "the version in use cannot be deleted",
		"iam:groups:create":                        unused,
		"iam:groups:createGroupV5":                 unused,
		"iam:roles:create":                         unused,
		"iam:policies:createV5":                    unused,
		"iam:groups:update":                        label,
		"iam:groups:updateGroupV5":                 label,
		"iam:agencies:updateV5":                    label,
		"iam:users:updateLoginProtectSetting":      label,
		"iam:tokens:assume":                        lineage,
		"sts:agencies:assume":                      lineage,
		"sts::tagSession":                          lineage,
		"sts::setSourceIdentity":                   lineage,
		"sts::decodeAuthorizationMessage":          "it only reads",
	}
	for _, a := range actions.All() {
		svc, _, _ := strings.Cut(a.Name, ":")
		if svc != "iam" && svc != "sts" || !isChanging(a) {
			continue
		}
		gives, none := slices.Contains(givesIdentity, a.Name), givesNone[a.Name] != ""
		if gives == none {
			t.Errorf("%s: put it in givesIdentity, or here with a reason (in both: %v)", a.Name, gives)
		}
		delete(givesNone, a.Name)
	}
	for name := range givesNone {
		t.Errorf("%s is not an IAM action that changes something", name)
	}
	for _, name := range givesIdentity {
		if a, ok := actions.Lookup(name); !ok || !isChanging(a) {
			t.Errorf("givesIdentity: %s is not an action that changes something", name)
		}
	}
}

func TestDiffRules(t *testing.T) {
	t.Parallel()

	old := &Rules{Version: 1, Rules: []Rule{
		{ID: "a", Actions: []string{"rds:instance:deleteInstance"}},
		{ID: "b", Actions: []string{"obs:bucket:deleteBucket"}},
	}}
	cur := &Rules{Version: 1, Rules: []Rule{
		{ID: "a", Actions: []string{"rds:instance:deleteInstance", "rds:backup:delete"}},
		{ID: "c", Actions: []string{"evs:volumes:delete"}},
	}}
	added, removed, changed := DiffRules(old, cur)
	if !slices.Equal(added, []string{"c"}) || !slices.Equal(removed, []string{"b"}) || !slices.Equal(changed, []string{"a"}) {
		t.Fatalf("diff = added:%v removed:%v changed:%v", added, removed, changed)
	}
}
