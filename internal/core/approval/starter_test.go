package approval

import (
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
