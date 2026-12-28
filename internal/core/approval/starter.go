package approval

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// starterRules are the built-in starting rules for operators: actions
// that destroy resources for good, or change who may use an agency.
var starterRules = Rules{
	Version: RulesVersion,
	Rules: []Rule{
		{ID: "servers", Actions: []string{"ecs:cloudServers:deleteServers"}},
		{ID: "databases", Actions: []string{"rds:instance:deleteInstance", "rds:backup:delete"}},
		{ID: "buckets", Actions: []string{"obs:bucket:deleteBucket"}},
		{ID: "disks", Actions: []string{"evs:volumes:delete", "evs:snapshots:delete"}},
		{ID: "identities", Actions: []string{
			"iam:agencies:delete", "iam:agencies:deleteV5",
			"iam:users:delete", "iam:users:deleteUserV5",
		}},
		{ID: "agency-trust", Actions: []string{
			"iam:agencies:update", "iam:agencies:updateV5", "iam:agencies:updateTrustPolicyV5",
		}},
		{ID: "keys-and-secrets", Actions: []string{"kms:cmk:scheduleKeyDeletion", "csms:secret:delete"}},
	},
}

// Starter returns a fresh copy of the starter rules.
func Starter() *Rules {
	cp := Rules{Version: starterRules.Version, Rules: make([]Rule, len(starterRules.Rules))}
	for i, r := range starterRules.Rules {
		cp.Rules[i] = Rule{
			ID:         r.ID,
			Tier:       r.Tier,
			Actions:    slices.Clone(r.Actions),
			Resources:  slices.Clone(r.Resources),
			Principals: slices.Clone(r.Principals),
		}
	}
	return &cp
}

// StarterJSON returns the starter rules as formatted JSON.
func StarterJSON() []byte {
	b, err := json.MarshalIndent(starterRules, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// StarterNote returns the explanation printed to stderr alongside the
// starter JSON.
func StarterNote() string {
	n := 0
	for _, r := range starterRules.Rules {
		n += len(r.Actions)
	}
	return fmt.Sprintf(
		"These rules hold back %d actions that delete something for good, or change who may use an agency.\n"+
			"- Every server delete is held back, because a server's system disk goes with it.\n"+
			"- Objects are not in it: an agent can still delete or overwrite what a bucket holds. To stop that, add obs:object:deleteObject and obs:object:putObject. Every upload then waits for a person, and one over 16 KiB is refused.\n"+
			"- Read it, change it, and apply it with: weistack approvals rules apply FILE\n",
		n,
	)
}

// notCoveredEntry says that matching one of If without matching Missing
// leaves an equivalent path open.
type notCoveredEntry struct {
	ifActions []string
	missing   string
	text      string
}

var notCovered = []notCoveredEntry{
	{
		ifActions: []string{"obs:object:deleteObject"},
		missing:   "obs:object:putObject",
		text:      "overwriting. obs:object:putObject replaces an object without asking; name it too to stop that",
	},
	{
		ifActions: []string{"kps:SSHKeyPair:bind"},
		missing:   "ecs:cloudServers:createServers",
		text:      "new servers. ecs:cloudServers:createServers puts a key pair on a server without asking; name it too to stop that",
	},
	{
		ifActions: []string{"kps:SSHKeyPair:delete"},
		missing:   "ecs:serverKeypairs:delete",
		text:      "the ECS route. ecs:serverKeypairs:delete deletes a key pair without asking; name it too to stop that",
	},
	{
		ifActions: []string{"evs:volumes:create", "eip:publicIps:create", "eip:bandwidths:create"},
		missing:   "ecs:cloudServers:createServers",
		text:      "what comes with a server. ecs:cloudServers:createServers makes disks, EIPs and bandwidths without asking; name it too to stop that",
	},
	{
		ifActions: []string{"eip:publicIps:create", "eip:bandwidths:create"},
		missing:   "elb:loadbalancers:create",
		text:      "what comes with a load balancer. elb:loadbalancers:create makes an EIP and a bandwidth without asking; name it too to stop that",
	},
	{
		ifActions: []string{"vpc:securityGroupRules:create"},
		missing:   "vpc:securityGroups:create",
		text:      "a new group's own rules. vpc:securityGroups:create makes them without asking; name it too to stop that",
	},
	{
		ifActions: []string{"smn:topic:publish"},
		missing:   "rms:trackerConfig:put",
		text:      "messages from Config. rms:trackerConfig:put sets where they go, and they are sent without asking; name it too to stop that",
	},
}

// givesIdentity are the actions that make an identity, let one sign in, or
// change what one may do. A rule with principals does not hold an identity
// that it does not name, so it warns unless these are held for everyone. A
// test fails when an IAM action that changes something is not classed.
var givesIdentity = []string{
	// Users, their passwords and names, and their access keys.
	"iam:users:create", "iam:users:createUserV5",
	"iam:users:update", "iam:users:updateUserV5",
	"iam::createAccessKey", "iam:credentials:createCredentialV5",
	"iam::updateAccessKey", "iam:credentials:updateCredentialV5",
	// Agencies, and who may use them.
	"iam:agencies:create", "iam:agencies:createV5", "iam:agencies:createServiceLinkedAgencyV5",
	"iam:agencies:update", "iam:agencies:updateTrustPolicyV5",
	// Groups. Leaving one can end a deny, and so can the detaching,
	// revoking and deleting below.
	"iam:groups:addUser", "iam:permissions:addUserToGroupV5",
	"iam:groups:removeUser", "iam:permissions:removeUserFromGroupV5",
	"iam:groups:delete", "iam:groups:deleteGroupV5",
	// Policies and roles.
	"iam:policies:updateV5", "iam:policies:createVersionV5", "iam:policies:setDefaultVersionV5",
	"iam:users:attachPolicyV5", "iam:groups:attachPolicyV5", "iam:agencies:attachPolicyV5",
	"iam:users:detachPolicyV5", "iam:groups:detachPolicyV5", "iam:agencies:detachPolicyV5",
	"iam:roles:update", "iam:roles:delete",
	"iam:groups:grantRole", "iam:groups:grantRoleOnDomain", "iam:groups:grantRoleOnProject", "iam:groups:grantRoleOnEnterpriseProject",
	"iam:groups:revokeRole", "iam:groups:revokeRoleOnDomain", "iam:groups:revokeRoleOnProject", "iam:groups:revokeRoleOnEnterpriseProject",
	"iam:users:grantRoleOnEnterpriseProject", "iam:users:revokeRoleOnEnterpriseProject",
	"iam:agencies:grantRole", "iam:agencies:grantRoleOnDomain", "iam:agencies:grantRoleOnProject", "iam:agencies:grantRoleOnEnterpriseProject",
	"iam:agencies:revokeRole", "iam:agencies:revokeRoleOnDomain", "iam:agencies:revokeRoleOnProject", "iam:agencies:revokeRoleOnEnterpriseProject",
}

// SomePrincipalsWarning is the warning about them. It is in the report of
// each such rule, and as text it is printed once for all of them.
const SomePrincipalsWarning = "if the callers in principals have IAM rights, they can make or change another identity, which is not held: " +
	"leave principals out, unless their policy allows no IAM actions"

// Taken describes a checked action that also acts on other resources,
// supplied by the server so approval stays independent of it.
type Taken struct {
	Action string
	Also   []string
	Always bool
}

// RuleNotice is one line reported under a rule by rules test and rules
// apply.
type RuleNotice struct {
	Action string `json:"action"`
	Text   string `json:"text"`
}

// AnalyzeOptions supply external knowledge to Analyze without importing
// server packages.
type AnalyzeOptions struct {
	Baseline     *Rules
	BaselineName string
	// WhyNotApprovable returns why action cannot be approved, or "". If only
	// some of its calls cannot, it starts with the action and says which.
	WhyNotApprovable func(action string) string
	// TakesAlong are actions refused because what goes along is not listed.
	TakesAlong []Taken
	// AlsoHolds are actions held back when a rule matches one of Also.
	AlsoHolds []Taken
}

// Analysis is the result of inspecting a rules file against the action
// catalogue and a baseline.
type Analysis struct {
	Rules    []RuleReport    `json:"rules"`
	Coverage CoverageReport  `json:"coverage"`
	Baseline *BaselineReport `json:"baseline,omitempty"`
}

// RuleReport describes what one rule matches and what it leaves open.
type RuleReport struct {
	ID               string       `json:"id"`
	Tier             string       `json:"tier,omitempty"`
	Actions          []string     `json:"actions"`
	SomeResources    bool         `json:"some_resources,omitempty"`
	SomePrincipals   bool         `json:"some_principals,omitempty"`
	Warnings         []string     `json:"warnings,omitempty"`
	DoesNotCover     []RuleNotice `json:"does_not_cover,omitempty"`
	AlsoRefuses      []RuleNotice `json:"also_refuses,omitempty"`
	AlsoHoldsBack    []RuleNotice `json:"also_holds_back,omitempty"`
	CannotBeApproved []RuleNotice `json:"cannot_be_approved,omitempty"`
}

// CoverageReport counts changing actions across the catalogue.
type CoverageReport struct {
	Total     int              `json:"total"`
	Covered   int              `json:"covered"`
	Partly    int              `json:"partly"`
	Not       int              `json:"not"`
	ByService []ServiceSummary `json:"by_service"`
	Uncovered []string         `json:"uncovered,omitempty"`
}

// ServiceSummary counts changing actions for one service.
type ServiceSummary struct {
	Service string `json:"service"`
	Total   int    `json:"total"`
	Covered int    `json:"covered"`
	Partly  int    `json:"partly"`
	Not     int    `json:"not"`
}

// BaselineReport compares rules against a baseline.
type BaselineReport struct {
	Name     string   `json:"name"`
	Missing  []string `json:"missing,omitempty"`
	Narrower []string `json:"narrower,omitempty"`
}

// StrictFailed reports whether -strict fails for this analysis: either a
// baseline action is missing or narrower, or a rule has a does-not-cover
// notice.
func (a Analysis) StrictFailed() bool {
	if a.Baseline != nil && (len(a.Baseline.Missing) > 0 || len(a.Baseline.Narrower) > 0) {
		return true
	}
	for _, r := range a.Rules {
		if len(r.DoesNotCover) > 0 {
			return true
		}
	}
	return false
}

// Analyze checks rs against the action catalogue and opt.
func Analyze(rs *Rules, opt AnalyzeOptions) Analysis {
	all := actions.All()
	byName := make(map[string]actions.Action, len(all))
	for _, a := range all {
		byName[a.Name] = a
	}

	// Precompute which actions each rule matches.
	matchedByRule := make([][]actions.Action, len(rs.Rules))
	matchedSets := make([]map[string]bool, len(rs.Rules))
	for i, r := range rs.Rules {
		set := map[string]bool{}
		for _, a := range all {
			if ruleMatchesAction(r, a) {
				matchedByRule[i] = append(matchedByRule[i], a)
				set[a.Name] = true
			}
		}
		matchedSets[i] = set
	}

	out := Analysis{
		Rules: make([]RuleReport, 0, len(rs.Rules)),
	}

	identitiesHeld := !slices.ContainsFunc(givesIdentity, func(a string) bool {
		return !anyRuleCoversSameScope(rs.Rules, matchedSets, Rule{}, a)
	})

	for i, r := range rs.Rules {
		matched := matchedByRule[i]
		set := matchedSets[i]
		names := make([]string, len(matched))
		for j, a := range matched {
			names[j] = a.Name
		}
		rep := RuleReport{
			ID:             r.ID,
			Tier:           r.Tier,
			Actions:        names,
			SomeResources:  !coversAllResources(r.Resources),
			SomePrincipals: len(r.Principals) > 0,
			Warnings:       ruleWarnings(r, matched),
		}

		// user:* holds everyone: each session goes back to a user.
		if len(r.Principals) > 0 && !slices.Contains(r.Principals, "user:*") && !identitiesHeld {
			rep.Warnings = append(rep.Warnings, SomePrincipalsWarning)
		}

		// does not cover
		for _, nc := range notCovered {
			if !slices.ContainsFunc(nc.ifActions, func(a string) bool { return set[a] }) {
				continue
			}
			if !anyRuleCoversSameScope(rs.Rules, matchedSets, r, nc.missing) {
				rep.DoesNotCover = append(rep.DoesNotCover, RuleNotice{
					Action: nc.missing,
					Text:   nc.text,
				})
			}
		}

		// also refuses
		seenRefuse := map[string]bool{}
		for _, tk := range opt.TakesAlong {
			for _, also := range tk.Also {
				if !set[also] {
					continue
				}
				key := tk.Action + "|" + also
				if seenRefuse[key] {
					continue
				}
				seenRefuse[key] = true
				rep.AlsoRefuses = append(rep.AlsoRefuses, RuleNotice{
					Action: tk.Action,
					Text:   formatAlsoRefuses(tk.Action, also, tk.Always),
				})
			}
		}

		// also holds back
		seenHold := map[string]bool{}
		for _, hb := range opt.AlsoHolds {
			for _, also := range hb.Also {
				if !set[also] {
					continue
				}
				key := hb.Action + "|" + also
				if seenHold[key] {
					continue
				}
				seenHold[key] = true
				rep.AlsoHoldsBack = append(rep.AlsoHoldsBack, RuleNotice{
					Action: hb.Action,
					Text:   formatAlsoHolds(hb.Action, also, hb.Always),
				})
			}
		}

		// cannot be approved
		if opt.WhyNotApprovable != nil {
			for _, a := range matched {
				why := opt.WhyNotApprovable(a.Name)
				if why == "" {
					continue
				}
				rep.CannotBeApproved = append(rep.CannotBeApproved, RuleNotice{
					Action: a.Name,
					Text:   formatCannotBeApproved(a.Name, why),
				})
			}
		}

		out.Rules = append(out.Rules, rep)
	}

	// Coverage across changing actions.
	fullCovered := map[string]bool{}
	anyCovered := map[string]bool{}
	for i, r := range rs.Rules {
		full := coversAllResources(r.Resources) && len(r.Principals) == 0
		for _, a := range matchedByRule[i] {
			anyCovered[a.Name] = true
			if full {
				fullCovered[a.Name] = true
			}
		}
	}

	svcMap := map[string]*ServiceSummary{}
	var svcOrder []string
	for _, a := range all {
		if !isChanging(a) {
			continue
		}
		svc, _, _ := strings.Cut(a.Name, ":")
		sm, ok := svcMap[svc]
		if !ok {
			sm = &ServiceSummary{Service: svc}
			svcMap[svc] = sm
			svcOrder = append(svcOrder, svc)
		}
		out.Coverage.Total++
		sm.Total++
		switch {
		case fullCovered[a.Name]:
			out.Coverage.Covered++
			sm.Covered++
		case anyCovered[a.Name]:
			out.Coverage.Partly++
			sm.Partly++
		default:
			out.Coverage.Not++
			sm.Not++
			out.Coverage.Uncovered = append(out.Coverage.Uncovered, a.Name)
		}
	}
	slices.Sort(svcOrder)
	out.Coverage.ByService = make([]ServiceSummary, len(svcOrder))
	for i, svc := range svcOrder {
		out.Coverage.ByService[i] = *svcMap[svc]
	}

	// Baseline comparison.
	if opt.Baseline != nil {
		name := opt.BaselineName
		if name == "" {
			name = "the starter"
		}
		br := &BaselineReport{Name: name}
		seen := map[string]bool{}
		for _, r := range opt.Baseline.Rules {
			baseFull := coversAllResources(r.Resources) && len(r.Principals) == 0
			for _, a := range all {
				if !ruleMatchesAction(r, a) || seen[a.Name] {
					continue
				}
				seen[a.Name] = true
				switch {
				case !anyCovered[a.Name]:
					br.Missing = append(br.Missing, a.Name)
				case baseFull && !fullCovered[a.Name]:
					br.Narrower = append(br.Narrower, a.Name)
				}
			}
		}
		out.Baseline = br
	}

	_ = byName
	return out
}

// DiffRules returns rule IDs added, removed and changed between old and
// cur. old may be nil when no rules were in force.
func DiffRules(old, cur *Rules) (added, removed, changed []string) {
	oldByID := map[string]Rule{}
	if old != nil {
		for _, r := range old.Rules {
			oldByID[r.ID] = r
		}
	}
	curByID := map[string]Rule{}
	if cur != nil {
		for _, r := range cur.Rules {
			curByID[r.ID] = r
			prev, ok := oldByID[r.ID]
			switch {
			case !ok:
				added = append(added, r.ID)
			case !sameRule(prev, r):
				changed = append(changed, r.ID)
			}
		}
	}
	if old != nil {
		for _, r := range old.Rules {
			if _, ok := curByID[r.ID]; !ok {
				removed = append(removed, r.ID)
			}
		}
	}
	return added, removed, changed
}

func sameRule(a, b Rule) bool {
	return normalizeTier(a.Tier) == normalizeTier(b.Tier) &&
		slices.Equal(a.Actions, b.Actions) &&
		slices.Equal(a.Resources, b.Resources) &&
		slices.Equal(a.Principals, b.Principals)
}

func normalizeTier(t string) string {
	if t == "" {
		return TierStandard
	}
	return t
}

func ruleMatchesAction(r Rule, a actions.Action) bool {
	return slices.ContainsFunc(r.Actions, func(p string) bool { return actionMatches(p, a) })
}

func coversAllResources(res []string) bool {
	return len(res) == 0 || slices.Contains(res, "*")
}

func isChanging(a actions.Action) bool {
	return a.Level == actions.Write || a.Level == actions.Tagging || a.Level == actions.PermissionManagement
}

func isTagAction(a actions.Action) bool {
	if a.Level == actions.Tagging {
		return true
	}
	return isChanging(a) && strings.Contains(strings.ToLower(a.Name), "tag")
}

func isTerraformCreateStep(a actions.Action) bool {
	if isTagAction(a) {
		return true
	}
	if a.Name == "vpc:securityGroupRules:delete" {
		return true
	}
	return strings.HasPrefix(a.Name, "iam:agencies:grantRole") || a.Name == "iam:agencies:attachPolicyV5"
}

func ruleWarnings(r Rule, matched []actions.Action) []string {
	var out []string
	// Wildcard pattern matching tag actions alongside others.
	for _, p := range r.Actions {
		if !strings.ContainsAny(p, "*?") {
			continue
		}
		hasTag, hasOther := false, false
		for _, a := range matched {
			if !actionMatches(p, a) {
				continue
			}
			if isTagAction(a) {
				hasTag = true
			} else {
				hasOther = true
			}
		}
		if hasTag && hasOther {
			out = append(out, fmt.Sprintf("pattern %q also matches tag actions", p))
		}
	}
	// Resource pattern whose type no matched action can ever have.
	for _, res := range r.Resources {
		if res == "*" {
			continue
		}
		if !resourceMatchesAnyAction(res, matched) {
			out = append(out, fmt.Sprintf("resource %q does not match the resource type of any action in this rule", res))
		}
	}
	// Read or list actions.
	if slices.ContainsFunc(matched, func(a actions.Action) bool { return a.Level == actions.Read || a.Level == actions.List }) {
		out = append(out, "matches read or list actions, which can block Terraform and SDKs")
	}
	// Actions Terraform calls inside create.
	if slices.ContainsFunc(matched, isTerraformCreateStep) {
		out = append(out, "matches actions Terraform runs during create (tags, agency grants or security group rule deletes), which can make terraform apply loop")
	}
	// OBS bucket delete.
	if slices.ContainsFunc(matched, func(a actions.Action) bool { return a.Name == "obs:bucket:deleteBucket" }) {
		out = append(out, "Terraform reports a refused bucket delete as done")
	}
	return out
}

func resourceMatchesAnyAction(res string, matched []actions.Action) bool {
	parts := strings.SplitN(res, ":", 5)
	if len(parts) != 5 {
		return true
	}
	svc := strings.ToLower(parts[0])
	typ := strings.ToLower(parts[3])
	for _, a := range matched {
		if a.Resource == "" {
			return true
		}
		actSvc, _, _ := strings.Cut(strings.ToLower(a.Name), ":")
		svcOK := svc == actSvc ||
			(actSvc == "eip" && svc == "vpc") ||
			(actSvc == "sts" && svc == "iam")
		if svcOK && policy.Glob(typ, strings.ToLower(a.Resource)) {
			return true
		}
	}
	return false
}

// anyRuleCoversSameScope reports whether some rule in rules matches
// action with the same resources and principals as r, or without limiting
// them.
func anyRuleCoversSameScope(rules []Rule, matchedSets []map[string]bool, r Rule, action string) bool {
	for i, other := range rules {
		if !matchedSets[i][action] {
			continue
		}
		if sameOrWider(other.Resources, r.Resources, true) && sameOrWider(other.Principals, r.Principals, false) {
			return true
		}
	}
	return false
}

func sameOrWider(other, want []string, isResources bool) bool {
	if isResources && coversAllResources(other) {
		return true
	}
	if !isResources && len(other) == 0 {
		return true
	}
	if len(other) != len(want) {
		return false
	}
	a := slices.Clone(other)
	b := slices.Clone(want)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func takenPhrase(ruleAction string) string {
	switch ruleAction {
	case "evs:volumes:delete":
		return "when it takes disks along"
	case "evs:snapshots:delete":
		return "when it takes snapshots along"
	case "eip:publicIps:delete":
		return "when it takes EIPs along"
	case "eip:bandwidths:delete":
		return "when it takes bandwidths along"
	case "vpc:securityGroupRules:delete":
		return "when it takes rules along"
	case "elb:listeners:delete":
		return "when it takes listeners along"
	case "elb:pools:delete":
		return "when it takes pools along"
	case "elb:members:delete":
		return "when it takes members along"
	case "elb:healthmonitors:delete":
		return "when it takes health monitors along"
	case "elb:l7policies:delete":
		return "when it takes L7 policies along"
	case "elb:l7rules:delete":
		return "when it takes L7 rules along"
	case "smn:topic:deleteSubscription":
		return "when it takes subscriptions along"
	case "iam::deleteAccessKey", "iam:credentials:deleteCredentialV5":
		return "when it takes access keys along"
	case "obs:bucket:createBucket":
		return "when it makes a bucket"
	case "eip:publicIps:associateInstance":
		return "when it attaches an EIP"
	case "eip:publicIps:disassociateInstance":
		return "when it takes EIPs along"
	case "ecs:cloudServers:attach":
		return "when it attaches a disk to a server"
	default:
		return "when it takes other resources along"
	}
}

func formatAlsoRefuses(checkedAction, ruleAction string, always bool) string {
	cond := takenPhrase(ruleAction)
	if always {
		cond = "always"
	}
	return fmt.Sprintf("%s, %s (%s), because WeiStack cannot list them for a person. Only the administrator can make this call",
		checkedAction, cond, ruleAction)
}

func formatAlsoHolds(checkedAction, ruleAction string, always bool) string {
	if checkedAction == "ecs:cloudServers:deleteServers" && ruleAction == "evs:volumes:delete" && always {
		return "ecs:cloudServers:deleteServers, always, because a server's system disk goes with it (evs:volumes:delete)"
	}
	return fmt.Sprintf("%s, %s (%s)", checkedAction, takenPhrase(ruleAction), ruleAction)
}

func formatCannotBeApproved(action, why string) string {
	const tail = ". Only the administrator can make this call"
	if strings.HasPrefix(why, action) {
		if strings.HasSuffix(why, tail) {
			return why
		}
		return why + tail
	}
	return fmt.Sprintf("%s, because %s%s", action, why, tail)
}
