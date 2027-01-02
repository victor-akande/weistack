package approval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// RulesVersion is the version of the rules file.
const RulesVersion = 1

// Bounds of a rules file.
const (
	MaxRulesBytes   = 256 << 10
	MaxRules        = 200
	MaxRulePatterns = 200 // in one list of one rule
)

// Tiers.
const (
	TierStandard = "standard"
	TierHigh     = "high"
)

// Rules is a rules file.
type Rules struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Rule says which calls need a person's approval.
type Rule struct {
	ID         string   `json:"id"`
	Tier       string   `json:"tier,omitempty"`
	Actions    []string `json:"actions"`
	Resources  []string `json:"resources,omitempty"`
	Principals []string `json:"principals,omitempty"`
}

var ruleIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ParseRules reads and checks a rules file. It is strict: an unknown or
// repeated field, another version, or a pattern that can match nothing
// is an error.
func ParseRules(b []byte) (*Rules, error) {
	if len(b) > MaxRulesBytes {
		return nil, fmt.Errorf("the rules are longer than %d bytes", MaxRulesBytes)
	}
	dup, ok := DuplicateKeys(b)
	if !ok {
		return nil, errors.New("the rules are not one JSON document")
	}
	if dup {
		return nil, errors.New("the rules repeat a field")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var rs Rules
	if err := dec.Decode(&rs); err != nil {
		return nil, fmt.Errorf("the rules: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("the rules are not one JSON document")
	}
	if rs.Version != RulesVersion {
		return nil, fmt.Errorf("version %d: this WeiStack reads version %d", rs.Version, RulesVersion)
	}
	if rs.Rules == nil {
		return nil, errors.New(`"rules" is missing (an empty list is allowed)`)
	}
	if len(rs.Rules) > MaxRules {
		return nil, fmt.Errorf("more than %d rules", MaxRules)
	}
	seen := map[string]bool{}
	for i, r := range rs.Rules {
		if !ruleIDRE.MatchString(r.ID) {
			return nil, fmt.Errorf("rule %d: id %q must be 1 to 64 lower-case letters, digits and -", i+1, r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %s: the id is used twice", r.ID)
		}
		seen[r.ID] = true
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	return &rs, nil
}

func (r Rule) check() error {
	switch r.Tier {
	case "", TierStandard, TierHigh:
	default:
		return fmt.Errorf("tier %q is not %q or %q", r.Tier, TierStandard, TierHigh)
	}
	if len(r.Actions) == 0 {
		return errors.New("actions is empty")
	}
	// An empty list is not "everything": leaving the field out is.
	if r.Resources != nil && len(r.Resources) == 0 || r.Principals != nil && len(r.Principals) == 0 {
		return errors.New("resources and principals must be left out, not empty")
	}
	for _, list := range [][]string{r.Actions, r.Resources, r.Principals} {
		if len(list) > MaxRulePatterns {
			return fmt.Errorf("more than %d patterns in one list", MaxRulePatterns)
		}
	}
	all := actions.All()
	for _, p := range r.Actions {
		if !slices.ContainsFunc(all, func(a actions.Action) bool { return actionMatches(p, a) }) {
			return fmt.Errorf("actions: %q matches no action", p)
		}
	}
	for _, p := range r.Resources {
		if !policy.ValidURN(p) {
			return fmt.Errorf("resources: %q is not * or service:region:account:type:path", p)
		}
	}
	for _, p := range r.Principals {
		kind, name, _ := strings.Cut(p, ":")
		if kind != "agent" && kind != "agency" && kind != "user" || name == "" {
			return fmt.Errorf("principals: %q is not agent:NAME, agency:NAME or user:NAME", p)
		}
	}
	return nil
}

// high reports whether one of the rules with these IDs is of the high tier.
func (rs *Rules) high(ids []string) bool {
	return slices.ContainsFunc(rs.Rules, func(r Rule) bool { return r.Tier == TierHigh && slices.Contains(ids, r.ID) })
}

// Check is one authorization check that policy allowed.
type Check struct {
	Action actions.Action
	// URNs name the resources; none when the check names none.
	URNs []string
	// Refused marks an entry of a batch that policy refused.
	Refused bool
}

// Match returns the IDs of the rules that apply to p doing a on urn
// ("" for none), in the file's order.
func (rs *Rules) Match(p identity.Principal, a actions.Action, urn string) []string {
	if rs == nil {
		return nil
	}
	var ids []string
	for _, r := range rs.Rules {
		if r.matches(p, a, urn) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func (r Rule) matches(p identity.Principal, a actions.Action, urn string) bool {
	if !slices.ContainsFunc(r.Actions, func(x string) bool { return actionMatches(x, a) }) {
		return false
	}
	// A rule on resources also covers a check that names none: it might
	// reach one of them.
	if len(r.Resources) > 0 && !policy.NamesNone(urn) &&
		!slices.ContainsFunc(r.Resources, func(x string) bool { return policy.MayMatchURN(x, urn) }) {
		return false
	}
	return len(r.Principals) == 0 || slices.ContainsFunc(r.Principals, func(x string) bool { return principalMatches(x, p) })
}

func actionMatches(pattern string, a actions.Action) bool {
	return policy.MatchAction(pattern, a.Name, a.Aliases)
}

// principalMatches reports whether pattern names p, or anyone p's
// credentials came from.
func principalMatches(pattern string, p identity.Principal) bool {
	kind, name, _ := strings.Cut(pattern, ":")
	agencies, users := []string{p.AgencyName}, []string{p.UserName, p.RootUser}
	if p.Via != nil {
		for _, l := range p.Via.Links {
			agencies = append(agencies, l.AgencyName)
		}
	}
	has := func(names []string, pattern string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return n != "" && policy.Glob(pattern, n) })
	}
	switch kind {
	case "agency":
		return has(agencies, name)
	case "agent":
		return has(agencies, agents.Prefix+name) || has(users, agents.Prefix+name)
	default:
		// Credentials issued before their root was recorded could be
		// anyone's.
		return has(users, name) || p.Temporary && p.RootUser == ""
	}
}
