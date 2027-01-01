package approval

import (
	"slices"
	"sync"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// Reach counts how much of what changes something the rules hold for
// everybody and on every resource. Starter is the part of it in the starter
// rules.
type Reach struct {
	Changing       int `json:"changing"`
	Covered        int `json:"covered"`
	Starter        int `json:"starter"`
	StarterCovered int `json:"starter_covered"`
}

var starterActions = sync.OnceValue(func() int {
	seen := map[string]bool{}
	for _, r := range Analyze(Starter(), AnalyzeOptions{}).Rules {
		for _, a := range r.Actions {
			seen[a] = true
		}
	}
	return len(seen)
})

// Reach says how far the rules reach.
func (rs *Rules) Reach() Reach {
	a := Analyze(rs, AnalyzeOptions{Baseline: Starter()})
	n := starterActions()
	return Reach{
		Changing: a.Coverage.Total, Covered: a.Coverage.Covered,
		Starter: n, StarterCovered: n - len(a.Baseline.Missing) - len(a.Baseline.Narrower),
	}
}

// Effective counts the rules that can hold a call now: they name an action
// that changes something, and anybody, or a user or an agency that exists.
func (rs *Rules) Effective(users, agencies []string) int {
	n := 0
	for _, r := range rs.Rules {
		if slices.ContainsFunc(actions.All(), func(a actions.Action) bool { return isChanging(a) && ruleMatchesAction(r, a) }) &&
			r.namesSomeone(users, agencies) {
			n++
		}
	}
	return n
}

func (r Rule) namesSomeone(users, agencies []string) bool {
	return len(r.Principals) == 0 || slices.ContainsFunc(r.Principals, func(pattern string) bool {
		return slices.ContainsFunc(users, func(u string) bool { return principalMatches(pattern, identity.Principal{UserName: u}) }) ||
			slices.ContainsFunc(agencies, func(a string) bool { return principalMatches(pattern, identity.Principal{AgencyName: a}) })
	})
}

// NamesSome reports whether a rule only holds the principals that it names.
func (rs *Rules) NamesSome() bool {
	return slices.ContainsFunc(rs.Rules, func(r Rule) bool { return len(r.Principals) > 0 })
}
