package app

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
)

// Resource scopes (#240): a policy that names one resource applies to that
// resource and to no other. Every flow of authzFlows runs on two sides of
// one instance, a and b, each with resources of its own in the same
// project. The restricted caller works on side a, the administrator on b.
// Before each step that names a resource of its side, the caller tries it
// on side b too. Every flow runs twice:
//
//   - allowed: the caller holds the step's action on a's resources only.
//     It is refused on b, and succeeds on a;
//   - denied: the caller holds everything, but the action is denied on b's
//     resource. It is refused on b, and succeeds on a.
//
// A step names every resource that its request must be checked on
// (authzStep.perm), each by its whole name, with region and account. The
// refusals are tried for one resource at a time, so together the two runs
// show that the request is checked on these resources and on no others.

// urnOf is a resource's whole name, from service:type:path. Global
// services' names have no region, and OBS's no account.
func urnOf(resource, account string) string {
	parts := strings.SplitN(resource, ":", 3)
	region := authzRegion
	switch parts[0] {
	case "obs":
		region, account = "", ""
	case "iam":
		region = ""
	}
	return strings.Join([]string{parts[0], region, account, parts[1], parts[2]}, ":")
}

// about returns a statement on the action and the resources.
func about(effect, action string, resources []string, account string) statement {
	st := statement{Effect: effect, Action: []string{action}}
	var uris, urns []string
	for _, r := range resources {
		if uri, ok := strings.CutPrefix(r, "uri:"); ok {
			uris = append(uris, uri)
		} else {
			urns = append(urns, urnOf(r, account))
		}
	}
	if st.Resource = urns; uris != nil {
		st.Resource = map[string][]string{"uri": uris}
	}
	return st
}

// scoped are a step's permissions with the values of a side.
func (sd *authzSide) scoped(t *testing.T, s authzStep) []stepPermission {
	t.Helper()
	s.perm = sd.expand(t, s.perm)
	return s.permissions()
}

// TestResourceScopes runs every flow as described above, and checks that
// together they cover every route, except those unscopedReasons lists.
func TestResourceScopes(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	covered := map[string]bool{} // route and action
	refusals := 0
	t.Run("flows", func(t *testing.T) {
		for _, flow := range authzFlows {
			if flow.once != "" {
				continue
			}
			for _, mode := range []string{"allowed", "denied"} {
				t.Run(flow.name+"/"+mode, func(t *testing.T) {
					t.Parallel()
					in := newAuthzInstance(t)
					a, b := in.side("a", in.caller), in.side("b", in.admin)
					for _, s := range flow.steps {
						routes, n := runScoped(t, a, b, s, mode == "allowed")
						mu.Lock()
						refusals += n
						for _, r := range routes {
							covered[r] = true
						}
						mu.Unlock()
					}
				})
			}
		}
	})
	if t.Failed() {
		return // what the flows cover is not known
	}
	checkScopeCoverage(t, covered)
	t.Logf("%d refusals", refusals)
}

// runScoped runs a step on both sides. It returns the route that served it
// with each action that was tried on the other side, and how many times the
// caller was refused.
func runScoped(t *testing.T, a, b *authzSide, s authzStep, allowed bool) (routes []string, refusals int) {
	t.Helper()
	account := a.common["account"]
	// The names of b's resources are known before the step, as a's are.
	mine, theirs := a.scoped(t, s), b.scoped(t, s)
	others := statement{Effect: "Allow", NotAction: s.actions(), Resource: []string{"*"}}
	// holding is the caller's policy when it may do what perms says.
	holding := func(perms []stepPermission) []statement {
		if len(perms) == 0 {
			return []statement{allowAll}
		}
		out := []statement{others}
		for _, p := range perms {
			if len(p.on) == 0 {
				out = append(out, statement{Effect: "Allow", Action: []string{p.action}, Resource: []string{"*"}})
				continue
			}
			out = append(out, about("Allow", p.action, p.on, account))
		}
		return out
	}

	var tried []string
	final := []statement{allowAll}
	if allowed {
		final = holding(mine)
	}
	for i, p := range theirs {
		for j, resource := range p.on {
			if resource == mine[i].on[j] {
				continue // such as vpc:vpc:*, for one not made yet
			}
			tried = append(tried, p.action)
			refusals++
			deny := about("Deny", p.action, []string{resource}, account)
			if !allowed {
				a.grants.give(t, allowAll, deny)
				b.refused(t, s, p.action, "with a Deny on "+resource)
				final = append(final, deny)
				continue
			}
			// The caller lacks this one resource of b, and holds a's.
			less := slices.Clone(theirs)
			less[i].on = append(slices.Delete(slices.Clone(p.on), j, j+1), mine[i].on[j])
			a.grants.give(t, holding(less)...)
			b.refused(t, s, p.action, "allowed on "+strings.Join(less[i].on, " ")+", not on "+resource)
		}
	}

	a.grants.give(t, final...)
	e, failed := a.send(t, a.sender, s)
	switch {
	case failed != nil:
		t.Errorf("%s, allowed on its own resources (%s) = %d %s, want success", s.req, a.expand(t, s.perm), failed.Code, failed.Body)
		e = a.asAdmin(t, s) // the next steps need it
	case s.perm != "" && e.Decision.Outcome != audit.OutcomeAllowed:
		t.Errorf("%s: decision %+v, want it allowed", s.req, e.Decision)
	case s.perm != "" && !slices.Equal(checkedActions(e), s.actions()):
		t.Errorf("%s: checked for %v, the step names %v", s.req, checkedActions(e), s.actions())
	}
	b.asAdmin(t, s)
	for _, action := range tried {
		routes = append(routes, servedBy(s.req, e)+" "+action)
	}
	return routes, refusals
}

// checkScopeCoverage checks that every route the services register is
// either covered under each of its actions or listed in unscopedReasons, and
// that the reasons given there hold.
func checkScopeCoverage(t *testing.T, covered map[string]bool) {
	t.Helper()
	contracts := contractsByRoute()
	listed := map[string]unscopedReason{}
	for _, reason := range unscopedReasons {
		for _, key := range reason.routes {
			if _, dup := listed[key]; dup {
				t.Errorf("%s: two reasons in unscopedReasons", key)
			}
			listed[key] = reason
		}
	}
	scoped, byReason := 0, map[string]int{}
	seen := map[string]bool{}
	for _, route := range servedRoutes(t) {
		c, ok := contracts[route]
		if !ok {
			t.Errorf("%s: no contract", route)
			continue
		}
		// A route is listed as a whole, or under one of its actions.
		var missing, found []string
		for _, action := range strings.Fields(c.actions) {
			key := route + " " + action
			_, exempt := listed[key]
			seen[key] = exempt
			switch {
			case exempt && covered[key]:
				t.Errorf("%s is covered: remove it from unscopedReasons", key)
			case exempt:
				byReason[listed[key].why]++
				one := c
				one.actions = action
				if c.resources == unsettled { // for its other actions
					one.resources = ""
				}
				if !listed[key].holds(one) {
					t.Errorf("%s: listed as %q, but its contract is on %q", key, listed[key].why, c.resources)
				}
			case covered[key]:
				found = append(found, action)
			default:
				missing = append(missing, action)
			}
		}
		reason, exempt := listed[route]
		seen[route] = exempt
		switch {
		case !exempt && c.actions == "":
			t.Errorf("%s needs no permission: list it in unscopedReasons with the reason", route)
		case !exempt && len(missing) > 0:
			t.Errorf("%s: no step in authzFlows tries %v on another resource; add one, or list the route in unscopedReasons", route, missing)
		case !exempt && len(found) > 0:
			scoped++
		case exempt && len(found) > 0:
			t.Errorf("%s is covered: remove it from unscopedReasons", route)
		case exempt:
			byReason[reason.why]++
			if !reason.holds(c) {
				t.Errorf("%s: listed as %q, but its contract is %q on %q", route, reason.why, c.actions, c.resources)
			}
		}
		// An unsettled contract hides what is checked, unless a flow shows it.
		if c.resources == unsettled && exempt {
			t.Errorf("%s: its contract does not say on what it is checked, and no flow covers it", route)
		}
	}
	for key := range listed {
		if !seen[key] {
			t.Errorf("unscopedReasons lists %q, which does not exist", key)
		}
	}
	t.Logf("%d routes covered under each of their actions", scoped)
	for _, reason := range unscopedReasons {
		t.Logf("%d not covered: %s", byReason[reason.why], reason.why)
	}
}
