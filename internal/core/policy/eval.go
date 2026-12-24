package policy

import "strings"

// Request is an operation to authorize.
type Request struct {
	// Action is the operation's IAM 5.0 action, such as
	// "vpc:vpcs:create".
	Action string
	// Aliases are the operation's classic action names, which Huawei
	// lists in each service's action table: a classic statement matches
	// the action or any alias; a 5.0 statement matches the action only.
	Aliases []string
	// Resources are the URNs the operation acts on. Empty means it acts
	// on no particular resource, which only a Resource of * covers. When
	// there are several (a subnet is created in a VPC), each must be
	// allowed.
	Resources []string
	// Keys are the request's condition keys, lower case, with their
	// values. An absent key is one the request does not supply.
	Keys map[string][]string
	// URIs name the agency a request for iam:tokens:assume is for
	// (/iam/agencies/<id>, and its name in the same form), which classic
	// statements with a {"uri": [...]} Resource match: any one of them
	// matching is enough.
	URIs []string
	// Caller is who makes the request, for trust policies, whose
	// statements apply only to the principals they name.
	Caller *Caller
	// ResourceKeys are condition keys of particular resources (their
	// g:ResourceTag/<key> tags), keyed by the URN as given in Resources.
	// A resource's conditions see Keys and its own keys.
	ResourceKeys map[string]map[string][]string
	// OutOfPlay names, by URN as given in Resources, the resources whose
	// type the action does not list for g:ResourceTag although it lists
	// another: for them, conditions on g:ResourceTag are out of play
	// (see condition.holds). For an action that lists g:ResourceTag for
	// no type, no resource is out of play: the key is simply absent.
	OutOfPlay map[string]bool
}

// Source is a policy a principal holds, under a name that identifies it
// in decisions.
type Source struct {
	Name   string
	Policy *Policy
}

// Decision is the outcome of an evaluation.
type Decision struct {
	Allowed bool
	// Explicit reports that a Deny statement decided; otherwise a denial
	// is implicit: no statement allowed the request.
	Explicit bool
	// Policy and Sid name the deciding Deny statement's source, or for
	// an allowed request the first Allow found.
	Policy, Sid string
	// OnTags reports that the deciding Deny refers to condition keys that
	// differ by resource or request (tags, or a disk's encryption and
	// key), so that on another it might not apply.
	OnTags bool
}

// Failure describes a denial in the words of Huawei's documented
// decode-authorization-message example, or is empty when allowed.
func (d Decision) Failure() string {
	switch {
	case d.Allowed:
		return ""
	case d.Explicit:
		return "explicit deny by identity-based policy"
	}
	return "implicit deny by identity-based policy"
}

// Evaluate decides a request against the policies a principal holds: an
// applicable Deny anywhere denies; otherwise every resource of the
// request needs an applicable Allow; otherwise the request is denied.
func Evaluate(req Request, sources []Source) Decision {
	return evaluate(req, sources, false)
}

// EvaluateUntagged is Evaluate with the Deny statements that refer to tag
// or disk keys left out: it tells whether a Deny that does not depend on
// them would still decide.
func EvaluateUntagged(req Request, sources []Source) Decision {
	return evaluate(req, sources, true)
}

func evaluate(req Request, sources []Source, untagged bool) Decision {
	action := strings.ToLower(req.Action)
	aliases := make([]string, len(req.Aliases))
	for i, a := range req.Aliases {
		aliases[i] = strings.ToLower(a)
	}
	uris := make([]string, len(req.URIs))
	for i, u := range req.URIs {
		uris[i] = strings.ToLower(u)
	}
	// Each resource is evaluated with the request's keys and its own.
	type target struct {
		u         *urn
		keys      map[string][]string
		classic   map[string][]string // keys without tag keys, made on demand
		outOfPlay bool
	}
	targets := make([]target, 0, max(1, len(req.Resources)))
	for _, r := range req.Resources {
		u, ok := splitURN(r)
		if !ok {
			continue
		}
		targets = append(targets, target{u: &u, keys: mergeKeys(req.Keys, req.ResourceKeys[r]), outOfPlay: req.OutOfPlay[r]})
	}
	if len(targets) == 0 {
		targets = append(targets, target{keys: req.Keys})
	}

	var allowedBy Decision
	allowed := make([]bool, len(targets))
	for _, src := range sources {
		if src.Policy == nil {
			continue
		}
		classic := src.Policy.classic()
		for i := range src.Policy.statements {
			st := &src.Policy.statements[i]
			if untagged && st.deny && st.tags.any() {
				continue
			}
			if !st.matchesAction(action, aliases, classic) || !st.matchesCaller(req.Caller) {
				continue
			}
			for j := range targets {
				t := &targets[j]
				keys := t.keys
				if classic {
					// Classic policies do not see tag keys.
					if t.classic == nil {
						t.classic = withoutTagKeys(t.keys)
					}
					keys = t.classic
				}
				if !st.conditionsHold(keys, t.outOfPlay && !classic) || !st.matchesResource(t.u, uris, keys) {
					continue
				}
				if st.deny {
					return Decision{Explicit: true, Policy: src.Name, Sid: st.sid, OnTags: st.tags.any()}
				}
				if !allowed[j] && allowedBy.Policy == "" {
					allowedBy = Decision{Policy: src.Name, Sid: st.sid}
				}
				allowed[j] = true
			}
		}
	}
	for _, ok := range allowed {
		if !ok {
			return Decision{}
		}
	}
	allowedBy.Allowed = true
	return allowedBy
}

// mergeKeys returns base with extra added, or base itself when extra is
// empty.
func mergeKeys(base, extra map[string][]string) map[string][]string {
	if len(extra) == 0 {
		return base
	}
	out := make(map[string][]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func (st *statement) matchesAction(action string, aliases []string, classic bool) bool {
	m := false
	for _, p := range st.actions {
		if glob(p, action) {
			m = true
			break
		}
		if classic {
			for _, a := range aliases {
				if glob(p, a) {
					m = true
					break
				}
			}
			if m {
				break
			}
		}
	}
	return m != st.notAct
}

func (st *statement) matchesResource(r *urn, uris []string, keys map[string][]string) bool {
	if st.anyRes {
		return true
	}
	if st.uris != nil {
		for _, p := range st.uris {
			for _, u := range uris {
				if glob(p, u) {
					return true
				}
			}
		}
		return false
	}
	m := false
	for _, p := range st.res {
		if st.vars && refersToAmbiguous(variableKeys(p.raw), keys) {
			// A variable on an ambiguous tag key: an Allow does not
			// apply, a Deny does.
			return st.deny
		}
		if st.vars {
			// A variable that cannot be substituted makes the statement
			// inapplicable, whichever its effect.
			s, ok := substitute(p.raw, keys, true)
			if !ok {
				return false
			}
			if p, ok = parseResourcePattern(s); !ok {
				return false
			}
		}
		if p.never && st.notRes {
			// NotResource with a pattern Huawei does not support: an
			// Allow does not apply, a Deny does, so that a pattern that
			// matches nothing cannot widen what an Allow grants.
			return st.deny
		}
		// Matching restricts in a Deny's Resource and an Allow's NotResource.
		if p.matches(r) || st.deny != st.notRes && p.matchesOldName(r) {
			m = true
			break
		}
	}
	return m != st.notRes
}

func (st *statement) conditionsHold(keys map[string][]string, outOfPlay bool) bool {
	for _, c := range st.conds {
		if !c.holds(keys, st.deny, outOfPlay) {
			return false
		}
	}
	return true
}

// Possible reports whether some Allow statement of sources matches the
// request's action and caller, whatever its resources and conditions: the
// action may be allowed on some resource, or under some conditions, even
// when Evaluate of a request on no particular resource denies it.
func Possible(req Request, sources []Source) bool {
	return anyMatching(req, sources, false)
}

// DenyPossible reports whether some Deny statement of sources matches the
// request's action and caller, whatever its resources and conditions: the
// action may be denied on some resource, or under some conditions, even
// when Evaluate of a request on no particular resource allows it.
func DenyPossible(req Request, sources []Source) bool {
	return anyMatching(req, sources, true)
}

// anyMatching reports whether a statement of the given effect matches the
// request's action and caller.
func anyMatching(req Request, sources []Source, deny bool) bool {
	action := strings.ToLower(req.Action)
	aliases := make([]string, len(req.Aliases))
	for i, a := range req.Aliases {
		aliases[i] = strings.ToLower(a)
	}
	for _, src := range sources {
		if src.Policy == nil {
			continue
		}
		classic := src.Policy.classic()
		for i := range src.Policy.statements {
			st := &src.Policy.statements[i]
			if st.deny == deny && st.matchesAction(action, aliases, classic) && st.matchesCaller(req.Caller) {
				return true
			}
		}
	}
	return false
}
