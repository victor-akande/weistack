package policy

import (
	"slices"
	"strings"
)

// Glob reports whether s matches pattern, in which * is any run of
// characters and ? exactly one. Case counts.
func Glob(pattern, s string) bool { return glob(pattern, s) }

// MatchAction reports whether an action pattern covers the action name,
// or one of its aliases, as a classic policy's Action does: without case.
func MatchAction(pattern, name string, aliases []string) bool {
	lower := make([]string, len(aliases))
	for i, a := range aliases {
		lower[i] = strings.ToLower(a)
	}
	return actionMatches(strings.ToLower(pattern), strings.ToLower(name), lower)
}

// actionMatches is MatchAction for text that is in lower case.
func actionMatches(pattern, name string, aliases []string) bool {
	return glob(pattern, name) || slices.ContainsFunc(aliases, func(a string) bool { return glob(pattern, a) })
}

// ValidURN reports whether a resource pattern has the five parts of a
// URN, or is "*".
func ValidURN(pattern string) bool {
	p, ok := parseResourcePattern(pattern)
	return ok && !p.never
}

// MatchURN reports whether a resource pattern, "*" or a URN with
// wildcards, covers the URN name, as a policy's Resource does.
func MatchURN(pattern, name string) bool {
	p, ok := parseResourcePattern(pattern)
	if !ok {
		return false
	}
	u, ok := splitURN(name)
	if !ok {
		return p.any
	}
	return p.matches(&u)
}

// MayMatchURN reports whether pattern covers name, or one of the
// resources name stands for when its path ends in "/*": the members of a
// pool, for a request on all of them.
func MayMatchURN(pattern, name string) bool {
	if MatchURN(pattern, name) {
		return true
	}
	p, ok := parseResourcePattern(pattern)
	u, isURN := splitURN(name)
	parent, several := strings.CutSuffix(u.path, "*")
	if !ok || !isURN || !several || !strings.HasSuffix(parent, "/") {
		return false
	}
	// Some path that starts with parent matches if parent matches the
	// pattern's beginning, up to anywhere.
	whole := p.u.path
	for i := range len(whole) + 1 {
		p.u.path, u.path = whole[:i], parent
		if p.matches(&u) {
			return true
		}
	}
	return false
}

// NamesNone reports whether a URN names no particular resource: it is
// empty, not a URN, or its path is only "*".
func NamesNone(name string) bool {
	u, ok := splitURN(name)
	return !ok || strings.Trim(u.path, "*") == ""
}
