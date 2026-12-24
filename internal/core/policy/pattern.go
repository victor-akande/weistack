package policy

import "strings"

// Glob reports whether s matches pattern as a policy's Action does: *
// is any run of characters, ? exactly one. Case counts: a policy's
// actions are compared in lower case, which is the caller's to do.
func Glob(pattern, s string) bool { return glob(pattern, s) }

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

// NamesNone reports whether a URN names no particular resource: it is
// empty, not a URN, or its path is only "*".
func NamesNone(name string) bool {
	u, ok := splitURN(name)
	return !ok || strings.Trim(u.path, "*") == ""
}
