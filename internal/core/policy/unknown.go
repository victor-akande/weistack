package policy

import (
	"slices"
	"strings"
)

// UnknownValue is the value of a condition key whose real value does not
// exist yet: the ID of a default KMS key that the request, once allowed,
// makes (#195). It is never compared as text, since any text would match
// some patterns that a real ID does not, and miss some that it does. A
// condition on it holds in an Allow only if it holds whatever the ID turns
// out to be, and in a Deny if it holds for some ID.
//
// The ID will be new, so it equals no value a policy names.
const UnknownValue = "\x00unknown"

// unknownMatch says whether an unknown value matches a policy value under
// a string operator, and whether that is certain.
type unknownMatch func(pol string) (match, certain bool)

// unknownPattern is for StringMatch: * matches every ID, a value without
// wildcards none, and any other pattern perhaps.
func unknownPattern(pol string) (match, certain bool) {
	if !strings.ContainsAny(pol, "*?") {
		return false, true
	}
	return true, strings.Trim(pol, "*") == ""
}

// unknownPart is for the operators that compare a part of the value: every
// ID has the empty part, and perhaps any other.
func unknownPart(pol string) (match, certain bool) { return true, pol == "" }

// matchesUnknown reports whether an unknown value matches any of the
// policy values, taking uncertain matches as maybe says.
func (o operator) matchesUnknown(pol []string, maybe bool) bool {
	if o.unknown == nil {
		// Equality, and operators on other types, which no ID suits.
		return false
	}
	for _, p := range pol {
		if match, certain := o.unknown(p); match && (certain || maybe) {
			return true
		}
	}
	return false
}

func hasUnknown(vals []string) bool { return slices.Contains(vals, UnknownValue) }
