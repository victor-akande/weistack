package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Condition operators, as Huawei documents them for IAM 5.0
// (iam_01_1289); classic policies use a subset (iam_01_0019). Both
// sets are accepted in both languages: Huawei's own classic examples use
// operators, such as StringEndWithIfExists, that only the 5.0 table
// lists.
type opKind int

const (
	opString opKind = iota + 1
	opNumber
	opDate
	opBool
	opNull
	opIP
)

type operator struct {
	kind    opKind
	negated bool
	cmp     func(req, pol string) bool
	// unknown decides UnknownValue; nil: it matches no policy value.
	unknown unknownMatch
}

var operators = map[string]operator{
	"StringEquals":              {opString, false, func(r, p string) bool { return r == p }, nil},
	"StringNotEquals":           {opString, true, func(r, p string) bool { return r == p }, nil},
	"StringEqualsIgnoreCase":    {opString, false, strings.EqualFold, nil},
	"StringNotEqualsIgnoreCase": {opString, true, strings.EqualFold, nil},
	"StringMatch":               {opString, false, func(r, p string) bool { return glob(p, r) }, unknownPattern},
	"StringNotMatch":            {opString, true, func(r, p string) bool { return glob(p, r) }, unknownPattern},
	// StringLike and StringNotLike, "not recommended", are documented as
	// case-insensitive tests of whether a condition value appears as a
	// consecutive substring of the request value, without wildcards: a *
	// or ? in the value is a literal character (usermanual-iam5
	// iam_01_1289, Table 1 String operators).
	"StringLike":         {opString, false, containsFold, unknownPart},
	"StringNotLike":      {opString, true, containsFold, unknownPart},
	"StringStartWith":    {opString, false, hasPrefixFold, unknownPart},
	"StringNotStartWith": {opString, true, hasPrefixFold, unknownPart},
	"StringEndWith":      {opString, false, hasSuffixFold, unknownPart},
	"StringNotEndWith":   {opString, true, hasSuffixFold, unknownPart},

	"NumberEquals":            {opNumber, false, numberCmp(func(c int) bool { return c == 0 }), nil},
	"NumberNotEquals":         {opNumber, true, numberCmp(func(c int) bool { return c == 0 }), nil},
	"NumberLessThan":          {opNumber, false, numberCmp(func(c int) bool { return c < 0 }), nil},
	"NumberLessThanEquals":    {opNumber, false, numberCmp(func(c int) bool { return c <= 0 }), nil},
	"NumberGreaterThan":       {opNumber, false, numberCmp(func(c int) bool { return c > 0 }), nil},
	"NumberGreaterThanEquals": {opNumber, false, numberCmp(func(c int) bool { return c >= 0 }), nil},

	"DateEquals":            {opDate, false, dateCmp(func(c int) bool { return c == 0 }), nil},
	"DateNotEquals":         {opDate, true, dateCmp(func(c int) bool { return c == 0 }), nil},
	"DateLessThan":          {opDate, false, dateCmp(func(c int) bool { return c < 0 }), nil},
	"DateLessThanEquals":    {opDate, false, dateCmp(func(c int) bool { return c <= 0 }), nil},
	"DateGreaterThan":       {opDate, false, dateCmp(func(c int) bool { return c > 0 }), nil},
	"DateGreaterThanEquals": {opDate, false, dateCmp(func(c int) bool { return c >= 0 }), nil},

	"Bool":         {opBool, false, strings.EqualFold, nil},
	"Null":         {opNull, false, nil, nil},
	"IpAddress":    {opIP, false, ipIn, nil},
	"NotIpAddress": {opIP, true, ipIn, nil},
}

// lookupOperator resolves an operator name. Huawei's own examples also
// spell the number operators Numeric…, so that spelling is accepted.
func lookupOperator(name string) (operator, bool) {
	if rest, ok := strings.CutPrefix(name, "Numeric"); ok {
		name = "Number" + rest
	}
	op, ok := operators[name]
	return op, ok
}

type qualifier int

const (
	qualNone qualifier = iota
	qualAll            // ForAllValues
	qualAny            // ForAnyValue
)

type condition struct {
	name     string // as written, for messages
	op       operator
	ifExists bool
	qual     qualifier
	pattern  bool   // the operator takes wildcards
	key      string // lower case
	values   []string
	vars     bool
	// varKeys are the lower-case keys of the values' ${...} variables.
	varKeys []string
	// tags is which tag keys the condition refers to, by its key or its
	// variables.
	tags tagUse
	// unknown marks a condition of a trust policy on a key WeiStack does
	// not supply (see trustKey).
	unknown bool
}

// parseConditions reads a Condition element:
// {"Operator": {"key": [values]}}. Classic policies require each value
// set to be a list (IAM.1053).
func parseConditions(raw json.RawMessage, v5 bool) ([]condition, *Error) {
	var byOp map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &byOp); err != nil || byOp == nil {
		return nil, errorf(ErrCondition, "Condition must map operators to {key: values}")
	}
	var out []condition
	for name, keys := range byOp {
		c := condition{name: name}
		base := name
		switch {
		case strings.HasPrefix(base, "ForAllValues:"):
			c.qual, base = qualAll, strings.TrimPrefix(base, "ForAllValues:")
		case strings.HasPrefix(base, "ForAnyValue:"):
			c.qual, base = qualAny, strings.TrimPrefix(base, "ForAnyValue:")
		}
		if b, ok := strings.CutSuffix(base, "IfExists"); ok && b != "Null" {
			c.ifExists, base = true, b
		}
		op, ok := lookupOperator(base)
		if !ok {
			e := errorf(ErrOperator, "unknown condition operator %q", name)
			e.Item = name
			return nil, e
		}
		c.op, c.pattern = op, base == "StringMatch" || base == "StringNotMatch"
		if len(keys) == 0 {
			return nil, errorf(ErrCondition, "operator %q has no condition keys", name)
		}
		for key, vraw := range keys {
			if key == "" || !strings.Contains(key, ":") {
				e := errorf(ErrConditionKey, "invalid condition key %q", key)
				e.Item = key
				return nil, e
			}
			vals, ok := scalarStrings(vraw, !v5)
			if !ok {
				kind := ErrConditionValue
				if !v5 {
					kind = ErrConditionList
				}
				e := errorf(kind, "the values of %q under %q must be a list of strings", key, name)
				e.Item, e.Operator = key, name
				return nil, e
			}
			k := c
			k.key, k.values = strings.ToLower(key), vals
			k.vars = v5 && valuesHaveVariables(vals)
			k.tags.add(k.key)
			if k.vars {
				for _, v := range vals {
					for _, vk := range variableKeys(v) {
						k.varKeys = append(k.varKeys, vk)
						k.tags.add(vk)
					}
				}
			}
			if !k.vars {
				if err := checkValues(k.op.kind, vals); err != nil {
					err.Detail = fmt.Sprintf("%q under %q: %s", key, name, err.Detail)
					err.Item, err.Operator = key, name
					return nil, err
				}
			}
			out = append(out, k)
		}
	}
	return out, nil
}

func valuesHaveVariables(vals []string) bool {
	for _, v := range vals {
		if strings.Contains(v, "${") {
			return true
		}
	}
	return false
}

func conditionsHaveVariables(cs []condition) bool {
	for _, c := range cs {
		if c.vars {
			return true
		}
	}
	return false
}

// checkValues checks that policy values suit their operator.
func checkValues(kind opKind, vals []string) *Error {
	for _, v := range vals {
		ok := true
		switch kind {
		case opNumber:
			_, err := strconv.ParseFloat(v, 64)
			ok = err == nil
		case opDate:
			_, ok = parseDate(v)
		case opBool, opNull:
			ok = strings.EqualFold(v, "true") || strings.EqualFold(v, "false")
		case opIP:
			_, ok = parsePrefix(v)
		}
		if !ok {
			e := errorf(ErrConditionValue, "value %q does not suit the operator", v)
			e.Value = v
			return e
		}
	}
	return nil
}

// holds reports whether the condition holds in a statement of the given
// effect, for one resource, with the two rules for tag keys:
//
//   - Out of play: when the resource's type is not one the action lists
//     for g:ResourceTag (though it lists some), a condition that refers
//     to g:ResourceTag is out of play: it holds in an Allow, and a Deny
//     with it does not apply to that resource.
//   - Ambiguous keys: a single-valued tag key with several values (env
//     and ENV, or a replaced value and its replacement) must satisfy an
//     Allow's condition with every value, and a Deny's with any one. A
//     variable that refers to an ambiguous key makes an Allow inapplicable
//     and a Deny apply.
//
// Out of play is decided first; the ambiguity rule applies to the
// conditions that remain.
//
// A trust policy's condition on a key WeiStack does not supply cannot be
// decided, and must not let a caller in: it holds in a Deny and not in an
// Allow.
func (c condition) holds(keys map[string][]string, deny, outOfPlay bool) bool {
	if c.unknown {
		return deny
	}
	if outOfPlay && c.tags.resource {
		return !deny
	}
	if c.vars && refersToAmbiguous(c.varKeys, keys) {
		return deny
	}
	reqVals, present := keys[c.key]
	if hasUnknown(reqVals) {
		// Decided both ways where the match is uncertain (UnknownValue).
		no, yes := c.evalValues(reqVals, true, false, keys), c.evalValues(reqVals, true, true, keys)
		if deny {
			return no || yes
		}
		return no && yes
	}
	if !ambiguous(c.key, keys) {
		return c.evalValues(reqVals, present, false, keys)
	}
	for _, v := range reqVals {
		ok := c.evalValues([]string{v}, true, false, keys)
		if deny && ok {
			return true
		}
		if !deny && !ok {
			return false
		}
	}
	return !deny
}

// evalValues reports whether the condition holds for the request values
// of its key (present says whether the key is supplied at all); maybe is
// how an uncertain match of UnknownValue counts, and keys gives the values
// of variables.
func (c condition) evalValues(reqVals []string, present, maybe bool, keys map[string][]string) bool {
	pol := c.values
	if c.vars {
		pol = make([]string, 0, len(c.values))
		for _, v := range c.values {
			s, ok := substitute(v, keys, c.pattern)
			if !ok {
				return false
			}
			pol = append(pol, s)
		}
	}

	if c.op.kind == opNull {
		// Null true: the key is absent; false: it is present.
		absent := len(reqVals) == 0
		for _, p := range pol {
			if strings.EqualFold(p, "true") == absent {
				return true
			}
		}
		return false
	}

	if !present {
		switch {
		case c.qual != qualNone:
			// Documented: a missing key makes ForAllValues and
			// ForAnyValue false.
			return false
		case c.ifExists, c.op.negated:
			// Documented: IfExists holds when the key is absent, and a
			// negated operator gives the same result with or without it.
			return true
		}
		return false
	}

	// valueOK says whether one request value satisfies the operator: for
	// a positive operator it matches some policy value; for a negated
	// one it matches none (several values of a negated operator are
	// NOR, as documented).
	valueOK := func(rv string) bool {
		if rv == UnknownValue {
			return c.op.matchesUnknown(pol, maybe) != c.op.negated
		}
		for _, pv := range pol {
			if c.op.cmp(rv, pv) {
				return !c.op.negated
			}
		}
		return c.op.negated
	}
	switch c.qual {
	case qualAll:
		// Every request value must satisfy it; an empty set does.
		for _, rv := range reqVals {
			if !valueOK(rv) {
				return false
			}
		}
		return true
	case qualAny:
		for _, rv := range reqVals {
			if valueOK(rv) {
				return true
			}
		}
		return false
	}
	if c.op.negated {
		for _, rv := range reqVals {
			if !valueOK(rv) {
				return false
			}
		}
		return true
	}
	for _, rv := range reqVals {
		if valueOK(rv) {
			return true
		}
	}
	return false
}

func containsFold(r, p string) bool {
	return strings.Contains(strings.ToLower(r), strings.ToLower(p))
}

func hasPrefixFold(r, p string) bool {
	return len(r) >= len(p) && strings.EqualFold(r[:len(p)], p)
}

func hasSuffixFold(r, p string) bool {
	return len(r) >= len(p) && strings.EqualFold(r[len(r)-len(p):], p)
}

func numberCmp(ok func(int) bool) func(r, p string) bool {
	return func(r, p string) bool {
		a, err1 := strconv.ParseFloat(r, 64)
		b, err2 := strconv.ParseFloat(p, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		switch {
		case a < b:
			return ok(-1)
		case a > b:
			return ok(1)
		}
		return ok(0)
	}
}

// parseDate reads an ISO 8601 / RFC 3339 time, as both languages
// document, with or without fractional seconds.
func parseDate(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

func dateCmp(ok func(int) bool) func(r, p string) bool {
	return func(r, p string) bool {
		a, ok1 := parseDate(r)
		b, ok2 := parseDate(p)
		if !ok1 || !ok2 {
			return false
		}
		return ok(a.Compare(b))
	}
}

// parsePrefix reads an IP address or CIDR range.
func parsePrefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

func ipIn(r, p string) bool {
	a, err := netip.ParseAddr(r)
	if err != nil {
		return false
	}
	pre, ok := parsePrefix(p)
	return ok && pre.Contains(a.Unmap())
}
