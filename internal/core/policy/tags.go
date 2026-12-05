package policy

import "strings"

// Tag condition keys (IAM 5.0 global keys, documented in "Global
// Condition Keys"): g:ResourceTag/<key> is a tag of the resource acted
// on, g:RequestTag/<key> a tag the request passes, and g:TagKeys the keys
// it passes. Keys are held lower case, so the tag-key part is
// case-insensitive, as documented.
const (
	ResourceTagPrefix = "g:resourcetag/"
	RequestTagPrefix  = "g:requesttag/"
	TagKeysKey        = "g:tagkeys"
)

// isTagKey reports whether a lower-case condition key is a tag key,
// which classic policies do not see.
func isTagKey(k string) bool {
	return strings.HasPrefix(k, ResourceTagPrefix) || strings.HasPrefix(k, RequestTagPrefix) || k == TagKeysKey
}

// singleValuedTagKey reports whether k is g:ResourceTag/<key> or
// g:RequestTag/<key>: single-valued keys, which hold more than one value
// only when a resource or request carries the same key in two cases
// (env, ENV), or a request replaces a stored value. Such a key is
// ambiguous.
func singleValuedTagKey(k string) bool {
	return strings.HasPrefix(k, ResourceTagPrefix) || strings.HasPrefix(k, RequestTagPrefix)
}

// ambiguous reports whether k has more than one value in keys although
// it is single-valued.
func ambiguous(k string, keys map[string][]string) bool {
	return singleValuedTagKey(k) && len(keys[k]) > 1
}

// variableKeys returns the lower-case condition keys of the ${...}
// variables in s.
func variableKeys(s string) []string {
	var out []string
	for {
		start := strings.Index(s, "${")
		if start < 0 {
			return out
		}
		end := strings.IndexByte(s[start:], '}')
		if end < 0 {
			return out
		}
		body := s[start+2 : start+end]
		s = s[start+end+1:]
		switch body {
		case "*", "?", "$":
			continue
		}
		key, _, _ := strings.Cut(body, ",")
		out = append(out, strings.ToLower(strings.TrimSpace(key)))
	}
}

// tagUse is which tag keys a statement or condition refers to, in a
// condition key, a condition value's variable, or a resource variable.
type tagUse struct {
	resource bool // g:ResourceTag
	request  bool // g:RequestTag or g:TagKeys
}

func (u *tagUse) add(k string) {
	switch {
	case strings.HasPrefix(k, ResourceTagPrefix):
		u.resource = true
	case strings.HasPrefix(k, RequestTagPrefix), k == TagKeysKey:
		u.request = true
	}
}

func (u tagUse) any() bool { return u.resource || u.request }

// NeedsTagKeys reports whether the policy refers to g:ResourceTag
// (resource) or to g:RequestTag or g:TagKeys (request), so that the gate
// looks up tags only for policies that can use them. Classic policies
// never see tag keys, so they need none.
func (p *Policy) NeedsTagKeys() (resource, request bool) {
	if p == nil || p.classic() {
		return false, false
	}
	return p.tags.resource, p.tags.request
}

// refersToAmbiguous reports whether any of ks is ambiguous in keys.
func refersToAmbiguous(ks []string, keys map[string][]string) bool {
	for _, k := range ks {
		if ambiguous(k, keys) {
			return true
		}
	}
	return false
}

// withoutTagKeys returns keys without the tag keys, for classic
// policies, or keys itself when it holds none.
func withoutTagKeys(keys map[string][]string) map[string][]string {
	has := false
	for k := range keys {
		if isTagKey(k) {
			has = true
			break
		}
	}
	if !has {
		return keys
	}
	out := make(map[string][]string, len(keys))
	for k, v := range keys {
		if !isTagKey(k) {
			out[k] = v
		}
	}
	return out
}
