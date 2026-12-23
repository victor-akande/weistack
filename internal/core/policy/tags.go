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

// Service condition keys on the encryption of disks (#195), as ECS's and
// EVS's pages define them (api-ecs ecs_06_0032, usermanual-permissions
// iam_11_0013). ecs:KmsKeyId is multivalued: conditions on it compare
// each value, as on g:TagKeys, with ForAllValues or ForAnyValue.
const (
	ECSKmsKeyIDKey  = "ecs:kmskeyid"
	EVSKmsKeyIDKey  = "evs:kmskeyid"
	EVSEncryptedKey = "evs:encrypted"
)

// isDiskKey reports whether a lower-case condition key is one of those.
func isDiskKey(k string) bool {
	return k == ECSKmsKeyIDKey || k == EVSKmsKeyIDKey || k == EVSEncryptedKey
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
// it is single-valued. evs:Encrypted is too when a server is created with
// both encrypted and unencrypted disks.
func ambiguous(k string, keys map[string][]string) bool {
	return (singleValuedTagKey(k) || k == EVSEncryptedKey) && len(keys[k]) > 1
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

// tagUse is which tag and disk keys a statement or condition refers to, in a
// condition key, a condition value's variable, or a resource variable.
type tagUse struct {
	resource bool // g:ResourceTag
	request  bool // g:RequestTag or g:TagKeys
	disk     bool // ecs:KmsKeyId, evs:KmsKeyId or evs:Encrypted
}

func (u *tagUse) add(k string) {
	switch {
	case strings.HasPrefix(k, ResourceTagPrefix):
		u.resource = true
	case strings.HasPrefix(k, RequestTagPrefix), k == TagKeysKey:
		u.request = true
	case isDiskKey(k):
		u.disk = true
	}
}

func (u tagUse) any() bool { return u.resource || u.request || u.disk }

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

// refersToAmbiguous reports whether any of ks is ambiguous in keys, or
// unknown: neither has a value to substitute.
func refersToAmbiguous(ks []string, keys map[string][]string) bool {
	for _, k := range ks {
		if ambiguous(k, keys) || hasUnknown(keys[k]) {
			return true
		}
	}
	return false
}

// withoutTagKeys returns keys without the tag and disk keys, which only
// the pages on 5.0 identity policies define, for classic
// policies, or keys itself when it holds none.
func withoutTagKeys(keys map[string][]string) map[string][]string {
	has := false
	for k := range keys {
		if isTagKey(k) || isDiskKey(k) {
			has = true
			break
		}
	}
	if !has {
		return keys
	}
	out := make(map[string][]string, len(keys))
	for k, v := range keys {
		if !isTagKey(k) && !isDiskKey(k) {
			out[k] = v
		}
	}
	return out
}
