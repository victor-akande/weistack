package inventory

import (
	"encoding/json"
	"strings"
	"unicode"
)

// ConfigProperties is a service's detail response as Config shows it in
// a resource's properties: the same fields, with every key in camelCase
// and the OpenStack "os-" prefix dropped, as Huawei's example for EVS
// volumes shows (volume_type is volumeType, os-vol-tenant-attr:tenant_id
// is volTenantAttrTenantId) [user-rms_06_0301]. Map keys that are data,
// such as metadata and tags, are renamed too, as in Huawei's ECS example
// (metering.image_id is meteringImageId) [rms_04_0401].
func ConfigProperties(detail any) map[string]any {
	raw, err := json.Marshal(detail)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return map[string]any{}
	}
	out, _ := camelValue(m).(map[string]any)
	return out
}

func camelValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			ck := CamelKey(k)
			if _, taken := out[ck]; taken {
				// Two keys that name the same in camelCase, such as data
				// keys "a_b" and "a-b": the map keeps its own keys rather
				// than lose one (C-048-2).
				return keepKeys(v)
			}
			out[ck] = camelValue(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = camelValue(x)
		}
		return out
	}
	return v
}

// CamelKey is key in Config's camelCase: words split at "_", "-", ":"
// and ".", the first in lower case and the rest capitalised, without a
// leading "os" word.
func CamelKey(key string) string {
	words := strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' || r == ':' || r == '.' })
	if len(words) > 1 && strings.EqualFold(words[0], "os") {
		words = words[1:]
	}
	var b strings.Builder
	for i, w := range words {
		if i == 0 {
			b.WriteString(lowerFirst(w))
			continue
		}
		r := []rune(w)
		r[0] = unicode.ToUpper(r[0])
		b.WriteString(string(r))
	}
	if b.Len() == 0 {
		return key
	}
	return b.String()
}

func lowerFirst(w string) string {
	r := []rune(w)
	if len(r) > 1 && unicode.IsUpper(r[1]) {
		// An initialism such as "IPv4" keeps its case.
		return w
	}
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

// keepKeys is m with its own keys, its values still converted.
func keepKeys(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, x := range m {
		out[k] = camelValue(x)
	}
	return out
}
