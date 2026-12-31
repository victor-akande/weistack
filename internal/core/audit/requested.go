package audit

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// MaxRequestedName is the most bytes of a requested name an event keeps.
// Huawei's names are at most a few dozen characters; a longer value is
// cut at a character boundary rather than dropped.
const MaxRequestedName = 255

// MaxResource is the most bytes of a resource's ID or name an event keeps.
// The longest there is, an OBS object's bucket and key, has 1,088.
const MaxResource = 2048

// MaxPath is the most bytes of a request's path an event keeps. The longest
// useful one has an OBS object's key, of at most 1,024.
const MaxPath = 4096

// Clip returns s, cut to at most limit bytes: at a character boundary, or at
// limit itself where s is not UTF-8.
func Clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for i := limit; i >= 0 && i > limit-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:limit]
}

// RequestedName returns the string at path ("vpc.name": object keys
// separated by dots) in the JSON body, or "" when the body is not JSON or
// holds no string there.
func RequestedName(body []byte, path string) string {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return ""
	}
	for _, key := range strings.Split(path, ".") {
		obj, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = obj[key]
	}
	name, _ := v.(string)
	return Clip(name, MaxRequestedName)
}
