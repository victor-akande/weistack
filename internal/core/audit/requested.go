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
	if len(name) > MaxRequestedName {
		cut := MaxRequestedName
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = name[:cut]
	}
	return name
}
