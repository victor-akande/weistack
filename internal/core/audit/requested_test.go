package audit

import (
	"strings"
	"testing"
)

func TestRequestedName(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", MaxRequestedName) // two bytes each
	tests := []struct {
		body, path, want string
	}{
		{`{"vpc":{"name":"web","cidr":"10.0.0.0/16"}}`, "vpc.name", "web"},
		{`{"name":"db"}`, "name", "db"},
		{`{"vpc":{"name":42}}`, "vpc.name", ""},
		{`{"vpc":["web"]}`, "vpc.name", ""},
		{`{"subnet":{"name":"x"}}`, "vpc.name", ""},
		{`not json`, "vpc.name", ""},
		{``, "name", ""},
		{`{"name":"` + long + `"}`, "name", strings.Repeat("é", (MaxRequestedName-1)/2)},
	}
	for _, tt := range tests {
		if got := RequestedName([]byte(tt.body), tt.path); got != tt.want {
			t.Errorf("RequestedName(%.40q, %q) = %.40q, want %.40q", tt.body, tt.path, got, tt.want)
		}
	}
}

func TestClip(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in    string
		limit int
		want  string
	}{
		"short":                {"abc", 3, "abc"},
		"cut":                  {"abcd", 3, "abc"},
		"inside a character":   {"ab\u20ac", 4, "ab"},
		"after a character":    {"ab\u20acd", 5, "ab\u20ac"},
		"inside four bytes":    {"a\U0001f600", 4, "a"},
		"inside the first":     {"\u20ac", 2, ""},
		"not UTF-8 keeps most": {strings.Repeat("\x80", 100), 50, strings.Repeat("\x80", 50)},
		"nothing":              {"abc", 0, ""},
	} {
		if got := Clip(c.in, c.limit); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
