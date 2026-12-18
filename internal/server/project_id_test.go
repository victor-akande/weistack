package server

import (
	"strings"
	"testing"
)

// C-025b-1: only 1-64 characters from [0-9A-Za-z_-] are a project ID.
func TestValidProjectID(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{
		"26c74eea0e52e431da5283145dba171e", "my-project_1", "A", strings.Repeat("a", 64),
	} {
		if !validProjectID(ok) {
			t.Errorf("validProjectID(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"", " ", "/", "a/b", "../x", "\x00", "\n", "abc def", "a.b", "a%2Fb", "é", strings.Repeat("a", 65),
	} {
		if validProjectID(bad) {
			t.Errorf("validProjectID(%q) = true, want false", bad)
		}
	}
}
