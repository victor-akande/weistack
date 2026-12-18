package server

import (
	"net/http"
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

// C-025b-1: encoded and malformed project segments are refused at the
// router with 404 APIGW.0101, and the service handler never runs.
func TestRouterRefusesMalformedProjectSegments(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, &fakeService{name: "vpc"})
	for _, seg := range []string{"", "%20", "%2F", "%00", "%0A", "abc%20def", "..%2Fx", "a.b", "%C3%A9"} {
		res := h.do(t, http.MethodGet, "/vpc/v1/"+seg+"/things", nil, host("localhost"))
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("segment %q: status = %d, want 404", seg, res.StatusCode)
		}
	}
	res := h.do(t, http.MethodGet, "/vpc/v1/my-project_1/things", nil, host("localhost"))
	if res.StatusCode != http.StatusOK {
		t.Errorf("valid project: status = %d, want 200", res.StatusCode)
	}
}
