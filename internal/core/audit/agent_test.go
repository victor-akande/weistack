package audit

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHideSecrets(t *testing.T) {
	t.Parallel()
	// A secret key's length (40), built here so that no secret-like
	// string is in the source for secret scanners to flag (#168).
	sk := strings.Repeat("Canary0Key", 4)
	for _, tc := range []struct{ in, keep, gone string }{
		{"listing VPCs for the team", "listing VPCs for the team", ""},
		{"password=hunter2 for the db", "password=" + HiddenValue + " for the db", "hunter2"},
		{"Token: abc.def", "Token: " + HiddenValue, "abc.def"},
		{"using key " + sk + " now", "using key " + HiddenValue + " now", sk},
		{"base64 " + strings.Repeat("QUJD", 10) + "==", "base64 " + HiddenValue, "QUJD"},
		// IDs are not secrets.
		{"deleting vpc 3f2b8c1e-9a4d-4b7e-8f21-0c5d6e7f8a9b", "deleting vpc 3f2b8c1e-9a4d-4b7e-8f21-0c5d6e7f8a9b", ""},
		{"project 0123456789abcdef0123456789abcdef", "project 0123456789abcdef0123456789abcdef", ""},
	} {
		got := HideSecrets(tc.in)
		if got != tc.keep || (tc.gone != "" && strings.Contains(got, tc.gone)) {
			t.Errorf("HideSecrets(%q) = %q, want %q", tc.in, got, tc.keep)
		}
	}
}

func TestAgentFrom(t *testing.T) {
	t.Parallel()
	r, _ := http.NewRequest(http.MethodGet, "http://localhost/", http.NoBody)
	if AgentFrom(r) != nil {
		t.Error("a request without the headers has agent context")
	}
	long := strings.Repeat("é", MaxReason) // 2 bytes each
	r.Header.Set(HeaderMCPCall, "7")
	r.Header.Set(HeaderReason, url.QueryEscape("line one\nline two "+long))
	r.Header.Set(HeaderMCPClient, "claude-code/2.1")
	a := AgentFrom(r)
	if a == nil || a.MCPCall != "7" || a.Client != "claude-code/2.1" {
		t.Fatalf("AgentFrom = %+v", a)
	}
	if len(a.Reason) > MaxReason || strings.ContainsAny(a.Reason, "\n\r") || !strings.HasPrefix(a.Reason, "line one line two") {
		t.Errorf("reason = %q (%d bytes)", a.Reason, len(a.Reason))
	}
	if !strings.HasSuffix(a.Reason, "é") {
		t.Error("the reason was cut inside a character")
	}
}
