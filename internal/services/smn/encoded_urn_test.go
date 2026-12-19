package smn

import (
	"net/http"
	"strings"
	"testing"
)

// TestEncodedURNMatchesLiteral checks #288: a topic or subscription URN whose
// colons are percent-encoded (as PowerShell's [uri]::EscapeDataString and many
// HTTP libraries send them) names the same resource as the literal form.
func TestEncodedURNMatchesLiteral(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	enc := func(s string) string { return strings.ReplaceAll(s, ":", "%3A") }

	tpURN := mustCreateTopic(t, e, "encoded-urn")
	subURN := mustAddSub(t, e, enc(tpURN), `{"protocol":"email","endpoint":"user@example.com"}`)

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v2/{project}/notifications/topics/" + enc(tpURN), ""},
		{http.MethodPut, "/v2/{project}/notifications/topics/" + enc(tpURN), `{"display_name":"enc"}`},
		{http.MethodGet, "/v2/{project}/notifications/topics/" + enc(tpURN) + "/attributes", ""},
		{http.MethodGet, "/v2/{project}/notifications/topics/" + enc(tpURN) + "/subscriptions", ""},
		{http.MethodPut, "/v2/{project}/notifications/topics/" + enc(tpURN) + "/subscriptions/" + enc(subURN), `{"remark":"enc"}`},
	} {
		status, raw := e.call(t, tc.method, tc.path, tc.body)
		if status != http.StatusOK {
			t.Errorf("%s %s: status = %d, body = %s", tc.method, tc.path, status, raw)
		}
	}

	status, raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+enc("urn:smn:bad"), "")
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "SMN.0005") {
		t.Errorf("encoded invalid URN: status = %d, body = %s, want 400 SMN.0005", status, raw)
	}

	status, raw = e.call(t, http.MethodDelete, "/v2/{project}/notifications/topics/"+enc(tpURN), "")
	if status != http.StatusOK {
		t.Fatalf("delete with encoded URN: status = %d, body = %s", status, raw)
	}
	if status, _ := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN, ""); status != http.StatusNotFound {
		t.Errorf("literal URN after encoded delete: status = %d, want 404", status)
	}
}
