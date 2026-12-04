package iam

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// testAdmin is the administrator newEnvIAM's directory knows.
var testAdmin = identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"}

// signed sends a request signed with c, or unsigned when c is empty.
func (e *env) signed(t *testing.T, c identity.Credentials, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "iam.myhuaweicloud.com"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.AccessKey != "" {
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	var out map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code, out
}

func (e *env) signedWant(t *testing.T, c identity.Credentials, status int, method, path, body string) map[string]any {
	t.Helper()
	got, out := e.signed(t, c, method, path, body)
	if got != status {
		t.Fatalf("%s %s %s = %d %v, want %d", method, path, body, got, out, status)
	}
	return out
}
