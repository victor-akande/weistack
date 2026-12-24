package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/faults"
)

// TestGatewayErrorsHaveHints: the errors a client most often meets keep
// Huawei's exact body and say what to do in the hint header.
func TestGatewayErrorsHaveHints(t *testing.T) {
	t.Parallel()

	for name, e := range map[string]*apierr.Error{
		"no credentials":    errNoCredentials,
		"bad signature":     errBadSignature,
		"locked":            errLocked,
		"bad token":         errBadToken,
		"expired token":     errTokenExpired,
		"unknown key":       errUnknownKey("AK"),
		"OBS unknown key":   errOBSUnknownKey,
		"OBS bad signature": errOBSBadSignature,
		"OBS clock":         errOBSSkewed,
		"no such API":       errNoSuchAPI,
	} {
		if e.Hint == "" {
			t.Errorf("%s has no hint", name)
		}
		if strings.Contains(e.Message, e.Hint) {
			t.Errorf("%s: the hint is in the message", name)
		}
	}
}

func TestInjectedFaultsNameTheirRule(t *testing.T) {
	t.Parallel()

	for _, r := range []faults.Rule{
		{ID: "7", Status: 429},
		{ID: "8", Status: 503},
		{ID: "9", Status: 500, Code: "VPC.0001", Message: "custom"},
	} {
		for _, svc := range []string{"vpc", "obs"} {
			e := faultError(svc, r)
			if !strings.Contains(e.Hint, "fault rule "+r.ID) {
				t.Errorf("%s %+v: hint %q", svc, r, e.Hint)
			}
		}
	}
	if errThrottled.Hint != "" {
		t.Error("faultError changed the shared errThrottled")
	}
}

// TestControlCharactersStayOutOfTheRequestLog checks #326: whatever a
// client puts in the path, the request log's path and hint hold no control
// character, and the path still shows what was asked for.
func TestControlCharactersStayOutOfTheRequestLog(t *testing.T) {
	t.Parallel()

	for name, enc := range map[string]string{"CR": "%0D", "LF": "%0A", "ESC": "%1B", "NUL": "%00"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// A route of the service without its prefix, so the hint
			// quotes the path.
			h := newHarness(t, nil, &fakeService{name: "vpc"})
			path := "/v1/a" + enc + "b/things"
			res := h.do(t, http.MethodGet, path, nil, nil)
			if hint := res.Header.Get(apierr.HintHeader); !strings.Contains(hint, "did you mean /vpc/v1/a") {
				t.Fatalf("status %d, hint %q: want one that quotes the path", res.StatusCode, hint)
			}
			var entry struct {
				Msg, Path, Hint string
			}
			lines := strings.Split(strings.TrimSpace(h.logs.String()), "\n")
			if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
				t.Fatalf("the last log line is not JSON: %v\n%s", err, h.logs.String())
			}
			if entry.Msg != "request" || entry.Path != path {
				t.Errorf("logged %q with path %q, want path %q", entry.Msg, entry.Path, path)
			}
			if entry.Hint == "" || strings.ContainsFunc(entry.Hint, unicode.IsControl) {
				t.Errorf("logged hint %q, want one without control characters", entry.Hint)
			}
		})
	}
}

func TestLogPath(t *testing.T) {
	t.Parallel()

	// Every bidirectional embedding, override and isolate.
	for _, bounds := range [][2]rune{{0x202A, 0x202E}, {0x2066, 0x2069}} {
		for r := bounds[0]; r <= bounds[1]; r++ {
			if got, want := logPath("/a"+string(r)+"b"), "/a"+url.PathEscape(string(r))+"b"; got != want {
				t.Errorf("logPath with %U = %q, want %q", r, got, want)
			}
		}
	}
	for in, want := range map[string]string{
		"/v1/things":          "/v1/things",
		"/bucket/café/报告 1/😀": "/bucket/café/报告 1/😀",
		"/a\r\nb":             "/a%0D%0Ab",
		"/a\x00\x1b\x7fb":     "/a%00%1B%7Fb",
		"/a\u009bb":           "/a%C2%9Bb",
		"/a\u200bb":           "/a%E2%80%8Bb",
		"/a\u2028b":           "/a%E2%80%A8b",
		"/a\xffb\xe2\x80":     "/a%FFb%E2%80",
		"/a\ufffdb":           "/a\ufffdb",
		"":                    "",
	} {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}
