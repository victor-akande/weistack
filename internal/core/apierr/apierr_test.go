package apierr

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

func TestWriteStyles(t *testing.T) {
	t.Parallel()

	const reqID = "0123456789abcdef0123456789abcdef"

	tests := []struct {
		name        string
		style       Style
		err         error
		wantStatus  int
		wantType    string
		wantBody    string
		forbidInOut string
	}{
		{
			name:       "flat",
			style:      StyleFlat,
			err:        New(http.StatusNotFound, "VPC.0202", "vpc %s not found", "abc"),
			wantStatus: http.StatusNotFound,
			wantType:   "application/json",
			wantBody:   `{"error_code":"VPC.0202","error_msg":"vpc abc not found"}`,
		},
		{
			name:       "nested",
			style:      StyleNested,
			err:        New(http.StatusBadRequest, "Ecs.0005", "bad request"),
			wantStatus: http.StatusBadRequest,
			wantType:   "application/json",
			wantBody:   `{"error":{"code":"Ecs.0005","message":"bad request"}}`,
		},
		{
			name:       "nested flat",
			style:      StyleNestedFlat,
			err:        New(http.StatusNotFound, "KMS.0207", "The key does not exist."),
			wantStatus: http.StatusNotFound,
			wantType:   "application/json",
			wantBody:   `{"error":{"error_code":"KMS.0207","error_msg":"The key does not exist."}}`,
		},
		{
			name:       "xml",
			style:      StyleXML,
			err:        New(http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist"),
			wantStatus: http.StatusNotFound,
			wantType:   "application/xml",
			wantBody: `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
				`<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>` +
				`<RequestId>` + reqID + `</RequestId><HostId>` + reqID + `</HostId><Resource>/photos/cat.png</Resource></Error>`,
		},
		{
			name:       "code and message",
			style:      StyleCodeMessage,
			err:        New(http.StatusConflict, "VPC.0104", "vpc has subnets"),
			wantStatus: http.StatusConflict,
			wantType:   "application/json",
			wantBody:   `{"code":"VPC.0104","message":"vpc has subnets"}`,
		},
		{
			name:       "flat with request id",
			style:      StyleFlatRequestID,
			err:        New(http.StatusNotFound, "VPC.9904", "security group not found"),
			wantStatus: http.StatusNotFound,
			wantType:   "application/json",
			wantBody:   `{"request_id":"` + reqID + `","error_code":"VPC.9904","error_msg":"security group not found"}`,
		},
		{
			name:       "request id with code and message",
			style:      StyleRequestIDCodeMessage,
			err:        New(http.StatusNotFound, "SMN.0006", "Topic not found."),
			wantStatus: http.StatusNotFound,
			wantType:   "application/json",
			wantBody:   `{"request_id":"` + reqID + `","code":"SMN.0006","message":"Topic not found."}`,
		},
		{
			name:       "wrapped api error keeps its code",
			style:      StyleFlat,
			err:        fmt.Errorf("creating subnet: %w", New(http.StatusConflict, "VPC.0208", "cidr overlaps")),
			wantStatus: http.StatusConflict,
			wantType:   "application/json",
			wantBody:   `{"error_code":"VPC.0208","error_msg":"cidr overlaps"}`,
		},
		{
			name:        "unknown errors become internal and do not leak",
			style:       StyleFlat,
			err:         errors.New("open /data/weistack.db: permission denied"),
			wantStatus:  http.StatusInternalServerError,
			wantType:    "application/json",
			wantBody:    `{"error_code":"WeiStack.0500","error_msg":"internal error in weistack"}`,
			forbidInOut: "permission denied",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodGet, "/photos/cat.png", nil)
			r = r.WithContext(reqctx.With(r.Context(), &reqctx.Info{RequestID: reqID}))
			w := httptest.NewRecorder()

			Write(w, r, tt.style, tt.err)

			res := w.Result()
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)

			if res.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", res.StatusCode, tt.wantStatus)
			}
			if got := res.Header.Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
			if string(body) != tt.wantBody {
				t.Errorf("body mismatch\n got: %s\nwant: %s", body, tt.wantBody)
			}
			if tt.forbidInOut != "" && strings.Contains(string(body), tt.forbidInOut) {
				t.Errorf("body leaks internal detail %q", tt.forbidInOut)
			}
		})
	}
}

func TestWriteHeadHasNoBody(t *testing.T) {
	t.Parallel()

	r := httptest.NewRequest(http.MethodHead, "/bucket", nil)
	w := httptest.NewRecorder()

	Write(w, r, StyleXML, New(http.StatusNotFound, "NoSuchBucket", "missing"))

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Errorf("HEAD response has a body: %q", w.Body.String())
	}
}

func TestNotImplementedNamesTheGap(t *testing.T) {
	t.Parallel()

	e := NotImplemented("ecs", "AttachServerVolume")
	if e.Status != http.StatusNotImplemented || e.Code != CodeNotImplemented {
		t.Fatalf("got status %d code %q", e.Status, e.Code)
	}
	for _, sub := range []string{"ecs", "AttachServerVolume", "not implement"} {
		if !strings.Contains(e.Message, sub) {
			t.Errorf("message %q does not mention %q", e.Message, sub)
		}
	}
}

func TestCauseAndUnwrap(t *testing.T) {
	t.Parallel()

	cause := errors.New("disk full")
	base := New(http.StatusInternalServerError, "RDS.0001", "backup failed")
	wrapped := base.WithCause(cause)

	if !errors.Is(wrapped, cause) {
		t.Error("errors.Is does not find the cause")
	}
	if base.Unwrap() != nil {
		t.Error("WithCause mutated the original error")
	}
	if got, want := wrapped.Error(), "RDS.0001: backup failed: disk full"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got, want := base.Error(), "RDS.0001: backup failed"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	internal := From(cause)
	if internal.Code != CodeInternal || !errors.Is(internal, cause) {
		t.Errorf("From(plain error) = %v, want internal error wrapping the cause", internal)
	}
	if From(wrapped) != wrapped {
		t.Error("From should return an existing *Error unchanged")
	}
}

func TestAuthorizationMessage(t *testing.T) {
	t.Parallel()
	base := New(http.StatusForbidden, "PAP5.0001", "access denied: x")
	e := base.WithAuthorizationMessage("ENC")
	if base.AuthorizationMessage != "" {
		t.Fatal("WithAuthorizationMessage changed the original")
	}
	for style, want := range map[Style]string{
		StyleFlat:                 `{"error_code":"PAP5.0001","error_msg":"access denied: x","encoded_authorization_message":"ENC"}`,
		StyleCodeMessage:          `{"code":"PAP5.0001","message":"access denied: x","encoded_authorization_message":"ENC"}`,
		StyleFlatRequestID:        `{"request_id":"","error_code":"PAP5.0001","error_msg":"access denied: x","encoded_authorization_message":"ENC"}`,
		StyleRequestIDCodeMessage: `{"request_id":"","code":"PAP5.0001","message":"access denied: x","encoded_authorization_message":"ENC"}`,
		StyleNested:               `{"error":{"code":"PAP5.0001","message":"access denied: x"},"encoded_authorization_message":"ENC"}`,
		StyleNestedFlat:           `{"error":{"error_code":"PAP5.0001","error_msg":"access denied: x"},"encoded_authorization_message":"ENC"}`,
	} {
		rec := httptest.NewRecorder()
		Write(rec, httptest.NewRequest(http.MethodGet, "/", nil), style, e)
		if got := rec.Body.String(); got != want {
			t.Errorf("style %d: %s, want %s", style, got, want)
		}
	}
	// The XML envelope has no such field, and other errors omit it.
	rec := httptest.NewRecorder()
	Write(rec, httptest.NewRequest(http.MethodGet, "/", nil), StyleXML, e)
	if strings.Contains(rec.Body.String(), "ENC") {
		t.Errorf("XML carries the message: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	Write(rec, httptest.NewRequest(http.MethodGet, "/", nil), StyleFlat, base)
	if strings.Contains(rec.Body.String(), "encoded_authorization_message") {
		t.Errorf("an error without a message has the field: %s", rec.Body.String())
	}
}

func TestHintGoesInTheHeaderOnly(t *testing.T) {
	t.Parallel()

	for _, style := range []Style{StyleFlat, StyleNested, StyleXML, StyleCodeMessage, StyleFlatRequestID, StyleNestedFlat, StyleRequestIDCodeMessage} {
		e := New(http.StatusConflict, "VPC.0101", "plain message").WithHint("raise -quotas vpc.vpc")
		r := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
		w := httptest.NewRecorder()
		Write(w, r, style, e)
		if got := w.Header().Get(HintHeader); got != "raise -quotas vpc.vpc" {
			t.Errorf("style %d: %s = %q", style, HintHeader, got)
		}
		if strings.Contains(w.Body.String(), "quotas") {
			t.Errorf("style %d: the hint leaked into the body: %s", style, w.Body.String())
		}
	}

	w := httptest.NewRecorder()
	Write(w, httptest.NewRequest(http.MethodGet, "/", nil), StyleFlat, New(http.StatusBadRequest, "VPC.0101", "no hint"))
	if w.Header().Get(HintHeader) != "" {
		t.Errorf("an error without a hint sent %s", HintHeader)
	}
}

func TestWithHintCopies(t *testing.T) {
	t.Parallel()

	base := New(http.StatusBadRequest, "VPC.0101", "x")
	hinted := base.WithHint("do this")
	if base.Hint != "" || hinted.Hint != "do this" || hinted.Code != base.Code {
		t.Errorf("base %+v, hinted %+v", base, hinted)
	}
}

// TestWithHintDropsControlCharacters checks #326: no hint carries a
// character that could split or recolour a line, whatever it was made from.
func TestWithHintDropsControlCharacters(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ in, want string }{
		"CR":    {"did you mean /vpc/a\rb?", "did you mean /vpc/a b?"},
		"LF":    {"did you mean /vpc/a\nb?", "did you mean /vpc/a b?"},
		"CRLF":  {"did you mean /vpc/a\r\nb?", "did you mean /vpc/a  b?"},
		"ESC":   {"did you mean /vpc/a\x1b[31mb?", "did you mean /vpc/a[31mb?"},
		"NUL":   {"did you mean /vpc/a\x00b?", "did you mean /vpc/ab?"},
		"DEL":   {"did you mean /vpc/a\x7fb?", "did you mean /vpc/ab?"},
		"C1":    {"did you mean /vpc/a\u009bb?", "did you mean /vpc/ab?"},
		"clean": {"raise -quotas vpc.vpc", "raise -quotas vpc.vpc"},
	} {
		if got := New(http.StatusBadRequest, "VPC.0101", "x").WithHint(tc.in).Hint; got != tc.want {
			t.Errorf("%s: WithHint(%q).Hint = %q, want %q", name, tc.in, got, tc.want)
		}
	}
}

func TestHeaderSafe(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"plain":                  "plain",
		"two\nlines\r\tand tab":  "two lines  and tab",
		"no\x00control\x7fchars": "nocontrolchars",
		"café":                   "caf",
		"":                       "",
	} {
		if got := headerSafe(in); got != want {
			t.Errorf("headerSafe(%q) = %q, want %q", in, got, want)
		}
	}
	if got := headerSafe(strings.Repeat("a", 3*maxHint)); len(got) != maxHint {
		t.Errorf("a long hint is %d bytes, want %d", len(got), maxHint)
	}
}

func TestGapsAndFullDataHaveHints(t *testing.T) {
	t.Parallel()

	if NotImplemented("vpc", "GET /x").Hint == "" {
		t.Error("NotImplemented has no hint")
	}
	if ErrDataFull.Hint == "" || Internal(ErrDataFull) != ErrDataFull {
		t.Error("ErrDataFull lost its hint or its identity")
	}
	if ErrNoSuchAPI.Hint == "" || Internal(store.ErrInvalidScope) != ErrNoSuchAPI {
		t.Error("store.ErrInvalidScope did not map to ErrNoSuchAPI")
	}
	wrappedScope := fmt.Errorf("listing vpcs: %w", store.ErrInvalidScope)
	if got := From(wrappedScope); got != ErrNoSuchAPI || got.Status != http.StatusNotFound || got.Code != "APIGW.0101" {
		t.Errorf("From(wrapped store.ErrInvalidScope) = %+v, want 404 APIGW.0101", got)
	}
}
