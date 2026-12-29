package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// bodyService echoes JSON bodies, as services answer with what they
// were sent, and can be told to answer in another type or not read.
type bodyService struct {
	name     string
	maxBody  int64
	received *[]byte // what the last handler read
}

func (b bodyService) Name() string        { return b.name }
func (b bodyService) Version() string     { return "v1" }
func (b bodyService) MaxBodyBytes() int64 { return b.maxBody }

func (b bodyService) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: b.name, Style: apierr.StyleFlat}))
		r.With(reqctx.Op("EchoThing"), authz.Public()).Post("/v1/{project_id}/echo", func(w http.ResponseWriter, req *http.Request) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			*b.received = body
			ct := req.URL.Query().Get("type")
			if ct == "" {
				ct = "application/json"
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusOK)
			if req.URL.Query().Get("stream") != "" {
				_, _ = io.Copy(w, bytes.NewReader(body)) // through ReadFrom
				return
			}
			_, _ = w.Write(body)
		})
		r.With(reqctx.Op("IgnoreThing"), authz.Public()).Post("/v1/{project_id}/ignore", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ignored":true}`))
		})
	})
}

const (
	auditEcho      = "http://vpc.localhost/v1/" + testProject + "/echo"
	auditStreamed  = "http://obs.localhost/v1/" + testProject + "/echo"
	bodyTraceName  = "echoThing"
	bodyTraceRes   = "thing"
	keptCanary     = "kept-canary-value"
	requestSecret  = "request-secret-canary"
	responseSecret = "path-secret-canary"
)

// newBodyEnv serves bodyService as vpc, and as obs with streamed bodies,
// with one trace in the catalogue: vpc's EchoThing, whose "message" is
// secret in requests and "data.token" in responses.
func newBodyEnv(t testing.TB, mode string) (*auditEnv, *[]byte) {
	t.Helper()
	received := new([]byte)
	e := newAuditEnv(t, mode, func(o *Options) {
		o.Services = []Service{
			bodyService{name: "vpc", maxBody: 1 << 20, received: received},
			bodyService{name: "obs", received: received},
		}
	})
	e.srv.lookupTrace = func(service, op string) (actions.Trace, bool) {
		if service != "vpc" || op != "EchoThing" {
			return actions.Trace{}, false
		}
		return actions.Trace{
			Service: service, Operation: op, Name: bodyTraceName, Resource: bodyTraceRes,
			Secrets: []string{"request.message", "response.data.token"}, Source: actions.Derived,
		}, true
	}
	return e, received
}

// post sends body to target with contentType, and returns the response
// and the event it left.
func (e *auditEnv) post(t *testing.T, target, contentType string, body []byte, mutate ...func(*http.Request)) (*httptest.ResponseRecorder, audit.Event) {
	t.Helper()
	r := request(http.MethodPost, target, "")
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for _, m := range mutate {
		m(r)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w, e.sink.last(t)
}

func secretBody() []byte {
	return []byte(`{"name":"` + keptCanary + `","password":"` + requestSecret + `","message":"` + requestSecret +
		`","items":[{"Secret":{"v":"` + requestSecret + `"}}],"data":{"token":"` + responseSecret + `"}}`)
}

func TestAuditKeepsStrippedJSONBodies(t *testing.T) {
	t.Parallel()
	e, received := newBodyEnv(t, config.IAMAccept)
	body := secretBody()
	w, ev := e.post(t, auditEcho, "application/json; charset=utf-8", body)
	if w.Code != http.StatusOK || !bytes.Equal(*received, body) || !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("the handler saw %q and answered %d %q; want the body unchanged", *received, w.Code, w.Body)
	}
	if ev.Op.TraceName != bodyTraceName || ev.Op.ResourceType != bodyTraceRes || !ev.Op.Derived || ev.Op.ReadOnly {
		t.Errorf("op = %+v, want the catalogue's trace", ev.Op)
	}
	// The request: global names and the request path hidden; the
	// response path is the response's only.
	wantReq := `{"data":{"token":"` + responseSecret + `"},"items":[{"Secret":"` + audit.HiddenValue + `"}],"message":"` + audit.HiddenValue +
		`","name":"` + keptCanary + `","password":"` + audit.HiddenValue + `"}`
	if ev.Request != wantReq {
		t.Errorf("request =\n%s\nwant\n%s", ev.Request, wantReq)
	}
	wantRes := `{"data":{"token":"` + audit.HiddenValue + `"},"items":[{"Secret":"` + audit.HiddenValue + `"}],"message":"` + requestSecret +
		`","name":"` + keptCanary + `","password":"` + audit.HiddenValue + `"}`
	if ev.Response != wantRes {
		t.Errorf("response =\n%s\nwant\n%s", ev.Response, wantRes)
	}

	// A +json type is JSON; a response streamed with io.Copy is kept too.
	_, ev = e.post(t, auditEcho+"?stream=1&type=application/merge-patch%2Bjson", "application/vnd.weistack+json", body)
	if ev.Request != wantReq || ev.Response != wantRes {
		t.Errorf("+json and a streamed response: request %s, response %s", ev.Request, ev.Response)
	}
}

func TestAuditBodiesUntraced(t *testing.T) {
	t.Parallel()
	e, _ := newBodyEnv(t, config.IAMAccept)
	e.srv.lookupTrace = func(string, string) (actions.Trace, bool) { return actions.Trace{}, false }
	_, ev := e.post(t, auditEcho, "application/json", secretBody())
	if ev.Op.TraceName != "" || ev.Op.ResourceType != "" || ev.Op.Derived {
		t.Errorf("an operation without a trace has op %+v", ev.Op)
	}
	// Without the operation's paths, only the global names are hidden.
	if strings.Contains(ev.Request, `"password":"`+requestSecret) || !strings.Contains(ev.Request, `"message":"`+requestSecret) {
		t.Errorf("request = %s", ev.Request)
	}
}

func TestAuditKeepsBodiesUnderEnforce(t *testing.T) {
	t.Parallel()
	// The signature check reads the body before the handler: both reads
	// still see all of it, and the event keeps it once.
	e, received := newBodyEnv(t, config.IAMEnforce)
	body := secretBody()
	w, ev := e.post(t, auditEcho, "application/json", body, func(r *http.Request) {
		sigcheck.SignSDKHMAC(r, userKey, userSecret, r.URL.Path, body, enforceNow)
	})
	if w.Code != http.StatusOK || !bytes.Equal(*received, body) {
		t.Fatalf("signed echo = %d, handler saw %q", w.Code, *received)
	}
	if !strings.Contains(ev.Request, keptCanary) || strings.Contains(ev.Request, requestSecret) || strings.Contains(ev.Response, responseSecret) {
		t.Errorf("request %s, response %s", ev.Request, ev.Response)
	}
}

func TestAuditKeepsNoOtherBodies(t *testing.T) {
	t.Parallel()
	e, received := newBodyEnv(t, config.IAMAccept)
	big := []byte(`{"name":"` + strings.Repeat("x", audit.MaxBodyBytes) + `"}`)
	cases := []struct {
		name, target, contentType string
		body                      []byte
		chunked                   bool
		wantReq                   string // in the event's request; "" for none
		wantRes                   bool
	}{
		{name: "plain text request", target: auditEcho, contentType: "text/plain", body: secretBody(), wantReq: keptCanary, wantRes: true},
		{name: "no content type", target: auditEcho, body: secretBody(), wantReq: keptCanary, wantRes: true},
		{name: "a content type that is none", target: auditEcho, contentType: "application/json;;", body: secretBody(), wantReq: keptCanary, wantRes: true},
		{name: "XML response", target: auditEcho + "?type=application/xml", contentType: "application/json", body: secretBody(), wantReq: keptCanary},
		{name: "invalid JSON", target: auditEcho, contentType: "application/json", body: []byte(`{"name":"x"`), wantReq: bodyNotJSON},
		{name: "two documents", target: auditEcho, contentType: "application/json", body: []byte(`{"a":1}{"b":2}`), wantReq: bodyNotJSON},
		{name: "a string", target: auditEcho, contentType: "text/plain", body: []byte(`"` + requestSecret + `"`), wantReq: bodyNotJSON, wantRes: true},
		{name: "a string like a note", target: auditEcho, contentType: "application/json", body: []byte(bodyTooLarge), wantReq: bodyNotJSON, wantRes: true},
		{name: "null", target: auditEcho, contentType: "application/json", body: []byte(`null`), wantReq: bodyNotJSON, wantRes: true},
		{name: "over the cap", target: auditEcho, contentType: "application/json", body: big, wantReq: bodyTooLarge},
		{name: "padded over the cap", target: auditEcho, contentType: "application/json", body: append([]byte(`{"a":1}`), bytes.Repeat([]byte(" "), audit.MaxBodyBytes)...), wantReq: bodyTooLarge},
		{name: "over the cap, chunked", target: auditEcho, contentType: "application/json", body: big, chunked: true, wantReq: bodyTooLarge},
		{name: "a streamed service", target: auditStreamed, contentType: "application/json", body: secretBody()},
		{name: "a body the handler did not read", target: "http://vpc.localhost/v1/" + testProject + "/ignore", contentType: "application/json", body: secretBody(), wantRes: true},
	}
	for _, c := range cases {
		*received = nil
		w, ev := e.post(t, c.target, c.contentType, c.body, func(r *http.Request) {
			if c.chunked {
				r.ContentLength = -1
			}
		})
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d", c.name, w.Code)
		}
		if !strings.Contains(c.target, "ignore") && !bytes.Equal(*received, c.body) {
			t.Errorf("%s: the handler saw %d bytes of %d", c.name, len(*received), len(c.body))
		}
		if (ev.Request != "") != (c.wantReq != "") || !strings.Contains(ev.Request, c.wantReq) || strings.Contains(ev.Request, requestSecret) || (ev.Response != "") != c.wantRes {
			t.Errorf("%s: request %q, response %q; want request %q, response kept %v", c.name, ev.Request, ev.Response, c.wantReq, c.wantRes)
		}
	}
}

func TestAuditKeepsNoAdminBodies(t *testing.T) {
	t.Parallel()
	e, _ := newBodyEnv(t, config.IAMAccept)
	w, ev := e.post(t, "http://localhost/_weistack/faults", "application/json", []byte(`{"rules":[]}`))
	if ev.Kind != audit.KindAdmin || ev.Request != "" || ev.Response != "" {
		t.Fatalf("admin event (%d) = %s", w.Code, fmtEvent(ev))
	}
	r := request(http.MethodGet, "http://localhost/_weistack/services", "")
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	ev = e.sink.last(t)
	if !json.Valid(rec.Body.Bytes()) || ev.Response != "" {
		t.Fatalf("admin response %d kept: %s", rec.Code, fmtEvent(ev))
	}
}

// BenchmarkRecorder measures the recorder's cost on a JSON request and
// response; -run none -bench Recorder compares bodies kept and not.
func BenchmarkRecorder(b *testing.B) {
	body := secretBody()
	for _, bc := range []struct{ name, contentType string }{
		{"bodies kept", "application/json"},
		{"bodies not kept", "text/plain"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			e, _ := newBodyEnv(b, config.IAMAccept)
			e.sink.events = nil
			b.ReportAllocs()
			for b.Loop() {
				r := request(http.MethodPost, auditEcho, "")
				r.Body = io.NopCloser(bytes.NewReader(body))
				r.ContentLength = int64(len(body))
				r.Header.Set("Content-Type", bc.contentType)
				e.srv.Handler().ServeHTTP(httptest.NewRecorder(), r)
				e.sink.mu.Lock()
				e.sink.events = e.sink.events[:0]
				e.sink.mu.Unlock()
			}
		})
	}
}

func TestBodyNotReadToItsEnd(t *testing.T) {
	t.Parallel()
	c := &bodyCapture{}
	b := &teeBody{ReadCloser: io.NopCloser(strings.NewReader(`{"a":1,"b":2}`)), c: c, keep: func() bool { return true }}
	if got := c.request(nil); got != "" {
		t.Errorf("before a read: %s", got)
	}
	if _, err := io.ReadFull(b, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if got := c.request(nil); got != bodyNotToEnd {
		t.Errorf("after part of it: %s", got)
	}
	if _, err := io.ReadAll(b); err != nil {
		t.Fatal(err)
	}
	if got := c.request(nil); got != `{"a":1,"b":2}` {
		t.Errorf("after all of it: %s", got)
	}
}
