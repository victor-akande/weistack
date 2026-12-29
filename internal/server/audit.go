package server

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// The audit log takes one event per request. Each layer of the pipeline
// records what only it knows on the request's reqctx.Info draft (the
// actor in auth.Middleware and after verification, actions and decisions
// in authz, the error in apierr.Write, the route in the service router),
// and recordAudit, just inside requestContext, builds the event once the
// response is done. Being outside observe and recoverPanics, it also sees
// host-guard refusals, CORS answers and panics.

// recordAudit sends an event for every request to the audit sink.
func (s *Server) recordAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// arrived is on WeiStack's clock, as signing times are; the
		// latency is measured on the monotonic one.
		arrived, start := s.now(), time.Now()
		sw := &statusWriter{ResponseWriter: w}
		req := s.captureBodies(r, sw)
		// Deferred, so that a panic recoverPanics passes on (an aborted
		// handler) still leaves its event.
		defer func() { s.recordEvent(r, sw, req, arrived, time.Since(start)) }()
		next.ServeHTTP(sw, r)
	})
}

// auditGate fails closed when the audit log can no longer be written: a
// mutating request is refused with 503 (WeiStack.0503) before its handler
// can commit a change the log would not account for. Reads still serve,
// so an operator can see the state and free space, and the admin API
// still works, so they can act. It sits just inside recordAudit, so the
// refusal is still offered to the log (where it is counted lost, like
// every event after the failure). The common cause is the disk filling or
// the log reaching -max-data-bytes; recovery needs a restart.
func (s *Server) auditGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mutating(r.Method) && !isAdminPath(r.URL.Path) && s.audit.Failed() {
			refusedBy(r, audit.ByAuditUnavailable, "the audit log cannot be written")
			apierr.Write(w, r, apierr.StyleFlat, apierr.ErrAuditUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// mutating reports whether a method may change state, so a request with
// it must be audited. GET/HEAD/OPTIONS/TRACE do not.
func mutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) recordEvent(r *http.Request, sw *statusWriter, req *bodyCapture, arrived time.Time, latency time.Duration) {
	info := reqctx.From(r.Context())
	d := info.Draft()
	status := sw.statusCode()

	e := audit.Event{
		Time:      arrived,
		Kind:      audit.KindAPI,
		Region:    info.Region,
		ProjectID: d.ProjectID,
		AccountID: d.AccountID,
		Actor:     d.Actor,
		Op: audit.Op{
			Operation:    info.Operation(),
			Actions:      d.Actions,
			Method:       r.Method,
			Path:         audit.Clip(r.URL.Path, audit.MaxPath),
			Route:        d.Route,
			ResourceID:   audit.Clip(d.ResourceID, audit.MaxResource),
			ResourceName: audit.Clip(d.ResourceName, audit.MaxResource),
		},
		Result: audit.Result{
			Status:    status,
			Rating:    audit.RatingFor(status),
			Bytes:     sw.bytes,
			Aborted:   r.Context().Err() != nil,
			LatencyMS: latency.Milliseconds(),
		},
		Decision: d.Decision,
		Links: audit.Links{
			RequestID: info.RequestID, TraceID: info.TraceID, SpanID: info.SpanID,
			ParentSpanID: info.ParentSpanID, JobID: d.JobID,
		},
		Agent: audit.AgentFrom(r),
	}
	// Only authentication, authorization and the refusals set a
	// decision. A request none of them ran for (no route, no service, an
	// open admin endpoint) was not checked, which docs/audit.md promises
	// to say rather than leave empty.
	if e.Decision.Outcome == "" {
		e.Decision.Outcome = audit.OutcomeNotChecked
	}
	if status >= http.StatusBadRequest {
		e.Result.Code = d.Code
	}
	// Operations not in the trace catalogue yet keep these empty.
	trace, traced := s.lookupTrace(d.AuthzService, e.Op.Operation)
	if traced {
		e.Op.TraceName, e.Op.ResourceType = trace.Name, trace.Resource
		e.Op.ReadOnly, e.Op.Derived = trace.ReadOnly, trace.Source == actions.Derived
		// A create that made nothing (denied, invalid, failed) names
		// what the request asked for, as CTS does.
		if trace.RequestName != "" && e.Op.ResourceID == "" && e.Op.ResourceName == "" {
			e.Op.ResourceName = requestedName(r, req, trace.RequestName)
		}
	}
	if s.keepsBodies(info) {
		e.Request = req.request(trace.Secrets)
		if e.Request != "" && e.Op.Operation == "" && status >= http.StatusBadRequest {
			// Which of its fields are secret is not known.
			e.Request = bodyNoOperation
		}
		e.Response = sw.body.stripped(audit.SideResponse, trace.Secrets)
	}
	switch {
	case isAdminPath(r.URL.Path):
		e.Kind = audit.KindAdmin
	case d.AuthzService != "":
		e.Op.Service = audit.ServiceFor(d.AuthzService, d.Actions)
	case info.Service != "":
		// Refused before the service's routes (a fault, a failed
		// signature): the host's service is all that is known.
		e.Op.Service = audit.ServiceType(info.Service)
	}

	// The event outlives a client that went away.
	ctx := context.WithoutCancel(r.Context())
	if err := s.audit.Record(ctx, e); err != nil {
		s.log.ErrorContext(ctx, "recording the audit event", "error", err, "request_id", info.RequestID)
	}
	s.agentDenied(r, e)
}

// requestedName returns the name at path in r's JSON body. A request
// refused before its handler (by IAM, a quota) has not been read, so the
// rest of the body is read here, at most audit.MaxBodyBytes in all,
// straight from the client, past the capture: only the name is kept, and
// the event keeps no body the handler did not read. c is the request
// body's capture, nil when there is no body.
func requestedName(r *http.Request, c *bodyCapture, path string) string {
	if c == nil || c.over {
		return ""
	}
	body := c.buf[:len(c.buf):len(c.buf)]
	if tb, ok := r.Body.(*teeBody); ok {
		rest, err := io.ReadAll(io.LimitReader(tb.ReadCloser, int64(audit.MaxBodyBytes-len(body))+1))
		if err != nil || len(body)+len(rest) > audit.MaxBodyBytes {
			return ""
		}
		body = append(body, rest...)
	}
	return audit.RequestedName(body, path)
}

// An event keeps the request and response bodies of an API call, with
// every secret replaced by audit.HiddenValue (audit.Strip), when they are
// JSON and at most audit.MaxBodyBytes each. Nothing else of a request is
// kept: never a header, a query string, an admin API body (it can carry
// state dumps, keys and backups), the body of a service that streams
// (OBS objects), or a body of another type (XML, zips). A body larger
// than the cap is not kept at all, since a cut document cannot be
// stripped safely; nor is one the handler did not read to the end. The
// event says so of a request body.
//
// The request body is copied as the handler reads it, never read ahead
// of it, and the response as it is written. Each copy holds at most
// audit.MaxBodyBytes, and is dropped as soon as the body outgrows it.

// bodyCapture holds the start of a body, up to audit.MaxBodyBytes. A nil
// *bodyCapture keeps nothing.
type bodyCapture struct {
	buf  []byte
	over bool
	read bool // some of a request's body was read
	eof  bool // a request's body was read to its end
}

// Write implements io.Writer, for io.TeeReader; it never fails.
func (c *bodyCapture) Write(p []byte) (int, error) {
	c.add(p)
	return len(p), nil
}

func (c *bodyCapture) add(p []byte) {
	if c.over || len(p) == 0 {
		return
	}
	if len(c.buf)+len(p) > audit.MaxBodyBytes {
		c.drop()
		return
	}
	c.buf = append(c.buf, p...)
}

// drop keeps nothing of the body, now or later.
func (c *bodyCapture) drop() { c.over, c.buf = true, nil }

// stripped returns the body for the event: stripped JSON, or "" when
// none is kept.
func (c *bodyCapture) stripped(side string, paths []string) string {
	if c == nil || c.over || len(c.buf) == 0 {
		return ""
	}
	out, ok := audit.Strip(c.buf, side, paths)
	if !ok {
		return ""
	}
	return out
}

// What an event has in place of a request body that was read and is not
// kept: a JSON string, which a kept body never is.
const (
	bodyTooLarge    = `"(not kept: larger than 16 KiB)"`
	bodyNotJSON     = `"(not kept: not a JSON object or array)"`
	bodyNotToEnd    = `"(not kept: not read to its end)"`
	bodyNoOperation = `"(not kept: no such operation)"`
)

// request returns the request body for the event: a stripped JSON object
// or array, why there is none, or "" when nothing was read of it, so that
// nothing followed from it.
func (c *bodyCapture) request(paths []string) string {
	switch {
	case c == nil || !c.read:
		return ""
	case c.over:
		return bodyTooLarge
	}
	out := c.stripped(audit.SideRequest, paths)
	switch {
	case strings.HasPrefix(out, "{") || strings.HasPrefix(out, "["):
		return out
	case out == "" && !c.eof:
		return bodyNotToEnd
	default:
		// A bare value has no name to tell whether it is a secret.
		return bodyNotJSON
	}
}

// teeBody copies a request body into a bodyCapture as the handler reads
// it. keep is asked at the first read, once routing has named the
// service.
type teeBody struct {
	io.ReadCloser
	c       *bodyCapture
	keep    func() bool
	decided bool
}

func (b *teeBody) Read(p []byte) (int, error) {
	if !b.decided {
		b.decided = true
		if !b.keep() {
			b.c.drop()
		}
	}
	n, err := b.ReadCloser.Read(p)
	b.c.add(p[:n])
	b.c.read = b.c.read || n > 0
	b.c.eof = b.c.eof || errors.Is(err, io.EOF)
	return n, err
}

// captureBodies sets r and sw up to keep the JSON bodies of an API call,
// and returns the request body's capture (nil when none is kept).
func (s *Server) captureBodies(r *http.Request, sw *statusWriter) *bodyCapture {
	if isAdminPath(r.URL.Path) {
		return nil
	}
	info := reqctx.From(r.Context())
	sw.body = &bodyCapture{}
	sw.keep = func(h http.Header) bool { return isJSON(h.Get("Content-Type")) && s.keepsBodies(info) }
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	// Whatever its Content-Type: the services do not ask for one.
	c := &bodyCapture{}
	switch {
	case r.ContentLength > audit.MaxBodyBytes:
		c.drop()
	case r.ContentLength > 0:
		c.buf = make([]byte, 0, r.ContentLength)
	}
	r.Body = &teeBody{ReadCloser: r.Body, c: c, keep: func() bool { return s.keepsBodies(info) }}
	return c
}

// keepsBodies reports whether the event of the request info describes
// may keep its bodies: not for the admin API, nor for a service that
// streams its bodies, nor before routing found a service.
func (s *Server) keepsBodies(info *reqctx.Info) bool {
	if info.Service == adminService {
		return false
	}
	m, ok := s.services[info.Service]
	return ok && !m.streamed
}

// isJSON reports whether a Content-Type is JSON: application/json or a
// +json type.
func isJSON(contentType string) bool {
	if contentType == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// captureRoute records the route pattern and project of a service
// request. It runs inside the service's router, whose route context is
// gone once the router returns.
func captureRoute(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rc := chi.RouteContext(r.Context()); rc != nil {
				reqctx.From(r.Context()).SetRoute(rc.RoutePattern(), chi.URLParam(r, "project_id"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// recordActor records a verified identity on r's audit event.
func (s *Server) recordActor(r *http.Request, id auth.Identity) {
	var accounts auth.Accounts
	if s.dir != nil {
		accounts = s.dir
	}
	auth.RecordActor(r, id, accounts)
}

// authenticationFailed records on r's audit event that its credentials
// were refused. An internal failure while checking them is not a denial.
func (s *Server) authenticationFailed(r *http.Request, err error) {
	var apiErr *apierr.Error
	if !errors.As(err, &apiErr) {
		return
	}
	d := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByAuthentication}
	switch {
	case errors.Is(err, errNotAdmin):
		d.Detail = "not the administrator"
	case errors.Is(err, errNotPermanent):
		d.Detail = "temporary credentials"
	}
	reqctx.From(r.Context()).SetDecision(d)
}

// refusedBy records that something other than IAM refused r.
func refusedBy(r *http.Request, by, detail string) {
	reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeRefused, By: by, Detail: detail})
}
