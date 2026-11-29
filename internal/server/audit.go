package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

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
		// Deferred, so that a panic recoverPanics passes on (an aborted
		// handler) still leaves its event.
		defer func() { s.recordEvent(r, sw, arrived, time.Since(start)) }()
		next.ServeHTTP(sw, r)
	})
}

func (s *Server) recordEvent(r *http.Request, sw *statusWriter, arrived time.Time, latency time.Duration) {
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
			Path:         r.URL.Path,
			Route:        d.Route,
			ResourceID:   d.ResourceID,
			ResourceName: d.ResourceName,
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
	}
	if status >= http.StatusBadRequest {
		e.Result.Code = d.Code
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
	if errors.Is(err, errNotAdmin) {
		d.Detail = "not the administrator"
	}
	reqctx.From(r.Context()).SetDecision(d)
}

// refusedBy records that something other than IAM refused r.
func refusedBy(r *http.Request, by, detail string) {
	reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeRefused, By: by, Detail: detail})
}
