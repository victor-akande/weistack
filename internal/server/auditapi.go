package server

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// AuditReader reads the audit log for GET /_weistack/audit. An
// *audit.Log is one: when Options.Audit is also an AuditReader, the
// route is served.
type AuditReader interface {
	Query(ctx context.Context, f audit.Filter) ([]audit.Event, bool, error)
}

type auditResponse struct {
	Events []audit.Event `json:"events"`
	// NextMarker, when set, is the marker of the next (older) page.
	NextMarker string `json:"next_marker,omitempty"`
}

// handleAudit is GET /_weistack/audit: the audit log's events, newest
// first, selected by since and until (RFC 3339, on the time the request
// arrived; until exclusive), request_id, trace_id, principal (a principal
// URN), resource_id, operation, outcome and kind, limit (1 to
// audit.MaxQueryLimit, default 100) events a page. marker is the previous
// page's next_marker: the sequence number the page ends before. The
// recorder records this request too, as it does every admin request.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) error {
	f, err := auditFilter(r)
	if err != nil {
		return err
	}
	events, more, err := s.auditReader.Query(r.Context(), f)
	if err != nil {
		return apierr.Internal(err)
	}
	out := auditResponse{Events: events}
	if out.Events == nil {
		out.Events = []audit.Event{}
	}
	if more && len(events) > 0 {
		out.NextMarker = strconv.FormatUint(events[len(events)-1].Seq, 10)
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

// auditFilter reads GET /_weistack/audit's query.
func auditFilter(r *http.Request) (audit.Filter, error) {
	q := r.URL.Query()
	f := audit.Filter{
		RequestID:    q.Get("request_id"),
		TraceID:      q.Get("trace_id"),
		PrincipalURN: q.Get("principal"),
		ResourceID:   q.Get("resource_id"),
		Operation:    q.Get("operation"),
		Outcome:      q.Get("outcome"),
	}
	for _, p := range []struct {
		name string
		t    *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		v := q.Get(p.name)
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return f, badAuditParam(p.name, v, "give a time in RFC 3339, such as 2026-11-29T10:00:00Z")
		}
		*p.t = t
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Until.After(f.Since) {
		return f, badAuditParam("until", q.Get("until"), "until must be after since")
	}
	switch f.Outcome {
	case "", audit.OutcomeAllowed, audit.OutcomeDenied, audit.OutcomeRefused, audit.OutcomeNotChecked:
	default:
		return f, badAuditParam("outcome", f.Outcome, "give allowed, denied, refused or not_checked")
	}
	switch k := q.Get("kind"); k {
	case "":
	case audit.KindAPI, audit.KindAdmin, audit.KindSystem:
		f.Kinds = []string{k}
	default:
		return f, badAuditParam("kind", k, "give api, admin or system")
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > audit.MaxQueryLimit {
			return f, badAuditParam("limit", v, fmt.Sprintf("give a number from 1 to %d", audit.MaxQueryLimit))
		}
		f.Limit = n
	}
	if v := q.Get("marker"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			return f, badAuditParam("marker", v, "give the next_marker of the previous page")
		}
		f.Before = n
	}
	return f, nil
}

func badAuditParam(name, value, hint string) error {
	return apierr.New(http.StatusBadRequest, "WeiStack.0400", "invalid %s %q", name, value).WithHint(hint)
}

// recordReset records admin.reset in the audit log: a reset wipes the
// store and keeps the log, which says when and from which request.
func (s *Server) recordReset(r *http.Request, backup ResetBackup, cancelled int) {
	detail := fmt.Sprintf("cancelled_tasks=%d", cancelled)
	if backup.Path != "" {
		detail = fmt.Sprintf("backup=%s %s", filepath.Base(backup.Path), detail)
	}
	if backup.MissingCount > 0 {
		detail += fmt.Sprintf(" missing_from_backup=%d", backup.MissingCount)
	}
	e := audit.System("admin.reset", detail)
	info := reqctx.From(r.Context())
	e.Links = audit.Links{Origin: info.RequestID, TraceID: info.TraceID}
	ctx := context.WithoutCancel(r.Context())
	if err := s.audit.Record(ctx, e); err != nil {
		s.log.ErrorContext(ctx, "recording the reset in the audit log", "error", err)
	}
}
