package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Agents keeps AI agents' identities (IAM implements it, #156). The admin
// API registers, lists, suspends, resumes and revokes them; the audit
// recorder feeds the breaker each denial of an agent's session.
type Agents interface {
	RegisterAgent(ctx context.Context, a agents.Record) (agents.Record, error)
	ListAgents(ctx context.Context) ([]agents.Record, error)
	GetAgent(ctx context.Context, name string) (agents.Record, error)
	// SuspendAgent and ResumeAgent report whether anything changed.
	SuspendAgent(ctx context.Context, name, by, cause string) (agents.Record, bool, error)
	ResumeAgent(ctx context.Context, name string) (agents.Record, bool, error)
	RevokeAgent(ctx context.Context, name string, now bool) (agents.Record, error)
	// RetireAgents retires revoked agents whose sessions have all expired.
	RetireAgents(ctx context.Context) ([]agents.Record, error)
	// AgentDenied counts a denial of an agent's session, and reports the
	// agent when it trips the breaker.
	AgentDenied(ctx context.Context, accountID, agencyName string) (string, bool)
	// TripCause describes a trip, for the audit log.
	TripCause() string
}

// Who suspended an agent.
const (
	suspendedByAdministrator = "administrator"
	suspendedByBreaker       = "breaker"
)

// agentRetireEvery is how often revoked agents are looked at.
const agentRetireEvery = time.Minute

// adminAgents adds /_weistack/agents to the admin router.
func (s *Server) adminAgents(admin, permanent func(op string, mw ...func(http.Handler) http.Handler) chi.Router) {
	admin("ListAgents").Get("/agents", s.adminOp(s.handleListAgents))
	admin("RegisterAgent").Post("/agents", s.adminOp(s.handleRegisterAgent))
	admin("ShowAgent").Get("/agents/{name}", s.adminOp(s.handleShowAgent))
	admin("SuspendAgent").Post("/agents/{name}/suspend", s.adminOp(s.handleSuspendAgent))
	permanent("ResumeAgent").Post("/agents/{name}/resume", s.adminOp(s.handleResumeAgent))
	admin("RevokeAgent").Post("/agents/{name}/revoke", s.adminOp(s.handleRevokeAgent))
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) error {
	all, err := s.agents.ListAgents(r.Context())
	if err != nil {
		return agentError(err)
	}
	if all == nil {
		all = []agents.Record{}
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Agents []agents.Record `json:"agents"`
	}{all})
}

// registerRequest is the body of POST /_weistack/agents: what `weistack
// agent create` made through the IAM API.
type registerRequest struct {
	Name       string   `json:"name"`
	UserID     string   `json:"user_id"`
	AgencyID   string   `json:"agency_id"`
	Policy     string   `json:"policy"`
	PolicyIDs  []string `json:"policy_ids"`
	TTLSeconds int      `json:"ttl_seconds"`
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) error {
	var b registerRequest
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return apierr.New(http.StatusBadRequest, "WeiStack.0400", "the request body is not valid JSON")
	}
	a, err := s.agents.RegisterAgent(r.Context(), agents.Record{
		Name: b.Name, UserID: b.UserID, AgencyID: b.AgencyID, Policy: b.Policy,
		PolicyIDs: b.PolicyIDs, TTLSeconds: b.TTLSeconds,
	})
	if err != nil {
		return agentError(err)
	}
	reqctx.From(r.Context()).SetResource(a.AgencyID, agents.IdentityName(a.Name))
	return httpx.WriteJSON(w, http.StatusCreated, a)
}

func (s *Server) handleShowAgent(w http.ResponseWriter, r *http.Request) error {
	a, err := s.agents.GetAgent(r.Context(), chi.URLParam(r, "name"))
	if err != nil {
		return agentError(err)
	}
	return httpx.WriteJSON(w, http.StatusOK, a)
}

func (s *Server) handleSuspendAgent(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.DecodeJSON(r, &b); err != nil {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "the request body is not valid JSON")
		}
	}
	if len(b.Reason) > maxAgentReason {
		return apierr.New(http.StatusBadRequest, "WeiStack.0400", "the reason is longer than %d bytes", maxAgentReason)
	}
	cause := b.Reason
	if cause == "" {
		cause = "suspended by the administrator"
	}
	a, changed, err := s.agents.SuspendAgent(r.Context(), chi.URLParam(r, "name"), suspendedByAdministrator, cause)
	if err != nil {
		return agentError(err)
	}
	if changed {
		s.recordAgent(r, "agent.suspended", a, fmt.Sprintf("by=%s cause=%q", a.SuspendedBy, a.Cause))
		s.agentStopped(r.Context(), a)
	}
	return httpx.WriteJSON(w, http.StatusOK, a)
}

// maxAgentReason bounds the reason a suspension gives.
const maxAgentReason = 500

func (s *Server) handleResumeAgent(w http.ResponseWriter, r *http.Request) error {
	a, changed, err := s.agents.ResumeAgent(r.Context(), chi.URLParam(r, "name"))
	if err != nil {
		return agentError(err)
	}
	if changed {
		s.recordAgent(r, "agent.resumed", a, "")
	}
	return httpx.WriteJSON(w, http.StatusOK, a)
}

func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) error {
	now := r.URL.Query().Get("now") == "true"
	a, err := s.agents.RevokeAgent(r.Context(), chi.URLParam(r, "name"), now)
	if err != nil {
		return agentError(err)
	}
	s.agentStopped(r.Context(), a)
	s.recordAgent(r, "agent.revoked", a, fmt.Sprintf("retire_at=%s", a.RetireAt.UTC().Format(time.RFC3339)))
	if now {
		s.recordAgent(r, "agent.retired", a, "")
	}
	return httpx.WriteJSON(w, http.StatusOK, a)
}

// agentError maps the registry's errors.
func agentError(err error) error {
	switch {
	case errors.Is(err, agents.ErrNotFound):
		return apierr.New(http.StatusNotFound, "WeiStack.0404", "%s", err.Error())
	case errors.Is(err, agents.ErrExists), errors.Is(err, agents.ErrRevoked):
		return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", err.Error())
	case errors.Is(err, agents.ErrInvalid):
		return apierr.New(http.StatusBadRequest, "WeiStack.0400", "%s", err.Error())
	}
	return apierr.Internal(err)
}

// recordAgent records a change to an agent as a system event, linked to
// the request that made it (nil for the breaker's sweeps).
func (s *Server) recordAgent(r *http.Request, op string, a agents.Record, detail string) {
	ctx := context.Background()
	e := audit.System(op, strings.TrimSpace("agent="+a.Name+" "+detail))
	e.Op.ResourceID, e.Op.ResourceName = a.AgencyID, agents.IdentityName(a.Name)
	if r != nil {
		info := reqctx.From(r.Context())
		e.Links = audit.Links{Origin: info.RequestID, TraceID: info.TraceID}
		ctx = context.WithoutCancel(r.Context())
	}
	if err := s.audit.Record(ctx, e); err != nil {
		s.log.ErrorContext(ctx, "recording an agent change in the audit log", "error", err, "agent", a.Name)
	}
}

// agentDenied feeds the breaker an event that denied an agent's session,
// and suspends the agent when it trips.
func (s *Server) agentDenied(r *http.Request, e audit.Event) {
	if s.agents == nil || e.Decision.Outcome != audit.OutcomeDenied || e.Decision.By == audit.ByAuthentication ||
		!strings.HasPrefix(e.Actor.AgencyName, agents.Prefix) {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	name, tripped := s.agents.AgentDenied(ctx, e.AccountID, e.Actor.AgencyName)
	if !tripped {
		return
	}
	a, changed, err := s.agents.SuspendAgent(ctx, name, suspendedByBreaker, s.agents.TripCause())
	if err != nil {
		s.log.ErrorContext(ctx, "suspending an agent that tripped the breaker", "error", err, "agent", name)
		return
	}
	if changed {
		s.log.WarnContext(ctx, "agent suspended: too many denials", "agent", name, "cause", a.Cause)
		s.recordAgent(r, "agent.suspended", a, fmt.Sprintf("by=%s cause=%q", a.SuspendedBy, a.Cause))
		s.agentStopped(r.Context(), a)
	}
}

// RetireAgents retires revoked agents whose sessions have all expired,
// every agentRetireEvery until ctx ends.
func (s *Server) RetireAgents(ctx context.Context) {
	if s.agents == nil {
		return
	}
	t := time.NewTicker(agentRetireEvery)
	defer t.Stop()
	for {
		s.retireAgents(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) retireAgents(ctx context.Context) {
	retired, err := s.agents.RetireAgents(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "retiring revoked agents", "error", err)
	}
	for _, a := range retired {
		s.recordAgent(nil, "agent.retired", a, "")
	}
	if len(retired) > 0 && s.recorder != nil {
		s.recorder.Notify()
	}
}
