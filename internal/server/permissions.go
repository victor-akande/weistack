package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// POST /_weistack/permissions answers what the caller's own policies say
// of some actions: allowed, denied, or depends (on the resource or the
// request's conditions). It is WeiStack's own: Huawei has no such API. A
// caller learns nothing it could not learn by trying each action, so any
// signed caller may ask, about itself only. weistack mcp uses it to mark
// each operation an agent finds as allowed or not.

// maxPermissionActions bounds one request's actions.
const maxPermissionActions = 500

// globalServices are the services whose actions are checked without a
// project, as their routes declare (authz.ServiceOptions.Global).
var globalServices = map[string]bool{"iam": true, "sts": true, "obs": true, "eps": true}

var errPermissionsBody = apierr.New(http.StatusBadRequest, "WeiStack.0400",
	"the body must be a JSON object with actions, a list of 1 to 500 IAM actions, and optionally project_id")

type permissionsRequest struct {
	Actions   []string `json:"actions"`
	ProjectID string   `json:"project_id,omitempty"`
}

// ActionPermission is one action's answer.
type ActionPermission struct {
	Action string `json:"action"`
	// Permission is allowed, denied, depends, or unknown for an action
	// WeiStack's catalogue does not have.
	Permission string `json:"permission"`
}

type permissionsResponse struct {
	// IAM is the server's -iam mode: under accept, every action is
	// allowed.
	IAM         string             `json:"iam"`
	Permissions []ActionPermission `json:"permissions"`
}

// callerAuth admits any request signed with valid credentials, or
// carrying a valid token, when credentials are enforced.
func (s *Server) callerAuth(next http.Handler) http.Handler {
	m := &mounted{maxBody: maxAdminBody}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.enforcing(r) {
			reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeNotChecked})
			next.ServeHTTP(w, r)
			return
		}
		id, err := s.verify(m, r, []string{r.URL.Path})
		if err != nil {
			var apiErr *apierr.Error
			if !errors.As(err, &apiErr) {
				s.log.ErrorContext(r.Context(), "checking credentials", "error", err)
				apiErr = apierr.Internal(err)
			}
			s.authenticationFailed(r, err)
			apierr.Write(w, r, apierr.StyleFlat, apiErr)
			return
		}
		s.recordActor(r, id)
		reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySelf})
		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
	})
}

func (s *Server) handlePermissions(w http.ResponseWriter, r *http.Request) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxAdminBody))
	if err != nil {
		return errPermissionsBody
	}
	var req permissionsRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || len(req.Actions) == 0 || len(req.Actions) > maxPermissionActions {
		return errPermissionsBody
	}
	out := permissionsResponse{IAM: s.cfg.IAM, Permissions: make([]ActionPermission, 0, len(req.Actions))}
	var gate *authz.Gate
	if s.enforcing(r) {
		out.IAM = "enforce"
		gate = s.gate(r)
	}
	region := reqctx.From(r.Context()).Region
	if region == "" {
		region = s.cfg.Region
	}
	for _, name := range req.Actions {
		a, ok := actions.Lookup(name)
		if !ok {
			out.Permissions = append(out.Permissions, ActionPermission{Action: name, Permission: "unknown"})
			continue
		}
		perm := authz.Allowed
		if gate != nil {
			service, _, _ := strings.Cut(a.Name, ":")
			scope := authz.Scope{Service: service, Region: region, Global: globalServices[service]}
			if !scope.Global {
				scope.ProjectID = req.ProjectID
			}
			if perm, err = gate.Permitted(r.Context(), scope, a); err != nil {
				return err
			}
		}
		out.Permissions = append(out.Permissions, ActionPermission{Action: a.Name, Permission: string(perm)})
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}
