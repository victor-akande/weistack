package reqctx

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/audit"
)

// Draft is what the layers of the request pipeline learn about a request
// for its audit event. The recorder, outermost, reads it after the
// response; each inner layer adds what only it knows. The zero value is
// an empty draft.
type Draft struct {
	// Actor is the identity: the claimed one from auth.Middleware, then
	// the verified one once a signature or token is checked.
	Actor audit.Actor
	// AccountID is the account the actor acts for, recorded with it.
	AccountID string
	// AuthzService is the authz.ServiceOptions name of the routes that
	// served the request ("vpc", "csms"), which can differ from Info.Service,
	// the host's service ("kms" for CSMS).
	AuthzService string
	// Actions are the IAM actions checked, in order, with or without a gate.
	Actions []string
	// Decision is the authorization outcome. A denial or refusal is never
	// replaced by a later allow.
	Decision audit.Decision
	// Status and Code are the error the response carried, from apierr.Write.
	Status int
	Code   string
	// Route and ProjectID come from the service router.
	Route     string
	ProjectID string
	// ResourceID and ResourceName are the resource acted on, when a handler
	// reports it (creates learn the ID only after creating).
	ResourceID   string
	ResourceName string
	// JobID is the asynchronous job the request started.
	JobID string
}

// SetActor records the identity. A verified actor replaces a claimed one;
// a claimed one never replaces a verified one.
func (i *Info) SetActor(a audit.Actor) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.draft.Actor.Verified && !a.Verified {
		return
	}
	i.draft.Actor = a
}

// SetActorIn records the identity and the account it acts for, with
// SetActor's precedence: a claimed actor never replaces a verified one,
// nor its account.
func (i *Info) SetActorIn(accountID string, a audit.Actor) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.draft.Actor.Verified && !a.Verified {
		return
	}
	i.draft.Actor, i.draft.AccountID = a, accountID
}

// SetAuthzService records the authz service name of the matched routes.
func (i *Info) SetAuthzService(name string) {
	i.mu.Lock()
	i.draft.AuthzService = name
	i.mu.Unlock()
}

// AddAction records an IAM action that was checked.
func (i *Info) AddAction(action string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, a := range i.draft.Actions {
		if a == action {
			return
		}
	}
	i.draft.Actions = append(i.draft.Actions, action)
}

// SetDecision records an authorization outcome. Denied and refused
// outcomes stick: a later allowed or not_checked outcome does not replace
// them. Among allows, the last one wins.
func (i *Info) SetDecision(d audit.Decision) {
	i.mu.Lock()
	defer i.mu.Unlock()
	switch i.draft.Decision.Outcome {
	case audit.OutcomeDenied, audit.OutcomeRefused:
		return
	}
	if d.Approval == "" {
		d.Approval = i.draft.Decision.Approval
	}
	i.draft.Decision = d
}

// SetApproval records the approval the request used, beside its decision.
func (i *Info) SetApproval(id string) {
	i.mu.Lock()
	i.draft.Decision.Approval = id
	i.mu.Unlock()
}

// SetError records the error the response carries.
func (i *Info) SetError(status int, code string) {
	i.mu.Lock()
	i.draft.Status, i.draft.Code = status, code
	i.mu.Unlock()
}

// SetRoute records the matched route pattern and project.
func (i *Info) SetRoute(pattern, projectID string) {
	i.mu.Lock()
	i.draft.Route, i.draft.ProjectID = pattern, projectID
	i.mu.Unlock()
}

// SetResource records the resource acted on. Empty values leave what is
// already recorded.
func (i *Info) SetResource(id, name string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if id != "" {
		i.draft.ResourceID = id
	}
	if name != "" {
		i.draft.ResourceName = name
	}
}

// SetJob records the asynchronous job the request started.
func (i *Info) SetJob(id string) {
	i.mu.Lock()
	i.draft.JobID = id
	i.mu.Unlock()
}

// Draft returns a copy of what has been recorded.
func (i *Info) Draft() Draft {
	i.mu.Lock()
	defer i.mu.Unlock()
	d := i.draft
	d.Actions = append([]string(nil), i.draft.Actions...)
	return d
}

// Op returns middleware that names the request's operation before the
// route's authorization runs, so a refused request still has one. Put it
// first in the route's r.With(...).
func Op(name string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			From(r.Context()).SetOperation(name)
			next.ServeHTTP(w, r)
		})
	}
}
