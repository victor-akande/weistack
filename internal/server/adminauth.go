package server

import (
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Under -iam=enforce the admin API answers only the administrator: it
// can wipe the data, read every record and mint accounts. Health and the
// CA certificate stay open, since clients need them before they have
// credentials. In accept mode nothing changes, except for requests from
// other machines (-lan), which are always checked.

// maxAdminBody bounds an admin request's body while its signature is
// checked. Admin bodies are small JSON documents.
const maxAdminBody = 1 << 20

var errNotAdmin = apierr.New(http.StatusForbidden, "WeiStack.0403",
	"under -iam=enforce the admin API answers only the administrator's credentials (-admin-access-key, or the keys in admin-credentials.json)")

// errNotPermanent refuses temporary credentials of the administrator what
// would outlive them.
var errNotPermanent = apierr.New(http.StatusForbidden, "WeiStack.0403",
	"temporary credentials cannot do this, since it would outlive them: sign with the administrator's own access key")

// Who may use an admin API route when credentials are enforced.
type adminAccess int

const (
	anyCaller     adminAccess = iota // any valid credentials
	administrator                    // the administrator's
	// permanentAdministrator is the administrator's own credentials, not
	// temporary ones: for what hands out something that works after they
	// expire (an account's keys, a backup, which holds every secret, the
	// stored state, which holds password hashes, or a suspended agent's
	// access).
	permanentAdministrator
)

// adminAuth admits only requests signed with the administrator's keys,
// or carrying a token of theirs, when credentials are enforced.
func (s *Server) adminAuth(next http.Handler) http.Handler {
	return s.signedAuth(administrator, next)
}

// permanentAdminAuth is adminAuth without temporary credentials.
func (s *Server) permanentAdminAuth(next http.Handler) http.Handler {
	return s.signedAuth(permanentAdministrator, next)
}

// callerAuth admits any request signed with valid credentials, or
// carrying a valid token, when credentials are enforced.
func (s *Server) callerAuth(next http.Handler) http.Handler {
	return s.signedAuth(anyCaller, next)
}

// signedAuth checks an admin API request's credentials when they are
// enforced, and that need admits them.
func (s *Server) signedAuth(need adminAccess, next http.Handler) http.Handler {
	m := &mounted{maxBody: maxAdminBody}
	allowed := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySelf}
	if need != anyCaller {
		allowed.By = audit.ByAdministrator
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.enforcing(r) {
			reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeNotChecked})
			next.ServeHTTP(w, r)
			return
		}
		id, err := s.verify(m, r, []string{r.URL.Path})
		if err == nil {
			s.recordActor(r, id)
			switch {
			case need != anyCaller && !s.isAdministrator(id.Principal):
				err = errNotAdmin
			case need == permanentAdministrator && id.Principal.Temporary:
				err = errNotPermanent
			}
		}
		if err != nil {
			var apiErr *apierr.Error
			if !errors.As(err, &apiErr) {
				s.log.ErrorContext(r.Context(), "checking admin credentials", "error", err)
				apiErr = apierr.Internal(err)
			}
			s.authenticationFailed(r, err)
			s.log.WarnContext(r.Context(), "refused an admin request without the credentials it needs",
				"path", r.URL.Path, "code", apiErr.Code, "remote", r.RemoteAddr)
			apierr.Write(w, r, apierr.StyleFlat, apiErr)
			return
		}
		reqctx.From(r.Context()).SetDecision(allowed)
		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
	})
}

// isAdministrator reports whether p is the bootstrap administrator of the
// primary account, with credentials not narrowed by session policies.
func (s *Server) isAdministrator(p identity.Principal) bool {
	return p.Admin && p.Session == nil && p.AccountID == s.dir.Account().ID
}
