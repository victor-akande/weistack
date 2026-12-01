package auth

import (
	"net"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Accounts finds an account by its ID, to name a principal's URN. The
// identity.Directory is one.
type Accounts interface {
	AccountByID(id string) (identity.Account, bool)
}

// accounts returns resolver as Accounts, or nil.
func accounts(resolver Resolver) Accounts {
	a, _ := resolver.(Accounts)
	return a
}

// RecordActor records id as the actor of r's audit event, with the
// account it acts for. A claimed identity never replaces a verified one
// (reqctx.Info.SetActorIn). accounts may be nil; URNs then use the
// account ID with no name.
func RecordActor(r *http.Request, id Identity, accounts Accounts) {
	accountID, a := Actor(r, id, accounts)
	reqctx.From(r.Context()).SetActorIn(accountID, a)
}

// Actor returns the audit actor of id, a request r's identity, and the
// account it acts for. It never holds a secret: no token, signature or
// secret key reaches an Identity.
func Actor(r *http.Request, id Identity, accounts Accounts) (string, audit.Actor) {
	a := audit.Actor{
		AccessKeyID: id.AccessKey,
		Temporary:   id.Temporary,
		Verified:    id.Verified,
		SourceIP:    sourceIP(r.RemoteAddr),
		UserAgent:   r.UserAgent(),
	}
	if !id.Known {
		a.Type = audit.ActorAnonymous
		if id.AccessKey != "" {
			// An access key WeiStack does not know: accepted as in v0.1,
			// it names no user.
			a.Type = audit.ActorUser
		}
		return "", a
	}

	p := id.Principal
	account := identity.Account{ID: p.AccountID}
	if accounts != nil {
		if found, ok := accounts.AccountByID(p.AccountID); ok {
			account = found
		}
	}
	a.AccountName = account.Name
	a.Temporary = a.Temporary || p.Temporary
	switch {
	case p.Agency():
		a.Type = audit.ActorAssumedAgency
		a.AgencyName, a.SessionName = p.AgencyName, p.SessionName
		a.PrincipalID = p.AgencyID + ":" + p.SessionName
		a.PrincipalURN = p.URN(account)
	case p.Admin:
		// The administrator's keys belong to the account's root user, so
		// its events carry the root user's ID, the one IAM lists and STS
		// returns for them.
		a.Type = audit.ActorAdministrator
		a.UserName = p.UserName
		if account.ID != "" {
			a.UserID = account.RootUserID()
			a.PrincipalID = a.UserID
		}
		a.PrincipalURN = "weistack::" + account.ID + ":administrator"
	case p.UserID != "" && p.UserID == account.RootUserID():
		a.Type = audit.ActorRoot
		a.UserID, a.UserName, a.PrincipalID = p.UserID, p.UserName, p.UserID
		a.PrincipalURN = p.URN(account)
	default:
		a.Type = audit.ActorUser
		a.UserID, a.UserName, a.PrincipalID = p.UserID, p.UserName, p.UserID
		a.PrincipalURN = p.URN(account)
	}
	return p.AccountID, a
}

// sourceIP is the address of a request's client, without its port.
func sourceIP(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}
