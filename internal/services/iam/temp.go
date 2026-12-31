package iam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Temporary credentials: an access key, its secret key and a security
// token, which IAM's securitytokens and STS's AssumeAgency issue and
// clients send with every request (X-Security-Token; OBS clients
// x-obs-security-token or x-amz-security-token).
//
// Nothing is stored. The security token is the credentials' claims,
// sealed by the vault: who they act as, until when, with which session
// policies, and the secret key, which signature checks need back. A
// token that does not open, names another access key or has expired
// makes the access key unknown, as Huawei answers for it. Its user or
// agency is looked up on every request, so deleting or disabling it ends
// the credentials early.

// securityTokenLabel binds sealed security tokens to their purpose.
const securityTokenLabel = "weistack:security-token" //nolint:gosec // a label, not a credential

// claims are what a security token holds.
type claims struct {
	AccessKey  string    `json:"ak"`
	SecretKey  string    `json:"sk"`
	AccountID  string    `json:"account"`
	UserID     string    `json:"user_id,omitempty"`
	UserName   string    `json:"user_name,omitempty"`
	Admin      bool      `json:"admin,omitempty"`
	AgencyID   string    `json:"agency_id,omitempty"`
	AgencyName string    `json:"agency_name,omitempty"`
	Session    string    `json:"session,omitempty"`
	Policy     string    `json:"policy,omitempty"`
	PolicyIDs  []string  `json:"policy_ids,omitempty"`
	OBSPolicy  string    `json:"obs_policy,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	// Via is the lineage of a chained session (identity.Principal.Via).
	Via []identity.Link `json:"via,omitempty"`
	// RootKey, RootUser and RootUserID are identity.Principal's. Tokens
	// issued before v0.8 have none of them.
	RootKey    string `json:"root_key,omitempty"`
	RootUser   string `json:"root_user,omitempty"`
	RootUserID string `json:"root_user_id,omitempty"`
}

// IssueTemporary returns temporary credentials that act as p for d.
func (s *Service) IssueTemporary(_ context.Context, p identity.Principal, d time.Duration) (identity.TemporaryCredentials, error) {
	creds, err := identity.NewCredentials()
	if err != nil {
		return identity.TemporaryCredentials{}, err
	}
	c := claims{
		AccessKey: creds.AccessKey, SecretKey: creds.SecretKey, AccountID: p.AccountID,
		UserID: p.UserID, UserName: p.UserName, Admin: p.Admin,
		AgencyID: p.AgencyID, AgencyName: p.AgencyName, Session: p.SessionName,
		ExpiresAt: s.now().UTC().Add(d).Truncate(time.Millisecond),
		RootKey:   p.RootKey, RootUser: p.RootUser, RootUserID: p.RootUserID,
	}
	// Credentials issued from a temporary session end with it. Without
	// this, a session could ask for a fresh day-long one, again and again,
	// and its lifetime would bound nothing.
	if p.Temporary && !p.ExpiresAt.IsZero() && c.ExpiresAt.After(p.ExpiresAt) {
		c.ExpiresAt = p.ExpiresAt
	}
	if p.Session != nil {
		c.Policy, c.PolicyIDs, c.OBSPolicy = p.Session.Policy, p.Session.PolicyIDs, p.Session.OBSPolicy
	}
	if p.Via != nil {
		c.Via = p.Via.Links
	}
	plain, err := json.Marshal(c) //nolint:gosec // sealed by the vault before it leaves
	if err != nil {
		return identity.TemporaryCredentials{}, err
	}
	sealed, err := s.vault.Seal(string(plain), securityTokenLabel)
	if err != nil {
		return identity.TemporaryCredentials{}, err
	}
	return identity.TemporaryCredentials{
		AccessKey: creds.AccessKey, SecretKey: creds.SecretKey,
		SecurityToken: base64.RawURLEncoding.EncodeToString(sealed), ExpiresAt: c.ExpiresAt,
	}, nil
}

// Temporary implements auth.TemporaryResolver: who temporary
// credentials act as, and their secret key, if securityToken is one IAM
// issued for accessKey, it has not expired, and its user or agency still
// exists (and the user is enabled).
func (s *Service) Temporary(ctx context.Context, accessKey, securityToken string) (identity.Principal, string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(securityToken, "="))
	if err != nil {
		return identity.Principal{}, "", false
	}
	plain, err := s.vault.Open(raw, securityTokenLabel)
	if err != nil {
		return identity.Principal{}, "", false
	}
	var c claims
	if err := json.Unmarshal([]byte(plain), &c); err != nil || c.AccessKey != accessKey || !s.now().Before(c.ExpiresAt) {
		return identity.Principal{}, "", false
	}
	acct, ok := s.dir.AccountByID(c.AccountID)
	if !ok {
		return identity.Principal{}, "", false
	}
	ctx = withAccount(ctx, acct)
	switch {
	case c.AgencyID != "":
		if _, ok := s.liveAgency(ctx, c.AgencyID); !ok {
			return identity.Principal{}, "", false
		}
		// A suspended agent's sessions end at once (agents.go).
		if s.AgentSuspended(ctx, c.AccountID, c.AgencyName) {
			return identity.Principal{}, "", false
		}
	case c.Admin:
	default:
		u, err := s.users(ctx).Get(ctx, c.UserID)
		if err != nil || !u.Enabled {
			return identity.Principal{}, "", false
		}
	}
	// A chained session ends with any session it came from.
	for _, l := range c.Via {
		if !s.linkValid(ctx, l) {
			return identity.Principal{}, "", false
		}
	}
	p := identity.Principal{
		AccountID: c.AccountID, UserID: c.UserID, UserName: c.UserName, Admin: c.Admin,
		Temporary: true, ExpiresAt: c.ExpiresAt,
		AgencyID: c.AgencyID, AgencyName: c.AgencyName, SessionName: c.Session,
		RootKey: c.RootKey, RootUser: c.RootUser, RootUserID: c.RootUserID,
	}
	if c.Policy != "" || len(c.PolicyIDs) > 0 || c.OBSPolicy != "" {
		p.Session = &identity.Session{Policy: c.Policy, PolicyIDs: c.PolicyIDs, OBSPolicy: c.OBSPolicy}
	}
	if len(c.Via) > 0 {
		p.Via = &identity.Lineage{Links: c.Via}
	}
	return p, c.SecretKey, true
}

// linkValid reports whether a session a chained session came from could
// still act: its agency exists and its agent is not suspended, or its user
// exists and is enabled.
func (s *Service) linkValid(ctx context.Context, l identity.Link) bool {
	acct, ok := s.dir.AccountByID(l.AccountID)
	if !ok {
		return false
	}
	ctx = withAccount(ctx, acct)
	switch {
	case l.AgencyID != "":
		if _, ok := s.liveAgency(ctx, l.AgencyID); !ok {
			return false
		}
		return !s.AgentSuspended(ctx, l.AccountID, l.AgencyName)
	case l.Admin:
		return true
	default:
		u, err := s.users(ctx).Get(ctx, l.UserID)
		return err == nil && u.Enabled
	}
}

// liveAgency returns an agency of ctx's account that can be assumed: it
// exists and, if classic, has not expired.
func (s *Service) liveAgency(ctx context.Context, id string) (agency, bool) {
	a, err := s.agencies(ctx).Get(ctx, id)
	if err != nil {
		return agency{}, false
	}
	if a.ExpiresAt != nil && !s.now().Before(*a.ExpiresAt) {
		return agency{}, false
	}
	return a, true
}

// FindAgency returns the agency an STS request names in an account, by
// its name with its path (path/name, or just the name), if it can be
// assumed, with its longest session.
func (s *Service) FindAgency(ctx context.Context, accountID, pathName string) (id string, maxSession time.Duration, ok bool) {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return "", 0, false
	}
	a, ok := s.agencyAt(withAccount(ctx, acct), pathName)
	if !ok {
		return "", 0, false
	}
	return a.ID, time.Duration(a.MaxSession) * time.Second, true
}

// AgencyResource returns the canonical resource name and agency name for an
// assumable agency.
func (s *Service) AgencyResource(ctx context.Context, accountID, agencyID string) (resourceName, agencyName string, ok bool) {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return "", "", false
	}
	a, ok := s.liveAgency(withAccount(ctx, acct), agencyID)
	if !ok {
		return "", "", false
	}
	return a.Path + a.Name, a.Name, true
}

// agencyAt finds an assumable agency of ctx's account by path and name,
// or by ID.
func (s *Service) agencyAt(ctx context.Context, pathName string) (agency, bool) {
	found, err := s.agencies(ctx).List(ctx, func(a agency) bool {
		return strings.EqualFold(a.Path+a.Name, pathName) || a.ID == pathName
	})
	if err != nil || len(found) == 0 {
		return agency{}, false
	}
	return s.liveAgency(ctx, found[0].ID)
}

// Trusts reports whether an agency of an account lets caller assume it:
// a classic agency trusts the account it names; a trust agency's policy
// must allow sts:agencies:assume to the caller. Nothing assumes a
// service-linked agency, or one delegated to a cloud service, here, and an
// operator agent's session assumes none: its policy denies that, but the
// policies of agents made before v0.7.1 do not.
//
// keys are the request's own condition keys (authz.RequestKeys), to which
// Trusts adds the caller's.
func (s *Service) Trusts(ctx context.Context, accountID, agencyID string, caller identity.Principal, keys map[string][]string) bool {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return false
	}
	a, ok := s.liveAgency(withAccount(ctx, acct), agencyID)
	if !ok || a.ServicePrincipal != "" {
		return false
	}
	if caller.Agency() {
		if ag, ok := s.agentOf(ctx, caller.AccountID, caller.AgencyName); ok && ag.Policy == agents.PolicyOperator {
			return false
		}
	}
	if a.Classic {
		return a.TrustDomainID != "" && a.TrustDomainID == caller.AccountID
	}
	callerAcct, ok := s.dir.AccountByID(caller.AccountID)
	if !ok {
		return false
	}
	pol, err := policydoc.ParseTrust([]byte(a.TrustPolicy))
	if err != nil {
		return false
	}
	all := map[string][]string{"g:domainid": {callerAcct.ID}, "g:domainname": {callerAcct.Name}}
	if !caller.Agency() {
		all["g:userid"], all["g:username"] = []string{caller.UserID}, []string{caller.UserName}
	}
	maps.Copy(all, keys)
	req := policydoc.Request{
		Action: "sts:agencies:assume",
		Keys:   all,
		Caller: &policydoc.Caller{AccountID: callerAcct.ID, URN: caller.URN(callerAcct)},
	}
	return policydoc.Evaluate(req, []policydoc.Source{{Name: a.Name, Policy: pol}}).Allowed
}

// AgencyTrustsService reports whether an account's agency, found by path
// and name, exists and is delegated to a cloud service: a classic agency
// whose trust_domain_name is classicName (op_svc_<service>), a trust
// agency whose policy lets one of principals assume it, or a
// service-linked agency of one of principals. Config's delivery checks
// its agency with it before each delivery (C3a, B1.3).
func (s *Service) AgencyTrustsService(ctx context.Context, accountID, pathName, classicName string, principals ...string) (exists, trusts bool) {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return false, false
	}
	a, ok := s.agencyAt(withAccount(ctx, acct), pathName)
	if !ok {
		return false, false
	}
	switch {
	case a.ServicePrincipal != "":
		for _, p := range principals {
			if strings.EqualFold(a.ServicePrincipal, p) {
				return true, true
			}
		}
		return true, false
	case a.Classic:
		return true, strings.EqualFold(a.TrustDomainName, classicName)
	}
	pol, err := policydoc.ParseTrust([]byte(a.TrustPolicy))
	if err != nil {
		return true, false
	}
	keys := map[string][]string{"g:currenttime": {s.now().UTC().Format(time.RFC3339)}}
	for _, p := range principals {
		req := policydoc.Request{Action: "sts:agencies:assume", Keys: keys, Caller: &policydoc.Caller{Service: p}}
		if policydoc.Evaluate(req, []policydoc.Source{{Name: a.Name, Policy: pol}}).Allowed {
			return true, true
		}
	}
	return true, false
}

// AgencyPrincipal is who a session of an assumed agency acts as.
func (s *Service) AgencyPrincipal(ctx context.Context, accountID, agencyID, session string) (identity.Principal, bool) {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return identity.Principal{}, false
	}
	a, ok := s.liveAgency(withAccount(ctx, acct), agencyID)
	if !ok {
		return identity.Principal{}, false
	}
	return identity.Principal{AccountID: acct.ID, AgencyID: a.ID, AgencyName: a.Name, SessionName: session}, true
}

// SessionPolicies checks the IDs of identity policies a session is
// limited to: each must be a policy of the account (or a system one).
func (s *Service) SessionPolicies(ctx context.Context, accountID string, ids []string) bool {
	acct, ok := s.dir.AccountByID(accountID)
	if !ok {
		return false
	}
	ctx = withAccount(ctx, acct)
	for _, id := range ids {
		if _, err := s.policies(ctx).Get(ctx, id); err != nil {
			return false
		}
	}
	return true
}

// sessionSources are the policies temporary credentials were issued
// with, as they apply in scope: an IAM 5.0 document and policy IDs
// everywhere, a classic document on OBS only.
func (s *Service) sessionSources(ctx context.Context, ses *identity.Session, service string) ([]policydoc.Source, error) {
	if ses == nil {
		return nil, nil
	}
	var out []policydoc.Source
	add := func(name, key, doc string) error {
		pol, err := s.perms.parse(key, []byte(doc))
		if err != nil {
			return err
		}
		out = append(out, policydoc.Source{Name: name, Policy: pol})
		return nil
	}
	if ses.Policy != "" {
		if err := add("session policy", "session:"+ses.Policy, ses.Policy); err != nil {
			return nil, err
		}
	}
	if ses.OBSPolicy != "" && service == "obs" {
		if err := add("session policy", "session:"+ses.OBSPolicy, ses.OBSPolicy); err != nil {
			return nil, err
		}
	}
	for _, id := range ses.PolicyIDs {
		p, err := s.policies(ctx).Get(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			// A policy deleted since allows nothing, but the session is
			// still limited.
			out = append(out, policydoc.Source{Name: id})
			continue
		}
		if err != nil {
			return nil, err
		}
		v := p.defaultVersion()
		if err := add(p.Name, "v5:"+p.ID+":"+v.ID, v.Document); err != nil {
			return nil, err
		}
	}
	return out, nil
}
