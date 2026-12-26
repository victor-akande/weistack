package iam

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tokens: POST /v3/auth/tokens issues one, by password or from another
// token, and GET /v3/auth/tokens validates one. The token itself travels
// in the X-Subject-Token header.
//
// Tokens live in memory: a restart or a reset ends them, and clients get
// a new one, as they do when one expires. A token also ends when its user
// is deleted or disabled, or changes password.

// tokenLifetime is IAM's: 24 hours.
const tokenLifetime = 24 * time.Hour

// keystoneTime is the format of a token's issued_at and expires_at.
const keystoneTime = "2006-01-02T15:04:05.000000Z"

type token struct {
	AccountID string
	UserID    string
	Methods   []string
	ProjectID string // the project scope, if any
	Domain    bool   // the domain scope
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type tokens struct {
	mu sync.Mutex
	m  map[string]token
}

func (t *tokens) put(id string, tok token, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]token{}
	}
	for k, v := range t.m {
		if !now.Before(v.ExpiresAt) {
			delete(t.m, k)
		}
	}
	t.m[id] = tok
}

func (t *tokens) get(id string) (token, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tok, ok := t.m[id]
	return tok, ok
}

func (t *tokens) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m = nil
}

func newTokenID() (string, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type nameID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type authRequest struct {
	Auth *struct {
		Identity *struct {
			Methods  []string `json:"methods"`
			Password *struct {
				User *passwordUser `json:"user"`
			} `json:"password"`
			Token *struct {
				ID string `json:"id"`
			} `json:"token"`
		} `json:"identity"`
		Scope *struct {
			Project *struct {
				nameID
				Domain *nameID `json:"domain"`
			} `json:"project"`
			Domain *nameID `json:"domain"`
		} `json:"scope"`
	} `json:"auth"`
}

// passwordUser names the user of a password login: by ID, or by name
// within the account.
type passwordUser struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Password *string `json:"password"`
	Domain   *nameID `json:"domain"`
}

// handleCreateToken is POST /v3/auth/tokens.
func (s *Service) handleCreateToken(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req authRequest
	if err := decodeClassic(r, &req); err != nil {
		return err
	}
	switch {
	case req.Auth == nil:
		return errRequired("auth")
	case req.Auth.Identity == nil:
		return errRequired("identity")
	}
	id := req.Auth.Identity
	now := s.now().UTC()
	info := reqctx.From(ctx)
	var (
		u       user
		methods []string
		err     error
	)
	switch {
	case slices.Contains(id.Methods, "password"):
		if slices.Contains(id.Methods, "totp") {
			// WeiStack checks no MFA code, but the request is an MFA login.
			info.SetOperation("KeystoneCreateUserTokenByPasswordAndMfa")
		}
		if id.Password == nil || id.Password.User == nil {
			return errRequired("password")
		}
		// The trace names the user the token is for, as the request
		// names it until the login succeeds.
		info.SetResource(id.Password.User.ID, id.Password.User.Name)
		acct, ok := s.loginAccount(ctx, id.Password.User)
		if !ok {
			return errAuthRequired
		}
		r = r.WithContext(withAccount(ctx, acct))
		ctx = r.Context()
		u, err = s.passwordLogin(r, id.Password.User, now)
		methods = []string{"password"}
	case slices.Contains(id.Methods, "token"):
		info.SetOperation("KeystoneCreateScopedToken")
		if id.Token == nil || id.Token.ID == "" {
			return errRequired("token")
		}
		r = s.inTokenAccount(r, id.Token.ID)
		ctx = r.Context()
		var from token
		from, u, err = s.liveToken(r, id.Token.ID, now)
		methods = from.Methods
		if !slices.Contains(methods, "token") {
			methods = append(slices.Clone(methods), "token")
		}
	default:
		return errInvalidField("methods", "")
	}
	if err != nil {
		return err
	}
	info.SetResource(u.ID, u.Name)
	tok := token{AccountID: s.account(ctx).ID, UserID: u.ID, Methods: methods, IssuedAt: now, ExpiresAt: now.Add(tokenLifetime)}
	if sc := req.Auth.Scope; sc != nil {
		switch {
		case sc.Project != nil:
			p, err := s.scopeProject(r, sc.Project.nameID, sc.Project.Domain)
			if err != nil {
				return err
			}
			tok.ProjectID = p.ID
		case sc.Domain != nil:
			if !s.isAccount(ctx, *sc.Domain) {
				return errAuthRequired
			}
			tok.Domain = true
		}
	}
	tid, err := newTokenID()
	if err != nil {
		return err
	}
	s.tokens.put(tid, tok, now)
	return s.writeToken(w, r, http.StatusCreated, tid, tok, u)
}

// loginAccount finds the account of a password login: the one its user's
// domain names, or the one holding the user ID it gives.
func (s *Service) loginAccount(ctx context.Context, pu *passwordUser) (identity.Account, bool) {
	if pu.Domain != nil {
		return s.accountNamed(*pu.Domain)
	}
	if pu.ID != "" {
		for _, a := range s.dir.Accounts() {
			if _, err := s.users(withAccount(ctx, a)).Get(ctx, pu.ID); err == nil {
				return a, true
			}
		}
	}
	return s.dir.Account(), true
}

// accountNamed finds the account a domain names, by ID, name or both.
func (s *Service) accountNamed(d nameID) (identity.Account, bool) {
	var (
		a  identity.Account
		ok bool
	)
	switch {
	case d.ID != "":
		a, ok = s.dir.AccountByID(d.ID)
	case d.Name != "":
		a, ok = s.dir.AccountByName(d.Name)
	}
	if !ok || d.Name != "" && !strings.EqualFold(d.Name, a.Name) {
		return identity.Account{}, false
	}
	return a, true
}

// inTokenAccount returns r acting in the account of token id, if the
// token is known.
func (s *Service) inTokenAccount(r *http.Request, id string) *http.Request {
	tok, ok := s.tokens.get(id)
	if !ok {
		return r
	}
	a, ok := s.dir.AccountByID(tok.AccountID)
	if !ok {
		return r
	}
	return r.WithContext(withAccount(r.Context(), a))
}

func (s *Service) isAccount(ctx context.Context, d nameID) bool {
	acct := s.account(ctx)
	return (d.ID == "" || d.ID == acct.ID) && (d.Name == "" || strings.EqualFold(d.Name, acct.Name)) && (d.ID != "" || d.Name != "")
}

// passwordLogin checks a user's password and records the login.
func (s *Service) passwordLogin(r *http.Request, pu *passwordUser, now time.Time) (user, error) {
	ctx := r.Context()
	if pu.Password == nil {
		return user{}, errRequired("password")
	}
	var (
		u     user
		found bool
		err   error
	)
	switch {
	case pu.ID != "":
		u, err = s.users(ctx).Get(ctx, pu.ID)
		found = err == nil
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
	case pu.Name != "":
		// A user is named within its account (domain).
		if pu.Domain == nil || !s.isAccount(ctx, *pu.Domain) {
			return user{}, errAuthRequired
		}
		u, found, err = s.userByName(ctx, pu.Name)
	default:
		return user{}, errRequired("name")
	}
	switch {
	case err != nil:
		return user{}, err
	case !found:
		return user{}, errAuthRequired
	case !u.Password.matches(*pu.Password):
		return user{}, errLoginPassword
	case !u.Enabled:
		return user{}, errUserDisabled(u.Name)
	case u.AccessMode == "console":
		return user{}, errConsoleOnly
	}
	u, err = s.users(ctx).Update(ctx, u.ID, func(u *user) error {
		u.LastLoginAt = now
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return user{}, errAuthRequired
	}
	return u, err
}

// liveToken returns a token and its user if the token is still good.
func (s *Service) liveToken(r *http.Request, id string, now time.Time) (token, user, error) {
	ctx := r.Context()
	tok, ok := s.tokens.get(id)
	if !ok {
		return token{}, user{}, errTokenInvalid
	}
	if !now.Before(tok.ExpiresAt) {
		return token{}, user{}, errTokenExpired
	}
	u, err := s.users(ctx).Get(ctx, tok.UserID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return token{}, user{}, errTokenInvalid
	case err != nil:
		return token{}, user{}, err
	case !u.Enabled || u.PasswordChangedAt.After(tok.IssuedAt):
		return token{}, user{}, errTokenInvalid
	}
	return tok, u, nil
}

// scopeProject finds the project a token asks for, by ID or by name
// (a region's name).
func (s *Service) scopeProject(r *http.Request, p nameID, domain *nameID) (project, error) {
	ctx := r.Context()
	if domain != nil && !s.isAccount(ctx, *domain) {
		return project{}, errAuthRequired
	}
	if p.ID != "" {
		got, err := s.projects(ctx).Get(ctx, p.ID)
		if errors.Is(err, store.ErrNotFound) {
			return project{}, errNotFound("project", p.ID)
		}
		return got, err
	}
	if p.Name == "" {
		return project{}, errRequired("project")
	}
	if regionRE.MatchString(p.Name) {
		if err := s.ensureProject(ctx, p.Name); err != nil {
			return project{}, err
		}
	}
	found, err := s.projects(ctx).List(ctx, func(pr project) bool { return pr.Name == p.Name })
	if err != nil {
		return project{}, err
	}
	if len(found) == 0 {
		return project{}, errNotFound("project", p.Name)
	}
	return found[0], nil
}

// handleValidateToken is GET /v3/auth/tokens.
func (s *Service) handleValidateToken(w http.ResponseWriter, r *http.Request) error {
	id := r.Header.Get("X-Subject-Token")
	if id == "" {
		return errSubjectToken
	}
	r = s.inTokenAccount(r, id)
	tok, u, err := s.liveToken(r, id, s.now().UTC())
	if err != nil {
		return err
	}
	return s.writeToken(w, r, http.StatusOK, id, tok, u)
}

// tokenView mirrors the SDK model iam/v3 TokenResult.
type tokenView struct {
	Methods   []string       `json:"methods"`
	ExpiresAt string         `json:"expires_at"`
	IssuedAt  string         `json:"issued_at"`
	User      tokenUser      `json:"user"`
	Domain    *nameID        `json:"domain,omitempty"`
	Project   *tokenProject  `json:"project,omitempty"`
	Roles     []nameID       `json:"roles"`
	Catalog   *[]tokenTarget `json:"catalog,omitempty"`
}

type tokenUser struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	Domain            nameID  `json:"domain"`
	PasswordExpiresAt *string `json:"password_expires_at"`
}

type tokenProject struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain nameID `json:"domain"`
}

// tokenTarget is a service catalog entry. The catalog is empty: clients
// of the emulator know their endpoints.
type tokenTarget struct{}

func (s *Service) writeToken(w http.ResponseWriter, r *http.Request, status int, id string, tok token, u user) error {
	ctx := r.Context()
	acct := s.account(ctx)
	dom := nameID{ID: acct.ID, Name: acct.Name}
	v := tokenView{
		Methods: tok.Methods, ExpiresAt: tok.ExpiresAt.Format(keystoneTime), IssuedAt: tok.IssuedAt.Format(keystoneTime),
		User:  tokenUser{ID: u.ID, Name: u.Name, Domain: dom},
		Roles: []nameID{},
	}
	if r.URL.Query().Get("nocatalog") != "true" {
		v.Catalog = &[]tokenTarget{}
	}
	switch {
	case tok.ProjectID != "":
		p, err := s.projects(ctx).Get(ctx, tok.ProjectID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		v.Project = &tokenProject{ID: tok.ProjectID, Name: p.Name, Domain: dom}
	case tok.Domain:
		v.Domain = &dom
	}
	if tok.ProjectID != "" || tok.Domain {
		roles, err := s.effectiveRoles(ctx, u.ID, tok.ProjectID)
		if err != nil {
			return err
		}
		for _, ro := range roles {
			v.Roles = append(v.Roles, nameID{ID: ro.ID, Name: ro.Name})
		}
	}
	w.Header().Set("X-Subject-Token", id)
	return httpx.WriteJSON(w, status, struct {
		Token tokenView `json:"token"`
	}{v})
}

// CheckToken implements auth.TokenChecker: the principal a token acts as,
// by the same rules as token validation.
func (s *Service) CheckToken(ctx context.Context, id string) (identity.Principal, error) {
	tok, ok := s.tokens.get(id)
	if !ok {
		return identity.Principal{}, auth.ErrTokenUnknown
	}
	if !s.now().Before(tok.ExpiresAt) {
		return identity.Principal{}, auth.ErrTokenExpired
	}
	acct, ok := s.dir.AccountByID(tok.AccountID)
	if !ok {
		return identity.Principal{}, auth.ErrTokenUnknown // its account is gone
	}
	ctx = withAccount(ctx, acct)
	u, err := s.users(ctx).Get(ctx, tok.UserID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return identity.Principal{}, auth.ErrTokenUnknown
	case err != nil:
		return identity.Principal{}, err
	case !u.Enabled || u.PasswordChangedAt.After(tok.IssuedAt):
		return identity.Principal{}, auth.ErrTokenUnknown
	}
	// The password is the root of whatever is made from this token, also
	// when the token is in a request's body and not its credential.
	return identity.Principal{
		AccountID: acct.ID, UserID: u.ID, UserName: u.Name,
		RootKey: identity.RootPassword, RootUser: u.Name, RootUserID: u.ID,
	}, nil
}
