package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// Enforcement (-iam=enforce): every request to an emulated service must
// carry a valid signature by a known, active key, or a valid IAM token,
// and its caller must be allowed the operation (internal/core/authz):
// after authenticating, the server attaches a gate for the caller, which
// each route consults with its action.
//
// Failures are answered as Huawei's API gateway documents them
// (support.huaweicloud.com/intl/en-us/devg-apisign/api-sign-0001.html and
// api-sign-errorcode.html): 401 with {"error_msg", "error_code",
// "request_id"}.

// enforcing reports whether r's credentials are checked: under
// -iam=enforce, and always for requests from other machines (-lan).
func (s *Server) enforcing(r *http.Request) bool {
	return s.cfg.IAM == config.IAMEnforce || fromNetwork(r.Context())
}

// The gateway's errors.
const iamAuthInfo = "Incorrect IAM authentication information: "

var (
	errNoCredentials = apierr.New(http.StatusUnauthorized, "APIGW.0305", "Incorrect authentication information.").
				WithHint("credentials are checked here: sign the request with an access key (SDK-HMAC-SHA256) or send X-Auth-Token; weistack credentials prints the administrator's keys")
	errBadSignature = apierr.New(http.StatusUnauthorized, "APIGW.0301", iamAuthInfo+"verify aksk signature fail").
			WithHint("check the secret key, that the host and path you signed are the ones WeiStack received (a proxy or a /{service} prefix changes them), and the clock in X-Sdk-Date")
	errLocked = apierr.New(http.StatusUnauthorized, "APIGW.0301", iamAuthInfo+"AK access failed to reach the limit,forbidden.").
			WithHint("this access key failed its signature too often and is locked for a while: fix the secret key, then retry later")
	errBadToken = apierr.New(http.StatusUnauthorized, "APIGW.0301", iamAuthInfo+"decrypt token fail").
			WithHint("the X-Auth-Token is not one this WeiStack issued: get a token from POST /v3/auth/tokens")
	errTokenExpired = apierr.New(http.StatusUnauthorized, "APIGW.0307", "The token must be updated.").
			WithHint("the token has expired: get a new one from POST /v3/auth/tokens")
)

func errUnknownKey(ak string) *apierr.Error {
	return apierr.New(http.StatusUnauthorized, "APIGW.0301", "%sGet secretKey failed,ak:%s,err:ak not exist", iamAuthInfo, ak).
		WithHint("WeiStack knows no such access key: create one through IAM, or use the administrator's keys (weistack credentials)")
}

// NoCredentialsNeeded reports the routes enforce mode serves without
// credentials: signing in with a password, and SMN's public links. The
// rule is the same for other machines (-lan), whose requests come
// through here too.
func NoCredentialsNeeded(service string, r *http.Request) bool {
	switch service {
	case "iam":
		return r.Method == http.MethodPost && r.URL.Path == "/v3/auth/tokens"
	case "smn":
		return r.Method == http.MethodGet && smnPublic(r.URL)
	}
	return false
}

// SMN's routes that Huawei documents as needing no permission: the
// subscription links a receiver opens, and the certificate that signs
// HTTP(S) deliveries. None is under a project.
const (
	smnConfirmPath     = "/rest/v2/notifications/subscription/confirm"
	smnUnsubscribePath = "/rest/v2/notifications/subscription/unsubscribe"
	smnCertPrefix      = "/smn/"                                      // DownloadHttpCert, /smn/{certificate_id}
	smnSignCertPrefix  = "/v2/notifications/certifications/download/" // DownloadHttpSignCert
)

// smnPublic reports whether u, the path as the service sees it (without
// a /smn path prefix), is one of SMN's public routes. The match is
// strict, so that it cannot let an unsigned request reach another route:
// the path must be clean (no "..", "." or empty segment, no trailing
// slash) and in its canonical escaping (no RawPath, so no encoded slash:
// the router matches RawPath when there is one), and a certificate route
// has exactly one segment after its prefix.
func smnPublic(u *url.URL) bool {
	p := u.Path
	if u.RawPath != "" || path.Clean(p) != p {
		return false
	}
	switch p {
	case smnConfirmPath, smnUnsubscribePath:
		return true
	}
	for _, prefix := range []string{smnCertPrefix, smnSignCertPrefix} {
		if id, ok := strings.CutPrefix(p, prefix); ok {
			return id != "" && !strings.Contains(id, "/")
		}
	}
	return false
}

// authenticate checks r's credentials in enforce mode. received is the
// URL as the client sent it. It returns the request to serve, carrying
// the verified identity, or writes the error and returns nil.
func (s *Server) authenticate(m *mounted, w http.ResponseWriter, r *http.Request, received *url.URL) *http.Request {
	name := m.svc.Name()
	if name == "obs" {
		return s.authenticateOBS(w, r, received)
	}
	if NoCredentialsNeeded(name, r) {
		return r
	}
	id, err := s.verify(m, r, signedPaths(received.Path, r.URL.Path))
	if err != nil {
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) {
			s.log.ErrorContext(r.Context(), "checking credentials", "error", err)
			apiErr = apierr.Internal(err)
		}
		s.authenticationFailed(r, err)
		apierr.Write(w, r, apierr.StyleFlatRequestID, apiErr)
		return nil
	}
	s.recordActor(r, id)
	return r.WithContext(auth.WithIdentity(r.Context(), id))
}

// gate is the authorization gate for r's authenticated caller.
func (s *Server) gate(r *http.Request, ask *approver) *authz.Gate {
	principal, account := auth.FromContext(r.Context()).Principal, s.accountOf(r.Context())
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	o := authz.GateOptions{
		Principal: principal, Account: account,
		Provider: s.perms, Sealer: s.sealer, Log: s.log, Now: s.now(), SourceIP: ip,
		ResourceTags: s.tags, ProjectOf: s.projectOf,
	}
	if s.accounts != nil {
		o.ProjectOwner = s.accounts.ProjectOwner
	}
	if ask != nil {
		o.Approver = ask
	}
	return authz.NewGate(o)
}

// accountOf is the account ID of ctx's caller.
func (s *Server) accountOf(ctx context.Context) string {
	if id := auth.FromContext(ctx).Principal.AccountID; id != "" || s.dir == nil {
		return id
	}
	return s.dir.Account().ID
}

// verify returns the identity r's credentials prove, or the error to
// answer with.
func (s *Server) verify(m *mounted, r *http.Request, paths []string) (auth.Identity, error) {
	id := auth.FromContext(r.Context())
	authz := r.Header.Get("Authorization")
	switch {
	case authz != "":
		return s.verifySignature(m, r, id, authz, paths)
	case r.Header.Get("X-Auth-Token") != "":
		return s.verifyToken(r, id)
	default:
		return id, errNoCredentials
	}
}

func (s *Server) verifyToken(r *http.Request, id auth.Identity) (auth.Identity, error) {
	if s.tokens == nil {
		return id, errBadToken
	}
	p, err := s.tokens.CheckToken(r.Context(), r.Header.Get("X-Auth-Token"))
	switch {
	case errors.Is(err, auth.ErrTokenExpired):
		return id, errTokenExpired
	case errors.Is(err, auth.ErrTokenUnknown):
		return id, errBadToken
	case err != nil:
		return id, err
	}
	p.RootKey, p.RootUser, p.RootUserID = identity.RootPassword, p.UserName, p.UserID
	id.Known, id.Principal, id.Verified = true, p, true
	return id, nil
}

func (s *Server) verifySignature(m *mounted, r *http.Request, id auth.Identity, authz string, paths []string) (auth.Identity, error) {
	// Only SDK-HMAC-SHA256 is checked: the SDKs' other algorithms are
	// opt-in, and fail as a signature the gateway cannot verify.
	a, err := sigcheck.ParseSDKHMAC(authz)
	if err != nil {
		return id, errBadSignature
	}
	key, ok := s.credentials(r, a.AccessKey)
	if !ok {
		return id, errUnknownKey(a.AccessKey)
	}
	if key.locked() {
		return id, errLocked
	}
	body, err := signedBody(m, r, a)
	if err != nil {
		return id, err
	}
	if err := sigcheck.VerifySDKHMAC(r, a, key.secret, body, paths, s.now()); err != nil {
		// Only a wrong signature counts towards the lockout: an old
		// request may be anyone's copy of a right one.
		if errors.Is(err, sigcheck.ErrMismatch) {
			key.failed()
		}
		return id, errBadSignature
	}
	key.succeeded()
	// Who the caller is comes from what was verified, and from nothing else.
	id.AccessKey, id.Known, id.Principal, id.Temporary, id.Verified = a.AccessKey, true, key.principal, key.temporary, true
	return id, nil
}

// credential is what an access key a request is signed with stands for.
type credential struct {
	s         *Server
	ak        string
	principal identity.Principal
	secret    string
	temporary bool
}

// credentials finds the access key a request is signed with: a
// permanent one, or temporary credentials with the security token r
// carries. ok is false for an unknown key, a disabled user's, and a
// security token that is invalid, expired or not ak's.
func (s *Server) credentials(r *http.Request, ak string) (credential, bool) {
	if p, known := s.dir.Lookup(ak); known {
		secret, has := s.dir.Secret(ak)
		p.RootKey, p.RootUser, p.RootUserID = ak, p.UserName, p.UserID
		return credential{s: s, ak: ak, principal: p, secret: secret}, has && !p.Disabled
	}
	token := auth.SecurityToken(r)
	if token == "" || s.temporary == nil {
		return credential{}, false
	}
	p, secret, ok := s.temporary.Temporary(r.Context(), ak, token)
	if p.RootKey == "" { // issued before v0.8: bound to itself
		p.RootKey = ak
	}
	return credential{s: s, ak: ak, principal: p, secret: secret, temporary: true}, ok
}

// Temporary keys are not locked out: each is short-lived, and the
// lockout is the permanent key's.
func (c credential) locked() bool { return !c.temporary && c.s.dir.Locked(c.ak) }

func (c credential) failed() {
	if !c.temporary {
		c.s.dir.SignatureFailed(c.ak)
	}
}

func (c credential) succeeded() {
	if !c.temporary {
		c.s.dir.SignatureSucceeded(c.ak)
	}
}

// signedBody reads the body the signature covers, and puts it back for
// the service. A body its signer declared unsigned is not read.
func signedBody(m *mounted, r *http.Request, a sigcheck.SDKHMACAuth) ([]byte, error) {
	if !a.CoversBody(r) || r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	limit := m.maxBody
	if limit <= 0 {
		limit = 1 << 30
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading the body to check its signature: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, apierr.New(http.StatusRequestEntityTooLarge, "APIGW.0201", "Request entity too large.")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// signedPaths are the paths a client may have signed: the path as
// received, and, when the service was addressed by a path prefix, the
// path without it, which is what the Go SDK signs.
func signedPaths(received, served string) []string {
	if received == served || served == "" {
		return []string{received}
	}
	return []string{received, served}
}

// projectOf is the project an account uses in a region, for tag
// lookups: the configured one for the primary account in the default
// region, a derived one otherwise.
func (s *Server) projectOf(accountID, region string) string {
	if s.dir == nil {
		return ""
	}
	a, ok := s.dir.AccountByID(accountID)
	if !ok {
		return ""
	}
	if s.accounts != nil {
		return s.accounts.ProjectIDOf(a, region)
	}
	if s.dir.Primary(a) && region == s.cfg.Region && s.projectID != "" {
		return s.projectID
	}
	return a.DerivedProjectID(region)
}
