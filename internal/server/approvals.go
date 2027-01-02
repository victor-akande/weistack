package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/passkey"
)

// Approvals: with rules in force, a call that policy allows and a rule
// names waits until the administrator approves it (internal/core/approval).
// The rules come from a directory no API can write.

// ApprovalSource gives the approval rules in force. The authority
// (internal/core/authority) implements it.
type ApprovalSource interface {
	// Current returns the last good rules, which are nil when there are
	// none, and a value that changes whenever they are replaced. problem
	// is set while approvals cannot be given, because the authority on
	// disk is missing or damaged; the rules stay in force. Without rules
	// it means that there may be some, unless it is an
	// *authority.NoRulesError.
	Current() (rules *approval.Rules, epoch string, problem error)
}

// passkeySource is an ApprovalSource that can be in passkey mode, where
// only the approval page approves. One that is not never is.
type passkeySource interface {
	ApprovalSource
	State() (authority.State, error)
	Used(passkey.Key) error
	Suspend(id []byte, why string) error
}

// approvalState is what the source says now.
func (s *Server) approvalState() (authority.State, error) {
	if src, ok := s.approvalSource.(passkeySource); ok {
		return src.State()
	}
	rules, epoch, problem := s.approvalSource.Current()
	return authority.State{Rules: rules, Epoch: epoch}, problem
}

// Why nothing can be approved in passkey mode. Only the log, the audit log
// and the administrator see these.
var (
	errNoPage    = errors.New("the approval page is not open, and only passkeys approve here: see -approvals-port and the log of the start")
	errNoPasskey = authority.ErrNoPasskey
)

// ErrApprovalsNeedEnforce is New's error for rules in another mode.
var ErrApprovalsNeedEnforce = errors.New("approval rules are in force, and they only work with -iam=enforce: start with it; or give this server a directory of its own with -tls-dir; or, to remove every rule for every server that uses this directory, run weistack approvals init -reset")

func (s *Server) newApprovals(src ApprovalSource, listers map[string]approval.Lister) error {
	if src == nil {
		return nil
	}
	if err := checkListers(allRows, listers); err != nil {
		return err
	}
	rules, epoch, _ := src.Current()
	if rules != nil && s.cfg.IAM != config.IAMEnforce {
		return ErrApprovalsNeedEnforce
	}
	if _, ok := s.audit.(flusher); !ok && s.audit != audit.Discard {
		return errors.New("server: approvals need an audit log that can flush")
	}
	s.approvalSource, s.approvalEpoch, s.listers = src, epoch, listers
	state, _ := s.approvalState()
	s.approvalMode = state.Mode()
	s.approvals = approval.NewStore(s.now, approval.DefaultLimits, s.recordApproval)
	return nil
}

// ApproveWith sets how the administrator approves a call here, for the
// answers to calls that wait. It is known once the server listens, and must
// be set before the server serves.
func (s *Server) ApproveWith(c approval.Command) { s.approveWith = c }

// unknownRules stand in for rules that a server without any cannot read:
// they name every call, so that each is refused.
var unknownRules = func() *approval.Rules {
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"unknown","actions":["*:*:*"]}]}`))
	if err != nil {
		panic(err)
	}
	return rules
}()

// countRules is how many rules are known to be in force.
func countRules(rules *approval.Rules) int {
	if rules == nil || rules == unknownRules {
		return 0
	}
	return len(rules.Rules)
}

// approvalRules returns the rules in force, a string that changes with
// them, and why nothing can be approved ("" when it can). A change of
// rules, or a problem, ends every unused approval.
func (s *Server) approvalRules(ctx context.Context) (rules *approval.Rules, epoch, blocked string) {
	_, rules, epoch, blocked = s.approvalsNow(ctx)
	return rules, epoch, blocked
}

// approvalProblem is why nothing can be approved in state, or nil.
func (s *Server) approvalProblem(state authority.State, problem error) error {
	none := (*authority.NoRulesError)(nil)
	switch {
	case errors.As(problem, &none):
		return nil // nothing waits for a person, so nothing is lost
	case problem != nil || !state.PasskeyMode || state.Rules == nil:
		return problem
	case len(state.Approvers().Active) == 0:
		return errNoPasskey
	case s.page == nil:
		return errNoPage
	}
	return nil
}

// approversNow is whose approvals count now. While there is a problem that is
// nobody: what the state says then may be from before it.
func (s *Server) approversNow() approval.Approvers {
	state, err := s.approvalState()
	if s.approvalProblem(state, err) != nil {
		return approval.Approvers{Passkeys: true}
	}
	return state.Approvers()
}

// approvalsNow is approvalRules with the state that it looked at.
func (s *Server) approvalsNow(ctx context.Context) (state authority.State, rules *approval.Rules, epoch, blocked string) {
	state, problem := s.approvalState()
	problem = s.approvalProblem(state, problem)
	rules, epoch = state.Rules, state.Epoch
	if problem != nil {
		epoch += "!"
	}
	s.approvalMu.Lock()
	changed := epoch != s.approvalEpoch
	s.approvalEpoch = epoch
	newMode := s.approvalMode != state.Mode()
	s.approvalMode = state.Mode()
	s.approvalMu.Unlock()
	if changed {
		reason := "the rules changed"
		if newMode {
			reason = "who approves changed"
		}
		if problem != nil {
			reason = "the authority is damaged"
			if errors.Is(problem, errNoPage) || errors.Is(problem, errNoPasskey) {
				reason = "approvals became unavailable"
			}
			s.log.ErrorContext(ctx, "approvals are not available", "error", problem)
			if err := s.audit.Record(context.WithoutCancel(ctx), audit.System(approval.EventUnavailable, problem.Error())); err != nil {
				s.log.ErrorContext(ctx, "recording that approvals are not available", "error", err)
			}
		}
		s.approvals.Invalidate(ctx, reason, nil)
		if rules != nil && s.cfg.IAM != config.IAMEnforce {
			s.log.ErrorContext(ctx, "approval rules are in force, and they only work with -iam=enforce: start WeiStack with it")
		}
	}
	if rules == nil && problem != nil {
		rules = unknownRules
	}
	switch {
	case s.cfg.Approvals == config.ApprovalsDeny:
		return state, rules, epoch, approval.ReasonOff
	case problem != nil, s.cfg.IAM != config.IAMEnforce, s.audit.Failed():
		return state, rules, epoch, approval.ReasonUnavailable
	}
	return state, rules, epoch, ""
}

func askerOf(id auth.Identity, info *reqctx.Info) approval.Asker {
	name := id.Principal.UserName
	if id.Principal.Agency() {
		name = id.Principal.AgencyName
	}
	return approval.Asker{
		Name: name, SessionName: id.Principal.SessionName, AccessKeyID: id.AccessKey, RootUser: id.Principal.RootUser,
		RequestID: info.RequestID, TraceID: info.TraceID,
	}
}

// presigned reports whether an OBS request's signature is in its query.
func presigned(r *http.Request) bool {
	if a, ok, _ := sigcheck.ParseV4(r); ok {
		return a.Presigned
	}
	a, ok, _ := sigcheck.ParseV2(r)
	return ok && a.Presigned
}

// captureBody reads what a person would be shown, at most
// audit.MaxBodyBytes, and puts it back in front of the rest. unshown is
// the reason why the body cannot be approved, or "".
func captureBody(r *http.Request, obs bool) (out *http.Request, body []byte, unshown string) {
	if r.Body == nil || r.Body == http.NoBody {
		return r, nil, ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, audit.MaxBodyBytes+1))
	rest := io.Reader(r.Body)
	if err != nil {
		rest = failingReader{err} // the handler sees the error where it was
	}
	out = r.WithContext(r.Context())
	out.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), r.Body}
	switch {
	case len(body) > audit.MaxBodyBytes:
		return out, nil, approval.ReasonTooLarge
	case err != nil, len(r.Trailer) > 0, sigcheck.AWSChunked(r):
		return out, nil, approval.ReasonUnreadable
	case len(body) == 0:
		return out, body, ""
	}
	// An OBS object upload's body is data, not an instruction: a person
	// decides from its size, content type and SHA-256. Any other body must
	// be one whole document that can be shown, because a handler may ignore
	// what follows it.
	if obs && obsObjectContent(r) {
		return out, body, ""
	}
	if kind := showBody(body, nil).Kind; kind != "json" && (!obs || kind != "xml") {
		return out, nil, approval.ReasonUnreadable
	}
	return out, body, ""
}

// PlainPutQuery reports whether an OBS upload with this raw query is still a
// plain one: with none, or with the name of the operation that the AWS SDKs
// add, which OBS ignores.
func PlainPutQuery(raw string) bool { return raw == "" || raw == "x-id=PutObject" }

// obsObjectContent reports whether an OBS request's body only becomes an
// object's content: a PUT of an object with no copy source and no query
// but the one of PlainPutQuery.
// When anything is unclear it returns false so the body must be a whole
// JSON or XML document.
func obsObjectContent(r *http.Request) bool {
	if r.URL == nil || r.Method != http.MethodPut || !PlainPutQuery(r.URL.RawQuery) || r.URL.ForceQuery {
		return false
	}
	if len(r.Header.Values("X-Obs-Copy-Source")) > 0 || len(r.Header.Values("X-Amz-Copy-Source")) > 0 {
		return false
	}
	if r.URL.RawPath != "" {
		if unescaped, err := url.PathUnescape(r.URL.RawPath); err != nil || unescaped != r.URL.Path {
			return false
		}
	}
	bucket := sigcheck.HostBucket(r.Host)
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	if bucket == "" {
		var rest string
		bucket, rest, _ = strings.Cut(path, "/")
		path = rest
		var err error
		if bucket, err = url.PathUnescape(bucket); err != nil {
			return false
		}
	}
	key, err := url.PathUnescape(path)
	return err == nil && bucket != "" && key != ""
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// recordApproval is the approval.Recorder: it records an approval's
// change as a system event, linked to the request behind it.
func (s *Server) recordApproval(ctx context.Context, event string, a approval.Approval, by approval.Asker, flush bool) error {
	ctx = context.WithoutCancel(ctx)
	e := audit.System(event, "approval="+a.ID)
	e.Region, e.AccountID = a.Request.Region, a.Request.Identity.AccountID
	e.Actor.UserName, e.Actor.SessionName, e.Actor.AccessKeyID = by.Name, by.SessionName, by.AccessKeyID
	e.Links = audit.Links{Origin: by.RequestID, TraceID: by.TraceID}
	v := &audit.ApprovalInfo{
		ID: a.ID, State: string(a.State), Digest: a.Digest.String(), Rules: a.Rules,
		Service: a.Request.Service, Method: a.Request.Method, Path: a.Request.Path,
		Asker: a.Asked.Name, AskerSession: a.Asked.SessionName, AskerKeyID: a.Asked.AccessKeyID,
		RootKeyID: a.Request.Identity.RootKey, RootUserID: a.Request.Identity.RootUserID, How: a.How, Reason: a.Reason,
		Passkey: a.Passkey, PasskeyLabel: a.PasskeyLabel, PasskeyUser: a.PasskeyUser, PasskeyAttachment: a.PasskeyAttachment,
	}
	if a.High {
		v.Tier = approval.TierHigh
	}
	for _, t := range a.Targets {
		v.Targets = append(v.Targets, audit.ApprovalTarget{Action: t.Action, URN: t.URN, ID: t.ID, Name: t.Name, For: t.For, Of: t.Of, Effect: t.Effect, Rules: t.Rules})
	}
	e.Approval = v
	err := s.audit.Record(ctx, e)
	if f, ok := s.audit.(flusher); ok && err == nil && flush {
		err = f.Flush(ctx)
	}
	if err != nil {
		s.log.ErrorContext(ctx, "recording an approval in the audit log", "error", err, "approval", a.ID, "event", event)
	}
	return err
}

// drainer is an ApprovalSource with changes made by commands, which this
// server has yet to write to the audit log.
type drainer interface {
	Drain(record func(authority.Entry) error) error
}

// recordAuthorityChange writes a command's change of the rules to the
// audit log, and returns once it is on disk.
func (s *Server) recordAuthorityChange(ctx context.Context, e authority.Entry) error {
	ctx = context.WithoutCancel(ctx)
	detail := fmt.Sprintf("journal=%s at=%s %s", e.ID, e.Time.UTC().Format(time.RFC3339), e.Detail)
	if err := s.audit.Record(ctx, audit.System(e.Op, detail)); err != nil {
		return err
	}
	if f, ok := s.audit.(flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

// approvalTick is how often RunApprovals looks for what has expired.
var approvalTick = time.Second

// RunApprovals records changes of the rules, ends expired approvals, and
// notices changed rules, until ctx ends.
func (s *Server) RunApprovals(ctx context.Context) {
	if s.approvals == nil {
		return
	}
	src, _ := s.approvalSource.(drainer)
	logged := ""
	drain := func() {
		if src == nil {
			return
		}
		failed := ""
		if err := src.Drain(func(e authority.Entry) error { return s.recordAuthorityChange(ctx, e) }); err != nil {
			failed = err.Error()
		}
		if failed != "" && failed != logged { // once, and not each second
			s.log.WarnContext(ctx, "changes of the approval rules are not in the audit log yet", "error", failed)
		}
		logged = failed
	}
	drain()
	t := time.NewTicker(approvalTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			drain()
			s.dropApprovers(ctx)
			s.approvals.Sweep(ctx)
		}
	}
}

// dropApprovers ends the approvals of who cannot approve any more.
func (s *Server) dropApprovers(ctx context.Context) {
	state, _, _, blocked := s.approvalsNow(ctx)
	if blocked != "" {
		return // nothing is used now, and the state may not be the last one
	}
	who := state.Approvers()
	s.approvals.Invalidate(ctx, "who approved it cannot approve any more", func(a approval.Approval) bool {
		return a.State == approval.Approved && !who.Count(a)
	})
}

// agentStopped ends the unused approvals of a suspended or revoked agent,
// and of the sessions that came from it.
func (s *Server) agentStopped(ctx context.Context, a agents.Record) {
	if s.approvals == nil {
		return
	}
	s.approvals.Invalidate(context.WithoutCancel(ctx), "the agent was stopped", func(x approval.Approval) bool {
		id := x.Request.Identity
		if id.AgencyID != "" && id.AgencyID == a.AgencyID || id.UserID != "" && id.UserID == a.UserID {
			return true
		}
		for _, l := range id.Lineage {
			if p := strings.Split(l, "/"); len(p) == 3 && (p[1] != "" && p[1] == a.AgencyID || p[2] != "" && p[2] == a.UserID) {
				return true
			}
		}
		return false
	})
}

// adminApprovals adds the approvals API. No route changes the rules.
func (s *Server) adminApprovals(r chi.Router, admin func(string, ...func(http.Handler) http.Handler) chi.Router) {
	r.With(reqctx.Op("ShowApprovalState"), s.callerAuth).Get("/approvals/{id}", s.adminOp(s.handleApprovalState))
	admin("ListApprovals", s.localOnly, s.ownKeyOnly).Get("/approvals", s.adminOp(s.handleListApprovals))
	admin("ShowApproval", s.localOnly, s.ownKeyOnly).Get("/approvals/{id}/details", s.adminOp(s.handleShowApproval))
	admin("ApproveRequest", s.localOnly, s.ownKeyOnly).Post("/approvals/{id}/approve", s.adminOp(s.handleDecide(true)))
	admin("DenyRequest", s.localOnly, s.ownKeyOnly).Post("/approvals/{id}/deny", s.adminOp(s.handleDecide(false)))
}

var (
	errOwnKeyOnly = apierr.New(http.StatusForbidden, "WeiStack.0403",
		"approvals answer only the administrator's own access key, not a token or temporary credentials")
	errNoSuchApproval = apierr.New(http.StatusNotFound, "WeiStack.0404", "%s", approval.ErrNotFound)
	errNotShown       = apierr.New(http.StatusConflict, "WeiStack.0409",
		"this answer is not for the call that WeiStack has under this ID, so nothing was decided, and the call still waits: run weistack approve with this ID and without -deny, which shows the call, and read it before you answer; if this comes back, check that the command reaches the right WeiStack (-host and -port)")
)

// ownKeyOnly admits only a request signed with a permanent access key.
// Without credential checks (-iam=accept) it admits none.
func (s *Server) ownKeyOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := auth.FromContext(r.Context())
		if !id.Verified || id.Principal.Temporary || id.Principal.RootKey == "" || id.Principal.RootKey == identity.RootPassword {
			reqctx.From(r.Context()).SetDecision(audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByAdministrator, Detail: errOwnKeyOnly.Message})
			apierr.Write(w, r, apierr.StyleFlat, errOwnKeyOnly)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type approvalState struct {
	ID        string         `json:"id"`
	State     approval.State `json:"state"`
	Created   string         `json:"created"`
	ExpiresAt string         `json:"expires_at,omitempty"`
	EndedAt   string         `json:"ended_at,omitempty"`
}

// approvalDetails is what a person decides on. It has every field that
// the digest covers (TestEverythingBoundIsShown), and the targets.
type approvalDetails struct {
	approvalState
	Set     string            `json:"set"`
	Rules   []string          `json:"rules"`
	Service string            `json:"service"`
	Region  string            `json:"region"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Bucket  string            `json:"bucket,omitempty"`
	Query   string            `json:"query,omitempty"` // as sent
	Headers []approval.Header `json:"headers"`
	Body    shownBody         `json:"body"`
	Asker   shownAsker        `json:"asker"`
	Tier    string            `json:"tier,omitempty"` // high, or none
	How     string            `json:"how,omitempty"`
	Passkey string            `json:"passkey,omitempty"` // its label
	Reason  string            `json:"reason,omitempty"`
	Targets []approval.Target `json:"targets"`
	// Page is where a passkey approves it, while no command can.
	Page string `json:"page,omitempty"`
}

// shownBody is a request body as a person sees it.
type shownBody struct {
	Bytes int `json:"bytes"`
	// SHA256 gives way to Hash, an approval.KeyedHash, when Text hides a
	// value: a weak one could be guessed from it. The body of an OBS call
	// keeps it, for a person to compare an object with.
	SHA256 string `json:"sha256,omitempty"`
	Hash   string `json:"hash,omitempty"`
	// Kind is none, json (Text has its secrets hidden), xml (Text is the
	// body) or other (no Text: captureBody allows this only for OBS object
	// content uploads).
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
}

type shownAsker struct {
	Name          string   `json:"name"`
	Session       string   `json:"session,omitempty"`
	AccessKeyID   string   `json:"access_key_id"`
	AccountID     string   `json:"account_id"`
	AgencyID      string   `json:"agency_id,omitempty"`
	UserID        string   `json:"user_id,omitempty"`
	Lineage       []string `json:"lineage,omitempty"` // account/agency/user, oldest first
	RootKeyID     string   `json:"root_key_id"`
	RootUserID    string   `json:"root_user_id,omitempty"`
	RootUserName  string   `json:"root_user_name,omitempty"`
	SessionPolicy string   `json:"session_policy_sha256"`
}

func stateOf(a approval.Approval) approvalState {
	v := approvalState{ID: a.ID, State: a.State, Created: rmsTime(a.Created), EndedAt: rmsTime(a.Ended)}
	switch a.State {
	case approval.Pending, approval.Approved, approval.Denied:
		v.ExpiresAt = rmsTime(a.Expires)
	}
	return v
}

func detailsOf(a approval.Approval) approvalDetails {
	r, id := a.Request, a.Request.Identity
	body := showBody(r.Body, a.Secrets)
	if r.Service != "obs" && strings.Contains(body.Text, audit.HiddenValue) {
		body.SHA256, body.Hash = "", approval.KeyedHash(r.Body)
	}
	d := approvalDetails{
		approvalState: stateOf(a), Set: a.Set.String(), Rules: a.Rules,
		Service: r.Service, Region: r.Region, Method: r.Method, Path: r.Path, Bucket: r.Bucket, Query: r.RawQuery,
		Headers: a.Headers, Body: body,
		Asker: shownAsker{
			Name: a.Asked.Name, Session: a.Asked.SessionName, AccessKeyID: a.Asked.AccessKeyID,
			AccountID: id.AccountID, AgencyID: id.AgencyID, UserID: id.UserID, Lineage: id.Lineage,
			RootKeyID: id.RootKey, RootUserID: id.RootUserID, RootUserName: a.Asked.RootUser, SessionPolicy: hex.EncodeToString(id.Session[:]),
		},
		How: a.How, Passkey: a.PasskeyLabel, Reason: a.Reason, Targets: a.Targets,
	}
	if a.High {
		d.Tier = approval.TierHigh
	}
	if d.Headers == nil {
		d.Headers = []approval.Header{}
	}
	if d.Targets == nil { // it has ended: the audit log has them
		d.Targets = []approval.Target{}
	}
	return d
}

// detailsJSON is what a person is shown of a, as it is sent. While a
// waits it is the same every time: nothing in it changes before the answer,
// as a change of who approves ends a.
func detailsJSON(a approval.Approval) ([]byte, error) { return json.Marshal(detailsOf(a)) }

// showBody hides the values under every secret name, and those at the paths
// that secrets has for this operation.
func showBody(b []byte, secrets []string) shownBody {
	if len(b) == 0 {
		return shownBody{Kind: "none"}
	}
	sum := sha256.Sum256(b)
	v := shownBody{Bytes: len(b), SHA256: hex.EncodeToString(sum[:]), Kind: "other"}
	if dup, ok := approval.DuplicateKeys(b); ok {
		// With a repeated field, a person and the handler could read
		// two different things.
		if text, ok := audit.Strip(b, audit.SideRequest, secrets); ok && !dup {
			v.Kind, v.Text = "json", text
		}
		return v
	}
	if isXML(b) {
		v.Kind, v.Text = "xml", string(b)
	}
	return v
}

// isXML reports whether b is one whole XML document.
func isXML(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	dec, element := xml.NewDecoder(bytes.NewReader(b)), false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return element
		}
		if err != nil {
			return false
		}
		if _, ok := tok.(xml.StartElement); ok {
			element = true
		}
	}
}

// handleApprovalState answers whoever asked, and nobody else, with the
// state of their request.
func (s *Server) handleApprovalState(w http.ResponseWriter, r *http.Request) error {
	a, ok := s.approvals.Get(chi.URLParam(r, "id"))
	id := auth.FromContext(r.Context())
	if !ok || !id.Verified || approval.IdentityOf(id.Principal).Key() != a.Request.Identity.Key() {
		return errNoSuchApproval
	}
	return httpx.WriteJSON(w, http.StatusOK, stateOf(a))
}

type approvalList struct {
	Mode      string            `json:"mode"`
	Available bool              `json:"available"`
	Reason    string            `json:"reason,omitempty"`
	Rules     int               `json:"rules"`
	Epoch     string            `json:"epoch"`
	Page      string            `json:"page,omitempty"` // where passkeys approve and are made
	Approvals []approvalDetails `json:"approvals"`
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) error {
	_, rules, _, blocked := s.approvalsNow(r.Context())
	state, problem := s.approvalState()
	if s.approvalProblem(state, problem) != nil { // but not that there are no rules, which is said as it is
		problem = s.approvalProblem(state, problem)
	}
	out := approvalList{Mode: state.Mode(), Available: blocked == "", Reason: blocked, Epoch: state.Epoch, Approvals: []approvalDetails{}}
	if problem != nil {
		out.Reason = problem.Error()
	}
	if s.page != nil {
		out.Page = s.page.command().Page
	}
	out.Rules = countRules(rules)
	for _, a := range s.approvals.List() {
		out.Approvals = append(out.Approvals, detailsOf(a))
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *Server) handleShowApproval(w http.ResponseWriter, r *http.Request) error {
	a, ok := s.approvals.Get(chi.URLParam(r, "id"))
	if !ok {
		return errNoSuchApproval
	}
	details, err := s.adminDetails(a)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, json.RawMessage(details))
}

// adminDetails is detailsJSON for the administrator's command.
func (s *Server) adminDetails(a approval.Approval) ([]byte, error) {
	d := detailsOf(a)
	if state, _ := s.approvalState(); state.PasskeyMode && s.page != nil && a.State == approval.Pending {
		d.Page = s.page.command().PageFor(a.ID)
	}
	return json.Marshal(d)
}

// handleDecide takes a person's answer. It counts only for exactly what
// was shown: it has the SHA-256 of the details as they were read.
func (s *Server) handleDecide(approve bool) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		var b struct {
			Shown string `json:"shown"`
		}
		if err := httpx.DecodeJSON(r, &b); err != nil {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "the request body is not valid JSON")
		}
		shown, err := hex.DecodeString(b.Shown)
		if err != nil || len(shown) != sha256.Size {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "shown must be the SHA-256 of the approval's details, as they were received")
		}
		ctx := r.Context()
		state, _, _, blocked := s.approvalsNow(ctx)
		if approve && blocked != "" {
			return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", blocked)
		}
		if approve && state.PasskeyMode && s.page == nil {
			return apierr.New(http.StatusConflict, "WeiStack.0409", "only a passkey approves here, and nothing was decided: the approval page of this server is not open, and its log says why")
		}
		if approve && state.PasskeyMode {
			return apierr.New(http.StatusConflict, "WeiStack.0409", "only a passkey approves here, and nothing was decided: open %s, in a browser on the machine where WeiStack runs", s.page.command().PageFor(chi.URLParam(r, "id")))
		}
		a, ok := s.approvals.Get(chi.URLParam(r, "id"))
		if !ok {
			return errNoSuchApproval
		}
		if a.State == approval.Pending { // if not, Decide says so
			details, err := s.adminDetails(a)
			if err != nil {
				return err
			}
			if sum := sha256.Sum256(details); !bytes.Equal(shown, sum[:]) {
				s.log.WarnContext(ctx, "refused an answer to an approval: it is not for what this server shows", "approval", a.ID)
				refusedBy(r, audit.ByAdministrator, "not what was shown")
				return errNotShown
			}
		}
		a, err = s.approvals.Decide(ctx, a.ID, a.Set, approve, approval.Administrator, askerOf(auth.FromContext(ctx), reqctx.From(ctx)))
		switch {
		case errors.Is(err, approval.ErrNotFound):
			return errNoSuchApproval
		case errors.Is(err, approval.ErrRecord):
			return apierr.ErrAuditUnavailable
		case err != nil:
			return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", err.Error())
		}
		return httpx.WriteJSON(w, http.StatusOK, stateOf(a))
	}
}
