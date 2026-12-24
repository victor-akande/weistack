package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// disk is missing or damaged; the rules stay in force.
	Current() (rules *approval.Rules, epoch string, problem error)
}

// ErrApprovalsNeedEnforce is New's error for rules in another mode.
var ErrApprovalsNeedEnforce = errors.New("approval rules are in force, and they only work with -iam=enforce: start with it; or give this server a directory of its own with -tls-dir; or, to remove every rule for every server that uses this directory, run weistack approvals init -reset")

func (s *Server) newApprovals(src ApprovalSource) error {
	if src == nil {
		return nil
	}
	rules, epoch, _ := src.Current()
	if rules != nil && s.cfg.IAM != config.IAMEnforce {
		return ErrApprovalsNeedEnforce
	}
	if _, ok := s.audit.(flusher); !ok && s.audit != audit.Discard {
		return errors.New("server: approvals need an audit log that can flush")
	}
	s.approvalSource, s.approvalEpoch = src, epoch
	s.approvals = approval.NewStore(s.now, approval.DefaultLimits, s.recordApproval)
	return nil
}

// approvalRules returns the rules in force and why nothing can be
// approved ("" when it can). A change of rules, or a problem, ends every
// unused approval.
func (s *Server) approvalRules(ctx context.Context) (*approval.Rules, string) {
	rules, epoch, problem := s.approvalSource.Current()
	if rules == nil {
		problem = nil // nothing waits for a person, so nothing is lost
	}
	if problem != nil {
		epoch += "!"
	}
	s.approvalMu.Lock()
	changed := epoch != s.approvalEpoch
	s.approvalEpoch = epoch
	s.approvalMu.Unlock()
	if changed {
		reason := "the rules changed"
		if problem != nil {
			reason = "the authority is damaged"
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
	switch {
	case s.cfg.Approvals == config.ApprovalsDeny:
		return rules, approval.ReasonOff
	case problem != nil, s.cfg.IAM != config.IAMEnforce, s.audit.Failed():
		return rules, approval.ReasonUnavailable
	}
	return rules, ""
}

// beginApproval returns r's approval.Call, nil when no rule is in force,
// and r with its body still to read.
func (s *Server) beginApproval(r *http.Request) (*http.Request, *approval.Call) {
	if s.approvals == nil {
		return r, nil
	}
	ctx := r.Context()
	rules, blocked := s.approvalRules(ctx)
	if rules == nil || len(rules.Rules) == 0 {
		return r, nil
	}
	id, info := auth.FromContext(ctx), reqctx.From(ctx)
	r, body, unshown := captureBody(r, info.Service == "obs")
	if blocked == "" {
		blocked = unshown
	}
	req := approval.Request{
		Identity: approval.IdentityOf(id.Principal), Service: info.Service, Region: info.Region,
		Method: r.Method, Path: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Header: r.Header.Clone(), Body: body,
		ByToken: id.AccessKey == "",
	}
	if blocked == "" && req.ShownSize() > audit.MaxBodyBytes {
		blocked = approval.ReasonTooLarge
	}
	if info.Service == "obs" {
		req.Bucket = sigcheck.HostBucketAsSent(r.Host)
		if blocked == "" && presigned(r) {
			blocked = approval.ReasonPresigned
		}
	}
	call := approval.NewCall(approval.CallOptions{
		Store: s.approvals, Rules: rules, Principal: id.Principal, Request: req, Asked: askerOf(id, info),
		Blocked: blocked, Describe: s.describeTargets, Dependents: dependentsOf(unshown == ""),
	})
	return r.WithContext(approval.With(ctx, call)), call
}

func askerOf(id auth.Identity, info *reqctx.Info) approval.Asker {
	name := id.Principal.UserName
	if id.Principal.Agency() {
		name = id.Principal.AgencyName
	}
	return approval.Asker{
		Name: name, SessionName: id.Principal.SessionName, AccessKeyID: id.AccessKey,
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
	case err != nil, len(r.Trailer) > 0, strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-"):
		return out, nil, approval.ReasonUnreadable
	case len(body) == 0, obs:
		return out, body, ""
	}
	if dup, ok := approval.DuplicateKeys(body); dup || !ok {
		return out, nil, approval.ReasonUnreadable
	}
	return out, body, ""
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
			s.approvalRules(ctx)
			s.approvals.Sweep(ctx)
		}
	}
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
	How     string            `json:"how,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Targets []approval.Target `json:"targets"`
}

// shownBody is a request body as a person sees it.
type shownBody struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256,omitempty"`
	// Kind is none, json (Text has its secrets hidden), xml (Text is the
	// body) or other (no Text).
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
	d := approvalDetails{
		approvalState: stateOf(a), Set: a.Set.String(), Rules: a.Rules,
		Service: r.Service, Region: r.Region, Method: r.Method, Path: r.Path, Bucket: r.Bucket, Query: r.RawQuery,
		Headers: a.Headers, Body: showBody(r.Body),
		Asker: shownAsker{
			Name: a.Asked.Name, Session: a.Asked.SessionName, AccessKeyID: a.Asked.AccessKeyID,
			AccountID: id.AccountID, AgencyID: id.AgencyID, UserID: id.UserID, Lineage: id.Lineage,
			RootKeyID: id.RootKey, RootUserID: id.RootUserID, SessionPolicy: hex.EncodeToString(id.Session[:]),
		},
		How: a.How, Reason: a.Reason, Targets: a.Targets,
	}
	if d.Headers == nil {
		d.Headers = []approval.Header{}
	}
	if d.Targets == nil { // it has ended: the audit log has them
		d.Targets = []approval.Target{}
	}
	return d
}

func showBody(b []byte) shownBody {
	if len(b) == 0 {
		return shownBody{Kind: "none"}
	}
	sum := sha256.Sum256(b)
	v := shownBody{Bytes: len(b), SHA256: hex.EncodeToString(sum[:]), Kind: "other"}
	if dup, ok := approval.DuplicateKeys(b); ok {
		// With a repeated field, a person and the handler could read
		// two different things.
		if text, ok := audit.Strip(b, audit.SideRequest, nil); ok && !dup {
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
	Approvals []approvalDetails `json:"approvals"`
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) error {
	rules, blocked := s.approvalRules(r.Context())
	_, epoch, problem := s.approvalSource.Current()
	out := approvalList{Mode: "administrator", Available: blocked == "", Reason: blocked, Epoch: epoch, Approvals: []approvalDetails{}}
	if problem != nil {
		out.Reason = problem.Error()
	}
	if rules != nil {
		out.Rules = len(rules.Rules)
	}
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
	return httpx.WriteJSON(w, http.StatusOK, detailsOf(a))
}

func (s *Server) handleDecide(approve bool) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		var b struct {
			Set string `json:"set"`
		}
		if err := httpx.DecodeJSON(r, &b); err != nil {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "the request body is not valid JSON")
		}
		var set approval.Digest
		if n, err := hex.Decode(set[:], []byte(b.Set[:min(len(b.Set), 2*len(set))])); err != nil || n != len(set) || len(b.Set) != 2*len(set) {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "set must be the approval's set, as its details give it")
		}
		ctx := r.Context()
		if _, blocked := s.approvalRules(ctx); approve && blocked != "" {
			return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", blocked)
		}
		a, err := s.approvals.Decide(ctx, chi.URLParam(r, "id"), set, approve, approval.HowAdministrator, askerOf(auth.FromContext(ctx), reqctx.From(ctx)))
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

// approvalHealth is in GET /_weistack/health, for callers on this
// machine, once there are rules.
type approvalHealth struct {
	Mode  string `json:"mode"`
	Ready bool   `json:"ready"`
	Rules int    `json:"rules"`
}

func (s *Server) approvalHealth(r *http.Request) *approvalHealth {
	if s.approvals == nil || !isLoopbackRemote(r.RemoteAddr) {
		return nil
	}
	rules, blocked := s.approvalRules(r.Context())
	if rules == nil {
		return nil
	}
	return &approvalHealth{Mode: "administrator", Ready: blocked == "", Rules: len(rules.Rules)}
}
