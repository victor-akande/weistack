package server

import (
	"context"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// approver is one request's authz.Approver. It reads the rules in force
// for each check, and not once when the request arrives: a client can
// keep a request open for as long as it likes, and rules may come
// meanwhile. When they changed since the last check, everything that was
// checked is decided again by the new ones.
//
// A handler can also check first and then wait for the body, so reading
// the body looks at the rules again (heldBody). What remains is the time
// between the last check, or the last read of the body, and the effect:
// the handler's own work, such as copying an object, and at most
// recheckAfter. A rule that arrives in it holds the next call. An upload
// that is streamed ends with an error at the read after the rule; what a
// handler does as it reads is done.
type approver struct {
	s       *Server
	r       *http.Request
	ctx     context.Context // of the last check: it knows the route
	body    []byte
	unshown string // why the body cannot be shown, or ""

	mu      sync.Mutex
	checks  []approval.Check // all so far
	decided bool             // epoch, blocked and call are set
	epoch   string
	blocked string
	call    *approval.Call   // nil without rules
	calls   []*approval.Call // call, and those it replaced: a handler may hold one
	at      time.Time        // of the last look at the rules
	fail    error            // the answer, once it is no
}

// recheckAfter is how old a decision may be when more of a body arrives.
const recheckAfter = 100 * time.Millisecond

// beginApproval returns r's approver, nil when this server has no
// approvals, and r with its body still to read. Only while there are
// rules is the body read ahead, to be shown.
func (s *Server) beginApproval(r *http.Request) (*http.Request, *approver) {
	if s.approvals == nil {
		return r, nil
	}
	a := &approver{s: s}
	hasBody := r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody
	if rules, _, _ := s.approvalRules(r.Context()); rules != nil && len(rules.Rules) > 0 {
		r, a.body, a.unshown = captureBody(r, reqctx.From(r.Context()).Service == "obs")
	} else if hasBody {
		a.unshown = approval.ReasonUnavailable // sent again, it can be shown
	}
	r = r.WithContext(&approverCtx{Context: approval.With(r.Context(), nil), a: a})
	if hasBody {
		r.Body = &heldBody{ReadCloser: r.Body, a: a}
	}
	a.r = r
	return r, a
}

// Allow implements authz.Approver.
func (a *approver) Allow(ctx context.Context, checks ...approval.Check) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ctx = ctx
	return a.allow(ctx, checks)
}

func (a *approver) allow(ctx context.Context, checks []approval.Check) (string, error) {
	if err := a.refused(); err != nil {
		return "", err
	}
	a.checks = append(a.checks, checks...)
	if a.look(ctx) {
		checks = a.checks
	}
	if a.call == nil || len(checks) == 0 {
		return "", nil
	}
	id, err := a.call.Allow(ctx, slices.Clone(checks)...)
	a.fail = err
	return id, err
}

// refused returns the answer once it is no. Confirm gives its own to the
// Call that the handler had, and newer rules do not lift it.
func (a *approver) refused() error {
	for _, c := range a.calls {
		if a.fail == nil {
			a.fail = c.Refused()
		}
	}
	return a.fail
}

// look reads the rules, and reports whether they, or why nothing can be
// approved, changed since the last time. The first look is no change.
func (a *approver) look(ctx context.Context) (changed bool) {
	rules, epoch, blocked := a.s.approvalRules(ctx)
	a.at = time.Now()
	if a.decided && epoch == a.epoch && blocked == a.blocked {
		return false
	}
	changed = a.decided
	a.decided, a.epoch, a.blocked, a.call = true, epoch, blocked, nil
	if rules != nil && len(rules.Rules) > 0 {
		a.call = a.newCall(rules, blocked)
		a.calls = append(a.calls, a.call)
	}
	return changed
}

func (a *approver) newCall(rules *approval.Rules, blocked string) *approval.Call {
	r, ctx := a.r, a.r.Context()
	id, info := auth.FromContext(ctx), reqctx.From(ctx)
	if blocked == "" {
		blocked = a.unshown
	}
	req := approval.Request{
		Identity: approval.IdentityOf(id.Principal), Service: info.Service, Region: info.Region,
		Method: r.Method, Path: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Header: r.Header.Clone(), Body: a.body,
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
	// The audit log hides the same values.
	how := a.s.approveWith
	if state, _ := a.s.approvalState(); state.PasskeyMode && a.s.page != nil {
		how = a.s.page.command()
	}
	trace, _ := a.s.lookupTrace(info.Draft().AuthzService, info.Operation())
	return approval.NewCall(approval.CallOptions{
		Store: a.s.approvals, Rules: rules, Principal: id.Principal, Request: req, Asked: askerOf(id, info),
		Secrets: trace.Secrets, Blocked: blocked, Describe: a.s.describeTargets, Dependents: a.s.dependents(a.unshown == ""),
		Command: how,
		Who: func() approval.Approvers {
			state, _ := a.s.approvalState()
			return state.Approvers()
		},
	})
}

// approverCtx gives approval.Confirm the Call of the rules in force at the
// last check, which another one can replace, or one that has refused.
type approverCtx struct {
	context.Context
	a *approver
}

func (c *approverCtx) Value(key any) any {
	v := c.Context.Value(key)
	if _, ok := v.(*approval.Call); ok {
		c.a.mu.Lock()
		defer c.a.mu.Unlock()
		for _, call := range c.a.calls {
			if call.Refused() != nil {
				return call
			}
		}
		return c.a.call
	}
	return v
}

// heldBody is a body whose sender may take its time. When a read ends long
// after the last look at the rules, it looks again, and gives the refusal
// in place of what was read: a handler never has the whole body of a
// request that new rules hold back.
type heldBody struct {
	io.ReadCloser
	a *approver
}

func (b *heldBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if refused := b.a.recheck(); refused != nil {
		clear(p[:n])
		return 0, refused
	}
	return n, err
}

// recheck decides again what was checked, if the rules changed.
func (a *approver) recheck() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refused(); err != nil {
		return err
	}
	if !a.decided || time.Since(a.at) < recheckAfter {
		return nil // what is not checked yet is checked later
	}
	_, err := a.allow(a.ctx, nil)
	return err
}

// Interface guard.
var _ authz.Approver = (*approver)(nil)
