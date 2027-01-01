package server

import (
	"context"
	"crypto/rand"
	"net/http"
	"os/user"
	"slices"
	"strconv"
	"sync"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
)

// approvalHealth is in GET /_weistack/health, for callers on this
// machine, once there are rules. weistack doctor reads it. It names no
// action, no rule and no caller.
type approvalHealth struct {
	Mode  string `json:"mode"`
	Ready bool   `json:"ready"`
	Rules int    `json:"rules"`
	// EffectiveRules are the rules that can hold a call now.
	EffectiveRules int            `json:"effective_rules"`
	Coverage       approval.Reach `json:"coverage"`
	// ApproverUIDs are the users of this machine whose passkeys approve.
	// UnknownApprovers counts the names that are no user of it.
	ApproverUIDs     []int `json:"approver_uids"`
	UnknownApprovers int   `json:"unknown_approvers"`
	// PageNonce is what the approval page answers at /nonce: it tells
	// whether this server has the page's port. Empty: the page is not open.
	PageNonce string `json:"page_nonce"`
}

// Names is part of IAM: who can call.
type Names interface {
	// Names returns the names of all users and agencies.
	Names(ctx context.Context) (users, agencies []string, err error)
}

func (s *Server) approvalHealth(r *http.Request) *approvalHealth {
	if s.approvals == nil || !isLoopbackRemote(r.RemoteAddr) {
		return nil
	}
	ctx := r.Context()
	state, rules, _, blocked := s.approvalsNow(ctx)
	if rules == nil {
		return nil
	}
	h := &approvalHealth{Mode: state.Mode(), Ready: blocked == "", Rules: countRules(rules), ApproverUIDs: []int{}}
	if h.Rules > 0 {
		var users, agencies []string
		if names, ok := s.agents.(Names); ok && rules.NamesSome() {
			var err error
			if users, agencies, err = names.Names(ctx); err != nil {
				s.log.ErrorContext(ctx, "listing who the approval rules can name", "error", err)
			}
		}
		h.Coverage, h.EffectiveRules = s.reach.of(rules, users, agencies)
	}
	if state.PasskeyMode {
		h.ApproverUIDs, h.UnknownApprovers = approverUIDs(state.Passkeys, lookupUID)
	}
	if s.page != nil {
		h.PageNonce = s.page.nonce
	}
	return h
}

// ruleReach keeps what the rules in force can hold. To work it out can take
// a second for many rules, and anybody on this machine may ask. It has a
// lock of its own, so that no call waits for it.
type ruleReach struct {
	mu              sync.Mutex
	rules           *approval.Rules // that the rest is of
	users, agencies []string
	reach           approval.Reach
	effective       int
}

func (c *ruleReach) of(rules *approval.Rules, users, agencies []string) (approval.Reach, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	same := c.rules == rules
	if !same {
		c.reach = rules.Reach()
	}
	if !same || !slices.Equal(c.users, users) || !slices.Equal(c.agencies, agencies) {
		c.effective = rules.Effective(users, agencies)
	}
	c.rules, c.users, c.agencies = rules, users, agencies
	return c.reach, c.effective
}

// approverUIDs returns the user IDs of who can approve, each once.
func approverUIDs(keys []authority.Passkey, lookup func(string) (int, bool)) (uids []int, unknown int) {
	uids = []int{}
	seen := map[string]bool{}
	for _, k := range keys {
		if !k.Active() || seen[k.Approver] {
			continue
		}
		seen[k.Approver] = true
		if uid, ok := lookup(k.Approver); ok {
			uids = append(uids, uid)
		} else {
			unknown++
		}
	}
	return uids, unknown
}

func lookupUID(name string) (int, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(u.Uid) // a SID on Windows
	return uid, err == nil
}

func newPageNonce() string { return rand.Text() }
