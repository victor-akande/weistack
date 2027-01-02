package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
)

type namedAgents struct {
	*fakeAgents
	users, agencies []string
	err             error
}

func (n namedAgents) Names(context.Context) ([]string, []string, error) {
	return n.users, n.agencies, n.err
}

func healthOf(t *testing.T, s *Server) approvalHealth {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
	r.Host, r.RemoteAddr = "localhost", "127.0.0.1:1"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var got healthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Approvals == nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return *got.Approvals
}

func TestApprovalHealthForDoctor(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "high")
	h := healthOf(t, e.srv)
	if h.Mode != "administrator" || len(h.ApproverUIDs) != 0 || h.UnknownApprovers != 0 || h.EffectiveRules != 1 {
		t.Errorf("without a passkey: %+v", h)
	}
	if c := h.Coverage; c.Changing < 100 || c.Covered < 1 || c.Covered >= c.Changing || c.Starter < 5 || c.StarterCovered < 1 || c.StarterCovered >= c.Starter {
		t.Errorf("coverage %+v", c)
	}

	// The page answers with the nonce of this very server.
	get := func(host string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "/nonce", nil)
		r.Host, r.RemoteAddr = host, "127.0.0.1:1"
		w := httptest.NewRecorder()
		e.page.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := get("localhost:8782"); code != http.StatusOK || body != h.PageNonce || len(body) < 20 {
		t.Errorf("nonce %d %q, health has %q", code, body, h.PageNonce)
	}
	if code, body := get("localhost:1"); code != http.StatusForbidden || body == h.PageNonce {
		t.Errorf("at another address: %d %q", code, body)
	}
	if other := newAdminEnv(t, "high"); healthOf(t, other.srv).PageNonce == h.PageNonce {
		t.Error("two servers share a nonce")
	}

	e.enroll(t, "laptop", nil)
	if h := healthOf(t, e.srv); h.Mode != "passkey" || !h.Ready || len(h.ApproverUIDs)+h.UnknownApprovers != 1 {
		t.Errorf("with a passkey: %+v", h)
	}
}

func TestApproverUIDs(t *testing.T) {
	t.Parallel()
	key := func(who, status string) (p authority.Passkey) {
		if err := json.Unmarshal([]byte(`{"approver":"`+who+`","status":"`+status+`"}`), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keys := []authority.Passkey{key("bob", "active"), key("bob", "active"), key("eve", "suspended"), key("nobody", "active"), key("root", "active")}
	uids, unknown := approverUIDs(keys, func(n string) (int, bool) {
		id, ok := map[string]int{"bob": 1002, "eve": 1003, "root": 0}[n]
		return id, ok
	})
	if !slices.Equal(uids, []int{1002, 0}) || unknown != 1 {
		t.Errorf("%v, %d unknown", uids, unknown)
	}
}

func TestEffectiveRulesNeedSomeone(t *testing.T) {
	t.Parallel()
	const named = `{"id":"a","actions":["rds:*"],"principals":["user:ann"]},{"id":"b","actions":["rds:*"],"principals":["agent:bot"]}`
	for name, tc := range map[string]struct {
		n    namedAgents
		want int
	}{
		"nobody":         {namedAgents{}, 0},
		"a user":         {namedAgents{users: []string{"ann"}}, 1},
		"and an agent":   {namedAgents{users: []string{"ann"}, agencies: []string{"weistack-agent-bot"}}, 2},
		"no answer":      {namedAgents{err: context.Canceled}, 0},
		"somebody other": {namedAgents{users: []string{"bob"}, agencies: []string{"bot"}}, 0},
	} {
		e := newHookEnv(t, named, func(o *Options) { tc.n.fakeAgents = o.Agents.(*fakeAgents); o.Agents = tc.n })
		if h := healthOf(t, e.srv); h.EffectiveRules != tc.want || h.Rules != 2 {
			t.Errorf("%s: %+v", name, h)
		}
	}
}

// TestRuleReachFollowsTheRules: what is kept is of these rules and callers.
func TestRuleReachFollowsTheRules(t *testing.T) {
	t.Parallel()
	parse := func(s string) *approval.Rules {
		r, err := approval.ParseRules([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ann := parse(`{"version":1,"rules":[{"id":"a","actions":["vpc:vpcs:delete"],"principals":["user:ann"]}]}`)
	two := parse(`{"version":1,"rules":[{"id":"a","actions":["vpc:vpcs:delete"]},{"id":"b","actions":["vpc:vpcs:update"]}]}`)
	var c ruleReach
	for i, tt := range []struct {
		rules     *approval.Rules
		users     []string
		effective int
		covered   int
	}{{ann, nil, 0, 0}, {ann, []string{"ann"}, 1, 0}, {two, []string{"ann"}, 2, 2}, {two, []string{"ann"}, 2, 2}, {ann, nil, 0, 0}} {
		if reach, n := c.of(tt.rules, tt.users, nil); n != tt.effective || reach.Covered != tt.covered {
			t.Errorf("%d: %d effective, %+v", i, n, reach)
		}
	}
}
