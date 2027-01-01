package server

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// alongCase is a call that takes others along. Each group of rows has its
// cases in a file of its own.
type alongCase struct {
	takes alongCall
	not   []alongCall // calls that take nothing along
	also  []alongCall // the other names of the condition, one each
}

type alongCall struct{ urn, path, body string }

// A rule on what a call takes along refuses the call, also when the rule
// is limited to another resource, as WeiStack cannot say which
// resources go. So does a rule on the call itself.
func TestCallsThatTakeOthersAlongAreRefused(t *testing.T) {
	t.Parallel()
	untested := maps.Clone(takesAlong)
	cases := map[string]alongCase{}
	for _, group := range []map[string]alongCase{coreAlong, smnAlong, ctsAlong, kpsAlong, elbAlong, netAlong} {
		maps.Copy(cases, group)
	}
	for action, c := range cases {
		if _, ok := takesAlong[action]; !ok {
			t.Errorf("%s: not in takesAlong", action)
			continue
		}
		do := func(on string, whole bool, c alongCall) error {
			rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + on + `"],"resources":["evs:*:*:volume:other"]}]}`))
			if err != nil {
				t.Fatal(err)
			}
			_, err = approval.NewCall(approval.CallOptions{
				Store: approval.NewStore(time.Now, approval.DefaultLimits, nil), Rules: rules,
				Request: approval.Request{Path: c.path, Body: []byte(c.body)}, Dependents: (&Server{}).dependents(whole),
				Describe: func(ctx context.Context, ts []approval.Target) ([]approval.Target, error) {
					along := slices.DeleteFunc(slices.Clone(ts), func(x approval.Target) bool { return x.For == "" })
					out, err := pinTargets(ctx, inventory.Snapshot{}, "a", along)
					if !errors.Is(err, approval.ErrUnclear) {
						t.Errorf("%s: a rule on %s: %+v can be approved: %v", action, on, along, err)
					}
					return out, err
				},
			}).Allow(t.Context(), approval.Check{Action: actions.MustLookup(action), URNs: []string{c.urn}})
			return err
		}
		for _, on := range takesAlong[action].actions {
			for _, y := range append(c.also, c.takes) {
				if err := do(on, true, y); err == nil {
					t.Errorf("%s: a rule on %s lets %s %s through", action, on, y.path, y.body)
				}
			}
			for _, n := range c.not {
				if err := do(on, true, n); err != nil {
					t.Errorf("%s: a rule on %s stops %s %s, which takes nothing: %v", action, on, n.path, n.body, err)
				}
				if do(on, false, n) == nil {
					t.Errorf("%s: a body that was not read lets it through", action)
				}
			}
		}
		row := takesAlong[action]
		for _, name := range row.inBody {
			if !slices.ContainsFunc(append(c.also, c.takes), func(y alongCall) bool {
				others := slices.DeleteFunc(slices.Clone(row.inBody), func(n string) bool { return n == name })
				return bodyNames([]byte(y.body), []string{name}) && !bodyNames([]byte(y.body), others)
			}) {
				t.Errorf("%s: no call that has only %s", action, name)
			}
		}
		if (row.when == nil && row.inBody == nil) != (len(c.not) == 0) {
			t.Errorf("%s: a condition needs a call that does not meet it", action)
		}
		delete(untested, action)
	}
	for a := range untested {
		t.Errorf("%s: no case", a)
	}
}

// Whoever signs a request can add another user's token to it. The token
// is then part of the request, and only a request that signs in with a
// token leaves it out.
func TestTokenIsLeftOutOnlyWhenItSignsIn(t *testing.T) {
	t.Parallel()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	stub := &rdsStub{}
	e := newEnforceEnv(t, "enforce", func(o *Options) {
		o.Services, o.Approvals = append(o.Services, stub), &fakeAuthority{rules: rules, epoch: "1"}
		o.Permissions, o.Audit = allowAll{}, audit.Discard
	})
	del := func(c identity.Credentials, token string) (int, string) {
		r := httptest.NewRequest(http.MethodDelete, "/rds/v3/"+testProject+"/instances/db1", nil)
		r.Host = "localhost"
		if token != "" {
			r.Header.Set("X-Auth-Token", token)
		}
		if c.AccessKey != "" {
			signAs(r, c.AccessKey, c.SecretKey, "")
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	approve := func() approval.Approval {
		t.Helper()
		for _, a := range e.srv.approvals.List() {
			if a.State == approval.Pending {
				if _, err := e.srv.approvals.Decide(t.Context(), a.ID, approval.SetHash(a.Targets), true, approval.Administrator, approval.Asker{}); err != nil {
					t.Fatal(err)
				}
				return a
			}
		}
		t.Fatal("nothing waits")
		return approval.Approval{}
	}
	alice := identity.Credentials{AccessKey: userKey, SecretKey: userSecret}
	if code, body := del(alice, ""); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("signed: %d %s", code, body)
	}
	approve()
	if code, body := del(alice, goodToken); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) || stub.runs != 0 {
		t.Fatalf("the same, with a token added: %d %s, %d runs: want a new approval", code, body, stub.runs)
	}
	if a := approve(); len(a.Headers) != 1 {
		t.Errorf("the added token is not shown: %+v", a.Headers)
	}
	if code, body := del(identity.Credentials{}, goodToken); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("signed in with a token: %d %s", code, body)
	}
	if a := approve(); len(a.Headers) != 0 {
		t.Errorf("the token that signs in is bound: %+v", a.Headers)
	}
	if code, body := del(identity.Credentials{}, goodToken); code != http.StatusAccepted || stub.runs != 1 {
		t.Fatalf("approved: %d %s", code, body)
	}
}
