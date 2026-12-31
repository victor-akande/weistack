package app

import (
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

// A route may leave its permission check to its handler (authz.Defer).
// The server then answers nothing but an error until a check has run, so a
// success proves one did. These tests make every such route succeed.

// ownOnly are the routes that serve the caller's own user alone, which no
// permission opens or closes, with the action that approval rules hold them
// back by. TestOwnResourcesNeedNoCheck calls them.
var ownOnly = map[string]string{
	"iam PUT /v3.0/OS-USER/users/{user_id}/info": "iam:users:update",
}

// ownSteps are what a user without any permission may do on its own, or
// with a grant, on routes that check everyone else.
var ownSteps = []struct {
	step authzStep
	by   string
}{
	{authzStep{req: "iam POST /v3.0/OS-CREDENTIAL/credentials", body: `{"credential":{"user_id":"$user"}}`, save: "ak=credential.access"}, audit.BySelf},
	{authzStep{req: "iam GET /v3.0/OS-CREDENTIAL/credentials"}, audit.BySelf},
	{authzStep{req: "iam GET /v3.0/OS-CREDENTIAL/credentials/$ak"}, audit.BySelf},
	{authzStep{req: "iam PUT /v3.0/OS-CREDENTIAL/credentials/$ak", body: `{"credential":{"status":"inactive"}}`}, audit.BySelf},
	{authzStep{req: "iam DELETE /v3.0/OS-CREDENTIAL/credentials/$ak"}, audit.BySelf},
	{authzStep{req: "iam PUT /v3.0/OS-USER/users/$user/info", body: `{"user":{"email":"own@example.com"}}`}, audit.BySelf},
	{authzStep{req: "iam POST /v3.0/OS-CREDENTIAL/securitytokens", body: `{"auth":{"identity":{"methods":["token"]}}}`}, audit.BySelf},
	{authzStep{req: "kms POST /v1.0/$p/kms/create-datakey", body: `{"key_id":"$k","datakey_length":"512"}`}, audit.ByGrant},
	{authzStep{req: "kms POST /v1.0/$p/kms/retire-grant", body: `{"key_id":"$k","grant_id":"$g"}`}, audit.ByGrant},
}

// deferredRoutes are the routes that leave the check to their handler,
// named as servedBy names them.
func deferredRoutes(t *testing.T) []string {
	t.Helper()
	var out []string
	probeRoutes(t, "{}", func(p probe) {
		if !p.gate.Deferred() {
			return
		}
		if p.service != "obs" {
			out = append(out, p.service+" "+p.method+" "+p.route)
			return
		}
		for _, op := range routeOperations["obs GET /*"] {
			if unguardedRoutes["obs "+op] == "" { // the others are not implemented
				out = append(out, "obs "+op)
			}
		}
	})
	return out
}

func TestEveryDeferredRouteChecks(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	checked := map[string]bool{} // route and action of requests that succeeded
	t.Run("flows", func(t *testing.T) {
		for _, flow := range authzFlows {
			t.Run(flow.name, func(t *testing.T) {
				t.Parallel()
				in := newAuthzInstance(t)
				sd := in.side("a", in.admin)
				for _, s := range flow.steps {
					e := sd.asAdmin(t, s)
					if e.Decision.Outcome == audit.OutcomeRefused {
						t.Errorf("%s: succeeded, but was %+v", s.req, e.Decision)
					}
					mu.Lock()
					for _, a := range e.Op.Actions {
						checked[servedBy(s.req, e)+" "+a] = true
					}
					mu.Unlock()
				}
			})
		}
	})
	if t.Failed() {
		return
	}
	contracts := contractsByRoute()
	routes := deferredRoutes(t)
	for _, route := range routes {
		for _, a := range strings.Fields(contracts[route].actions) {
			if !checked[route+" "+a] {
				t.Errorf("%s leaves its check to its handler, and no step in authzFlows succeeds with %s; add one", route, a)
			}
		}
		if contracts[route].actions == "" && ownOnly[route] == "" {
			t.Errorf("%s leaves a check to its handler, and its contract names none: declare it authz.Public, with the reason", route)
		}
	}
	t.Logf("%d routes leave their check to their handler", len(routes))
}

func TestOwnResourcesNeedNoCheck(t *testing.T) {
	t.Parallel()
	in := newAuthzInstance(t)
	sd := in.side("a", in.caller)
	in.grants.give(t)
	for _, s := range []authzStep{
		keyCreate("own"),
		kmsStep("create-grant", "createGrant", `"grantee_principal":"$user","operations":["create-datakey"],"retiring_principal":"$user"`, false).saving("g=grant_id"),
	} {
		sd.asAdmin(t, s)
	}
	for _, s := range ownSteps {
		e, failed := sd.send(t, in.caller, s.step)
		if failed != nil {
			t.Errorf("%s = %d %s", s.step.req, failed.Code, failed.Body)
			continue
		}
		if e.Decision.Outcome != audit.OutcomeAllowed || e.Decision.By != s.by {
			t.Errorf("%s: decision %+v, want by %s", s.step.req, e.Decision, s.by)
		}
	}
}

// TestServicesGuardTheirStore: what the services are built with refuses a
// write of a request that was not checked.
func TestServicesGuardTheirStore(t *testing.T) {
	t.Parallel()
	account, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st, log := store.NewMemory(), slog.New(slog.DiscardHandler)
	t.Cleanup(func() { _ = st.Close() })
	cfg := mustConfig(t, map[string]string{"WEISTACK_REGION": authzRegion})
	cfg.SeedDir = t.TempDir()
	services, _, err := buildServices(t.Context(), cfg, authzProject, t.TempDir(), st, nil,
		lifecycle.New(lifecycle.Options{Logger: log}), ids.New(), log, identity.NewDirectory(account, admin), vlt,
		audit.DirReader(t.TempDir()), audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx := authz.WithGate(t.Context(), authz.NewGate(authz.GateOptions{}))
	if _, _, err := accounts(services).NewAccount(ctx, "second", nil); !errors.Is(err, authz.ErrUnchecked) {
		t.Errorf("a write before the check: %v, want ErrUnchecked", err)
	}
}
