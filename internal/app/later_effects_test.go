package app

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/server"
)

// laterEffect is a call whose effect comes after its answer, and what can
// change on the way.
type laterEffect struct {
	action  string
	prepare func(t *testing.T, e approvalEnv) laterCall
	// unconfirmed says that the handler does not ask approval.Confirm, so
	// nothing notices a change after the gate.
	unconfirmed bool
	// recheck: the gate decides on what the handler has just read, and the
	// effect compares with that. A change in between is not asked about
	// again, but the effect leaves it alone.
	recheck bool
}

type laterCall struct {
	method, path, body string
	changes            map[string]laterChange
}

// laterChange is something that a person did not see.
type laterChange struct {
	// begin, if any, starts the change before the call: do ends it.
	begin func(t *testing.T, e approvalEnv)
	// do makes the change. After the call was accepted it can be refused.
	do func(t *testing.T, e approvalEnv)
	// body, if any, is what the call sends instead of its own.
	body string
	// spared looks, when the effect is over, at what the change made: the
	// effect did not touch it, or failed.
	spared func(t *testing.T, e approvalEnv)
}

// laterEffects are by the kind in the registry of effects.
var laterEffects = map[string]laterEffect{
	"ecs.server.delete": serverDelete, "evs.volume.delete": volumeDelete, "smn.message.deliver": messageDeliver,
	"kps.keypair.associate": keyPairBind, "kps.keypair.disassociate": keyPairUnbind,
}

// rowsPending are the kinds without a row yet, and the action of the calls
// that start them. Such a call is refused when a rule names it.
var rowsPending = map[string]string{}

// A person approves what is there when they answer. What changes before the
// use needs a new answer, and what changes between the use and the effect
// is left alone.
func TestLaterEffectsActOnlyOnWhatWasApproved(t *testing.T) {
	t.Parallel()
	declared := map[string]bool{}
	for _, eff := range actions.Effects() {
		if !eff.Pins() {
			continue
		}
		declared[eff.Kind] = true
		if _, ok := laterEffects[eff.Kind]; ok == (rowsPending[eff.Kind] != "") {
			t.Errorf("%s has to be in laterEffects or in rowsPending, and not in both", eff.Kind)
		}
	}
	for kind, action := range rowsPending {
		if !declared[kind] {
			t.Errorf("rowsPending has %s, which nothing pins", kind)
		}
		if server.WhyNotApprovable(action) == "" {
			t.Errorf("%s can be approved, and %s has no row", action, kind)
		}
	}
	for kind, eff := range laterEffects {
		if !declared[kind] {
			t.Errorf("laterEffects has %s, which nothing pins", kind)
		}
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			eff.run(t, nil)
		})
	}
}

// run tries each change at each moment, on a server of its own.
func (eff laterEffect) run(t *testing.T, plant func(*approvalEnv) map[string]approval.Lister) {
	t.Helper()
	start := func(t *testing.T) (approvalEnv, laterCall) {
		t.Helper()
		e, o := new(approvalEnv), envOptions{held: true}
		if eff.recheck {
			// It has no lister. This one adds nothing, and lets the test
			// come in after the gate.
			o.plant = map[string]approval.Lister{eff.action: func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
				return approval.Nothing(x), nil
			}}
		}
		if plant != nil {
			o.plant = plant(e)
		}
		*e = newApprovalEnvWith(t, `{"id":"r","actions":["`+eff.action+`"]}`, o)
		c := eff.prepare(t, *e)
		e.finish(t)
		return *e, c
	}
	_, first := start(t)
	if len(first.changes) == 0 {
		t.Fatal("no changes")
	}
	for name := range first.changes {
		for _, moment := range []string{"while it waits", "when it is approved", "after the gate", "when it is accepted", "when it is accepted, with a restart"} {
			if eff.unconfirmed && moment == "after the gate" {
				continue
			}
			t.Run(name+" "+moment, func(t *testing.T) {
				t.Parallel()
				e, c := start(t)
				change := c.changes[name]
				if change.begin != nil {
					change.begin(t, e)
				}
				if change.body != "" {
					c.body = change.body
				}
				asked := e.refused(t, approval.CodeNeeded, c.method, c.path, c.body)
				if moment != "while it waits" {
					e.approve(t, asked)
				}
				if !strings.HasPrefix(moment, "when it is accepted") {
					var before map[string]inventory.Resource
					do := func() {
						change.do(t, e)
						e.finish(t)
						before = e.resources(t)
					}
					if moment == "after the gate" {
						// The gate has its answer, and the handler asks again.
						e.asked.mu.Lock()
						e.asked.then = map[string]func(){eff.action: do}
						e.asked.mu.Unlock()
					} else {
						do()
					}
					if eff.recheck && moment == "after the gate" {
						if code, out := e.call(c.method, c.path, c.body); code/100 != 2 {
							t.Fatalf("approved: %d %s", code, out)
						}
						if before == nil {
							t.Fatal("the change after the gate did not happen")
						}
						e.finish(t)
						change.spared(t, e)
						return
					}
					code, again := e.do(e.user, c.method, c.path, c.body)
					if before == nil {
						// Nothing asks a lister for this action, or not here.
						t.Fatalf("the change after the gate did not happen: %d %s", code, again)
					}
					if code != http.StatusForbidden || !strings.Contains(again, approval.CodeNeeded) {
						t.Fatalf("%s %s = %d %s, want 403 %s", c.method, c.path, code, again, approval.CodeNeeded)
					}
					if waitsAs(again) == waitsAs(asked) {
						t.Errorf("the approval %s is for what a person did not see", waitsAs(asked))
					}
					e.finish(t)
					if what, _ := changes(before, e.resources(t)); len(what) != 0 {
						t.Errorf("the call was held back, and still: %v", what)
					}
					return
				}
				if code, out := e.call(c.method, c.path, c.body); code/100 != 2 {
					t.Fatalf("approved: %d %s", code, out)
				}
				change.do(t, e)
				if strings.HasSuffix(moment, "restart") {
					e = e.restart(t)
				}
				e.finish(t)
				change.spared(t, e)
			})
		}
	}
}

// waitsAs is the ID in a 0901.
func waitsAs(out string) string {
	_, id, _ := strings.Cut(out, "waiting as ")
	id, _, _ = strings.Cut(id, ":")
	return id
}

// The runner itself, with a lister that no service has: a database's
// delete, and a backup that nobody saw.
func TestLaterEffectsAreTried(t *testing.T) {
	t.Parallel()
	const action = "rds:instance:deleteInstance"
	backups := func(e approvalEnv, t *testing.T) (ids []string) {
		for _, r := range e.resources(t) {
			if r.Type == inventory.RDSBackups {
				ids = append(ids, r.ID)
			}
		}
		slices.Sort(ids)
		return ids
	}
	laterEffect{
		action: action, unconfirmed: true,
		prepare: func(t *testing.T, e approvalEnv) laterCall {
			db := e.database(t)
			return laterCall{method: http.MethodDelete, path: rdsPath + "/instances/" + db, changes: map[string]laterChange{
				"a backup is taken": {
					do: func(_ *testing.T, e approvalEnv) {
						_, _ = e.do(e.admin, http.MethodPost, rdsPath+"/backups", `{"instance_id":"`+db+`","name":"orders-1"}`)
					},
					spared: func(t *testing.T, e approvalEnv) {
						if got := backups(e, t); len(got) != 0 {
							t.Errorf("a database that is being deleted has the new backups %v", got)
						}
						if slices.ContainsFunc(slices.Collect(maps.Values(e.resources(t))), func(r inventory.Resource) bool { return r.ID == db }) {
							t.Error("the database is there after its delete")
						}
					},
				},
			}}
		},
	}.run(t, func(e *approvalEnv) map[string]approval.Lister {
		return map[string]approval.Lister{
			action: func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
				out := approval.Nothing(x)
				for _, id := range backups(*e, t) {
					out = append(out, approval.Target{URN: x.URN, Of: x.URN, Effect: approval.EffectDeleted, ID: id, Hash: approval.HashOf(id)})
				}
				return out, nil
			},
		}
	})
}

const rdsPath = "/rds/v3/" + approvalProject

// database makes one.
func (e approvalEnv) database(t *testing.T) string {
	t.Helper()
	vpc, subnet := e.network(t)
	group := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/vpc/v3/"+approvalProject+"/vpc/security-groups",
		`{"security_group":{"name":"db"}}`), "security_group", "id")
	out := e.must(t, http.StatusAccepted, http.MethodPost, rdsPath+"/instances",
		`{"name":"orders","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2","volume":{"type":"CLOUDSSD","size":100},`+
			`"region":"ap-southeast-1","availability_zone":"ap-southeast-1a","vpc_id":"`+vpc+`","subnet_id":"`+subnet+
			`","security_group_id":"`+group+`","password":"Weistack@2026"}`)
	e.finish(t)
	return jsonField(t, out, "instance", "id")
}
