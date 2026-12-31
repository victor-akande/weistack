package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/server"
)

// alongCase is one way for a call to destroy, attach, let go of or make
// something besides its own thing. Each version of the API is a way of its
// own.
type alongCase struct {
	// checked is the action that the call is checked as.
	checked string
	// on are the actions that would do the same by themselves.
	on []string
	// takes is all that the inventory says of the call when nothing holds
	// it back, its own thing included: "gone evs.volumes" and the like.
	takes []string
	// unseen is the action of what the inventory does not hold, if any.
	unseen string
	// prepare makes what the call acts on. hidden, if any, reports whether
	// what the inventory does not hold is still there.
	prepare func(t *testing.T, e approvalEnv) (method, path, body string, hidden func() bool)
}

// alongGroups are the cases, in one file for each group of services.
var alongGroups = map[string]map[string]alongCase{
	"core": coreCases, "obs": obsCases, "smn": smnCases, "cts": ctsCases, "kps": kpsCases, "elb": elbCases, "net": netCases,
}

// eachAlongCase runs f for every case, at once.
func eachAlongCase(t *testing.T, f func(*testing.T, alongCase)) {
	t.Helper()
	for group, cases := range alongGroups {
		for name, c := range cases {
			t.Run(group+"/"+name, func(t *testing.T) {
				t.Parallel()
				f(t, c)
			})
		}
	}
}

// copyOf stands in an OBS path between what a copy writes and its source.
const copyOf = " copy of "

// call sends the user's request. An OBS path starts with /obs.
func (e approvalEnv) call(method, path, body string) (int, string) {
	if target, ok := strings.CutPrefix(path, "/obs"); ok {
		if target, source, ok := strings.Cut(target, copyOf); ok {
			return e.obs(e.user, method, target, body, "X-Obs-Copy-Source", source)
		}
		return e.obs(e.user, method, target, body)
	}
	return e.do(e.user, method, path, body)
}

// resources is the inventory, by type and ID.
func (e approvalEnv) resources(t *testing.T) map[string]inventory.Resource {
	t.Helper()
	return resourcesOf(t, e.services, e.hosted)
}

func resourcesOf(t *testing.T, services []server.Service, hosted map[string][]inventory.Reporter) map[string]inventory.Resource {
	t.Helper()
	var reporters []inventory.Reporter
	for _, svc := range services {
		if r, ok := svc.(inventory.Reporter); ok {
			reporters = append(reporters, r)
		}
	}
	for _, reps := range hosted {
		reporters = append(reporters, reps...)
	}
	snap, err := inventory.New(inventory.Options{Reporters: reporters}).Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]inventory.Resource, len(snap.Resources))
	for _, r := range snap.Resources {
		out[r.Type.String()+" "+r.ID] = r
	}
	return out
}

// attached says what an EIP or a disk is attached to.
func attached(r inventory.Resource) string {
	var to []string
	if r.Type == inventory.EIPPublicIPs || r.Type == inventory.EVSVolumes {
		for _, ref := range r.Relations {
			if ref.Relation == inventory.IsAttachedTo {
				to = append(to, ref.Type.String()+" "+ref.ID)
			}
		}
	}
	slices.Sort(to)
	return strings.Join(to, ",")
}

// changes lists what happened between two looks at the inventory, each
// with the ID of what it happened to, and how.
func changes(before, after map[string]inventory.Resource) (what []string, ids map[string]string) {
	ids = map[string]string{}
	note := func(verb string, r inventory.Resource) {
		what = append(what, verb+" "+r.Type.String())
		if verb != "made" { // it had no ID to list
			ids[r.ID] = verb
		}
	}
	for k, was := range before {
		now, ok := after[k]
		switch {
		case !ok:
			note("gone", was)
		case attached(now) == attached(was):
		case attached(now) == "":
			note("released", was)
		default:
			note("attached", was)
		}
	}
	for k, now := range after {
		if _, ok := before[k]; !ok {
			note("made", now)
		}
	}
	slices.Sort(what)
	return what, ids
}

// waiting returns the one approval that waits, and its details.
func (e approvalEnv) waiting(t *testing.T) (targets []approval.Target) {
	t.Helper()
	var list struct {
		Approvals []struct{ ID, State string }
	}
	if err := json.Unmarshal([]byte(e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals", "")), &list); err != nil {
		t.Fatal(err)
	}
	for _, a := range list.Approvals {
		if a.State != string(approval.Pending) {
			continue
		}
		var details struct{ Targets []approval.Target }
		if err := json.Unmarshal([]byte(e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+a.ID+"/details", "")), &details); err != nil {
			t.Fatal(err)
		}
		return details.Targets
	}
	t.Fatal("nothing waits")
	return nil
}

// A rule on an action holds back every call that does the same on its way:
// what goes is listed for a person, or the call is refused. It runs each
// call with a rule on every action concerned, and then without a rule, to
// see what it does.
func TestEveryDestroyedResourceWasListed(t *testing.T) {
	eachAlongCase(t, func(t *testing.T, c alongCase) {
		e := newApprovalEnvWith(t, "", envOptions{})
		method, path, body, hidden := c.prepare(t, e)
		e.finish(t)
		before := e.resources(t)
		listed := map[string][]approval.Target{}
		for _, on := range append([]string{c.checked}, c.on...) {
			e.rules.use(t, `{"id":"r","actions":["`+on+`"]}`)
			code, out := e.call(method, path, body)
			switch {
			case code == http.StatusForbidden && strings.Contains(out, approval.CodeUnavailable):
			case code == http.StatusForbidden && strings.Contains(out, approval.CodeNeeded):
				listed[on] = e.waiting(t)
			default:
				t.Errorf("a rule on %s: %d %s, want it held back", on, code, out)
			}
			e.finish(t)
			if what, _ := changes(before, e.resources(t)); len(what) != 0 || hidden != nil && !hidden() {
				t.Fatalf("a rule on %s: the call was held back, and still: %v", on, what)
			}
		}

		e.rules.use(t, "")
		if code, out := e.call(method, path, body); code/100 != 2 {
			t.Fatalf("without a rule: %s %s = %d %s", method, path, code, out)
		}
		e.finish(t)
		what, ids := changes(before, e.resources(t))
		if want := slices.Sorted(slices.Values(c.takes)); !slices.Equal(what, want) {
			t.Errorf("without a rule it did %q, want %q", what, want)
		}
		if hidden != nil && hidden() {
			t.Error("without a rule it left what the inventory does not hold: the case shows nothing")
		}
		for on, targets := range listed {
			if on != c.checked && !slices.ContainsFunc(targets, func(x approval.Target) bool { return x.Action == on && len(x.Rules) > 0 }) {
				t.Errorf("a rule on %s: the approval does not say what it is for: %+v", on, targets)
			}
			if c.unseen != "" && !slices.ContainsFunc(targets, func(x approval.Target) bool { return x.Action == c.unseen && x.ID != "" }) {
				t.Errorf("a rule on %s: a person was not shown what %s would delete", on, c.unseen)
			}
			for id, verb := range ids {
				// What is only let go stays as it was, and is not listed
				// unless letting go is what the call does. The path of a
				// call shows its own thing.
				if verb == "released" && !slices.Contains(c.on, "eip:publicIps:disassociateInstance") || strings.HasSuffix(path, "/"+id) {
					continue
				}
				if !slices.ContainsFunc(targets, func(x approval.Target) bool { return x.ID == id }) {
					t.Errorf("a rule on %s: a person was not shown %s, which the call acted on", on, id)
				}
			}
		}
	})
}

// Every row has a case, and every case a row.
func TestEveryRowHasACase(t *testing.T) {
	t.Parallel()
	rows := map[string]map[string]bool{}
	for _, row := range slices.Concat(server.TakesAlong(), server.AlsoHolds()) {
		rows[row.Action] = map[string]bool{}
		for _, a := range row.Also {
			rows[row.Action][a] = false
		}
	}
	for group, cases := range alongGroups {
		for name, c := range cases {
			for _, on := range c.on {
				if _, ok := rows[c.checked][on]; !ok {
					t.Errorf("%s/%s: no row says that %s does %s", group, name, c.checked, on)
					continue
				}
				rows[c.checked][on] = true
			}
		}
	}
	for action, also := range rows {
		for on, tried := range also {
			if !tried {
				t.Errorf("%s: no case for %s", action, on)
			}
		}
	}
}

// rules test says what a rule also holds back, from a table. A lister that
// gives another action is refused as an error, and the table names no
// action that a lister never gives.
func TestAlsoHoldsMatchesTheListers(t *testing.T) {
	listers := newApprovalEnv(t, `{"id":"r","actions":["rds:instance:deleteInstance"]}`).listers
	want := map[string][]string{}
	for _, row := range server.AlsoHolds() {
		want[row.Action] = row.Also
		if listers[row.Action] == nil {
			t.Errorf("AlsoHolds has %s, which has no lister", row.Action)
		}
	}
	for _, row := range server.TakesAlong() {
		if listers[row.Action] != nil {
			t.Errorf("TakesAlong still has %s, which has a lister", row.Action)
		}
	}
	gave := map[string]map[string]bool{}
	for action := range listers {
		gave[action] = map[string]bool{}
		cases := 0
		for _, group := range alongGroups {
			for _, c := range group {
				if c.checked != action {
					continue
				}
				cases++
				e := newApprovalEnv(t, "")
				method, path, body, _ := c.prepare(t, e)
				e.finish(t)
				e.rules.use(t, `{"id":"r","actions":["`+action+`"]}`)
				_, _ = e.call(method, path, body)
				maps.Copy(gave[action], e.asked.gave[action])
			}
		}
		if cases == 0 {
			t.Errorf("%s has a lister and no case", action)
		}
	}
	for action, got := range gave {
		if g, w := slices.Sorted(maps.Keys(got)), slices.Sorted(slices.Values(want[action])); !slices.Equal(g, w) {
			t.Errorf("the lister of %s gives %q, and AlsoHolds has %q", action, g, w)
		}
	}
}

// The gate cannot see what changes after it, so the handler of each call
// that has a lister asks Confirm, with its own list. The gate is told less
// here than there is, as if something had joined since, and a call that a
// person approved is then held back again.
func TestHandlersConfirmWhatTheyList(t *testing.T) {
	t.Parallel()
	for action := range newApprovalEnv(t, "").listers {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			tried := 0
			for _, cases := range alongGroups {
				for name, c := range cases {
					if c.checked != action {
						continue
					}
					e := newApprovalEnv(t, "")
					method, path, body, hidden := c.prepare(t, e)
					e.finish(t)
					ok, why := e.confirms(t, action, method, path, body)
					if why != "" {
						t.Errorf("%s: %s", name, why)
					}
					if hidden != nil && !hidden() {
						t.Errorf("%s: what the inventory does not hold is gone", name)
					}
					if ok {
						tried++
					}
				}
			}
			if tried == 0 {
				t.Error("no case of it has something to list, and can be approved")
			}
		})
	}
}

// confirms sends a call that a person approves without having seen all. It
// returns what is wrong with the answer, and whether it could be tried: the
// lister gave something, and the call can be approved.
func (e approvalEnv) confirms(t *testing.T, action, method, path, body string) (tried bool, why string) {
	t.Helper()
	e.rules.use(t, `{"id":"r","actions":["`+action+`"]}`)
	set := func(hide string) (hid bool) {
		e.asked.mu.Lock()
		defer e.asked.mu.Unlock()
		hid, e.asked.hide, e.asked.hid = e.asked.hid, hide, false
		return hid
	}
	set(action)
	defer set("")
	before := e.resources(t)
	code, asked := e.call(method, path, body)
	if !set(action) || code != http.StatusForbidden || !strings.Contains(asked, approval.CodeNeeded) {
		return false, ""
	}
	e.approve(t, asked)
	code, out := e.call(method, path, body)
	e.finish(t)
	if what, _ := changes(before, e.resources(t)); len(what) != 0 {
		return true, fmt.Sprintf("%d, and it did %v, which a person had not seen: its handler has to ask approval.Confirm before its first write", code, what)
	}
	// It was the handler that refused: the gate let the approval be used.
	state := jsonField(t, e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+waitsAs(asked)+"/details", ""), "state")
	if code != http.StatusForbidden || state != string(approval.Used) || waitsAs(out) == waitsAs(asked) {
		return true, fmt.Sprintf("%d %s, and the approval is %s: want it used, and the call held back by its handler", code, out, state)
	}
	return true, ""
}

// The harness itself, with a service that asks Confirm or forgets it.
func TestForgottenConfirmIsNoticed(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		db   testDatabase
		want string // "" when all is well
	}{
		"asked, by hash":        {testDatabase{hash: true, confirm: true}, ""},
		"asked, by name":        {testDatabase{confirm: true}, ""},
		"forgotten":             {testDatabase{}, "it did [gone rds.backups gone rds.instances]"},
		"forgotten, by hash":    {testDatabase{hash: true}, "it did [gone rds.backups gone rds.instances]"},
		"asked after the write": {testDatabase{confirm: true, late: true}, "it did [gone rds.backups gone rds.instances]"},
	} {
		tt.db.there = &atomic.Bool{}
		tt.db.there.Store(true)
		e := newApprovalEnvWith(t, "", envOptions{serve: tt.db})
		tried, why := e.confirms(t, dbAction, http.MethodDelete, rdsPath+"/instances/db1", "")
		if !tried || (why == "") != (tt.want == "") || !strings.Contains(why, tt.want) {
			t.Errorf("%s: tried %t, %q, want %q", name, tried, why, tt.want)
		}
	}
}

const dbAction = "rds:instance:deleteInstance"

// testDatabase is a service with a database whose delete takes a backup
// along.
type testDatabase struct {
	hash, confirm, late bool
	there               *atomic.Bool
}

func (testDatabase) Name() string    { return "rds" }
func (testDatabase) Version() string { return "v3" }

func (d testDatabase) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{dbAction: func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
		return d.backups(x), nil
	}}
}

func (d testDatabase) backups(x approval.Target) []approval.Target {
	out := approval.Target{URN: x.URN, Of: x.URN, Effect: approval.EffectDeleted}
	if d.hash {
		out.Hash = approval.HashOf("b1")
	}
	return []approval.Target{out}
}

func (d testDatabase) Routes(r chi.Router) {
	o := authz.ServiceOptions{Name: "rds"}
	r.Use(authz.Service(o))
	r.With(authz.Action(dbAction, authz.Param("instance", "id"))).Delete("/v3/{project_id}/instances/{id}", func(w http.ResponseWriter, r *http.Request) {
		urn := authz.BuildURN(o, reqctx.From(r.Context()).Region, auth.FromContext(r.Context()).Principal.AccountID, "instance", chi.URLParam(r, "id"))
		if d.late {
			d.there.Store(false)
		}
		if d.confirm {
			if err := approval.Confirm(r.Context(), dbAction, []string{urn}, d.backups(approval.Target{URN: urn})); err != nil {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, err.Error())
				return
			}
		}
		d.there.Store(false)
		w.WriteHeader(http.StatusAccepted)
	})
}

func (d testDatabase) ReportResources(_ context.Context, emit func(inventory.Resource) error) error {
	if !d.there.Load() {
		return nil
	}
	return errors.Join(
		emit(inventory.Resource{Type: inventory.RDSInstances, ID: "db1", RegionID: "ap-southeast-1", ProjectID: approvalProject}),
		emit(inventory.Resource{Type: inventory.RDSBackups, ID: "b1", RegionID: "ap-southeast-1", ProjectID: approvalProject}),
	)
}

// What a lister gives stays as it says, and one that vouches for nothing
// opens nothing.
func TestPlantedListers(t *testing.T) {
	t.Parallel()
	const action = "kps:SSHKeyPair:bind"
	for name, tt := range map[string]struct {
		urn, hash string
		of        func(approval.Target) string
		want      string
	}{
		"of nothing known":    {"", "", func(x approval.Target) string { return x.URN }, approval.CodeUnavailable},
		"with a hash":         {"", "1", func(x approval.Target) string { return x.URN }, approval.CodeNeeded},
		"of another key pair": {"", "1", func(x approval.Target) string { return x.URN + "0" }, "InternalError"},
		"of no such key pair": {"kps:ap-southeast-1:*:SSHKeyPair:gone", "", func(x approval.Target) string { return x.URN }, approval.CodeUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnvWith(t, `{"id":"r","actions":["`+action+`"]}`, envOptions{plant: map[string]approval.Lister{
				action: func(_ context.Context, w approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
					if w.ProjectID != approvalProject || w.Region != "ap-southeast-1" || !strings.Contains(x.URN, ":"+w.AccountID+":") {
						t.Errorf("asked for %+v, about %s", w, x.URN)
					}
					return []approval.Target{{URN: tt.urn, Of: tt.of(x), Effect: approval.EffectUses, Hash: tt.hash, Name: "somebody"}}, nil
				},
			}})
			if code, out := e.do(e.user, http.MethodPost, "/kms/v3/"+approvalProject+"/keypairs", `{"keypair":{"name":"web"}}`); code != http.StatusOK {
				t.Fatalf("create key pair: %d %s", code, out)
			}
			path := "/kms/v3/" + approvalProject + "/keypairs/associate"
			code, out := e.do(e.user, http.MethodPost, path, `{"keypair_name":"web","server":{"id":"0123456789abcdef"}}`)
			if tt.want == "InternalError" {
				if code != http.StatusInternalServerError {
					t.Errorf("%d %s, want an internal error", code, out)
				}
				return
			}
			if code != http.StatusForbidden || !strings.Contains(out, tt.want) {
				t.Fatalf("%d %s, want %s", code, out, tt.want)
			}
			if tt.want == approval.CodeNeeded {
				if got := e.waiting(t); len(got) != 2 || got[0].Name != "web" || got[1].Name != "somebody" {
					t.Errorf("a person sees %+v, want the key pair and somebody", got)
				}
			}
		})
	}
}

// topic makes one, and returns its topic_urn.
func (e approvalEnv) topic(t *testing.T) string {
	t.Helper()
	return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/smn/v2/"+approvalProject+"/notifications/topics",
		`{"name":"alerts","display_name":"d"}`), "topic_urn")
}

// An action has one lister, and it is an action.
func TestListersAreAskedForOnce(t *testing.T) {
	t.Parallel()
	list := func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
		return nil, nil
	}
	hosted := func(ls ...map[string]approval.Lister) map[string][]inventory.Reporter {
		out := map[string][]inventory.Reporter{}
		for _, l := range ls {
			out["vpc"] = append(out["vpc"], listing{listers: l})
		}
		return out
	}
	one := map[string]approval.Lister{"evs:volumes:delete": list}
	if got, err := approvalListers(nil, hosted(one, map[string]approval.Lister{"smn:topic:delete": list})); err != nil || len(got) != 2 {
		t.Errorf("two services: %v, %v", got, err)
	}
	for name, h := range map[string]map[string][]inventory.Reporter{
		"twice": hosted(one, one), "no action": hosted(map[string]approval.Lister{"a:b:c": list}), "nil": hosted(map[string]approval.Lister{"evs:volumes:delete": nil}),
	} {
		if _, err := approvalListers(nil, h); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// EIP, KPS and CSMS are not in the list of services.
	e := newApprovalEnv(t, "")
	names := map[string]bool{}
	for _, reps := range e.hosted {
		for _, r := range reps {
			names[serviceName(r)] = true
		}
	}
	for _, name := range []string{"eip", "kps", "csms"} {
		if !names[name] {
			t.Errorf("%s is not asked for listers", name)
		}
	}
}

// listing is a service with listers.
type listing struct {
	inventory.Reporter
	listers map[string]approval.Lister
}

func (l listing) ApprovalListers() map[string]approval.Lister { return l.listers }

// between returns the first piece of s from after to before.
func between(t *testing.T, s, after, before string) string {
	t.Helper()
	_, s, ok := strings.Cut(s, after)
	out, _, found := strings.Cut(s, before)
	if !ok || !found {
		t.Fatalf("no %s in %s", after, s)
	}
	return out
}

func serviceName(v any) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(fmt.Sprintf("%T", v), "*"), ".")
	return name
}
