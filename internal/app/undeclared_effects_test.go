package app

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/mcp"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/csms"
	"github.com/victor-akande/weistack/internal/services/kms"
	"github.com/victor-akande/weistack/internal/services/smn"
)

const (
	day = 24 * time.Hour
	// pastMonth is past the longest wait for a secret, and pastYears past
	// that for a key, which is the longest there is. The clock moves by
	// the first after each call. It moves by the second once for a server,
	// after all calls: certificates and dates end in a hundred years.
	pastMonth = (csms.MaxRecoveryDays + 1) * day
	pastYears = (kms.MaxPendingDays + 1) * day
)

// effectSearch runs calls on a clock that it moves, and notes what comes
// after each answer: tasks and deliveries in the audit log, writes to the
// store, and what the inventory shows.
type effectSearch struct {
	clock     *lifecycle.FakeClock
	engine    *lifecycle.Engine
	smn       *smn.Service
	store     store.Store
	resources func(*testing.T) map[string]inventory.Resource

	mu     sync.Mutex
	events []audit.Event
	writes []write
	data   map[string]string // the last data of each record, by write.String
	jumped [2]int            // how many events there were at the last two long waits

	seen []aftermath
	// refused has the calls that cannot succeed, with the reason.
	refused map[string]string
	// soon has the calls after which only the engine's delay passes: the
	// next case undoes what waits for days.
	soon map[string]bool
}

// write is a record that was written or deleted.
type write struct {
	scope store.Scope
	id    string
	data  string // "" for a delete
	// was is the record's data before, or, if it is new, its own.
	was string
}

func (w write) String() string { return w.scope.String() + "/" + w.id }

// caller is a call, and which records it is about.
type caller struct {
	op              string // as effects name it, or "" for no call
	region, project string
	// said is all that the request and its answer say, and what it wrote
	// into the store: also the IDs that it keeps for later.
	said  string
	wrote map[string]bool // the records, by write.String
}

// names reports whether the call says id somewhere.
func (c caller) names(id string) bool {
	return regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(id) + `($|[^\w-])`).MatchString(c.said)
}

// aftermath is what came after the answer to one call.
type aftermath struct {
	caller
	tasks   []string
	later   []write
	changed []resourceChange
	// last are the calls since the long wait before the last, this one too,
	// but not more than a message has room for, and from is, by task, the call
	// that it says it is from.
	last []string
	from map[string]string
}

type resourceChange struct {
	what            string
	typ             inventory.Type
	id              string
	region, project string
	// ends are the other ends, when only relationships changed. The record
	// of either end can hold one.
	ends []inventory.Ref
}

func newEffectSearch() *effectSearch {
	return &effectSearch{clock: lifecycle.NewFakeClock(time.Now()), data: map[string]string{}}
}

func (s *effectSearch) of(engine *lifecycle.Engine, services []server.Service, hosted map[string][]inventory.Reporter) {
	s.engine, s.smn = engine, smnOf(services)
	s.resources = func(t *testing.T) map[string]inventory.Resource { return resourcesOf(t, services, hosted) }
}

// Record implements audit.Sink.
func (s *effectSearch) Record(_ context.Context, ev audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

func (*effectSearch) Failed() bool { return false }

// Flush has nothing to do: the events are only here.
func (*effectSearch) Flush(context.Context) error { return nil }

func (s *effectSearch) wrote(w ...write) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, one := range w {
		if one.was = s.data[one.String()]; one.was == "" {
			one.was = one.data
		}
		s.data[one.String()] = one.data
		s.writes = append(s.writes, one)
	}
}

// at is how much was noted so far.
func (s *effectSearch) at() (events, writes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events), len(s.writes)
}

// settle moves the clock until what is due soon is done, and what that led
// to.
func (s *effectSearch) settle(t *testing.T) {
	t.Helper()
	const rounds = 50 // a task that starts itself again never ends
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for range rounds {
		events, writes := s.at()
		s.clock.Advance(heldFor)
		if err := s.engine.WaitIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if err := deliverDue(ctx, s.smn, s); err != nil {
			t.Fatal(err)
		}
		if e, w := s.at(); e == events && w == writes {
			return
		}
	}
	t.Fatalf("something is still going on after %d times the engine's delay", rounds)
}

// settleAll moves the clock until nothing is left to run: a task that waited
// for days can start one that waits again.
func (s *effectSearch) settleAll(t *testing.T, op string) {
	t.Helper()
	const rounds = 5
	for range rounds {
		s.settle(t)
		if s.engine.Pending() == 0 {
			return
		}
		s.clock.Advance(pastMonth)
	}
	t.Fatalf("%d tasks still wait %d times %v after %s", s.engine.Pending(), rounds, pastMonth, op)
}

// call runs do, and notes what comes after its answer, now and by when the
// longest usual wait is over. It returns the answer's body.
func (s *effectSearch) call(t *testing.T, label string, do func() (int, string)) string {
	t.Helper()
	s.settle(t)
	events, writes := s.at()
	code, out := do()
	if why := s.refused[label]; (code/100 == 2) == (why != "") {
		t.Fatalf("%s = %d %s; it is refused because: %q", label, code, out, why)
	}
	c := caller{wrote: map[string]bool{}}
	said := []string{out}
	s.mu.Lock()
	for _, ev := range s.events[events:] {
		if ev.Kind != audit.KindSystem {
			c.op, c.region, c.project = ev.Op.Operation, ev.Region, ev.ProjectID
			said = append(said, ev.Op.Path, ev.Op.ResourceID, ev.Request)
		}
	}
	for _, w := range s.writes[writes:] {
		c.wrote[w.String()] = true
		said = append(said, w.id, w.data)
	}
	s.mu.Unlock()
	if c.project == "" {
		c.project = approvalProject // the path has none, as in IMS
	}
	c.said = strings.Join(said, "\n")
	if c.op == "" {
		t.Fatalf("%s is not in the audit log", label)
	}
	wait := pastMonth
	if s.soon[label] {
		wait = 0
	}
	s.note(t, c, wait)
	return out
}

// quiet moves the clock on when nobody called: what happens then was
// started by nothing.
func (s *effectSearch) quiet(t *testing.T, wait time.Duration) {
	t.Helper()
	s.settle(t)
	s.note(t, caller{}, wait)
}

func (s *effectSearch) note(t *testing.T, c caller, wait time.Duration) {
	t.Helper()
	before := s.resources(t)
	events, writes := s.at()
	s.settle(t)
	if wait > 0 {
		s.clock.Advance(wait)
		s.settleAll(t, c.op)
	}
	a := aftermath{caller: c, from: map[string]string{}}
	s.mu.Lock()
	byRequest := map[string]string{}
	for i, ev := range s.events {
		switch {
		case ev.Kind != audit.KindSystem:
			byRequest[ev.Links.RequestID] = ev.Op.Operation
			if i >= s.jumped[0] && !ev.Op.ReadOnly {
				a.last = append(a.last, ev.Op.Operation)
			}
		case i >= events:
			a.tasks = append(a.tasks, ev.Op.Operation)
			a.from[ev.Op.Operation] = byRequest[ev.Links.Origin]
		}
	}
	a.later = slices.Clone(s.writes[writes:])
	if wait > 0 {
		s.jumped = [2]int{s.jumped[1], len(s.events)}
	}
	s.mu.Unlock()
	slices.Sort(a.tasks)
	a.tasks = slices.Compact(a.tasks)
	a.last = slices.Compact(a.last)
	a.last = a.last[max(len(a.last)-8, 0):]
	a.changed = resourceChanges(before, s.resources(t))
	s.seen = append(s.seen, a)
}

// resourceChanges is all that differs between two looks at the inventory.
func resourceChanges(before, after map[string]inventory.Resource) []resourceChange {
	var out []resourceChange
	change := func(what, k string, r inventory.Resource) resourceChange {
		return resourceChange{what: what + " " + k, typ: r.Type, id: r.ID, region: r.RegionID, project: r.ProjectID}
	}
	for k, was := range before {
		now, ok := after[k]
		switch {
		case !ok:
			out = append(out, change("gone", k, was))
		case !reflect.DeepEqual(was, now):
			c := change("changed", k, now)
			for _, pair := range [][2]inventory.Resource{{was, now}, {now, was}} {
				for _, r := range pair[0].Relations {
					if !slices.Contains(pair[1].Relations, r) {
						c.ends = append(c.ends, r)
					}
				}
			}
			if was.Relations, now.Relations = nil, nil; !reflect.DeepEqual(was, now) {
				c.ends = nil
			}
			out = append(out, c)
		}
	}
	for k, now := range after {
		if _, ok := before[k]; !ok {
			out = append(out, change("made", k, now))
		}
	}
	slices.SortFunc(out, func(a, b resourceChange) int { return strings.Compare(a.what, b.what) })
	return out
}

// recordsOf are the kinds of the records that a type of resource is read
// from.
var recordsOf = map[inventory.Type][]string{
	inventory.ECSServers:            {"ecs.server"},
	inventory.EVSVolumes:            {"evs.volume"},
	inventory.EVSSnapshots:          {"evs.snapshot"},
	inventory.VPCs:                  {"vpc.vpc"},
	inventory.VPCSubnets:            {"vpc.subnet"},
	inventory.VPCSecurityGroups:     {"vpc.secgroup"},
	inventory.VPCSecurityGroupRules: {"vpc.secgroup-rule"},
	inventory.EIPPublicIPs:          {"eip.publicip"},
	inventory.EIPBandwidths:         {"eip.bandwidth"},
	inventory.NATGateways:           {"nat.gateway"},
	inventory.NATSNATRules:          {"nat.snat"},
	inventory.NATDNATRules:          {"nat.dnat"},
	inventory.IMSImages:             {"ims.image"},
	inventory.KMSKeys:               {"kms.key"},
	inventory.CSMSSecrets:           {"csms.secret"},
	inventory.RDSInstances:          {"rds.instance"},
	inventory.RDSBackups:            {"rds.backup"},
}

// partOf has the kinds of the records that an effect may write although the
// call does not name them, because they are part of what it does name. The
// field says of what, in the record as it was before. It holds for these
// effects only.
var partOf = map[string]struct {
	field   string
	effects []string
}{
	"evs.snapshot": {"volume_id", []string{"evs.volume.delete", "ecs.server.delete"}}, // goes with its disk
	"csms.version": {"secret_id", []string{"csms.secret.delete"}},                     // goes with its secret
	"eip.publicip": {"port_id", []string{"ecs.server.delete"}},                        // a server that goes lets go of it
	"eip.address":  {"public_ip_id", []string{"ecs.server.delete"}},                   // is free when its EIP goes
	"ecs.job":      {"server_id", []string{"ecs.volume.attach"}},                      // attaches a new disk
}

// once are the records that a region has one of, made when first needed. That
// there is only one is for the service's own tests.
var once = map[string]bool{"smn.signing_key": true}

// mayWrite reports whether w is about something that the call made or named,
// in its region and project. The tasks are the effects that ran.
func (c caller) mayWrite(w write, tasks []string) bool {
	if c.wrote[w.String()] {
		return true
	}
	if w.scope.Region != c.region {
		return false
	}
	if once[w.scope.Kind] {
		return w.scope.ProjectID == store.Global && w.was == w.data
	}
	part := partOf[w.scope.Kind]
	if slices.ContainsFunc(part.effects, func(kind string) bool { return slices.Contains(tasks, kind) }) {
		m := regexp.MustCompile(`"` + part.field + `":"([^"]+)"`).FindStringSubmatch(w.was)
		if m != nil && c.names(m[1]) && (w.scope.ProjectID == c.project || w.scope.ProjectID == store.Global) {
			return true
		}
	}
	return w.scope.ProjectID == c.project && c.names(w.id)
}

// undeclared compares what came after calls with what is declared, both
// ways.
func undeclared(seen []aftermath, declared []actions.Effect) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	type start struct{ kind, op string }
	happened := map[start]bool{}
	for _, a := range seen {
		problem := func(format string, args ...any) {
			why := fmt.Sprintf(format, args...)
			if len(a.last) > 0 {
				why += fmt.Sprintf(" (or an earlier call of the group did; the last ones are %s)", strings.Join(a.last, ", "))
			}
			add("%s", why)
		}
		may, unwritten := map[string]bool{}, map[string]string{}
		for _, eff := range declared {
			if !slices.Contains(eff.StartedBy, a.op) {
				continue
			}
			if len(eff.Writes) == 0 {
				service, _, _ := strings.Cut(eff.Kind, ".")
				unwritten[service] = eff.Kind
			}
			if slices.Contains(a.tasks, eff.Kind) {
				happened[start{eff.Kind, a.op}] = true
				for _, kind := range eff.Writes {
					may[kind] = true
				}
			}
		}
		who := a.op
		if who == "" {
			who = "no call"
		}
		for _, task := range a.tasks {
			if from := a.from[task]; from != "" && from != a.op {
				problem("%s started %s, after %s", from, task, who)
			} else if !happened[start{task, a.op}] {
				problem("%s started %s", who, task)
			}
		}
		reached := map[string]bool{}
		for _, w := range a.later {
			switch {
			case !may[w.scope.Kind]:
				problem("%s wrote %s later", who, w.scope.Kind)
			case a.mayWrite(w, a.tasks):
				reached[w.String()] = true
			default:
				problem("%s wrote %s later, which it neither made nor named", who, w)
			}
		}
		for _, c := range a.changed {
			ok := false
			named := false
			for _, end := range append([]inventory.Ref{{Type: c.typ, ID: c.id}}, c.ends...) {
				typ := end.Type
				named = named || a.names(end.ID)
				kinds := recordsOf[typ]
				if len(kinds) == 0 {
					problem("recordsOf does not have %s", typ)
				}
				for _, kind := range kinds {
					ok = ok || may[kind]
					named = named || reached[write{scope: store.Scope{Region: c.region, ProjectID: c.project, Kind: kind}, id: end.ID}.String()]
					service, _, _ := strings.Cut(kind, ".")
					if eff := unwritten[service]; eff != "" && len(a.later) == 0 {
						ok, happened[start{eff, a.op}] = true, true
					}
				}
			}
			if !ok {
				problem("later than %s: %s", who, c.what)
			} else if !named || c.region != a.region || c.project != a.project {
				problem("later than %s: %s of %s/%s, which it neither made nor named", who, c.what, c.region, c.project)
			}
		}
	}
	for _, eff := range declared {
		if eff.Decision == actions.Setting {
			continue // the recorder does it, and it is off here
		}
		for _, op := range eff.StartedBy {
			if !happened[start{eff.Kind, op}] {
				add("%s never started %s", op, eff.Kind)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// What comes after an answer is declared in actions.Effects, or a person
// approves less than what happens. This looks for the rest: it runs every
// changing call, moves the clock, and compares. A later write also has to be
// about something that the call made or named, in its region and project.
//
// It sees the store, the inventory and the audit log, and only what these
// cases lead to. It cannot see
//   - what comes after a call that is refused or fails,
//   - what needs more of something than the case has, as a call that makes
//     several disks,
//   - an effect on something that is not there when the case runs: each group
//     has one more of each type in recordsOf, and
//   - a write to a record that the call does name, and should leave alone.
//
// What waits for more than a month without a task is found, and put down to
// a later call: the message names the last ones.
//
// TestEveryLaterEffectIsDeclared reads the source instead, so it sees a new
// kind on those paths too.
func TestNoUndeclaredLaterEffect(t *testing.T) {
	t.Parallel()
	var (
		mu      sync.Mutex
		seen    []aftermath
		covered = map[string]bool{}
		catalog map[string]mcp.Operation
	)
	done := func(s *effectSearch) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, s.seen...)
	}
	t.Run("calls", func(t *testing.T) {
		for name, run := range approvalCaseGroups {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				s := newEffectSearch()
				s.refused = map[string]string{"sts.DecodeAuthorizationMessage": "the case has no message to decode"}
				s.soon = map[string]bool{"kms.DeleteKey": true, "kms.DeleteSecretForSchedule": true}
				b := newApprovalBenchWith(t, s, nil)
				bystanders(b)
				s.quiet(t, pastMonth)
				run(b)
				clear(s.soon)
				if more := laterCases[name]; more != nil {
					more(b)
				}
				s.quiet(t, pastYears)
				done(s)
				mu.Lock()
				defer mu.Unlock()
				catalog = b.byOp
				maps.Copy(covered, b.covered)
			})
		}
		eachAlongCase(t, func(t *testing.T, c alongCase) {
			s := newEffectSearch()
			e := newApprovalEnvWith(t, "", envOptions{search: s})
			method, path, body, _ := c.prepare(t, e)
			s.call(t, method+" "+path, func() (int, string) { return e.call(method, path, body) })
			done(s)
		})
	})
	if t.Failed() {
		return
	}
	for key, op := range catalog {
		if !op.ReadOnly && !covered[key] {
			t.Errorf("%s was not called: add it to laterCases", key)
		}
	}
	for _, why := range undeclared(seen, actions.Effects()) {
		t.Error(why)
	}
}

// The search itself, with effects that somebody forgot to declare.
func TestForgottenEffectsAreFound(t *testing.T) {
	t.Parallel()
	s := newEffectSearch()
	e := newApprovalEnvWith(t, "", envOptions{search: s})
	declaredFor := func(op, but string) (out []actions.Effect) {
		for _, eff := range actions.Effects() {
			if slices.Contains(eff.StartedBy, op) && eff.Kind != but {
				eff.StartedBy = []string{op}
				out = append(out, eff)
			}
		}
		return out
	}
	after := func(label string, do func() (int, string)) []aftermath {
		s.seen = nil
		s.call(t, label, do)
		return s.seen
	}
	check := func(name string, seen []aftermath, declared []actions.Effect, want ...string) {
		t.Helper()
		got := undeclared(seen, declared)
		ok := len(got) == len(want)
		for i := range got {
			ok = ok && strings.Contains(got[i], want[i])
		}
		if !ok {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	deleteDisk := func(more func(ctx context.Context) error) func() (int, string) {
		id := e.disk(t)
		return func() (int, string) {
			if more != nil {
				e.engine.Schedule(lifecycle.Task{Key: id, Kind: "evs.volume.extend", Run: func(ctx context.Context, _ error) {
					if err := more(ctx); err != nil {
						t.Error(err)
					}
				}})
			}
			return e.do(e.user, http.MethodDelete, evsPath+"/cloudvolumes/"+id, "")
		}
	}

	declared := declaredFor("DeleteVolume", "")
	check("all is declared", after("delete", deleteDisk(nil)), declared)
	check("the kind of another call", after("delete", deleteDisk(func(context.Context) error { return nil })), declared,
		"DeleteVolume started evs.volume.extend")
	check("a write to another service", after("delete", deleteDisk(func(ctx context.Context) error {
		_, err := s.store.Put(ctx, store.Scope{Region: "ap-southeast-1", ProjectID: approvalProject, Kind: "obs.object"}, "x", []byte("{}"))
		return err
	})), declared, "DeleteVolume started evs.volume.extend", "DeleteVolume wrote obs.object later")
	// A kind that it may write, and still not these records.
	const other = "11111111-2222-4333-8444-555555555555"
	for _, scope := range []store.Scope{
		{Region: "ap-southeast-1", ProjectID: approvalProject, Kind: "evs.volume"},
		{Region: "eu-west-101", ProjectID: approvalProject, Kind: "evs.volume"},
		{Region: "ap-southeast-1", ProjectID: "fedcba9876543210fedcba9876543210", Kind: "evs.volume"},
	} {
		what := "DeleteVolume wrote " + scope.String() + "/" + other + " later, which it neither made nor named"
		create := func(ctx context.Context) error {
			_, err := s.store.Create(ctx, scope, other, []byte(`{"id":"`+other+`"}`))
			return err
		}
		remove := func(ctx context.Context) error { return s.store.Delete(ctx, scope, other) }
		check("it makes another", after("delete", deleteDisk(create)), declared, "DeleteVolume started evs.volume.extend", what, "later than DeleteVolume: made evs.volumes "+other)
		if err := remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		do := deleteDisk(remove)
		if err := create(t.Context()); err != nil {
			t.Fatal(err)
		}
		check("it deletes another", after("delete", do), declared,
			"DeleteVolume started evs.volume.extend", what, "later than DeleteVolume: gone evs.volumes "+other)
	}
	check("a task that a late one starts", after("delete", func() (int, string) {
		e.engine.ScheduleAfter(20*day, lifecycle.Task{Kind: "evs.volume.late", Run: func(context.Context, error) {
			e.engine.ScheduleAfter(90*time.Second, lifecycle.Task{Kind: "evs.volume.later", Run: func(context.Context, error) {}})
		}})
		return deleteDisk(nil)()
	}), declared, "DeleteVolume started evs.volume.late", "DeleteVolume started evs.volume.later")

	check("one that never happens", nil, declared, "DeleteVolume never started evs.volume.delete")

	key := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, "/kms/v1.0/"+approvalProject+"/kms/create-key", `{"key_alias":"k"}`), "key_info", "key_id")
	gone := after("delete a key", func() (int, string) {
		return e.do(e.user, http.MethodPost, "/kms/v1.0/"+approvalProject+"/kms/schedule-key-deletion", `{"key_id":"`+key+`","pending_days":"7"}`)
	})
	check("a key's end", gone, declaredFor("DeleteKey", ""))
	check("a key's end, undeclared", gone, declaredFor("DeleteKey", "kms.key.expire"), "later than DeleteKey: gone kms.keys "+key)
}

// madeUpPassword returns a new password that every service's rules allow.
func madeUpPassword() string { return "Aa1@" + rand.Text()[:12] }

// bystanders makes one of each thing that no case is about, so that an effect
// on all there is has something to touch.
func bystanders(b *approvalBench) {
	b.t.Helper()
	vars := maps.Clone(b.vars)
	b.keep("vpc_id", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"by","cidr":"10.200.0.0/16"}}`, ""), "vpc.id")
	b.keep("subnet_id", b.adminOp("vpc.CreateSubnet",
		`{"subnet":{"name":"by","cidr":"10.200.1.0/24","gateway_ip":"10.200.1.1","vpc_id":"$vpc_id"}}`, ""), "subnet.id")
	b.keep("group", b.adminOp("vpc.CreateSecurityGroup", `{"security_group":{"name":"by"}}`, ""), "security_group.id")
	eip := func(name string) {
		b.keep(name, b.adminOp("vpc.CreatePublicip",
			`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"by","size":5,"share_type":"PER"}}`, ""), "publicip.id")
	}
	eip("free_ip")
	eip("snat_ip")
	eip("dnat_ip")
	b.keep("server_id", b.adminOp("ecs.CreatePostPaidServers", serverBody(b.vars["vpc_id"], b.vars["subnet_id"],
		`,"publicip":{"eip":{"iptype":"5_bgp","bandwidth":{"size":5,"sharetype":"PER"}}}`), ""), "serverIds.0")
	b.keep("volume_id", b.adminOp("evs.CreateVolume",
		`{"volume":{"name":"by","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}}`, ""), "volume_ids.0")
	b.adminOp("evs.CreateSnapshot", `{"snapshot":{"name":"by","volume_id":"$volume_id"}}`, "")
	b.adminOp("ims.CreateImage", `{"name":"by","instance_id":"$server_id"}`, "")
	b.keep("nat_gateway_id", b.adminOp("nat.CreateNatGateway",
		`{"nat_gateway":{"name":"by","router_id":"$vpc_id","internal_network_id":"$subnet_id","spec":"1"}}`, ""), "nat_gateway.id")
	b.adminOp("nat.CreateNatGatewaySnatRule",
		`{"snat_rule":{"nat_gateway_id":"$nat_gateway_id","network_id":"$subnet_id","floating_ip_id":"$snat_ip"}}`, "")
	b.adminOp("nat.CreateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id","private_ip":"10.200.1.20",`+
		`"internal_service_port":80,"floating_ip_id":"$dnat_ip","external_service_port":80,"protocol":"tcp"}}`, "")
	b.keep("instance_id", b.adminOp("rds.CreateInstance", `{"name":"bystander","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2",`+
		`"volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a",`+
		`"vpc_id":"$vpc_id","subnet_id":"$subnet_id","security_group_id":"$group","password":"`+madeUpPassword()+`"}`, ""), "instance.id")
	b.adminOp("rds.CreateManualBackup", `{"instance_id":"$instance_id","name":"by-1"}`, "")
	b.keep("key_id", b.adminOp("kms.CreateKey", `{"key_alias":"by"}`, ""), "key_info.key_id")
	b.adminOp("kms.CreateSecret", `{"name":"by","kms_key_id":"$key_id","secret_string":"s"}`, "")
	b.vars = vars

	there := map[inventory.Type]bool{}
	for _, r := range b.search.resources(b.t) {
		there[r.Type] = true
	}
	for typ := range recordsOf {
		if !there[typ] {
			b.t.Fatalf("no %s is there before the cases", typ)
		}
	}
}

// laterCases are the calls that no other case makes: those that no rule can
// name, and those that start more when they say more.
var laterCases = map[string]func(*approvalBench){
	"compute": func(b *approvalBench) {
		for _, op := range []string{"ecs.CreateServers", "ecs.CreatePostPaidServers"} {
			b.checkOp(op, serverBody(b.vars["vpc_id"], b.vars["subnet_id"],
				`,"publicip":{"eip":{"iptype":"5_bgp","bandwidth":{"size":5,"sharetype":"PER"}}}`))
		}
	},
	"kms_csms_kps": func(b *approvalBench) {
		// This time nobody cancels them.
		b.checkOp("kms.DeleteKey", `{"key_id":"$rsa_id","pending_days":"7"}`)
		b.checkOp("kms.DeleteSecretForSchedule", `{}`)
	},
	"iam_sts": func(b *approvalBench) {
		password, next := madeUpPassword(), madeUpPassword()
		b.keep("user_id", b.adminOp("iam.CreateUser", `{"user":{"name":"signs-in","domain_id":"$domain_id","password":"`+password+`"}}`, ""), "user.id")
		b.checkOp("iam.KeystoneCreateUserToken", `{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"signs-in","password":"`+
			password+`","domain":{"id":"$domain_id"}}}}}}`, forActions(""))
		b.vars["user_id"] = b.userID
		b.adminOp("iam.UpdateUser", `{"user":{"password":"`+password+`"}}`, "")
		b.checkOp("iam.KeystoneUpdateUserPassword", `{"user":{"original_password":"`+password+`","password":"`+next+`"}}`, forActions(""))
	},
	"cts_smn_rms": func(b *approvalBench) {
		b.checkOp("cts.UpdateConfiguration", `{"is_sync_global_trace":true,"is_support_read_only":false}`, forActions(""))
		in := newInbox(b.t)
		b.keep("topic_urn", b.adminOp("smn.CreateTopic", `{"name":"top2"}`, ""), "topic_urn")
		b.search.soon["smn.AddSubscription"] = true // its link ends after days
		b.keep("subscription_urn", b.checkOp("smn.AddSubscription", `{"protocol":"http","endpoint":"`+in.url("a")+`"}`), "subscription_urn")
		_, link, _ := strings.Cut(in.last("a").SubscribeURL, "?")
		b.checkOp("smn.ConfirmSubscription", "", forActions(""), withQuery("?"+link))
		b.checkOp("smn.PublishMessage", `{"message":"hello"}`)
		b.checkOp("smn.UnsubscribeSubscription", "", forActions(""), withQuery("?subscription_urn="+url.QueryEscape(b.vars["subscription_urn"])))
	},
}

// inbox takes the messages of SMN, by path.
type inbox struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	got map[string][]inboxMessage
}

type inboxMessage struct {
	Type         string `json:"type"`
	Message      string `json:"message"`
	SubscribeURL string `json:"subscribe_url"`
}

func newInbox(t *testing.T) *inbox {
	t.Helper()
	in := &inbox{t: t, got: map[string][]inboxMessage{}}
	in.srv = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var m inboxMessage
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = json.Unmarshal(body, &m)
		}
		if err != nil {
			t.Errorf("a message that cannot be read: %v", err)
		}
		in.mu.Lock()
		defer in.mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/")
		in.got[name] = append(in.got[name], m)
	}))
	t.Cleanup(in.srv.Close)
	return in
}

func (in *inbox) url(name string) string { return in.srv.URL + "/" + name }

func (in *inbox) last(name string) inboxMessage {
	in.t.Helper()
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.got[name]) == 0 {
		in.t.Fatalf("nothing was sent to %s", name)
	}
	return in.got[name][len(in.got[name])-1]
}

// published are the texts of the messages that somebody published.
func (in *inbox) published(name string) (texts []string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, m := range in.got[name] {
		if m.Type == "Notification" {
			texts = append(texts, m.Message)
		}
	}
	return texts
}

// noteWrites returns st, and notes each record that is written.
func (s *effectSearch) noteWrites(st store.Store) store.Store {
	s.store = notedStore{st, s}
	return s.store
}

type notedStore struct {
	store.Store
	s *effectSearch
}

func (n notedStore) note(scope store.Scope, id string, data []byte, err error) {
	if err == nil {
		n.s.wrote(write{scope: scope, id: id, data: string(data)})
	}
}

func (n notedStore) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	rec, err := n.Store.Create(ctx, scope, id, data)
	n.note(scope, id, data, err)
	return rec, err
}

func (n notedStore) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	rec, err := n.Store.Put(ctx, scope, id, data)
	n.note(scope, id, data, err)
	return rec, err
}

func (n notedStore) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	rec, err := n.Store.CompareAndSwap(ctx, scope, id, version, data)
	n.note(scope, id, data, err)
	return rec, err
}

func (n notedStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	err := n.Store.Delete(ctx, scope, id)
	n.note(scope, id, nil, err)
	return err
}

func (n notedStore) UpdateTx(ctx context.Context, fn func(store.Tx) error) error {
	var writes []write
	err := n.Store.UpdateTx(ctx, func(tx store.Tx) error {
		writes = nil
		return fn(notedTx{tx, &writes})
	})
	if err == nil {
		n.s.wrote(writes...)
	}
	return err
}

type notedTx struct {
	store.Tx
	writes *[]write
}

func (n notedTx) note(scope store.Scope, id string, data []byte, err error) {
	if err == nil {
		*n.writes = append(*n.writes, write{scope: scope, id: id, data: string(data)})
	}
}

func (n notedTx) Put(scope store.Scope, id string, data []byte) (store.Record, error) {
	rec, err := n.Tx.Put(scope, id, data)
	n.note(scope, id, data, err)
	return rec, err
}

func (n notedTx) Append(scope store.Scope, build func(uint64) (string, []byte, error)) (store.Record, error) {
	rec, err := n.Tx.Append(scope, build)
	n.note(scope, rec.ID, rec.Data, err)
	return rec, err
}

func (n notedTx) Delete(scope store.Scope, id string) error {
	err := n.Tx.Delete(scope, id)
	n.note(scope, id, nil, err)
	return err
}
