package recorder

import (
	"context"
	"slices"
	"sync"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// maxWrites bounds what Writers remembers between two captures.
const maxWrites = 100_000

// Writers notes which request wrote each record of a store, so that a
// history item can name the request that made its change (A17). A task that
// follows from a request, such as the end of a server's deletion, counts as
// that request.
//
// A capture reads the inventory while requests write, so each write is noted
// with the time it began and ended, and an item names a request only if every
// write that can have made its change is of that request.
type Writers struct {
	mu sync.Mutex
	// seq is the time: it moves on whenever a write begins or ends.
	seq uint64
	// records has the writes of each record that is a resource, and all
	// has every write, in the order they began.
	records map[record][]*write
	all     []*write
	noted   int
	// asked has the requests that wrote a resource, with the time of the
	// last write of each.
	asked map[string]uint64
	// lost is set when there can be changes whose writer is not noted, and
	// lostAt is the time it was last set.
	lost   bool
	lostAt uint64
	// onTask is called when a task, which no request waits for, wrote.
	onTask func()
}

// write is one write of a record, or of the store in all.
type write struct {
	by         string // "" is no request
	begin, end uint64 // end is 0 while it runs
	created    bool
	deleted    bool
	// old says that a capture may have recorded it already.
	old bool
}

// record names a record that is a resource.
type record struct {
	kind string
	// scope is the region and project, for the kinds whose records have
	// the resource's name for ID, and else "".
	scope string
	id    string
}

// recordKinds are the kinds of the records that hold each type's resources.
var recordKinds = map[inventory.Type]string{
	inventory.ECSServers:            "ecs.server",
	inventory.EVSVolumes:            "evs.volume",
	inventory.EVSSnapshots:          "evs.snapshot",
	inventory.VPCs:                  "vpc.vpc",
	inventory.VPCSubnets:            "vpc.subnet",
	inventory.VPCSecurityGroups:     "vpc.secgroup",
	inventory.VPCSecurityGroupRules: "vpc.secgroup-rule",
	inventory.EIPPublicIPs:          "eip.publicip",
	inventory.EIPBandwidths:         "eip.bandwidth",
	inventory.NATGateways:           "nat.gateway",
	inventory.NATSNATRules:          "nat.snat",
	inventory.NATDNATRules:          "nat.dnat",
	inventory.NATPrivateGateways:    "nat.private-gateway",
	inventory.NATPrivateSNATRules:   "nat.private-snat",
	inventory.NATPrivateDNATRules:   "nat.private-dnat",
	inventory.NATTransitSubnets:     "nat.transit-subnet",
	inventory.NATTransitIPs:         "nat.transit-ip",
	inventory.ELBLoadBalancers:      "elb.loadbalancer",
	inventory.ELBListeners:          "elb.listener",
	inventory.ELBPools:              "elb.pool",
	inventory.ELBMembers:            "elb.member",
	inventory.ELBHealthMonitors:     "elb.healthmonitor",
	inventory.ELBL7Policies:         "elb.l7policy",
	inventory.ELBCertificates:       "elb.certificate",
	inventory.ELBIPGroups:           "elb.ipgroup",
	inventory.ELBSecurityPolicies:   "elb.securitypolicy",
	inventory.IMSImages:             "ims.image",
	inventory.IAMUsers:              "iam.user",
	inventory.IAMGroups:             "iam.group",
	inventory.IAMRoles:              "iam.role",
	inventory.IAMPolicies:           "iam.policy",
	inventory.IAMAgencies:           "iam.agency",
	inventory.KMSKeys:               "kms.key",
	inventory.CSMSSecrets:           "csms.secret",
	inventory.KPSKeypairs:           "kps.keypair",
	inventory.CTSTrackers:           "cts.tracker",
	inventory.CTSNotifications:      "cts.notification",
	inventory.OBSBuckets:            "obs.bucket",
	inventory.RDSInstances:          "rds.instance",
	inventory.RDSBackups:            "rds.backup",
	inventory.SMNTopics:             "smn.topic",
}

// byName are the kinds whose records have the resource's name for ID, which
// is unique only within a region and project. A bucket's name is its ID.
var byName = map[string]bool{"csms.secret": true, "kps.keypair": true, "smn.topic": true}

var resourceKinds = func() map[string]bool {
	m := make(map[string]bool, len(recordKinds))
	for _, kind := range recordKinds {
		m[kind] = true
	}
	return m
}()

func recordOf(typ inventory.Type, region, project, id, name string) record {
	r := record{kind: recordKinds[typ], id: id}
	if byName[r.kind] {
		r.scope, r.id = region+"/"+project, name
	}
	return r
}

func recordIn(scope store.Scope, id string) record {
	r := record{kind: scope.Kind, id: id}
	if byName[r.kind] {
		r.scope = scope.Region + "/" + scope.ProjectID
	}
	return r
}

// NewWriters returns Writers that know of no write yet.
func NewWriters() *Writers {
	return &Writers{records: map[record][]*write{}, asked: map[string]uint64{}, lost: true}
}

// Store returns s with its writes noted.
func (w *Writers) Store(s store.Store) store.Store { return noted{Store: s, w: w} }

// writing is a call that writes to the store. Its writes are noted before
// they are committed, as a capture can find them before the call returns.
type writing struct {
	w      *Writers
	by     string
	task   bool
	all    *write
	writes map[*write]record
}

func (w *Writers) begin(ctx context.Context) *writing {
	c := &writing{w: w, by: lifecycle.OriginFrom(ctx).RequestID, writes: map[*write]record{}}
	c.task = c.by != "" && reqctx.From(ctx).RequestID == ""
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	c.all = &write{by: c.by, begin: w.seq}
	w.all = append(w.all, c.all)
	w.noted++
	return c
}

// note says that the call is about to write a record.
func (c *writing) note(scope store.Scope, id string) *write {
	rec := recordIn(scope, id)
	if !resourceKinds[rec.kind] {
		return &write{}
	}
	w := c.w
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	e := &write{by: c.by, begin: w.seq}
	w.records[rec] = append(w.records[rec], e)
	w.noted++
	c.writes[e] = rec
	return e
}

// end says that the call has returned, and whether it wrote.
func (c *writing) end(wrote bool) {
	w := c.w
	w.mu.Lock()
	w.seq++
	c.all.end = w.seq
	if !wrote {
		w.all = slices.DeleteFunc(w.all, func(e *write) bool { return e == c.all })
		w.noted--
	}
	for e, rec := range c.writes {
		e.end = w.seq
		if !wrote {
			w.drop(rec, func(x *write) bool { return x == e })
		}
	}
	resources := wrote && len(c.writes) > 0
	if resources && c.by != "" {
		w.asked[c.by] = w.seq
	}
	if w.noted > maxWrites {
		clear(w.records)
		clear(w.asked)
		w.all, w.noted = nil, 0
		w.lost, w.lostAt = true, w.seq
	}
	onTask := w.onTask
	w.mu.Unlock()
	if resources && c.task && onTask != nil {
		onTask()
	}
}

// drop forgets the writes of a record that which chooses.
func (w *Writers) drop(rec record, which func(*write) bool) {
	was := len(w.records[rec])
	left := slices.DeleteFunc(w.records[rec], which)
	w.noted -= was - len(left)
	if len(left) == 0 {
		delete(w.records, rec)
		return
	}
	w.records[rec] = left
}

// lose says that the next capture may find changes whose writer is not known.
func (w *Writers) lose() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	w.lost, w.lostAt = true, w.seq
}

// Wrote reports whether a request has written a resource since the last
// capture.
func (w *Writers) Wrote(request string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.asked[request] != 0
}

// now is the time.
func (w *Writers) now() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	return w.seq
}

// captured is called when a capture that read the inventory from start on
// has ended. It forgets the writes that ended before start and that the
// capture recorded: all of them, or with an incomplete inventory those of the
// kinds that known has. A capture that failed gives none.
func (w *Writers) captured(start uint64, complete bool, known func(kind string) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	done := func(e *write) bool {
		e.old = true
		return e.end != 0 && e.end <= start
	}
	for rec, writes := range w.records {
		if complete || known != nil && known(rec.kind) {
			w.drop(rec, done)
			continue
		}
		for _, e := range writes {
			e.old = true
		}
	}
	if !complete {
		return
	}
	was := len(w.all)
	w.all = slices.DeleteFunc(w.all, done)
	w.noted -= was - len(w.all)
	for id, seq := range w.asked {
		if seq <= start {
			delete(w.asked, id)
		}
	}
	w.lost = w.lost && w.lostAt > start
}

// span is when a capture read the inventory.
type span struct{ from, to uint64 }

// madeBy is the request that made a change to a resource, or "" when that is
// not certain, for a capture that read the inventory between two times: it
// saw what was written before the first, and nothing begun after the second.
// elsewhere says that other records can hold what changed.
func (w *Writers) madeBy(read span, change string, res record, elsewhere bool) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	writes := w.records[res]
	switch change {
	case ChangeCreate:
		// The last creation made what is there now.
		var made []*write
		var last uint64 // when the last one that was surely read began
		for _, e := range writes {
			if e.created && e.begin <= read.to {
				made = append(made, e)
				if e.end != 0 && e.end <= read.from {
					last = max(last, e.begin)
				}
			}
		}
		if len(made) > 0 {
			return onlyWriter(slices.DeleteFunc(made, func(e *write) bool { return e.end != 0 && e.end < last }))
		}
		if len(writes) == 0 {
			return ""
		}
		// Not a new record: a bucket that changed accounts, for example.
	case ChangeDelete:
		if w.lost {
			return ""
		}
		// The first deletion since the last capture took what was there
		// then: a new resource can have had the same name since.
		var gone []*write
		first := read.to // when the first one ended
		for _, e := range writes {
			if e.deleted && e.begin <= read.to {
				gone = append(gone, e)
				if e.end != 0 && !e.old {
					first = min(first, e.end)
				}
			}
		}
		return onlyWriter(slices.DeleteFunc(gone, func(e *write) bool { return e.begin > first })) // none for a KMS key, which goes when its time comes
	}
	if w.lost {
		return ""
	}
	if elsewhere || len(writes) == 0 {
		writes = w.all
	}
	return onlyWriter(slices.DeleteFunc(slices.Clone(writes), func(e *write) bool { return e.begin > read.to }))
}

// onlyWriter is the writer that all the writes share, or "".
func onlyWriter(writes []*write) string {
	for _, e := range writes {
		if e.by != writes[0].by {
			return ""
		}
	}
	if len(writes) == 0 {
		return ""
	}
	return writes[0].by
}

// noted is a store that notes its writers.
type noted struct {
	store.Store
	w *Writers
}

func (n noted) put(ctx context.Context, scope store.Scope, id string, write func() (store.Record, error)) (rec store.Record, err error) {
	c := n.w.begin(ctx)
	wrote := false
	defer func() { c.end(wrote) }()
	e := c.note(scope, id)
	n.w.kind(e, true, false) // it may be, until it returns
	rec, err = write()
	wrote = err == nil
	n.w.kind(e, rec.Version == 1, false)
	return rec, err
}

// kind says what a write did, once that is known.
func (w *Writers) kind(e *write, created, deleted bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	e.created, e.deleted = created, deleted
}

func (n noted) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	return n.put(ctx, scope, id, func() (store.Record, error) { return n.Store.Create(ctx, scope, id, data) })
}

func (n noted) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	return n.put(ctx, scope, id, func() (store.Record, error) { return n.Store.Put(ctx, scope, id, data) })
}

func (n noted) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	return n.put(ctx, scope, id, func() (store.Record, error) { return n.Store.CompareAndSwap(ctx, scope, id, version, data) })
}

func (n noted) Delete(ctx context.Context, scope store.Scope, id string) error {
	c := n.w.begin(ctx)
	wrote := false
	defer func() { c.end(wrote) }()
	n.w.kind(c.note(scope, id), false, true)
	err := n.Store.Delete(ctx, scope, id)
	wrote = err == nil
	return err
}

func (n noted) UpdateTx(ctx context.Context, fn func(store.Tx) error) error {
	c := n.w.begin(ctx)
	wrote := false
	defer func() { c.end(wrote) }()
	err := n.Store.UpdateTx(ctx, func(tx store.Tx) error { return fn(notedTx{Tx: tx, c: c}) })
	wrote = err == nil
	return err
}

type notedTx struct {
	store.Tx
	c *writing
}

func (t notedTx) Put(scope store.Scope, id string, data []byte) (store.Record, error) {
	rec, err := t.Tx.Put(scope, id, data)
	if err == nil {
		t.c.w.kind(t.c.note(scope, id), rec.Version == 1, false)
	}
	return rec, err
}

func (t notedTx) Append(scope store.Scope, build func(seq uint64) (string, []byte, error)) (store.Record, error) {
	rec, err := t.Tx.Append(scope, build)
	if err == nil {
		t.c.w.kind(t.c.note(scope, rec.ID), true, false)
	}
	return rec, err
}

func (t notedTx) Delete(scope store.Scope, id string) error {
	err := t.Tx.Delete(scope, id)
	if err == nil {
		t.c.w.kind(t.c.note(scope, id), false, true)
	}
	return err
}
