package recorder

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// world is a store of VPCs whose writers a recorder knows.
type world struct {
	t    *testing.T
	st   store.Store // its writes are noted
	raw  store.Store
	src  *worldSource
	rec  *Recorder
	vpcs store.Scope
}

// worldSource reports each record of the store as a VPC. Its data names the
// VPC that it is related to, if any.
type worldSource struct {
	st         store.Store
	scope      store.Scope
	err        error
	incomplete bool
	hide       string // a VPC that has gone with no write, as a KMS key does
	during     func() // runs before the records are read
	after      func() // runs once they have been
}

func (s *worldSource) Collect(ctx context.Context) (CaptureSnapshot, error) {
	if s.during != nil {
		s.during()
	}
	recs, err := s.st.List(ctx, s.scope)
	if s.after != nil {
		s.after()
	}
	if err = errors.Join(err, s.err); err != nil {
		return CaptureSnapshot{}, err
	}
	out := CaptureSnapshot{KnownTypes: map[inventory.Type]bool{inventory.VPCs: !s.incomplete}, Incomplete: s.incomplete}
	names := map[string]string{}
	for _, r := range recs {
		names[r.ID] = string(r.Data)
	}
	for _, r := range recs {
		if r.ID == s.hide || s.incomplete {
			continue
		}
		res := inventory.Resource{Type: inventory.VPCs, ID: r.ID, Name: string(r.Data), AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}
		if to, ok := names["peer-of-"+r.ID]; ok { // held by another record
			res.Relations = []inventory.Ref{{Relation: inventory.IsAssociatedWith, Type: inventory.VPCs, ID: to}}
		}
		out.Resources = append(out.Resources, res)
	}
	return out, nil
}

func newWorld(t *testing.T) *world {
	t.Helper()
	raw := store.NewMemory()
	t.Cleanup(func() { _ = raw.Close() })
	writers := NewWriters()
	w := &world{t: t, st: writers.Store(raw), raw: raw, vpcs: store.Scope{Region: "ap-southeast-1", ProjectID: "p1", Kind: "vpc.vpc"}}
	w.src = &worldSource{st: raw, scope: w.vpcs}
	w.rec = newTestRecorder(t, raw, w.src, &manualClock{}, func(o *Options) { o.Writers = writers })
	w.track()
	return w
}

func (w *world) track() {
	w.t.Helper()
	if err := w.rec.SetTracker(w.t.Context(), "acct-admin", Tracker{RetentionPeriodInDays: 7, Selector: TrackerSelector{AllSupported: true}}); err != nil {
		w.t.Fatal(err)
	}
}

// as is the context of a request, or of nothing known for "".
func as(t *testing.T, request string) context.Context {
	return reqctx.With(t.Context(), &reqctx.Info{RequestID: request})
}

func (w *world) put(request, id, name string) {
	w.t.Helper()
	if _, err := w.st.Put(as(w.t, request), w.vpcs, id, []byte(name)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) remove(request, id string) {
	w.t.Helper()
	if err := w.st.Delete(as(w.t, request), w.vpcs, id); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) capture() {
	w.t.Helper()
	if _, err := w.rec.CaptureAll(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

// want checks the whole history: "CHANGE vpc request", in any order.
func (w *world) want(want ...string) {
	w.t.Helper()
	hist, err := ListHistory(w.t.Context(), w.raw, "acct-admin")
	if err != nil {
		w.t.Fatal(err)
	}
	var got []string
	for _, h := range hist {
		got = append(got, h.ChangeType+" "+h.ID+" "+h.RequestID)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		w.t.Errorf("history:\n%q, want\n%q", got, want)
	}
}

// TestItemsNameTheirOwnRequestOrNone: whatever else happens around a
// capture, an item has the ID of the request that made its change, or none
// when that is not certain (#466).
func TestItemsNameTheirOwnRequestOrNone(t *testing.T) {
	t.Parallel()
	const c, u, d = ChangeCreate, ChangeUpdate, ChangeDelete
	for name, tt := range map[string]struct {
		run  func(w *world)
		want []string // "CHANGE vpc request", sorted
	}{
		"each of several requests": {func(w *world) {
			w.capture()
			w.put("req-a", "a", "one")
			w.put("req-b", "b", "one")
			w.capture()
			w.put("req-c", "a", "two")
			w.remove("req-d", "b")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b", d + " b req-d", u + " a req-c"}},
		"two requests change one resource": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			w.put("req-b", "a", "two")
			w.put("req-c", "a", "three")
			w.capture()
		}, []string{c + " a req-a", u + " a "}},
		"created by one and changed by another": {func(w *world) {
			w.put("req-a", "a", "one")
			w.put("req-b", "a", "two")
			w.capture()
		}, []string{c + " a req-a"}},
		"deleted and made again": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			w.remove("req-b", "a")
			w.capture()
			w.put("req-c", "a", "one")
			w.capture()
		}, []string{c + " a req-a", c + " a req-c", d + " a req-b"}},
		"during the capture, seen": {func(w *world) {
			w.put("req-a", "a", "one")
			w.src.during = func() { w.put("req-b", "b", "one") }
			w.capture()
			w.src.during = nil
			w.capture()
		}, []string{c + " a req-a", c + " b req-b"}},
		"during the capture, not seen": {func(w *world) {
			w.put("req-a", "a", "one")
			w.src.after = func() { w.put("req-b", "b", "one") }
			w.capture()
			w.src.after = nil
			w.put("req-c", "c", "one")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b", c + " c req-c"}},
		"the capture before failed": {func(w *world) {
			w.put("req-a", "a", "one")
			w.src.err = errors.New("no inventory")
			if _, err := w.rec.CaptureAll(w.t.Context()); err == nil {
				w.t.Error("the capture did not fail")
			}
			w.src.err = nil
			w.put("req-b", "b", "one")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b"}},
		"a service did not answer": {func(w *world) {
			w.put("req-a", "a", "one")
			w.src.incomplete = true
			w.capture()
			w.src.incomplete = false
			w.put("req-b", "b", "one")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b"}},
		"made again after the inventory was read": {func(w *world) {
			w.put("req-a", "a", "one")
			w.src.after = func() { w.remove("req-b", "a"); w.put("req-c", "a", "two") }
			w.capture()
			w.src.after = nil
			w.capture()
		}, []string{c + " a ", u + " a "}},
		"changed after the inventory was read": {func(w *world) {
			w.put("req-0", "a", "zero")
			w.capture()
			w.put("req-a", "a", "one")
			w.src.after = func() { w.put("req-b", "a", "two") }
			w.capture()
			w.src.after = nil
			w.capture()
		}, []string{c + " a req-0", u + " a ", u + " a req-b"}},
		"deleted, and its name used and deleted": {func(w *world) {
			w.put("req-0", "a", "one")
			w.capture()
			w.remove("req-a", "a")
			w.put("req-b", "a", "one")
			w.remove("req-c", "a")
			w.capture()
		}, []string{c + " a req-0", d + " a req-a"}},
		"gone without a write": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			w.src.hide = "a"
			w.put("req-b", "a", "one")
			w.put("req-b", "b", "one")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b", d + " a "}},
		"a write of no request": {func(w *world) {
			w.put("", "a", "one")
			w.put("req-b", "b", "one")
			w.capture()
			w.put("", "a", "two")
			w.put("req-c", "b", "two")
			w.capture()
		}, []string{c + " a ", c + " b req-b", u + " a ", u + " b req-c"}},
		"a relation that the only request made": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			w.put("req-b", "peer-of-a", "a")
			w.capture()
		}, []string{c + " a req-a", c + " peer-of-a req-b", u + " a req-b"}},
		"a relation that one of two requests made": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			w.put("req-b", "peer-of-a", "a")
			w.put("req-c", "a", "two")
			w.capture()
		}, []string{c + " a req-a", c + " peer-of-a req-b", u + " a "}},
		"unnoted changes from before": {func(w *world) {
			w.put("req-a", "a", "one")
			w.capture()
			if _, err := w.raw.Put(w.t.Context(), w.vpcs, "peer-of-a", []byte("a")); err != nil {
				w.t.Error(err)
			}
			w.track() // it may have left types out until now
			w.put("req-b", "b", "one")
			w.capture()
		}, []string{c + " a req-a", c + " b req-b", c + " peer-of-a ", u + " a "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			tt.run(w)
			w.want(tt.want...)
		})
	}
}

// TestTasksWriteAsTheirRequest: what a task does later is its request's
// doing, and leads to a capture.
func TestTasksWriteAsTheirRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.put("req-a", "a", "one")
	w.capture()
	engine := lifecycle.New(lifecycle.Options{})
	engine.Schedule(lifecycle.Task{Key: "a", Kind: "vpc.delete", Origin: lifecycle.OriginFrom(as(t, "req-b")), Run: func(ctx context.Context, _ error) {
		if err := w.st.Delete(ctx, w.vpcs, "a"); err != nil {
			t.Error(err)
		}
	}})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	if err := engine.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	stop()
	<-done
	if n := w.rec.PendingMutations(); n != 1 {
		t.Errorf("pending = %d, want the task's change", n)
	}
	w.capture()
	hist, err := ListHistory(t.Context(), w.raw, "acct-admin")
	if err != nil || len(hist) != 2 || hist[1].ChangeType != ChangeDelete || hist[1].RequestID != "req-b" {
		t.Errorf("history = %+v, %v", hist, err)
	}
}

// TestWritersOfAStore: every kind of write is noted, once it has succeeded,
// and a write that runs is not forgotten.
func TestWritersOfAStore(t *testing.T) {
	t.Parallel()
	w := NewWriters()
	raw := store.NewMemory()
	st, sc := w.Store(raw), store.Scope{Region: "r", ProjectID: "p", Kind: "vpc.vpc"}
	t.Cleanup(func() { _ = raw.Close() })
	no := errors.New("no")
	steps := []struct {
		request string
		write   func(ctx context.Context) error
		fails   bool
	}{
		{"create", func(ctx context.Context) error { _, err := st.Create(ctx, sc, "1", nil); return err }, false},
		{"again", func(ctx context.Context) error { _, err := st.Create(ctx, sc, "1", nil); return err }, true},
		{"swap", func(ctx context.Context) error { _, err := st.CompareAndSwap(ctx, sc, "1", 1, nil); return err }, false},
		{"tx", func(ctx context.Context) error {
			return st.UpdateTx(ctx, func(tx store.Tx) error {
				_, err := tx.Put(sc, "2", nil)
				_, err2 := tx.Append(sc, func(uint64) (string, []byte, error) { return "3", nil, nil })
				return errors.Join(err, err2, tx.Delete(sc, "1"))
			})
		}, false},
		{"rolled-back", func(ctx context.Context) error {
			return st.UpdateTx(ctx, func(tx store.Tx) error { _, err := tx.Put(sc, "4", nil); return errors.Join(err, no) })
		}, true},
	}
	for _, s := range steps {
		if err := s.write(as(t, s.request)); (err != nil) != s.fails {
			t.Fatalf("%s: %v", s.request, err)
		}
	}
	w.lost = false
	read := span{w.now(), w.now()}
	for _, x := range []struct{ change, id, want string }{
		{ChangeCreate, "1", "create"}, {ChangeDelete, "1", "tx"}, {ChangeCreate, "2", "tx"}, {ChangeCreate, "3", "tx"}, {ChangeCreate, "4", ""},
	} {
		if got := w.madeBy(read, x.change, recordIn(sc, x.id), false); got != x.want {
			t.Errorf("%s of %s: %q, want %q", x.change, x.id, got, x.want)
		}
	}
	if len(w.all) != 3 || w.noted != 3+5 || !w.Wrote("tx") || w.Wrote("again") {
		t.Errorf("%d calls of %d notes, asked %v; want those that wrote", len(w.all), w.noted, w.asked)
	}

	// A capture can have found a write that has not ended.
	slow := w.begin(as(t, "slow"))
	slow.note(sc, "5")
	w.captured(w.now(), true, nil)
	if len(w.records) != 1 || len(w.all) != 1 || w.noted != 2 {
		t.Errorf("kept %v, %v; want only slow", w.records, w.all)
	}
	slow.end(true)
	w.captured(w.now(), true, nil)
	if len(w.records)+len(w.all)+len(w.asked)+w.noted != 0 {
		t.Errorf("kept %v, %v, %v, %d", w.records, w.all, w.asked, w.noted)
	}
}

// TestTooManyWrites: past the limit nothing is remembered, and nothing
// guessed, until the next capture.
func TestTooManyWrites(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.put("req-a", "a", "one")
	w.capture()
	w.put("req-b", "a", "two")
	w.rec.writers.noted = maxWrites // as if by many others
	w.put("req-c", "b", "one")
	w.put("req-d", "a", "three")
	w.capture()
	w.put("req-e", "a", "four")
	w.capture()
	w.want(ChangeCreate+" a req-a", ChangeCreate+" b ", ChangeUpdate+" a ", ChangeUpdate+" a req-e")
}

// slowStore runs committed once, between a write and its return.
type slowStore struct {
	store.Store
	committed func()
}

func (s *slowStore) Put(ctx context.Context, sc store.Scope, id string, data []byte) (store.Record, error) {
	rec, err := s.Store.Put(ctx, sc, id, data)
	if fn := s.committed; fn != nil {
		s.committed = nil
		fn()
	}
	return rec, err
}

// TestCaptureFindsAWriteThatHasNotReturned: such a write counts, for this
// capture and for the next.
func TestCaptureFindsAWriteThatHasNotReturned(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.put("req-0", "a", "zero")
	w.capture()
	slow := &slowStore{Store: w.raw}
	w.st = w.rec.writers.Store(slow)
	w.put("req-a", "a", "one")
	slow.committed = w.capture
	w.put("req-b", "a", "two")
	slow.committed = w.capture
	w.put("req-c", "b", "one")
	w.want(ChangeCreate+" a req-0", ChangeCreate+" b req-c", ChangeUpdate+" a ")
}

// TestRecordsOfResources: every type has its records, and names that two
// projects can both use are kept apart.
func TestRecordsOfResources(t *testing.T) {
	t.Parallel()
	for _, info := range inventory.Types() {
		if recordKinds[info.Type] == "" {
			t.Errorf("%s: recordKinds has no kind", info.Type)
		}
	}
	if len(recordKinds) != len(inventory.Types()) || len(resourceKinds) != len(recordKinds) {
		t.Errorf("%d kinds, %d of them different, for %d types", len(recordKinds), len(resourceKinds), len(inventory.Types()))
	}
	w, raw := NewWriters(), store.NewMemory()
	t.Cleanup(func() { _ = raw.Close() })
	for _, project := range []string{"p1", "p2"} {
		if _, err := w.Store(raw).Put(as(t, "req-"+project), store.Scope{Region: "r", ProjectID: project, Kind: "smn.topic"}, "orders", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, project := range []string{"p1", "p2"} {
		if got := w.madeBy(span{w.now(), w.now()}, ChangeCreate, recordOf(inventory.SMNTopics, "r", project, "an-id", "orders"), false); got != "req-"+project {
			t.Errorf("topic of %s: %q", project, got)
		}
	}
}
