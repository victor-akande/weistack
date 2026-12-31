package recorder

import (
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// manualClock hands out timers and tickers that fire only when the test
// says so, so the scheduler is tested without real time.
type manualClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*manualTimer
	tickers []*manualTicker
}

type manualTimer struct {
	d       time.Duration
	c       chan time.Time
	stopped bool
}

func (t *manualTimer) C() <-chan time.Time      { return t.c }
func (t *manualTimer) Stop() bool               { t.stopped = true; return true }
func (t *manualTimer) Reset(time.Duration) bool { return true }

type manualTicker struct{ c chan time.Time }

func (t *manualTicker) C() <-chan time.Time { return t.c }
func (t *manualTicker) Stop()               {}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *manualClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &manualTimer{d: d, c: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	return t
}

func (c *manualClock) NewTicker(time.Duration) Ticker {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &manualTicker{c: make(chan time.Time, 1)}
	c.tickers = append(c.tickers, t)
	return t
}

func (c *manualClock) timerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

func (c *manualClock) timer(i int) *manualTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.timers[i]
}

func (c *manualClock) tick() {
	c.mu.Lock()
	t := c.tickers[0]
	c.mu.Unlock()
	t.c <- c.Now()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func startScheduler(t *testing.T, mutate func(*Options)) (*Recorder, *manualClock, *fakeSource, store.Store) {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	clk := &manualClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{snap: CaptureSnapshot{
		Resources:  []inventory.Resource{{Type: inventory.VPCs, ID: "vpc-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	}}
	rec := newTestRecorder(t, st, src, clk, mutate)
	if err := rec.SetTracker(t.Context(), "acct-admin", Tracker{RetentionPeriodInDays: 7, Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); rec.Run(t.Context()) }()
	eventually(t, "the sweep ticker", func() bool {
		clk.mu.Lock()
		defer clk.mu.Unlock()
		return len(clk.tickers) == 1
	})
	return rec, clk, src, st
}

func TestNotifyBurstGivesOneDebouncedCapture(t *testing.T) {
	t.Parallel()
	rec, clk, src, st := startScheduler(t, func(o *Options) { o.DebounceDelay = 750 * time.Millisecond })

	rec.Notify("req-1")
	rec.Notify("req-2")
	rec.Notify("req-3")
	eventually(t, "the debounce timer", func() bool { return clk.timerCount() == 1 })
	if d := clk.timer(0).d; d != 750*time.Millisecond {
		t.Fatalf("debounce timer = %s, want the configured window", d)
	}
	if src.calls.Load() != 0 {
		t.Fatal("captured before the debounce window ended")
	}
	clk.timer(0).c <- clk.Now()
	eventually(t, "one capture in the history", func() bool {
		h, _ := ListHistory(t.Context(), st, "acct-admin")
		return src.calls.Load() == 1 && len(h) == 1
	})

	hist, err := ListHistory(t.Context(), st, "acct-admin")
	if err != nil || len(hist) != 1 {
		t.Fatalf("history = %v, %v; want one CREATE", hist, err)
	}
	if hist[0].RequestID != "" {
		t.Fatalf("request_id = %q, want empty when three mutations triggered the capture (A17)", hist[0].RequestID)
	}
	if clk.timerCount() != 1 {
		t.Fatalf("a burst created %d debounce timers, want 1", clk.timerCount())
	}
}

func TestSingleMutationKeepsItsRequestID(t *testing.T) {
	t.Parallel()
	rec, clk, src, st := startScheduler(t, nil)
	rec.Notify("req-only")
	eventually(t, "the debounce timer", func() bool { return clk.timerCount() == 1 })
	clk.timer(0).c <- clk.Now()
	eventually(t, "one capture in the history", func() bool {
		h, _ := ListHistory(t.Context(), st, "acct-admin")
		return src.calls.Load() == 1 && len(h) == 1
	})
	hist, err := ListHistory(t.Context(), st, "acct-admin")
	if err != nil || len(hist) != 1 || hist[0].RequestID != "req-only" {
		t.Fatalf("history = %+v, %v; want request_id req-only", hist, err)
	}
}

func TestTransitionalResourceSchedulesFollowUp(t *testing.T) {
	t.Parallel()
	rec, clk, src, _ := startScheduler(t, func(o *Options) { o.LifecycleDelay = 3 * time.Second })
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{{Type: inventory.VPCs, ID: "vpc-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1", State: inventory.Processing}},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	rec.Notify("req-1")
	eventually(t, "the debounce timer", func() bool { return clk.timerCount() == 1 })
	clk.timer(0).c <- clk.Now()
	eventually(t, "the follow-up timer", func() bool { return clk.timerCount() == 2 })
	if d := clk.timer(1).d; d != 3*time.Second+FollowUpSlack {
		t.Fatalf("follow-up timer = %s, want lifecycle delay plus %s", d, FollowUpSlack)
	}
	clk.timer(1).c <- clk.Now()
	eventually(t, "the follow-up capture", func() bool { return src.calls.Load() == 2 })
}

func TestSweepCapturesAndPrunes(t *testing.T) {
	t.Parallel()
	_, clk, src, st := startScheduler(t, nil)
	clk.tick()
	eventually(t, "the sweep capture", func() bool { return src.calls.Load() == 1 })
	eventually(t, "a history item", func() bool {
		h, _ := ListHistory(t.Context(), st, "acct-admin")
		return len(h) == 1
	})

	clk.Advance(8 * 24 * time.Hour) // past the 7-day retention
	clk.tick()
	eventually(t, "pruning", func() bool {
		h, _ := ListHistory(t.Context(), st, "acct-admin")
		return len(h) == 0
	})
}

func TestPruneUsesStoredExpiryAndKeepsSequence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{snap: CaptureSnapshot{
		Resources:  []inventory.Resource{{Type: inventory.VPCs, ID: "vpc-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	}}
	rec := newTestRecorder(t, st, src, clk, nil)
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{RetentionPeriodInDays: 7, Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.CaptureAll(ctx); err != nil {
		t.Fatal(err)
	}

	// A longer retention set later does not re-date the stored item (B4).
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{RetentionPeriodInDays: 365, Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(7*24*time.Hour - time.Second)
	if res, err := rec.Prune(ctx); err != nil || res.History != 0 {
		t.Fatalf("prune before expiry = %+v, %v; want nothing pruned", res, err)
	}
	clk.Advance(time.Second) // exactly at expires_at
	res, err := rec.Prune(ctx)
	if err != nil || res.History != 1 {
		t.Fatalf("prune at expiry = %+v, %v; want one history item", res, err)
	}

	// With every item gone, the next item continues the sequence.
	src.set(CaptureSnapshot{KnownTypes: map[inventory.Type]bool{inventory.VPCs: true}})
	if _, err := rec.CaptureAll(ctx); err != nil {
		t.Fatal(err)
	}
	hist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(hist) != 1 || hist[0].ChangeType != ChangeDelete || hist[0].CommitSeq != 2 {
		t.Fatalf("history after prune = %+v, %v; want DELETE with commit_seq 2", hist, err)
	}

	// Deleted-resource state and its tombstone expire on their own dates.
	clk.Advance(366 * 24 * time.Hour)
	res, err = rec.Prune(ctx)
	if err != nil || res.History != 1 || res.Tombstones != 1 || res.States != 1 {
		t.Fatalf("final prune = %+v, %v; want the DELETE item, its tombstone and state", res, err)
	}
}
