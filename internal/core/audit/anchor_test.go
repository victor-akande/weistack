package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// memAnchors is an AnchorStore in memory, as the state database is to
// the log: it outlives the directory.
type memAnchors struct {
	mu    sync.Mutex
	a     Anchor
	ok    bool
	saves int
}

func (m *memAnchors) LoadAnchor(context.Context) (Anchor, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.a, m.ok, nil
}

func (m *memAnchors) SaveAnchor(_ context.Context, a Anchor) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.a, m.ok = a, true
	m.saves++
	return nil
}

func (m *memAnchors) get() (Anchor, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.a, m.ok
}

func (m *memAnchors) set(a Anchor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.a, m.ok = a, true
}

func anchoredOptions(t *testing.T, c *clock) (Options, *memAnchors) {
	t.Helper()
	opts := testOptions(t, c)
	anchors := &memAnchors{}
	opts.Anchors = anchors
	return opts, anchors
}

// closeLog closes l, failing the test on an error.
func closeLog(t *testing.T, l *Log) {
	t.Helper()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// lossOf opens opts and returns the *LossError it fails with.
func lossOf(t *testing.T, opts Options) *LossError {
	t.Helper()
	l, err := Open(opts)
	if err == nil {
		_ = l.Close()
		t.Fatal("Open accepted a log that does not hold its anchored event")
	}
	var lost *LossError
	if !errors.As(err, &lost) {
		t.Fatalf("Open: %v, want a *LossError", err)
	}
	return lost
}

func TestAnchorFollowsTheLog(t *testing.T) {
	t.Parallel()
	opts, anchors := anchoredOptions(t, newClock())
	l := open(t, opts)
	record(t, l, 5)
	closeLog(t, l)

	a, ok := anchors.get()
	rep := verify(t, opts)
	if !ok || a.Seq != rep.LastSeq || a.MAC != anchorMAC(testKey, a.Seq, a.Hash) {
		t.Fatalf("anchor = %+v %v, want the last event %d", a, ok, rep.LastSeq)
	}

	// A sound log reopens with no loss and no new anchoring.
	l = open(t, opts)
	if lost, anchored := systemEvents(t, l, "audit.lost"), systemEvents(t, l, "audit.anchored"); len(lost)+len(anchored) != 0 {
		t.Fatalf("audit.lost %+v, audit.anchored %+v", lost, anchored)
	}
	closeLog(t, l)
}

func TestAnchorRefusesALostLog(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		damage func(t *testing.T, opts Options, anchors *memAnchors)
		reason string
	}{
		{"deleted", func(t *testing.T, opts Options, _ *memAnchors) {
			if err := os.RemoveAll(opts.Dir); err != nil {
				t.Fatal(err)
			}
		}, "the log is gone"},
		{"segments deleted", func(t *testing.T, opts Options, _ *memAnchors) {
			segs, _ := listSegments(opts.Dir)
			for _, s := range segs {
				if err := os.Remove(s.path); err != nil {
					t.Fatal(err)
				}
			}
		}, "the log is gone"},
		{"cut", func(t *testing.T, opts Options, _ *memAnchors) {
			segs, _ := listSegments(opts.Dir)
			last := segs[len(segs)-1].path
			b, err := os.ReadFile(last)
			if err != nil {
				t.Fatal(err)
			}
			// Keep the header, audit.started and its checkpoint: a clean
			// cut, at a line end.
			lines := strings.SplitAfter(string(b), "\n")
			if err := os.WriteFile(last, []byte(strings.Join(lines[:3], "")), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the log ends at event 1"},
		{"rewritten", func(_ *testing.T, _ Options, anchors *memAnchors) {
			// As if the chain were recomputed after an edit: the
			// anchored event's hash is no longer the one on record.
			a, _ := anchors.get()
			anchors.set(newAnchor(testKey, a.Seq, strings.Repeat("0", 64)))
		}, "is not the one anchored"},
		{"forged anchor", func(_ *testing.T, _ Options, anchors *memAnchors) {
			a, _ := anchors.get()
			a.Seq--
			anchors.set(a)
		}, "the anchor's MAC is wrong"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts, anchors := anchoredOptions(t, newClock())
			l := open(t, opts)
			record(t, l, 5)
			closeLog(t, l)
			anchored, _ := anchors.get()

			tt.damage(t, opts, anchors)
			lost := lossOf(t, opts)
			if !strings.Contains(lost.Reason, tt.reason) {
				t.Errorf("reason = %q, want %q", lost.Reason, tt.reason)
			}

			// -audit-accept-loss opens it, records the loss, and anchors
			// what is there now.
			opts.AcceptLoss = true
			l = open(t, opts)
			events := systemEvents(t, l, "audit.lost")
			if len(events) != 1 || !strings.Contains(events[0].Decision.Detail, tt.reason) {
				t.Fatalf("audit.lost = %+v", events)
			}
			closeLog(t, l)
			if a, _ := anchors.get(); a == anchored || a.Seq != verify(t, opts).LastSeq {
				t.Errorf("anchor after the loss = %+v", a)
			}
			opts.AcceptLoss = false
			closeLog(t, open(t, opts))
		})
	}
}

func TestAnchorStartsOnAnUnanchoredLog(t *testing.T) {
	t.Parallel()
	opts, anchors := anchoredOptions(t, newClock())
	// Written as v0.5.0 did, with no anchor.
	unanchored := opts
	unanchored.Anchors = nil
	l := open(t, unanchored)
	record(t, l, 3)
	closeLog(t, l)

	l = open(t, opts)
	events := systemEvents(t, l, "audit.anchored")
	if len(events) != 1 || events[0].Decision.Detail != "last_seq=4" { // audit.started and 3 events
		t.Fatalf("audit.anchored = %+v", events)
	}
	// Anchored at once, before any checkpoint is due.
	if a, ok := anchors.get(); !ok || a.Seq != events[0].Seq {
		t.Fatalf("anchor = %+v %v, want event %d", a, ok, events[0].Seq)
	}
	closeLog(t, l)
}

func TestAnchorBeforeThePrunedSegment(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts, anchors := anchoredOptions(t, c)
	l := open(t, opts)
	record(t, l, 2)
	c.Add(14 * time.Hour) // past UTC midnight: the next event rotates
	record(t, l, 1)
	closeLog(t, l)
	segs, _ := listSegments(opts.Dir)
	if len(segs) != 2 {
		t.Fatalf("segments = %+v", segs)
	}

	// The anchor of the rotation's checkpoint, the last event of the
	// first segment, which retention then deleted: the second segment
	// still chains to it.
	t1, err := readTail(segs[0].path)
	if err != nil {
		t.Fatal(err)
	}
	anchors.set(newAnchor(testKey, t1.last.Seq, t1.last.Hash))
	if err := os.Remove(segs[0].path); err != nil {
		t.Fatal(err)
	}
	closeLog(t, open(t, opts))

	// An anchor further back than that is lost.
	anchors.set(newAnchor(testKey, t1.last.Seq-1, t1.last.PrevHash))
	if lost := lossOf(t, opts); !strings.Contains(lost.Reason, "the log starts at event") {
		t.Errorf("reason = %q", lost.Reason)
	}
}

func TestCheckpointOnTime(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts, anchors := anchoredOptions(t, c)
	l := open(t, opts)
	start, _ := anchors.get()
	record(t, l, 1)
	c.Add(checkpointAfter)
	// The writer checks at its next fsync tick.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if a, _ := anchors.get(); a.Seq > start.Seq {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no checkpoint %v after the last one: anchor still %+v", checkpointAfter, start)
		}
		time.Sleep(10 * time.Millisecond)
	}
	closeLog(t, l)
	if rep := verify(t, opts); rep.Checkpoints != 2 { // at start, then on time; nothing new at close
		t.Errorf("checkpoints = %d", rep.Checkpoints)
	}
}

func TestVerifyNeedsPruningToExplainALateStart(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	l := open(t, opts)
	for range 3 { // a segment a day
		record(t, l, 2)
		c.Add(24 * time.Hour)
	}
	closeLog(t, l)
	segs, _ := listSegments(opts.Dir)
	if err := os.Remove(segs[0].path); err != nil {
		t.Fatal(err)
	}
	_, err := Verify(opts.Dir, testKey)
	var te *TamperError
	if !errors.As(err, &te) || te.Seq != segs[1].first || !strings.Contains(te.Reason, "no audit.pruned") {
		t.Fatalf("Verify = %v, want tampered at %d", err, segs[1].first)
	}
	if _, err := os.Stat(filepath.Join(opts.Dir, segName(segs[1].first))); err != nil {
		t.Fatal(err)
	}
}
