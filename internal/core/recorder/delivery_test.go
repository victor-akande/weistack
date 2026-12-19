package recorder

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TestRunDeliversAtStart: hooks run once when Run starts, before any
// capture, so what a previous run could not deliver goes out (C-042-2).
func TestRunDeliversAtStart(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	clk := &manualClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{snap: CaptureSnapshot{KnownTypes: map[inventory.Type]bool{inventory.VPCs: true}}}
	rec := newTestRecorder(t, st, src, clk, nil)
	rec.OnCapture(func(context.Context) { calls.Add(1) })
	go rec.Run(t.Context())
	eventually(t, "the start-up delivery", func() bool { return calls.Load() == 1 })
	if src.calls.Load() != 0 {
		t.Fatal("start-up delivery captured; it must only deliver")
	}
}

// TestHistoryAfterAndTop: items after a commit_seq, oldest first, at
// most limit; the newest commit_seq from the keys.
func TestHistoryAfterAndTop(t *testing.T) {
	t.Parallel()
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	rec := newTestRecorder(t, st, &fakeSource{}, &manualClock{}, nil)
	ctx := t.Context()
	if top, err := rec.TopCommitSeq(ctx, "a"); err != nil || top != 0 {
		t.Fatalf("empty top = %d, %v", top, err)
	}
	var batch AccountBatch
	for i := range 12 {
		batch.HistoryItems = append(batch.HistoryItems, HistoryItem{
			Identity: Identity{AccountID: "a", Provider: "vpc", Type: "vpcs", ID: fmt.Sprintf("vpc-%d", i)}, ChangeType: ChangeCreate,
		})
	}
	if _, err := CommitBatch(ctx, st, "a", batch); err != nil {
		t.Fatal(err)
	}
	top, err := rec.TopCommitSeq(ctx, "a")
	if err != nil || top != 12 {
		t.Fatalf("top = %d, %v; want 12", top, err)
	}
	got, err := rec.HistoryAfter(ctx, "a", 9, 0)
	if err != nil || len(got) != 3 || got[0].CommitSeq != 10 || got[2].CommitSeq != 12 {
		t.Fatalf("after 9 = %+v, %v", got, err)
	}
	got, err = rec.HistoryAfter(ctx, "a", 0, 5)
	if err != nil || len(got) != 5 || got[0].CommitSeq != 1 || got[4].CommitSeq != 5 {
		t.Fatalf("first 5 = %+v, %v", got, err)
	}
}
