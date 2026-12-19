package recorder

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/store"
)

// failNextCommitStore wraps a Store and aborts the next UpdateTx callback
// right after the inner callback finishes writing, simulating a crash or
// failed commit mid-way (B5).
type failNextCommitStore struct {
	store.Store
	mu       sync.Mutex
	failNext bool
}

var errSimulatedCommit = errors.New("simulated commit failure")

func (f *failNextCommitStore) UpdateTx(ctx context.Context, fn func(store.Tx) error) error {
	return f.Store.UpdateTx(ctx, func(tx store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		f.mu.Lock()
		fail := f.failNext
		f.failNext = false
		f.mu.Unlock()
		if fail {
			return errSimulatedCommit
		}
		return nil
	})
}

func makeBatch(accountID, id, genID string, now time.Time) AccountBatch {
	ident := Identity{
		AccountID:    accountID,
		Provider:     "vpc",
		Type:         "vpcs",
		Region:       "ap-southeast-1",
		ProjectID:    "0123456789abcdef0123456789abcdef",
		ID:           id,
		GenerationID: genID,
	}
	snap := ResourceSnapshot{Name: id, EpID: "0"}
	sum, _ := ComputeChecksum(snap, StateNormal, DefaultChecksumFields)
	exp := now.Add(30 * 24 * time.Hour)
	return AccountBatch{
		StatePuts: []StateRecord{{
			RecordVersion:  RecordVersion,
			Identity:       ident,
			Checksum:       sum,
			ChecksumFields: ChecksumFieldsCopy(),
			State:          StateNormal,
			RetentionDays:  30,
			Resource:       snap,
		}},
		HistoryItems: []HistoryItem{{
			RecordVersion: RecordVersion,
			Identity:      ident,
			CaptureTime:   now.UnixMilli(),
			ChangeType:    ChangeCreate,
			Source:        SourceCapture,
			Checksum:      sum,
			Resource:      snap,
			ExpiresAt:     exp,
			RetentionDays: 30,
		}},
	}
}

func eachTestStore(t *testing.T, fn func(t *testing.T, st store.Store)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemory()
		t.Cleanup(func() { _ = st.Close() })
		fn(t, st)
	})
	t.Run("bolt", func(t *testing.T) {
		t.Parallel()
		st, err := store.OpenBolt(filepath.Join(t.TempDir(), "weistack.db"))
		if err != nil {
			t.Fatalf("OpenBolt: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		fn(t, st)
	})
}

// TestB5FailedCommitLeavesNoGap verifies that an aborted write transaction
// rolls back state, tombstones, history, and the bucket sequence so the next
// committed item starts at lastCommitted + 1 (B5).
func TestB5FailedCommitLeavesNoGap(t *testing.T) {
	t.Parallel()
	eachTestStore(t, func(t *testing.T, base store.Store) {
		ctx := t.Context()
		const acct = "acct-b5-gap"
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)

		fs := &failNextCommitStore{Store: base}

		// First commit succeeds -> commit_seq 1 and 2.
		b1 := makeBatch(acct, "vpc-1", "gen-1", now)
		b1.HistoryItems = append(b1.HistoryItems, makeBatch(acct, "vpc-2", "gen-2", now).HistoryItems[0])
		committed, err := CommitBatch(ctx, fs, acct, b1)
		if err != nil {
			t.Fatalf("first CommitBatch: %v", err)
		}
		if len(committed) != 2 || committed[0].CommitSeq != 1 || committed[1].CommitSeq != 2 {
			t.Fatalf("first commit seqs = %+v, want 1, 2", committed)
		}

		// Second commit aborts mid-way after writing 3 items into the tx.
		fs.failNext = true
		b2 := makeBatch(acct, "vpc-aborted", "gen-aborted", now)
		b2.HistoryItems = append(b2.HistoryItems, b2.HistoryItems[0], b2.HistoryItems[0])
		b2.TombstonePuts = []Tombstone{{
			RecordVersion: RecordVersion,
			Identity:      b2.StatePuts[0].Identity,
			DeletedAt:     now,
			ExpiresAt:     now.Add(24 * time.Hour),
			RetentionDays: 1,
		}}
		if _, err := CommitBatch(ctx, fs, acct, b2); !errors.Is(err, errSimulatedCommit) {
			t.Fatalf("aborted CommitBatch err = %v, want %v", err, errSimulatedCommit)
		}

		// Aborted state and tombstone must not be visible.
		if _, ok, err := GetState(ctx, base, acct, b2.StatePuts[0].StateKey()); err != nil || ok {
			t.Fatalf("aborted state leaked: ok=%v err=%v", ok, err)
		}
		if tombs, err := ListTombstones(ctx, base, acct); err != nil || len(tombs) != 0 {
			t.Fatalf("aborted tombstone leaked: %v, %v", tombs, err)
		}

		// Third commit succeeds and must start at commit_seq 3 (no gap!).
		b3 := makeBatch(acct, "vpc-3", "gen-3", now)
		committed, err = CommitBatch(ctx, fs, acct, b3)
		if err != nil {
			t.Fatalf("third CommitBatch: %v", err)
		}
		if len(committed) != 1 || committed[0].CommitSeq != 3 {
			t.Fatalf("third commit seq = %+v, want 3 (last committed 2 + 1)", committed)
		}

		hist, err := ListHistory(ctx, base, acct)
		if err != nil {
			t.Fatalf("ListHistory: %v", err)
		}
		if len(hist) != 3 || hist[0].CommitSeq != 1 || hist[1].CommitSeq != 2 || hist[2].CommitSeq != 3 {
			t.Fatalf("persisted history seqs = %v, want [1 2 3]", seqsOf(hist))
		}
	})
}

// TestB5ConcurrentWritesUniqueGapFree verifies that concurrent writers on one
// account serialize and produce unique, gap-free commit sequences (B5).
func TestB5ConcurrentWritesUniqueGapFree(t *testing.T) {
	t.Parallel()
	eachTestStore(t, func(t *testing.T, st store.Store) {
		ctx := t.Context()
		const (
			acct       = "acct-b5-concurrent"
			goroutines = 4
			perWorker  = 10
		)
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)

		var wg sync.WaitGroup
		errs := make(chan error, goroutines*perWorker)
		for g := range goroutines {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for i := range perWorker {
					b := makeBatch(acct, "vpc", "gen", now)
					b.StatePuts[0].ID = HistoryKey(uint64(worker*100 + i))
					b.HistoryItems[0].ID = b.StatePuts[0].ID
					if _, err := CommitBatch(ctx, st, acct, b); err != nil {
						errs <- err
					}
				}
			}(g)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent CommitBatch: %v", err)
		}

		hist, err := ListHistory(ctx, st, acct)
		if err != nil {
			t.Fatalf("ListHistory: %v", err)
		}
		wantTotal := goroutines * perWorker
		if len(hist) != wantTotal {
			t.Fatalf("history len = %d, want %d", len(hist), wantTotal)
		}
		seqs := seqsOf(hist)
		slices.Sort(seqs)
		for i, s := range seqs {
			if want := uint64(i + 1); s != want {
				t.Fatalf("seqs[%d] = %d, want %d (seqs=%v)", i, s, want, seqs)
			}
		}
	})
}

// TestB5SequenceContinuesAfterRestart verifies that closing and reopening a
// Bolt store continues commit_seq monotonically without duplicates or gaps (B5).
func TestB5SequenceContinuesAfterRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const acct = "acct-b5-restart"
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "weistack.db")

	st, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt: %v", err)
	}
	b1 := makeBatch(acct, "vpc-1", "gen-1", now)
	b1.HistoryItems = append(b1.HistoryItems, makeBatch(acct, "vpc-2", "gen-2", now).HistoryItems[0])
	if _, err := CommitBatch(ctx, st, acct, b1); err != nil {
		t.Fatalf("CommitBatch before restart: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenBolt: %v", err)
	}
	defer reopened.Close()

	committed, err := CommitBatch(ctx, reopened, acct, makeBatch(acct, "vpc-3", "gen-3", now))
	if err != nil {
		t.Fatalf("CommitBatch after restart: %v", err)
	}
	if len(committed) != 1 || committed[0].CommitSeq != 3 {
		t.Fatalf("commit_seq after restart = %+v, want 3", committed)
	}
	hist, err := ListHistory(ctx, reopened, acct)
	if err != nil {
		t.Fatalf("ListHistory: %v", err)
	}
	if got := seqsOf(hist); !slices.Equal(got, []uint64{1, 2, 3}) {
		t.Fatalf("history seqs after restart = %v, want [1 2 3]", got)
	}
}

func TestTrackerCRUDAndPerAccountIsolation(t *testing.T) {
	t.Parallel()
	eachTestStore(t, func(t *testing.T, st store.Store) {
		ctx := t.Context()
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)

		if _, ok, err := GetTracker(ctx, st, "acct-1"); err != nil || ok {
			t.Fatalf("GetTracker empty = %v, %v; want false, nil", ok, err)
		}
		if err := SetTracker(ctx, st, "acct-1", Tracker{
			AgencyName:            "rms_tracker_agency",
			RetentionPeriodInDays: 90,
			Selector:              TrackerSelector{AllSupported: true},
			UpdatedAt:             now,
		}); err != nil {
			t.Fatalf("SetTracker acct-1: %v", err)
		}
		if err := SetTracker(ctx, st, "acct-2", Tracker{
			Selector:  TrackerSelector{ResourceTypes: []string{"vpc.vpcs"}},
			UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SetTracker acct-2: %v", err)
		}

		tr1, ok, err := GetTracker(ctx, st, "acct-1")
		if err != nil || !ok || tr1.RetentionPeriodInDays != 90 || tr1.RecordVersion != RecordVersion {
			t.Fatalf("GetTracker acct-1 = %+v, %v, %v", tr1, ok, err)
		}
		tr2, ok, err := GetTracker(ctx, st, "acct-2")
		if err != nil || !ok || tr2.RetentionPeriodInDays != DefaultRetentionDays {
			t.Fatalf("GetTracker acct-2 = %+v, %v, %v", tr2, ok, err)
		}

		all, err := ListTrackers(ctx, st)
		if err != nil || len(all) != 2 || all[0].AccountID != "acct-1" || all[1].AccountID != "acct-2" {
			t.Fatalf("ListTrackers = %+v, %v", all, err)
		}

		// Commit sequences are independent per account.
		c1, err := CommitBatch(ctx, st, "acct-1", makeBatch("acct-1", "v1", "g1", now))
		if err != nil || c1[0].CommitSeq != 1 {
			t.Fatalf("acct-1 commit = %+v, %v", c1, err)
		}
		c2, err := CommitBatch(ctx, st, "acct-2", makeBatch("acct-2", "v1", "g1", now))
		if err != nil || c2[0].CommitSeq != 1 {
			t.Fatalf("acct-2 commit = %+v, %v", c2, err)
		}

		if err := DeleteTracker(ctx, st, "acct-1"); err != nil {
			t.Fatalf("DeleteTracker: %v", err)
		}
		if _, ok, err := GetTracker(ctx, st, "acct-1"); err != nil || ok {
			t.Fatalf("GetTracker after delete = %v, %v", ok, err)
		}
		// Deleting tracker leaves existing history intact (A7).
		if hist, err := ListHistory(ctx, st, "acct-1"); err != nil || len(hist) != 1 {
			t.Fatalf("history after DeleteTracker = %v, %v", hist, err)
		}
	})
}

func seqsOf(items []HistoryItem) []uint64 {
	out := make([]uint64, len(items))
	for i, it := range items {
		out[i] = it.CommitSeq
	}
	return out
}
