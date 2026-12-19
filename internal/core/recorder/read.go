package recorder

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Snapshot is a live inventory resource in the recorded form, with the
// project and enterprise project names a capture would give it. Config's
// all-resources API shows live resources through it, so they look the
// same as recorded ones.
func (r *Recorder) Snapshot(item inventory.Resource) ResourceSnapshot {
	return r.snapshotFromResource(item)
}

// Checksum is the checksum a capture would record for the snapshot in the
// given state, over the recorder's current field set.
func (r *Recorder) Checksum(snap ResourceSnapshot, state string) (string, error) {
	return ComputeChecksum(snap, state, r.checksumFields)
}

// State returns the account's recorded resources.
func (r *Recorder) State(ctx context.Context, accountID string) ([]StateRecord, error) {
	return ListState(ctx, r.store, accountID)
}

// History returns the account's history items in commit_seq order.
func (r *Recorder) History(ctx context.Context, accountID string) ([]HistoryItem, error) {
	return ListHistory(ctx, r.store, accountID)
}

// Recorded reports whether the account has ever had a recorder: it has
// one now, or recorded state or history remains from one (A7).
func (r *Recorder) Recorded(ctx context.Context, accountID string) (bool, error) {
	if _, ok, err := r.GetTracker(ctx, accountID); err != nil || ok {
		return ok, err
	}
	for _, sc := range []store.Scope{stateScope(accountID), historyScope(accountID)} {
		recs, err := r.store.List(ctx, sc)
		if err != nil {
			return false, err
		}
		if len(recs) > 0 {
			return true, nil
		}
	}
	return false, nil
}
