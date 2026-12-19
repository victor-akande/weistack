package recorder

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/victor-akande/weistack/internal/core/store"
)

// PruneResult counts what one Prune removed.
type PruneResult struct {
	History    int `json:"history"`
	Tombstones int `json:"tombstones"`
	States     int `json:"states"`
}

// Prune deletes every history item, tombstone and deleted-resource state
// record whose stored expires_at has passed (B4: pruning reads only the
// stored expiry, so a later retention change never re-dates old items).
// It covers every account holding recorder data, including accounts whose
// recorder was deleted, whose history stays readable until it expires (A7).
// Deleting records never resets an account's commit_seq: the store keeps a
// bucket's sequence after its records are gone.
func (r *Recorder) Prune(ctx context.Context) (PruneResult, error) {
	now := r.clock.Now().UTC()
	var out PruneResult
	kinds := []struct {
		kind    string
		count   *int
		expired func([]byte) (bool, error)
	}{
		{KindHistory, &out.History, func(raw []byte) (bool, error) {
			var it HistoryItem
			if err := json.Unmarshal(raw, &it); err != nil {
				return false, err
			}
			return expiredAt(&it.ExpiresAt, now), nil
		}},
		{KindTombstone, &out.Tombstones, func(raw []byte) (bool, error) {
			var t Tombstone
			if err := json.Unmarshal(raw, &t); err != nil {
				return false, err
			}
			return expiredAt(&t.ExpiresAt, now), nil
		}},
		{KindState, &out.States, func(raw []byte) (bool, error) {
			var s StateRecord
			if err := json.Unmarshal(raw, &s); err != nil {
				return false, err
			}
			return s.State == StateDeleted && expiredAt(s.ExpiresAt, now), nil
		}},
	}
	for _, k := range kinds {
		scopes, err := r.store.Scopes(ctx, k.kind)
		if err != nil {
			return out, err
		}
		for _, sc := range scopes {
			n, err := pruneScope(ctx, r.store, sc, k.expired)
			if err != nil {
				return out, err
			}
			*k.count += n
		}
	}
	return out, nil
}

func expiredAt(t *time.Time, now time.Time) bool {
	return t != nil && !t.IsZero() && !t.After(now)
}

func pruneScope(ctx context.Context, st store.Store, sc store.Scope, expired func([]byte) (bool, error)) (int, error) {
	n := 0
	err := st.UpdateTx(ctx, func(tx store.Tx) error {
		n = 0
		recs, err := tx.List(sc)
		if err != nil {
			return err
		}
		for _, rec := range recs {
			gone, err := expired(rec.Data)
			if err != nil {
				return fmt.Errorf("recorder: decoding %s/%s: %w", sc, rec.ID, err)
			}
			if !gone {
				continue
			}
			if err := tx.Delete(sc, rec.ID); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
