package recorder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/victor-akande/weistack/internal/core/store"
)

// Store kinds for the resource recorder (C1: new store kinds only; no
// migration of existing data). State, history, and tombstone scopes are
// per account (Scope{Region: store.Global, ProjectID: accountID, Kind: ...}).
const (
	KindTracker   = "rms.tracker"
	KindState     = "rms.state"
	KindHistory   = "rms.history"
	KindTombstone = "rms.tombstone"
)

func trackerScope() store.Scope {
	return store.Scope{Region: store.Global, ProjectID: store.Global, Kind: KindTracker}
}

func stateScope(accountID string) store.Scope {
	return store.Scope{Region: store.Global, ProjectID: accountID, Kind: KindState}
}

func historyScope(accountID string) store.Scope {
	return store.Scope{Region: store.Global, ProjectID: accountID, Kind: KindHistory}
}

func tombstoneScope(accountID string) store.Scope {
	return store.Scope{Region: store.Global, ProjectID: accountID, Kind: KindTombstone}
}

// SetTracker stores or replaces the recorder configuration for accountID.
func SetTracker(ctx context.Context, st store.Store, accountID string, t Tracker) error {
	if accountID == "" {
		return errors.New("recorder: account ID is required")
	}
	t.RecordVersion = RecordVersion
	t.AccountID = accountID
	if t.RetentionPeriodInDays <= 0 {
		t.RetentionPeriodInDays = DefaultRetentionDays
	}
	if t.Selector.ResourceTypes == nil {
		t.Selector.ResourceTypes = []string{}
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("recorder: encoding tracker: %w", err)
	}
	_, err = st.Put(ctx, trackerScope(), accountID, raw)
	return err
}

// GetTracker returns the recorder configuration for accountID, or false if none
// is stored.
func GetTracker(ctx context.Context, st store.Store, accountID string) (Tracker, bool, error) {
	if accountID == "" {
		return Tracker{}, false, nil
	}
	rec, err := st.Get(ctx, trackerScope(), accountID)
	if errors.Is(err, store.ErrNotFound) {
		return Tracker{}, false, nil
	}
	if err != nil {
		return Tracker{}, false, err
	}
	var t Tracker
	if err := json.Unmarshal(rec.Data, &t); err != nil {
		return Tracker{}, false, fmt.Errorf("recorder: decoding tracker %q: %w", accountID, err)
	}
	return t, true, nil
}

// DeleteTracker removes the recorder configuration for accountID. Existing
// state, history, and tombstones stay readable until retention prunes them (A7).
func DeleteTracker(ctx context.Context, st store.Store, accountID string) error {
	if accountID == "" {
		return store.ErrNotFound
	}
	return st.Delete(ctx, trackerScope(), accountID)
}

// ListTrackers returns every stored account tracker, sorted by AccountID.
func ListTrackers(ctx context.Context, st store.Store) ([]Tracker, error) {
	recs, err := st.List(ctx, trackerScope())
	if err != nil {
		return nil, err
	}
	out := make([]Tracker, 0, len(recs))
	for _, rec := range recs {
		var t Tracker
		if err := json.Unmarshal(rec.Data, &t); err != nil {
			return nil, fmt.Errorf("recorder: decoding tracker %q: %w", rec.ID, err)
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AccountID < out[j].AccountID })
	return out, nil
}

// ListState returns all recorded StateRecords for accountID.
func ListState(ctx context.Context, st store.Store, accountID string) ([]StateRecord, error) {
	recs, err := st.List(ctx, stateScope(accountID))
	if err != nil {
		return nil, err
	}
	out := make([]StateRecord, 0, len(recs))
	for _, rec := range recs {
		var sr StateRecord
		if err := json.Unmarshal(rec.Data, &sr); err != nil {
			return nil, fmt.Errorf("recorder: decoding state %q: %w", rec.ID, err)
		}
		out = append(out, sr)
	}
	return out, nil
}

// GetState returns the StateRecord for accountID and stateKey, or false if
// absent.
func GetState(ctx context.Context, st store.Store, accountID, stateKey string) (StateRecord, bool, error) {
	rec, err := st.Get(ctx, stateScope(accountID), stateKey)
	if errors.Is(err, store.ErrNotFound) {
		return StateRecord{}, false, nil
	}
	if err != nil {
		return StateRecord{}, false, err
	}
	var sr StateRecord
	if err := json.Unmarshal(rec.Data, &sr); err != nil {
		return StateRecord{}, false, fmt.Errorf("recorder: decoding state %q: %w", stateKey, err)
	}
	return sr, true, nil
}

// ListHistory returns all recorded HistoryItems for accountID in ascending
// commit_seq order.
func ListHistory(ctx context.Context, st store.Store, accountID string) ([]HistoryItem, error) {
	recs, err := st.List(ctx, historyScope(accountID))
	if err != nil {
		return nil, err
	}
	out := make([]HistoryItem, 0, len(recs))
	for _, rec := range recs {
		var item HistoryItem
		if err := json.Unmarshal(rec.Data, &item); err != nil {
			return nil, fmt.Errorf("recorder: decoding history %q: %w", rec.ID, err)
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CommitSeq < out[j].CommitSeq })
	return out, nil
}

// ListTombstones returns all recorded Tombstones for accountID.
func ListTombstones(ctx context.Context, st store.Store, accountID string) ([]Tombstone, error) {
	recs, err := st.List(ctx, tombstoneScope(accountID))
	if err != nil {
		return nil, err
	}
	out := make([]Tombstone, 0, len(recs))
	for _, rec := range recs {
		var tomb Tombstone
		if err := json.Unmarshal(rec.Data, &tomb); err != nil {
			return nil, fmt.Errorf("recorder: decoding tombstone %q: %w", rec.ID, err)
		}
		out = append(out, tomb)
	}
	return out, nil
}

// AccountBatch holds the state, history, and tombstone writes for a single
// account to be committed atomically in one transaction (B5).
type AccountBatch struct {
	StatePuts     []StateRecord
	HistoryItems  []HistoryItem
	TombstonePuts []Tombstone
}

// CommitBatch writes batch for accountID in a single Store.UpdateTx
// transaction. Each HistoryItem's CommitSeq is allocated from the account's
// history bucket sequence (bbolt Bucket.NextSequence) inside that same
// transaction so a failed commit leaves neither partial writes nor sequence
// gaps (B5).
func CommitBatch(ctx context.Context, st store.Store, accountID string, batch AccountBatch) ([]HistoryItem, error) {
	if accountID == "" {
		return nil, errors.New("recorder: account ID is required")
	}
	if len(batch.StatePuts) == 0 && len(batch.HistoryItems) == 0 && len(batch.TombstonePuts) == 0 {
		return nil, nil
	}
	var committed []HistoryItem
	err := st.UpdateTx(ctx, func(tx store.Tx) error {
		var err error
		committed, err = writeAccountBatch(tx, accountID, batch)
		return err
	})
	if err != nil {
		return nil, err
	}
	return committed, nil
}

func writeAccountBatch(tx store.Tx, accountID string, batch AccountBatch) ([]HistoryItem, error) {
	sScope := stateScope(accountID)
	for _, sr := range batch.StatePuts {
		sr.RecordVersion = RecordVersion
		raw, err := json.Marshal(sr)
		if err != nil {
			return nil, fmt.Errorf("recorder: encoding state %s: %w", sr.StateKey(), err)
		}
		if _, err := tx.Put(sScope, sr.StateKey(), raw); err != nil {
			return nil, err
		}
	}

	tScope := tombstoneScope(accountID)
	for _, tomb := range batch.TombstonePuts {
		tomb.RecordVersion = RecordVersion
		raw, err := json.Marshal(tomb)
		if err != nil {
			return nil, fmt.Errorf("recorder: encoding tombstone %s: %w", TombstoneKey(tomb.Identity), err)
		}
		if _, err := tx.Put(tScope, TombstoneKey(tomb.Identity), raw); err != nil {
			return nil, err
		}
	}

	hScope := historyScope(accountID)
	committed := make([]HistoryItem, 0, len(batch.HistoryItems))
	for _, item := range batch.HistoryItems {
		item.RecordVersion = RecordVersion
		_, err := tx.Append(hScope, func(seq uint64) (string, []byte, error) {
			item.CommitSeq = seq
			raw, err := json.Marshal(item)
			if err != nil {
				return "", nil, fmt.Errorf("recorder: encoding history seq %d: %w", seq, err)
			}
			return HistoryKey(seq), raw, nil
		})
		if err != nil {
			return nil, err
		}
		committed = append(committed, item)
	}
	return committed, nil
}
