package recorder

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/victor-akande/weistack/internal/core/store"
)

// KindDelivery holds each account's delivery cursors (C3a): an add-only
// store kind, so data from earlier releases needs no migration.
const KindDelivery = "rms.delivery"

// Delivery channels with a cursor of their own.
const (
	ChannelSMN = "smn"
	// ChannelOBSSnapshot's cursor holds when the last snapshot was
	// written (UpdatedAt); its commit_seq is unused.
	ChannelOBSSnapshot = "obs-snapshot"
	// ChannelOBSChunk's cursor is the last history item written to a
	// change file, and when that file was written.
	ChannelOBSChunk = "obs-chunk"
)

func deliveryScope(accountID string) store.Scope {
	return store.Scope{Region: store.Global, ProjectID: accountID, Kind: KindDelivery}
}

// DeliveryCursor is the commit_seq of the last history item a channel
// delivered for an account. Items after it are still to be delivered.
type DeliveryCursor struct {
	RecordVersion int       `json:"record_version"`
	CommitSeq     uint64    `json:"commit_seq"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DeliveryCursor returns the account's cursor for channel, if it has one.
func (r *Recorder) DeliveryCursor(ctx context.Context, accountID, channel string) (DeliveryCursor, bool, error) {
	rec, err := r.store.Get(ctx, deliveryScope(accountID), channel)
	if errors.Is(err, store.ErrNotFound) {
		return DeliveryCursor{}, false, nil
	}
	if err != nil {
		return DeliveryCursor{}, false, err
	}
	var c DeliveryCursor
	if err := json.Unmarshal(rec.Data, &c); err != nil {
		return DeliveryCursor{}, false, fmt.Errorf("recorder: decoding delivery cursor %s/%s: %w", accountID, channel, err)
	}
	return c, true, nil
}

// SetDeliveryCursor stores the account's cursor for channel.
func (r *Recorder) SetDeliveryCursor(ctx context.Context, accountID, channel string, seq uint64) error {
	return r.SetDeliveryCursorAt(ctx, accountID, channel, seq, r.clock.Now())
}

// SetDeliveryCursorAt is SetDeliveryCursor with the time it records,
// for a channel whose schedule runs on its caller's clock (snapshots).
func (r *Recorder) SetDeliveryCursorAt(ctx context.Context, accountID, channel string, seq uint64, at time.Time) error {
	raw, err := json.Marshal(DeliveryCursor{RecordVersion: RecordVersion, CommitSeq: seq, UpdatedAt: at.UTC()})
	if err != nil {
		return err
	}
	_, err = r.store.Put(ctx, deliveryScope(accountID), channel, raw)
	return err
}

// TopCommitSeq returns the commit_seq of the account's newest history
// item, or 0 when it has none.
func (r *Recorder) TopCommitSeq(ctx context.Context, accountID string) (uint64, error) {
	return r.topCommitSeqByKey(ctx, accountID)
}

// SetTrackerFrom stores the account's tracker and, when reset is set,
// first moves channel's cursor to the account's newest history item. Both
// happen under the account's capture lock, so no capture commits between
// reading the newest item and storing the tracker: a change is either
// before the boundary, and not sent, or after it, and sent (C-042-1).
func (r *Recorder) SetTrackerFrom(ctx context.Context, accountID string, t Tracker, channel string, reset bool) error {
	lock := r.accountLock(accountID)
	lock.Lock()
	defer lock.Unlock()
	if reset {
		top, err := r.TopCommitSeq(ctx, accountID)
		if err != nil {
			return err
		}
		if err := r.SetDeliveryCursor(ctx, accountID, channel, top); err != nil {
			return err
		}
	}
	return r.SetTracker(ctx, accountID, t)
}

// HistoryAfter returns up to limit of the account's history items after
// commit_seq after, oldest first. Older records are skipped by key,
// without decoding them (C-042-3).
func (r *Recorder) HistoryAfter(ctx context.Context, accountID string, after uint64, limit int) ([]HistoryItem, error) {
	recs, err := r.store.List(ctx, historyScope(accountID))
	if err != nil {
		return nil, err
	}
	floor := HistoryKey(after)
	var out []HistoryItem
	for _, rec := range recs {
		if rec.ID <= floor {
			continue
		}
		var item HistoryItem
		if err := json.Unmarshal(rec.Data, &item); err != nil {
			return nil, fmt.Errorf("recorder: decoding history %q: %w", rec.ID, err)
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b HistoryItem) int { return cmp.Compare(a.CommitSeq, b.CommitSeq) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// topCommitSeqByKey reads the newest commit_seq from the keys alone:
// history keys are zero-padded, so the greatest key is the newest item.
func (r *Recorder) topCommitSeqByKey(ctx context.Context, accountID string) (uint64, error) {
	recs, err := r.store.List(ctx, historyScope(accountID))
	if err != nil || len(recs) == 0 {
		return 0, err
	}
	top := ""
	for _, rec := range recs {
		if rec.ID > top {
			top = rec.ID
		}
	}
	var seq uint64
	if _, err := fmt.Sscanf(top, "%d", &seq); err != nil {
		return 0, fmt.Errorf("recorder: history key %q: %w", top, err)
	}
	return seq, nil
}

// Trackers returns every account's tracker.
func (r *Recorder) Trackers(ctx context.Context) ([]Tracker, error) {
	return ListTrackers(ctx, r.store)
}

// OnCapture registers f to run after every successful capture of all
// accounts, from the triggers, the sweep or the admin endpoint. Delivery
// uses it; f must not fail the capture, so it returns nothing.
func (r *Recorder) OnCapture(f func(ctx context.Context)) {
	r.hookMu.Lock()
	defer r.hookMu.Unlock()
	r.hooks = append(r.hooks, f)
}

func (r *Recorder) runHooks(ctx context.Context) {
	r.hookMu.Lock()
	hooks := slices.Clone(r.hooks)
	r.hookMu.Unlock()
	for _, f := range hooks {
		f(ctx)
	}
}

// DeliveryRecord returns a delivery's own record under name, such as a
// snapshot in progress or announcements still to send (C-046-2, 4).
func (r *Recorder) DeliveryRecord(ctx context.Context, accountID, name string, v any) (bool, error) {
	rec, err := r.store.Get(ctx, deliveryScope(accountID), "record/"+name)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(rec.Data, v); err != nil {
		return false, fmt.Errorf("recorder: decoding delivery record %s/%s: %w", accountID, name, err)
	}
	return true, nil
}

// SetDeliveryRecord stores v as the delivery record name; nil deletes it.
func (r *Recorder) SetDeliveryRecord(ctx context.Context, accountID, name string, v any) error {
	if v == nil {
		err := r.store.Delete(ctx, deliveryScope(accountID), "record/"+name)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = r.store.Put(ctx, deliveryScope(accountID), "record/"+name, raw)
	return err
}
