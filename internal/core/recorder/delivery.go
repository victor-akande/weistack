package recorder

import (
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
	raw, err := json.Marshal(DeliveryCursor{RecordVersion: RecordVersion, CommitSeq: seq, UpdatedAt: r.clock.Now().UTC()})
	if err != nil {
		return err
	}
	_, err = r.store.Put(ctx, deliveryScope(accountID), channel, raw)
	return err
}

// TopCommitSeq returns the commit_seq of the account's newest history
// item, or 0 when it has none.
func (r *Recorder) TopCommitSeq(ctx context.Context, accountID string) (uint64, error) {
	items, err := ListHistory(ctx, r.store, accountID)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	return items[len(items)-1].CommitSeq, nil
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
