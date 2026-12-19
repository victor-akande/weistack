package rms

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"time"

	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/services/obs"
)

// Snapshots (C3b) [user-rms_06_0400]: the account's resources, written
// to the tracker's OBS bucket every SnapshotInterval, then announced
// with SnapshotArchiveCompleted when the tracker also has a topic
// [user-rms_06_0304].

// snapshotPartSize is how many resources one snapshot file holds.
const snapshotPartSize = 2000

const typeSnapshotArchiveCompleted = "SnapshotArchiveCompleted"

type snapshotFile struct {
	SnapshotID   string         `json:"snapshot_id"`
	SnapshotTime string         `json:"snapshot_time"`
	Items        []snapshotItem `json:"items"`
}

type snapshotItem struct {
	Resource  notifiedResource    `json:"resource"`
	Relations []recorder.Relation `json:"relations"`
}

type snapshotDetail struct {
	SnapshotID string   `json:"snapshot_id"`
	RegionID   string   `json:"region_id"`
	BucketName string   `json:"bucket_name"`
	ObjectKeys []string `json:"object_keys"`
}

// snapshotKey is a part's object key, as in Huawei's example:
// RMSLogs/{domain}/Snapshot/{yyyy}/{m}/{d}/{domain}_Snapshot_{region}_ResourceSnapshot_{time}_{id}_part-{n}.json.gz,
// with month and day unpadded. The date and time are UTC.
func snapshotKey(prefix, domain, region, id string, at time.Time, part int) string {
	name := fmt.Sprintf("%s_Snapshot_%s_ResourceSnapshot_%s_%s_part-%d.json.gz",
		domain, region, at.UTC().Format("2006-01-02T150405"), id, part)
	return path.Join(prefix, "RMSLogs", domain, "Snapshot",
		fmt.Sprintf("%d/%d/%d", at.Year(), int(at.Month()), at.Day()), name)
}

// snapshotDue reports whether the account's next snapshot is due: none
// was written, or the last was SnapshotInterval ago.
func (s *Service) snapshotDue(ctx context.Context, account string) (bool, error) {
	c, ok, err := s.rec.DeliveryCursor(ctx, account, recorder.ChannelOBSSnapshot)
	if err != nil || !ok {
		return err == nil, err
	}
	return !s.now().Before(c.UpdatedAt.Add(s.SnapshotInterval)), nil
}

// snapshotRun is a snapshot being written, kept until every part is,
// so a retry writes the same keys again rather than leaving a partial
// snapshot under an ID nothing names (C-046-4).
type snapshotRun struct {
	ID string    `json:"snapshot_id"`
	At time.Time `json:"at"`
}

const recordSnapshotRun = "snapshot-run"

// snapshotAccount writes the account's snapshot when it is due.
func (s *Service) snapshotAccount(ctx context.Context, t recorder.Tracker) error {
	account := t.AccountID
	defer s.lockDelivery(account)()
	t, ok, err := s.rec.GetTracker(ctx, account)
	if err != nil || !ok || t.Channel.OBS == nil {
		return err
	}
	if err := s.flushAnnouncements(ctx, t); err != nil {
		return err
	}
	var run snapshotRun
	resumed, err := s.rec.DeliveryRecord(ctx, account, recordSnapshotRun, &run)
	if err != nil {
		return err
	}
	if !resumed {
		due, err := s.snapshotDue(ctx, account)
		if err != nil || !due {
			return err
		}
	}
	ch := t.Channel.OBS
	if reason := s.agencyRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName, reason)
		return nil
	}
	if !resumed {
		run = snapshotRun{ID: s.IDs.UUID(), At: s.now().UTC()}
		if err := s.rec.SetDeliveryRecord(ctx, account, recordSnapshotRun, run); err != nil {
			return err
		}
	}
	states, err := s.snapshotStates(ctx, account)
	if err != nil {
		return err
	}
	var keys []string
	// Each part is built only when it is written (C-046-3).
	for part, start := 1, 0; start == 0 || start < len(states); part, start = part+1, start+snapshotPartSize {
		end := min(start+snapshotPartSize, len(states))
		items := make([]snapshotItem, 0, end-start)
		for _, st := range states[start:end] {
			rels := st.Resource.Relations
			if rels == nil {
				rels = []recorder.Relation{}
			}
			items = append(items, snapshotItem{Resource: resourceOf(st.Identity, st.Resource, st.Checksum), Relations: rels})
		}
		body, err := gzipJSON(snapshotFile{SnapshotID: run.ID, SnapshotTime: rmsTime(run.At), Items: items})
		if err != nil {
			return err
		}
		key := snapshotKey(ch.BucketPrefix, account, ch.RegionID, run.ID, run.At, part)
		err = s.Objects.WriteObject(ctx, account, ch.BucketName, key, body, "application/gzip", s.KeylessBuckets)
		if reason, refused := bucketRefusal(ch.BucketName, err); refused {
			s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName, reason)
			return nil
		}
		if err != nil {
			return err
		}
		keys = append(keys, key)
		if end == len(states) {
			break
		}
	}
	s.accepted(ctx, account, recorder.ChannelOBSSnapshot)
	notice, err := archiveNotice(typeSnapshotArchiveCompleted, snapshotDetail{SnapshotID: run.ID, RegionID: ch.RegionID, BucketName: ch.BucketName, ObjectKeys: keys})
	if err != nil {
		return err
	}
	if err := s.enqueue(ctx, t, []pendingAnnouncement{notice}); err != nil {
		return err
	}
	if err := s.rec.SetDeliveryCursorAt(ctx, account, recorder.ChannelOBSSnapshot, 0, run.At); err != nil {
		return err
	}
	if err := s.rec.SetDeliveryRecord(ctx, account, recordSnapshotRun, nil); err != nil {
		return err
	}
	return s.flushAnnouncements(ctx, t)
}

// snapshotStates is the account's resources, not deleted ones, in
// snapshot order.
func (s *Service) snapshotStates(ctx context.Context, account string) ([]recorder.StateRecord, error) {
	states, err := s.rec.State(ctx, account)
	if err != nil {
		return nil, err
	}
	states = slices.DeleteFunc(states, func(st recorder.StateRecord) bool { return st.State == recorder.StateDeleted })
	slices.SortFunc(states, func(a, b recorder.StateRecord) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Region, b.Region), cmp.Compare(a.ProjectID, b.ProjectID), cmp.Compare(a.ID, b.ID))
	})
	return states, nil
}

// pendingAnnouncement is an archive message not yet sent; it is kept
// until the topic takes it, so it is sent at least once (C-046-2).
type pendingAnnouncement struct {
	Type   string          `json:"type"`
	Detail json.RawMessage `json:"detail"`
}

const recordAnnouncements = "announcements"

// maxPendingAnnouncements bounds what is kept while the topic refuses,
// about three months of change files for a few types; past it the
// oldest are dropped, with a warning.
const maxPendingAnnouncements = 1000

// archiveNotice is one archive message to queue.
func archiveNotice(typ string, detail any) (pendingAnnouncement, error) {
	raw, err := json.Marshal(detail)
	return pendingAnnouncement{Type: typ, Detail: raw}, err
}

// enqueue stores archive messages for the tracker's topic. Callers
// enqueue before they advance their own cursor, so a crash repeats a
// message rather than losing it (C-047-4). Without a topic nothing is
// kept.
func (s *Service) enqueue(ctx context.Context, t recorder.Tracker, notices []pendingAnnouncement) error {
	if t.Channel.SMN == nil || s.Publisher == nil || len(notices) == 0 {
		return nil
	}
	var pending []pendingAnnouncement
	if _, err := s.rec.DeliveryRecord(ctx, t.AccountID, recordAnnouncements, &pending); err != nil {
		return err
	}
	pending = append(pending, notices...)
	if n := len(pending) - maxPendingAnnouncements; n > 0 {
		s.Logger.WarnContext(ctx, "config archive announcements dropped: the topic has refused them too long",
			"stage", "queueing announcements", "dropped", n)
		pending = pending[n:]
	}
	return s.rec.SetDeliveryRecord(ctx, t.AccountID, recordAnnouncements, pending)
}

// flushAnnouncements sends the queued archive messages in order, keeping
// those not sent for the next capture.
func (s *Service) flushAnnouncements(ctx context.Context, t recorder.Tracker) error {
	var pending []pendingAnnouncement
	ok, err := s.rec.DeliveryRecord(ctx, t.AccountID, recordAnnouncements, &pending)
	if err != nil || !ok {
		return err
	}
	ch := t.Channel.SMN
	if ch == nil || s.Publisher == nil {
		// The topic was removed: nothing left to announce to.
		return s.rec.SetDeliveryRecord(ctx, t.AccountID, recordAnnouncements, nil)
	}
	if reason := s.deliveryRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelSMN, ch.TopicURN, reason)
		return nil
	}
	sent := 0
	for _, p := range pending {
		raw, err := json.Marshal(notification{
			NotificationType: p.Type, NotificationCreationTime: rmsTime(s.now()), DomainID: t.AccountID, Detail: p.Detail,
		})
		if err != nil {
			return err
		}
		if _, err := s.Publisher.Publish(ctx, ch.RegionID, ch.ProjectID, ch.TopicURN, p.Type, string(raw)); err != nil {
			if ctx.Err() == nil {
				s.Logger.WarnContext(ctx, "config file written; announcing it to the topic failed; it is retried after the next capture",
					"stage", "publishing to the topic")
			}
			break
		}
		sent++
	}
	if sent == len(pending) {
		return s.rec.SetDeliveryRecord(ctx, t.AccountID, recordAnnouncements, nil)
	}
	return s.rec.SetDeliveryRecord(ctx, t.AccountID, recordAnnouncements, pending[sent:])
}

func gzipJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// bucketRefusal is the reason a write into bucket was refused, when err
// is one of the bucket's own refusals rather than a failure.
func bucketRefusal(bucket string, err error) (string, bool) {
	switch {
	case errors.Is(err, obs.ErrBucketGone):
		return "bucket " + bucket + " does not exist", true
	case errors.Is(err, obs.ErrNotAccountBucket):
		return "bucket " + bucket + " is not a bucket of the account", true
	case errors.Is(err, obs.ErrBucketKMS):
		return "bucket " + bucket + " encrypts new objects with a KMS key, which WeiStack's Config does not use", true
	}
	return "", false
}
