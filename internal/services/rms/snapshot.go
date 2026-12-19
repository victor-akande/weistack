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

// snapshotAccount writes the account's snapshot when it is due.
func (s *Service) snapshotAccount(ctx context.Context, t recorder.Tracker) error {
	account := t.AccountID
	defer s.lockDelivery(account)()
	t, ok, err := s.rec.GetTracker(ctx, account)
	if err != nil || !ok || t.Channel.OBS == nil {
		return err
	}
	due, err := s.snapshotDue(ctx, account)
	if err != nil || !due {
		return err
	}
	ch := t.Channel.OBS
	if reason := s.agencyRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName, reason)
		return nil
	}
	parts, err := s.snapshotParts(ctx, account)
	if err != nil {
		return err
	}
	at := s.now().UTC()
	id := s.IDs.UUID()
	keys := make([]string, 0, len(parts))
	for i, items := range parts {
		body, err := gzipJSON(snapshotFile{SnapshotID: id, SnapshotTime: rmsTime(at), Items: items})
		if err != nil {
			return err
		}
		key := snapshotKey(ch.BucketPrefix, account, ch.RegionID, id, at, i+1)
		err = s.Objects.WriteObject(ctx, account, ch.BucketName, key, body, "application/gzip", s.KeylessBuckets)
		switch {
		case errors.Is(err, obs.ErrBucketGone):
			s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName, "bucket "+ch.BucketName+" does not exist")
			return nil
		case errors.Is(err, obs.ErrNotAccountBucket):
			s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName, "bucket "+ch.BucketName+" is not a bucket of the account")
			return nil
		case errors.Is(err, obs.ErrBucketKMS):
			s.refuse(ctx, t, recorder.ChannelOBSSnapshot, ch.BucketName,
				"bucket "+ch.BucketName+" encrypts new objects with a KMS key, which WeiStack's Config does not use")
			return nil
		case err != nil:
			return err
		}
		keys = append(keys, key)
	}
	s.accepted(ctx, account, recorder.ChannelOBSSnapshot)
	if err := s.rec.SetDeliveryCursorAt(ctx, account, recorder.ChannelOBSSnapshot, 0, at); err != nil {
		return err
	}
	s.announceSnapshot(ctx, t, snapshotDetail{SnapshotID: id, RegionID: ch.RegionID, BucketName: ch.BucketName, ObjectKeys: keys})
	return nil
}

// snapshotParts is the account's resources, not deleted ones, in
// parts of snapshotPartSize. An account with none has one empty part,
// so every snapshot has a file.
func (s *Service) snapshotParts(ctx context.Context, account string) ([][]snapshotItem, error) {
	states, err := s.rec.State(ctx, account)
	if err != nil {
		return nil, err
	}
	states = slices.DeleteFunc(states, func(st recorder.StateRecord) bool { return st.State == recorder.StateDeleted })
	slices.SortFunc(states, func(a, b recorder.StateRecord) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Region, b.Region), cmp.Compare(a.ProjectID, b.ProjectID), cmp.Compare(a.ID, b.ID))
	})
	parts := [][]snapshotItem{{}}
	for _, st := range states {
		last := len(parts) - 1
		if len(parts[last]) == snapshotPartSize {
			parts = append(parts, nil)
			last++
		}
		r := st.Resource
		rels := r.Relations
		if rels == nil {
			rels = []recorder.Relation{}
		}
		parts[last] = append(parts[last], snapshotItem{
			Resource:  resourceOf(st.Identity, r, st.Checksum),
			Relations: rels,
		})
	}
	return parts, nil
}

// announceSnapshot sends SnapshotArchiveCompleted to the tracker's
// topic, if it has one that may be delivered to. The snapshot is
// written either way; a failure is logged, not retried.
func (s *Service) announceSnapshot(ctx context.Context, t recorder.Tracker, d snapshotDetail) {
	ch := t.Channel.SMN
	if ch == nil || s.Publisher == nil {
		return
	}
	if reason := s.deliveryRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelSMN, ch.TopicURN, reason)
		return
	}
	msg := notification{
		NotificationType: typeSnapshotArchiveCompleted, NotificationCreationTime: rmsTime(s.now()),
		DomainID: t.AccountID, Detail: d,
	}
	raw, err := json.Marshal(msg)
	if err == nil {
		_, err = s.Publisher.Publish(ctx, ch.RegionID, ch.ProjectID, ch.TopicURN, msg.NotificationType, string(raw))
	}
	if err != nil && ctx.Err() == nil {
		s.Logger.WarnContext(ctx, "config snapshot written; announcing it to the topic failed", "stage", "publishing to the topic")
	}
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
