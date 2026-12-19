package rms

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/recorder"
)

// Change files (C3b) [user-rms_06_0600]: with both an OBS bucket and an
// SMN topic, every ChunkInterval the ResourceChanged notifications since
// the last file are written to the bucket, one file per resource type,
// each announced with NotificationArchiveCompleted [user-rms_06_0305].

const typeNotificationArchiveCompleted = "NotificationArchiveCompleted"

// chunkBatch is how many changes are read and written at a time.
const chunkBatch = 10000

type chunkFile struct {
	NotificationItems []notification `json:"notification_items"`
}

type chunkDetail struct {
	RegionID   string `json:"region_id"`
	BucketName string `json:"bucket_name"`
	ObjectKey  string `json:"object_key"`
}

// chunkKey is a change file's object key, as in Huawei's example:
// RMSLogs/{domain}/Notification/{yyyy}/{m}/{d}/NotificationChunk/{domain}_Notification_{region}_NotificationChunk_{PROVIDER}_{TYPE}_{from}_{to}.json.gz,
// from and to are the first and last change in it, and the folder is
// to's date, in UTC.
func chunkKey(prefix, domain, region, provider, typ string, from, to time.Time) string {
	const stamp = "2006-01-02T150405Z"
	name := fmt.Sprintf("%s_Notification_%s_NotificationChunk_%s_%s_%s_%s.json.gz", domain, region,
		strings.ToUpper(provider), strings.ToUpper(typ), from.UTC().Format(stamp), to.UTC().Format(stamp))
	to = to.UTC()
	return path.Join(prefix, "RMSLogs", domain, "Notification",
		fmt.Sprintf("%d/%d/%d", to.Year(), int(to.Month()), to.Day()), "NotificationChunk", name)
}

// chunkAccount writes the account's change files when they are due.
func (s *Service) chunkAccount(ctx context.Context, t recorder.Tracker) error {
	account := t.AccountID
	defer s.lockDelivery(account)()
	t, ok, err := s.rec.GetTracker(ctx, account)
	if err != nil || !ok || t.Channel.OBS == nil || t.Channel.SMN == nil {
		return err
	}
	now := s.now().UTC()
	cur, ok, err := s.rec.DeliveryCursor(ctx, account, recorder.ChannelOBSChunk)
	if err != nil {
		return err
	}
	if !ok {
		// Files start from now, as notifications do (C3a).
		top, err := s.rec.TopCommitSeq(ctx, account)
		if err != nil {
			return err
		}
		return s.rec.SetDeliveryCursorAt(ctx, account, recorder.ChannelOBSChunk, top, now)
	}
	if now.Before(cur.UpdatedAt.Add(s.ChunkInterval)) {
		return nil
	}
	ch := t.Channel.OBS
	if reason := s.agencyRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelOBSChunk, ch.BucketName, reason)
		return nil
	}
	last := cur.CommitSeq
	written := map[string]bool{}
	var keys []string
	for {
		items, err := s.rec.HistoryAfter(ctx, account, last, chunkBatch)
		if err != nil {
			return err
		}
		batch, refused, err := s.writeChunks(ctx, t, items, now, written)
		if err != nil || refused {
			return err
		}
		keys = append(keys, batch...)
		if len(items) > 0 {
			last = items[len(items)-1].CommitSeq
		}
		if len(items) < chunkBatch {
			break
		}
	}
	s.accepted(ctx, account, recorder.ChannelOBSChunk)
	notices := make([]pendingAnnouncement, 0, len(keys))
	for _, key := range keys {
		n, err := archiveNotice(typeNotificationArchiveCompleted, chunkDetail{RegionID: ch.RegionID, BucketName: ch.BucketName, ObjectKey: key})
		if err != nil {
			return err
		}
		notices = append(notices, n)
	}
	if err := s.enqueue(ctx, t, notices); err != nil {
		return err
	}
	if err := s.rec.SetDeliveryCursorAt(ctx, account, recorder.ChannelOBSChunk, last, now); err != nil {
		return err
	}
	return s.flushAnnouncements(ctx, t)
}

// writeChunks writes one batch of history as change files, one per
// resource type, named by the times of its first and last change, as in
// Huawei's example names. A name already written in this run (a batch
// boundary inside one capture) gets the next second, so no file is
// overwritten.
func (s *Service) writeChunks(ctx context.Context, t recorder.Tracker, items []recorder.HistoryItem, now time.Time, written map[string]bool) ([]string, bool, error) {
	account, ch := t.AccountID, t.Channel.OBS
	var order []string
	byType := map[string][]recorder.HistoryItem{}
	for _, h := range items {
		rt := h.ResourceType()
		if _, seen := byType[rt]; !seen {
			order = append(order, rt)
		}
		byType[rt] = append(byType[rt], h)
	}
	var keys []string
	for _, rt := range order {
		hs := byType[rt]
		file := chunkFile{NotificationItems: make([]notification, 0, len(hs))}
		for _, h := range hs {
			file.NotificationItems = append(file.NotificationItems, notifications(account, h, now)[0])
		}
		body, err := gzipJSON(file)
		if err != nil {
			return nil, false, err
		}
		from := time.UnixMilli(hs[0].CaptureTime)
		to := time.UnixMilli(hs[len(hs)-1].CaptureTime)
		key := chunkKey(ch.BucketPrefix, account, ch.RegionID, hs[0].Provider, hs[0].Type, from, to)
		for written[key] {
			to = to.Add(time.Second)
			key = chunkKey(ch.BucketPrefix, account, ch.RegionID, hs[0].Provider, hs[0].Type, from, to)
		}
		err = s.Objects.WriteObject(ctx, account, ch.BucketName, key, body, "application/gzip", s.KeylessBuckets)
		if reason, refused := bucketRefusal(ch.BucketName, err); refused {
			s.refuse(ctx, t, recorder.ChannelOBSChunk, ch.BucketName, reason)
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		written[key] = true
		keys = append(keys, key)
	}
	return keys, false, nil
}

// startChunks starts the account's change files at its notification
// cursor, now.
func (s *Service) startChunks(ctx context.Context, account string) error {
	cur, _, err := s.rec.DeliveryCursor(ctx, account, recorder.ChannelSMN)
	if err != nil {
		return err
	}
	return s.rec.SetDeliveryCursorAt(ctx, account, recorder.ChannelOBSChunk, cur.CommitSeq, s.now())
}
