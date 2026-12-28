package cts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/services/obs"
)

const actionCreateBucket = "obs:bucket:createBucket"

// ApprovalListers implements approval.DependentLister. A delete has none:
// its checks name each tracker or notification by its ID, and nothing goes
// with one.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionCreateTracker:      s.listCreateTracker,
		actionUpdateTracker:      s.listUpdateTracker,
		actionCreateNotification: s.listCreateNotification,
		actionUpdateNotification: s.listUpdateNotification,
	}
}

func (s *Service) whereOf(ctx context.Context, t tenant) approval.Where {
	return approval.Where{AccountID: s.accountID(ctx), Region: t.Region, ProjectID: t.ProjectID}
}

func tenantOf(w approval.Where) tenant { return tenant{Region: w.Region, ProjectID: w.ProjectID} }

// decodes reads a body as httpx.DecodeJSON does for the handler.
func decodes(body []byte, dst any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(dst) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

// unread stands for something that a call names and that was not found, or
// for a call that its handler refuses. No call with it can be approved.
func unread(of string) approval.Target { return approval.Target{Of: of} }

// refusedPlan is the answer of a lister whose plan failed. The handler
// refuses the call with the same error, unless something changed since;
// then Confirm sees more than this.
func refusedPlan(err error, of string) ([]approval.Target, error) {
	var api *apierr.Error
	if errors.As(err, &api) && api.Status < http.StatusInternalServerError {
		return []approval.Target{unread(of)}, nil
	}
	return nil, err
}

// trackerTarget is what checkTrackers names for k: one that was not found,
// or has no ID yet, is checked as every tracker.
func trackerTarget(w approval.Where, k *tracker) string {
	if k == nil {
		return TrackerURN(w.Region, w.AccountID, "*")
	}
	return TrackerURN(w.Region, w.AccountID, k.ID)
}

func (s *Service) listCreateTracker(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var b trackerBody
	if !decodes(r.Body, &b) {
		return []approval.Target{unread(t.URN)}, nil
	}
	k, c, err := s.planCreateTracker(ctx, tenantOf(w), &b)
	if err != nil {
		return refusedPlan(err, t.URN)
	}
	return s.createTrackerEntries(ctx, w, k, c, t.URN)
}

func (s *Service) listUpdateTracker(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var b trackerBody
	if !decodes(r.Body, &b) {
		return []approval.Target{unread(t.URN)}, nil
	}
	typ, name, err := typeAndName(&b)
	if err != nil {
		return refusedPlan(err, t.URN)
	}
	old, unmade, err := s.findTracker(ctx, tenantOf(w), typ, name)
	if err != nil {
		return nil, err
	}
	if trackerTarget(w, old) != t.URN {
		return []approval.Target{unread(t.URN)}, nil
	}
	k, c, err := s.planUpdateTracker(ctx, tenantOf(w), old, unmade, &b)
	if err != nil {
		return refusedPlan(err, t.URN)
	}
	return s.updateTrackerEntries(ctx, old, k, c, &b, t.URN)
}

func (s *Service) listCreateNotification(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var b notificationBody
	if !decodes(r.Body, &b) {
		return []approval.Target{unread(t.URN)}, nil
	}
	n, err := s.planCreateNotification(ctx, tenantOf(w), &b)
	if err != nil {
		return refusedPlan(err, t.URN)
	}
	return s.notificationEntries(ctx, w, nil, n, t.URN)
}

func (s *Service) listUpdateNotification(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var b notificationBody
	if !decodes(r.Body, &b) {
		return []approval.Target{unread(t.URN)}, nil
	}
	old, n, err := s.planUpdateNotification(ctx, tenantOf(w), &b)
	if err != nil {
		return refusedPlan(err, t.URN)
	}
	if NotificationURN(w.Region, w.AccountID, old.ID) != t.URN {
		return []approval.Target{unread(t.URN)}, nil
	}
	return s.notificationEntries(ctx, w, old, n, t.URN)
}

// createTrackerEntries are the tracker k to make, and its buckets.
func (s *Service) createTrackerEntries(ctx context.Context, w approval.Where, k *tracker, c change, of string) ([]approval.Target, error) {
	own := approval.Target{
		URN: trackerTarget(w, nil), Of: of, Effect: approval.EffectCreated, Name: "tracker " + k.Name, Hash: approval.HashOf("new", k.Type, k.Name),
	}
	return s.trackerEntries(ctx, own, k, c, true, true)
}

// updateTrackerEntries are the tracker old that becomes k, and the buckets
// that k uses, also one that b does not name: a tracker switched on again
// uses the bucket it had, and the bucket that its traces no longer go to.
func (s *Service) updateTrackerEntries(ctx context.Context, old, k *tracker, c change, b *trackerBody, of string) ([]approval.Target, error) {
	own := approval.Target{URN: of, Of: of, Effect: approval.EffectUses}
	if old == nil {
		own.Name, own.Hash = "no system tracker yet", approval.HashOf("unmade", systemName)
	} else {
		own.ID, own.Name, own.Created, own.Hash = old.ID, old.Name, old.Created, approval.HashOf(old.ID)
	}
	out, err := s.trackerEntries(ctx, own, k, c, b.OBSInfo != nil, b.DataBucket != nil && b.DataBucket.DataBucketName != nil)
	if err != nil || out[0].Hash == "" || old == nil || old.Transfer.Bucket == "" || old.Transfer.Bucket == k.Transfer.Bucket {
		return out, err
	}
	gone, ok, err := s.bucketEntry(ctx, old.Transfer.Bucket, of)
	if err != nil {
		return nil, err
	}
	if !ok {
		gone = absentBucket(old.Transfer.Bucket, of)
	}
	gone.Effect = approval.EffectReleased
	return append(out, gone), nil
}

// trackerEntries are own and the buckets of k. namesTransfer and namesData
// say which of them the request names: one of those that is missing or
// another account's makes the call one that cannot be approved. Another one
// that is missing is shown so.
func (s *Service) trackerEntries(ctx context.Context, own approval.Target, k *tracker, c change, namesTransfer, namesData bool) ([]approval.Target, error) {
	of := own.Of
	out := []approval.Target{own}
	missing := false
	for _, bucket := range []struct {
		name  string
		named bool
	}{{k.DataBucket, namesData}, {k.Transfer.Bucket, namesTransfer}} {
		if bucket.name == "" {
			continue
		}
		if bucket.name == c.createBucket {
			out = append(out, approval.Target{
				Action: actionCreateBucket, URN: obs.BucketURN(bucket.name), Of: of, Effect: approval.EffectCreated,
				Name: bucket.name, Hash: approval.HashOf("new", bucket.name),
			})
			continue
		}
		entry, ok, err := s.bucketEntry(ctx, bucket.name, of)
		if err != nil {
			return nil, err
		}
		switch {
		case ok:
			out = append(out, entry)
		case bucket.named:
			missing = true
		default:
			out = append(out, absentBucket(bucket.name, of))
		}
	}
	if missing {
		// The bucket to make stays, for a rule on that alone.
		out[0] = unread(of)
		for i := range out {
			out[i].Hash = "" // one would open the call
		}
	}
	return out, nil
}

// absentBucket is the entry of a bucket that a tracker has and that
// bucketEntry does not find. It does not say which of the two it is: that
// would tell about another account's buckets.
func absentBucket(name, of string) approval.Target {
	return approval.Target{
		Of: of, Effect: approval.EffectUses, Name: "bucket " + name + " (not there, or not this account's)", Hash: approval.HashOf("absent", name),
	}
}

// bucketEntry is the entry of a bucket that bucketUsable accepts.
func (s *Service) bucketEntry(ctx context.Context, name, of string) (approval.Target, bool, error) {
	if s.buckets == nil {
		return approval.Target{}, false, nil
	}
	entry, ok, err := s.buckets.BucketEntry(ctx, name, of)
	if err != nil || !ok {
		return approval.Target{}, false, err
	}
	ok, err = s.bucketUsable(ctx, name)
	return entry, ok, err
}

// notificationEntries are the notification old that becomes n, nil when n
// is new, the topic that n names, and the one that old named and n does not.
// A function's URN names something that WeiStack does not have.
func (s *Service) notificationEntries(ctx context.Context, w approval.Where, old, n *notification, of string) ([]approval.Target, error) {
	own := approval.Target{URN: of, Of: of}
	if old == nil {
		own.URN = NotificationURN(w.Region, w.AccountID, "*")
		own.Effect, own.Name, own.Hash = approval.EffectCreated, "notification "+n.Name, approval.HashOf("new", n.Name)
	} else {
		own.Effect, own.ID, own.Name, own.Created, own.Hash = approval.EffectUses, old.ID, old.Name, old.Created, approval.HashOf(old.ID)
	}
	out := []approval.Target{own}
	if n.TopicID != "" {
		topic, ok, err := s.topicEntry(ctx, w, n.TopicID, of)
		if err != nil {
			return nil, err
		}
		if !ok {
			return []approval.Target{unread(of)}, nil
		}
		out = append(out, topic)
	}
	if old == nil || old.TopicID == "" || old.TopicID == n.TopicID {
		return out, nil
	}
	gone, ok, err := s.topicEntry(ctx, w, old.TopicID, of)
	if err != nil {
		return nil, err
	}
	if !ok {
		gone = approval.Target{Of: of, Name: old.TopicID + " (not there)", Hash: approval.HashOf("absent", old.TopicID)}
	}
	gone.Effect = approval.EffectReleased
	return append(out, gone), nil
}

func (s *Service) topicEntry(ctx context.Context, w approval.Where, urn, of string) (approval.Target, bool, error) {
	if s.topics == nil {
		return approval.Target{}, false, nil
	}
	return s.topics.TopicEntry(ctx, w, urn, of)
}
