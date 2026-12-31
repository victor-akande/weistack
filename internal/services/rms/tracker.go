package rms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Limits of the tracker-config body (rms_04_0203).
const (
	maxBucketNameLen   = 63
	maxBucketPrefixLen = 256
	maxTrackerBody     = 64 << 10
)

// trackerBody is CreateTrackerConfigRequestBody, and its fields are those
// ShowTrackerConfig returns.
type trackerBody struct {
	Channel               *channelBody  `json:"channel"`
	Selector              *selectorBody `json:"selector"`
	RetentionPeriodInDays *int          `json:"retention_period_in_days"`
	AgencyName            *string       `json:"agency_name"`
}

type channelBody struct {
	SMN *smnBody `json:"smn,omitempty"`
	OBS *obsBody `json:"obs,omitempty"`
}

type smnBody struct {
	RegionID  string `json:"region_id"`
	ProjectID string `json:"project_id"`
	TopicURN  string `json:"topic_urn"`
}

type obsBody struct {
	BucketName   string `json:"bucket_name"`
	BucketPrefix string `json:"bucket_prefix,omitempty"`
	RegionID     string `json:"region_id"`
}

type selectorBody struct {
	AllSupported  *bool     `json:"all_supported"`
	ResourceTypes *[]string `json:"resource_types"`
}

// trackerView is ShowTrackerConfigResponse.
type trackerView struct {
	Channel               channelBody  `json:"channel"`
	Selector              selectorView `json:"selector"`
	RetentionPeriodInDays int          `json:"retention_period_in_days"`
	AgencyName            string       `json:"agency_name"`
	DomainID              string       `json:"domain_id"`
	FrozenStatus          *struct{}    `json:"frozen_status"`
}

type selectorView struct {
	AllSupported  bool     `json:"all_supported"`
	ResourceTypes []string `json:"resource_types"`
}

// handleShowTracker is GET tracker-config (rms_04_0201).
func (s *Service) handleShowTracker(w http.ResponseWriter, r *http.Request, domain string) error {
	if err := s.bound(); err != nil {
		return err
	}
	t, ok, err := s.rec.GetTracker(r.Context(), domain)
	if err != nil {
		return apierr.Internal(err)
	}
	if !ok {
		return errNotEnabled(http.StatusNotFound)
	}
	v := trackerView{
		Selector:              selectorView{AllSupported: t.Selector.AllSupported, ResourceTypes: t.Selector.ResourceTypes},
		RetentionPeriodInDays: t.RetentionPeriodInDays,
		AgencyName:            t.AgencyName,
		DomainID:              domain,
	}
	if v.Selector.ResourceTypes == nil {
		v.Selector.ResourceTypes = []string{}
	}
	if c := t.Channel.SMN; c != nil {
		v.Channel.SMN = &smnBody{RegionID: c.RegionID, ProjectID: c.ProjectID, TopicURN: c.TopicURN}
	}
	if c := t.Channel.OBS; c != nil {
		v.Channel.OBS = &obsBody{BucketName: c.BucketName, BucketPrefix: c.BucketPrefix, RegionID: c.RegionID}
	}
	return writeJSON(w, v)
}

// handleDeleteTracker is DELETE tracker-config (rms_04_0202). Recording
// stops; what was recorded stays readable until retention prunes it (A7).
func (s *Service) handleDeleteTracker(w http.ResponseWriter, r *http.Request, domain string) error {
	if err := s.bound(); err != nil {
		return err
	}
	// Under the delivery lock, so no snapshot, change file or
	// notification is in flight for the recorder being deleted, and its
	// pending archive work goes with it (C-047-2, 3).
	unlock := s.lockDelivery(domain)
	err := s.rec.DeleteTracker(r.Context(), domain)
	if err == nil {
		err = s.clearArchiveWork(r.Context(), domain, true, true)
	}
	unlock()
	if errors.Is(err, store.ErrNotFound) {
		return errNotEnabled(http.StatusNotFound)
	}
	if err != nil {
		return apierr.Internal(err)
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// handlePutTracker is PUT tracker-config (rms_04_0203): it creates or
// replaces the account's resource recorder. The request's bucket and
// prefix are the rms:TrackerBucketName and rms:TrackerBucketPathPrefix
// condition keys. The bucket, the topic and the agency must be the
// account's own (B1, Q6); the server's Config trigger then records from
// a fresh capture.
func (s *Service) handlePutTracker(w http.ResponseWriter, r *http.Request, domain string) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxTrackerBody+1))
	if err != nil || len(raw) > maxTrackerBody {
		return errInvalidParameter
	}
	var b trackerBody
	reqctx.From(r.Context()).SetBodyType(&b)
	if err := json.Unmarshal(raw, &b); err != nil {
		return errInvalidParameter
	}
	keys := map[string][]string{}
	if b.Channel != nil && b.Channel.OBS != nil {
		keys["rms:TrackerBucketName"] = []string{b.Channel.OBS.BucketName}
		if b.Channel.OBS.BucketPrefix != "" {
			keys["rms:TrackerBucketPathPrefix"] = []string{b.Channel.OBS.BucketPrefix}
		}
	}
	if err := authz.CheckRequest(r, "rms:trackerConfig:put", authz.Request{Keys: keys}); err != nil {
		return err
	}
	if err := s.checkDomain(r, domain); err != nil {
		return err
	}
	if err := s.bound(); err != nil {
		return err
	}
	t, err := s.validTracker(r, domain, b)
	if err != nil {
		return err
	}
	// Delivery to a new topic starts from now: the account's past, and
	// what happened while SMN was off, is not sent (C3a).
	unlock := s.lockDelivery(domain)
	defer unlock()
	prev, had, err := s.rec.GetTracker(r.Context(), domain)
	if err != nil {
		return apierr.Internal(err)
	}
	reset := t.Channel.SMN != nil && (!had || prev.Channel.SMN == nil || *prev.Channel.SMN != *t.Channel.SMN)
	// A new bucket gets its first snapshot at the next capture, not a
	// day later (C3b).
	newBucket := t.Channel.OBS != nil && (!had || prev.Channel.OBS == nil || *prev.Channel.OBS != *t.Channel.OBS)
	// What was pending for another bucket or topic is not sent to the
	// new one (C-047-2).
	topicChanged := !had || !sameSMN(prev.Channel.SMN, t.Channel.SMN)
	err = s.rec.SetTrackerFrom(r.Context(), domain, t, recorder.ChannelSMN, reset)
	if err == nil {
		err = s.clearArchiveWork(r.Context(), domain, newBucket, topicChanged)
	}
	if err == nil && newBucket {
		err = s.rec.SetDeliveryCursorAt(r.Context(), domain, recorder.ChannelOBSSnapshot, 0, time.Time{})
	}
	if err == nil && reset {
		// Change files start where notifications do: what happened while
		// no topic was set is in neither.
		err = s.startChunks(r.Context(), domain)
	}
	if err != nil {
		return apierr.Internal(err)
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// validTracker checks the body and the account's targets.
func (s *Service) validTracker(r *http.Request, domain string, b trackerBody) (recorder.Tracker, error) {
	var t recorder.Tracker
	if b.Channel == nil || b.Selector == nil || b.AgencyName == nil || *b.AgencyName == "" ||
		b.Selector.AllSupported == nil || b.Selector.ResourceTypes == nil {
		return t, errInvalidParameter
	}
	if b.Channel.SMN == nil && b.Channel.OBS == nil {
		return t, errInvalidParameter.WithHint("give channel.smn, channel.obs or both")
	}
	t.RetentionPeriodInDays = recorder.DefaultRetentionDays
	if d := b.RetentionPeriodInDays; d != nil {
		if *d < recorder.MinRetentionDays || *d > recorder.MaxRetentionDays {
			return t, errInvalidParameter.WithHint("retention_period_in_days is 30 to 2557")
		}
		t.RetentionPeriodInDays = *d
	}
	t.Selector.AllSupported = *b.Selector.AllSupported
	types := *b.Selector.ResourceTypes
	if !t.Selector.AllSupported && len(types) == 0 {
		return t, errInvalidParameter.WithHint("set selector.all_supported, or name resource_types")
	}
	if len(types) > maxTypes {
		return t, errTypeCount
	}
	t.Selector.ResourceTypes = make([]string, 0, len(types))
	for _, typ := range types {
		if _, ok := inventory.ParseType(typ); !ok {
			return t, errInvalidType.WithHint("resource_types takes provider.type names, such as ecs.cloudservers; GET providers lists them")
		}
		t.Selector.ResourceTypes = append(t.Selector.ResourceTypes, typ)
	}
	if c := b.Channel.OBS; c != nil {
		if c.BucketName == "" || len(c.BucketName) > maxBucketNameLen || len(c.BucketPrefix) > maxBucketPrefixLen || c.RegionID == "" {
			return t, errInvalidParameter
		}
		owner, ok, err := s.Buckets.BucketAccount(r.Context(), c.BucketName)
		if err != nil {
			return t, apierr.Internal(err)
		}
		// A bucket made in -iam=accept with a key WeiStack does not know
		// has no account; there, like CTS's trackers, it counts as no
		// other account's. Under -iam=enforce it is no account's, so it is
		// refused, even one made before a restart in enforce (C-035-1).
		keyless := owner == "" && !authz.Enforced(r)
		if !ok || owner != domain && !keyless {
			return t, errTarget("channel.obs.bucket_name is not a bucket of this account")
		}
		t.Channel.OBS = &recorder.OBSChannel{BucketName: c.BucketName, BucketPrefix: c.BucketPrefix, RegionID: c.RegionID}
	}
	if c := b.Channel.SMN; c != nil {
		if c.RegionID == "" || c.ProjectID == "" || c.TopicURN == "" {
			return t, errInvalidParameter
		}
		region, project, ok, err := s.Topics.TopicProject(r.Context(), c.TopicURN)
		if err != nil {
			return t, apierr.Internal(err)
		}
		owner, owned := s.ProjectOwner(project, region)
		if !ok || region != c.RegionID || project != c.ProjectID || !owned || owner != domain {
			return t, errTarget("channel.smn.topic_urn is not a topic of this account in that region and project")
		}
		t.Channel.SMN = &recorder.SMNChannel{RegionID: c.RegionID, ProjectID: c.ProjectID, TopicURN: c.TopicURN}
	}
	if _, _, ok := s.Agencies.FindAgency(r.Context(), domain, *b.AgencyName); !ok {
		return t, errInvalidParameter.WithHint("agency_name is not an agency of this account")
	}
	t.AgencyName = *b.AgencyName
	return t, nil
}

func sameSMN(a, b *recorder.SMNChannel) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// clearArchiveWork drops a snapshot in progress (bucket) and the archive
// announcements not yet sent (topic).
func (s *Service) clearArchiveWork(ctx context.Context, account string, bucket, topic bool) error {
	if bucket {
		if err := s.rec.SetDeliveryRecord(ctx, account, recordSnapshotRun, nil); err != nil {
			return err
		}
	}
	if topic {
		return s.rec.SetDeliveryRecord(ctx, account, recordAnnouncements, nil)
	}
	return nil
}
