package cts

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Trackers (API reference, "Tracker Management"). A project has one
// management tracker, "system", and up to cts.data_tracker data
// trackers, each following one OBS bucket's object reads, writes or
// both.
//
// The system tracker exists from the start, enabled, as if CTS had been
// switched on (D4): it is created in the store the first time anything
// asks for the project's trackers, and until then ListTraces shows
// every trace. Disabling or deleting it hides the traces recorded
// meanwhile from CTS only; WeiStack's own log keeps them.
//
// Which traces a tracker shows is decided by when it was enabled: each
// tracker keeps the windows it was enabled in, and a trace is shown when
// its request arrived, or its event was recorded, inside one. The
// system tracker's windows outlive the tracker (kind cts.visibility), so
// the traces recorded before it was deleted stay visible, as Huawei
// says historical traces do. A data tracker's go with it: its traces are
// shown only while it exists.
//
// Transfer settings (obs_info, LTS, KMS encryption, digest files) are
// validated and stored; no file is written in v0.5 (D5).

const (
	kindTracker    = "cts.tracker"
	kindVisibility = "cts.visibility"
	// systemID is the ID of the project's system tracker's visibility.
	systemID = "system"

	typeSystem = "system"
	typeData   = "data"
	systemName = "system"

	actionCreateTracker = "cts:tracker:create"
	actionUpdateTracker = "cts:tracker:update"
	actionDeleteTracker = "cts:tracker:delete"

	statusEnabled  = "enabled"
	statusDisabled = "disabled"
	statusError    = "error"
	detailNoBucket = "noBucket"

	// agencyName is the only cloud service agency CTS documents.
	agencyName = "cts_admin_trust"

	eventRead  = "READ"
	eventWrite = "WRITE"

	// ltsGroup is the LTS log group CTS uses, and ltsSystemTopic the
	// system tracker's log stream.
	ltsGroup       = "CTS"
	ltsSystemTopic = "system-trace"

	compressGzip = "gzip"
	compressJSON = "json"
)

// The data tracker name rule (user guide, "Creating a Data Tracker"):
// letters, digits, - and _, starting with a letter or digit, 1 to 32
// characters; system and system-trace are reserved.
var dataTrackerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// The transfer settings' rules (TrackerObsInfo).
var (
	bucketNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{2,62}$`)
	filePrefixRE = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
)

// bucketLifecycles are the retention periods, in days, a data tracker's
// transfer bucket may keep traces (0 is "same as OBS").
var bucketLifecycles = []int64{0, 30, 60, 90, 180, 1095}

// tracker is a stored tracker. Field names are frozen: add, never
// rename or remove (data compatibility).
type tracker struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	DomainID  string    `json:"domain_id"`
	ProjectID string    `json:"project_id"`
	Region    string    `json:"region"`
	Created   time.Time `json:"created"`
	Status    string    `json:"status"`

	LTS          bool     `json:"lts,omitempty"`
	Organization bool     `json:"organization,omitempty"`
	Validate     bool     `json:"validate,omitempty"`
	Encrypt      bool     `json:"encrypt,omitempty"`
	KMSID        string   `json:"kms_id,omitempty"`
	Exclude      []string `json:"exclude,omitempty"`
	Transfer     transfer `json:"transfer"`

	// DataBucket and DataEvents are a data tracker's.
	DataBucket string   `json:"data_bucket,omitempty"`
	DataEvents []string `json:"data_events,omitempty"`

	Tags []tag `json:"tags,omitempty"`
	// Windows are a data tracker's enabled windows; the system
	// tracker's are its visibility.
	Windows []window `json:"windows,omitempty"`
}

// transfer is a tracker's obs_info.
type transfer struct {
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	Created   bool   `json:"created,omitempty"`
	Lifecycle int64  `json:"lifecycle,omitempty"`
	// Compress is kept only when sent, and echoed only then: Terraform
	// reads back what it sent, and a default it never sent would show as
	// a change on every plan.
	Compress string `json:"compress,omitempty"`
	// SortByService is nil until sent; it is true by default.
	SortByService *bool `json:"sort_by_service,omitempty"`
}

// window is a time a tracker was enabled: from From (zero: since the
// log began) until Until (nil: still enabled), both inclusive. Events
// are what a data tracker followed meanwhile.
type window struct {
	From   time.Time  `json:"from"`
	Until  *time.Time `json:"until,omitempty"`
	Events []string   `json:"events,omitempty"`
}

func (w window) contains(t time.Time) bool {
	return !t.Before(w.From) && (w.Until == nil || !t.After(*w.Until))
}

// covers reports whether the tracker was enabled when e's request
// arrived or when e was recorded: a request that changes the tracker is
// shown either side of the change.
func (w window) covers(e *audit.Event) bool {
	return w.contains(e.Time) || w.contains(e.Recorded)
}

// visibility is the system tracker's enabled windows, kept apart from
// the tracker so that they outlive it.
type visibility struct {
	Windows []window `json:"windows"`
}

// alwaysVisible is a project's visibility until its system tracker is
// first disabled or deleted.
func alwaysVisible() []window { return []window{{}} }

// keepWindows is how long a closed window is kept: as far back as
// ListUserResources looks.
const keepWindows = userResourceWindow

// openWindow starts a window at now, unless one is open.
func openWindow(ws []window, now time.Time, events []string) []window {
	if len(ws) > 0 && ws[len(ws)-1].Until == nil {
		return ws
	}
	return append(ws, window{From: now, Events: slices.Clone(events)})
}

// closeWindow ends the open window at now, and drops windows that ended
// before anything CTS can show.
func closeWindow(ws []window, now time.Time) []window {
	if n := len(ws); n > 0 && ws[n-1].Until == nil {
		end := now
		ws[n-1].Until = &end
	}
	cutoff := now.Add(-keepWindows)
	return slices.DeleteFunc(ws, func(w window) bool { return w.Until != nil && w.Until.Before(cutoff) })
}

// collections

func (s *Service) trackers(t tenant) store.Collection[tracker] {
	return store.Of[tracker](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindTracker})
}

func (s *Service) visibilities(t tenant) store.Collection[visibility] {
	return store.Of[visibility](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindVisibility})
}

// systemWindows returns the windows of the project's system tracker.
func (s *Service) systemWindows(ctx context.Context, t tenant) ([]window, error) {
	v, err := s.visibilities(t).Get(ctx, systemID)
	if errors.Is(err, store.ErrNotFound) {
		return alwaysVisible(), nil
	}
	return v.Windows, err
}

// setSystemWindows changes the system tracker's windows.
func (s *Service) setSystemWindows(ctx context.Context, t tenant, fn func([]window) []window) error {
	ws, err := s.systemWindows(ctx, t)
	if err != nil {
		return err
	}
	return s.visibilities(t).Put(ctx, systemID, visibility{Windows: fn(ws)})
}

// systemTracker returns the project's system tracker, creating it the
// first time the project's trackers are used (D4). It is nil once
// deleted. The caller holds s.mu.
func (s *Service) systemTracker(ctx context.Context, t tenant) (*tracker, error) {
	k, unmade, err := s.findSystemTracker(ctx, t)
	if err != nil || !unmade {
		return k, err
	}
	k = s.newTracker(ctx, t, typeSystem, systemName)
	k.ID = s.gen.UUID()
	if err := s.trackers(t).Create(ctx, k.ID, *k); err != nil {
		return nil, err
	}
	return k, nil
}

// newTracker is a tracker as it is created: enabled, with no ID yet, and
// not stored.
func (s *Service) newTracker(ctx context.Context, t tenant, typ, name string) *tracker {
	return &tracker{
		Type: typ, Name: name, DomainID: s.accountID(ctx), ProjectID: t.ProjectID,
		Region: t.Region, Created: s.now().UTC(), Status: statusEnabled,
	}
}

// findSystemTracker is systemTracker without its side effect: unmade says
// that the project's system tracker is still to be created. It takes no
// lock.
func (s *Service) findSystemTracker(ctx context.Context, t tenant) (k *tracker, unmade bool, err error) {
	list, err := s.trackers(t).List(ctx, func(k tracker) bool { return k.Type == typeSystem })
	if err != nil {
		return nil, false, err
	}
	if len(list) > 0 {
		return &list[0], false, nil
	}
	// A visibility with no tracker is one that was deleted.
	_, err = s.visibilities(t).Get(ctx, systemID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, true, nil
	}
	return nil, false, err
}

// checkTrackers checks the action on the trackers found, leaving out nil,
// one that was not. A system tracker not made yet has no ID, and is
// checked as every tracker.
func checkTrackers(r *http.Request, action string, found ...*tracker) error {
	var ids []string
	for _, k := range found {
		if k != nil {
			ids = append(ids, k.ID)
		}
	}
	return checkEach(r, action, trackerResource, ids...)
}

// dataTracker returns the project's data tracker named name, or nil.
func (s *Service) dataTracker(ctx context.Context, t tenant, name string) (*tracker, error) {
	list, err := s.trackers(t).List(ctx, func(k tracker) bool { return k.Type == typeData && k.Name == name })
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// The request bodies (SDK CreateTrackerRequestBody and
// UpdateTrackerRequestBody). Unknown fields are ignored: Terraform's
// data tracker update sends "aegncy_name".

type trackerBody struct {
	TrackerType             *string        `json:"tracker_type"`
	TrackerName             *string        `json:"tracker_name"`
	Status                  *string        `json:"status"`
	AgencyName              *string        `json:"agency_name"`
	IsOrganizationTracker   *bool          `json:"is_organization_tracker"`
	ManagementEventSelector *eventSelector `json:"management_event_selector"`
	IsLTSEnabled            *bool          `json:"is_lts_enabled"`
	OBSInfo                 *obsInfoBody   `json:"obs_info"`
	IsSupportEncryption     *bool          `json:"is_support_trace_files_encryption"`
	KMSID                   *string        `json:"kms_id"`
	IsSupportValidate       *bool          `json:"is_support_validate"`
	DataBucket              *dataBucket    `json:"data_bucket"`
}

type eventSelector struct {
	ExcludeService []string `json:"exclude_service"`
}

type obsInfoBody struct {
	BucketName      *string `json:"bucket_name"`
	FilePrefixName  *string `json:"file_prefix_name"`
	IsOBSCreated    *bool   `json:"is_obs_created"`
	BucketLifecycle *int64  `json:"bucket_lifecycle"`
	CompressType    *string `json:"compress_type"`
	IsSortByService *bool   `json:"is_sort_by_service"`
}

type dataBucket struct {
	DataBucketName *string  `json:"data_bucket_name"`
	DataEvent      []string `json:"data_event"`
}

// The response shapes (SDK TrackerResponseBody).

type trackerView struct {
	ID                      string         `json:"id"`
	CreateTime              int64          `json:"create_time"`
	KMSID                   string         `json:"kms_id,omitempty"`
	IsSupportValidate       bool           `json:"is_support_validate"`
	IsOrganizationTracker   *bool          `json:"is_organization_tracker,omitempty"`
	AgencyName              string         `json:"agency_name"`
	ManagementEventSelector *eventSelector `json:"management_event_selector,omitempty"`
	LTS                     ltsView        `json:"lts"`
	TrackerType             string         `json:"tracker_type"`
	DomainID                string         `json:"domain_id"`
	ProjectID               string         `json:"project_id"`
	TrackerName             string         `json:"tracker_name"`
	Status                  string         `json:"status"`
	Detail                  string         `json:"detail,omitempty"`
	IsSupportEncryption     bool           `json:"is_support_trace_files_encryption"`
	GroupID                 string         `json:"group_id,omitempty"`
	StreamID                string         `json:"stream_id,omitempty"`
	OBSInfo                 obsInfoView    `json:"obs_info"`
	DataBucket              *dataBucket    `json:"data_bucket,omitempty"`
}

type ltsView struct {
	IsLTSEnabled bool   `json:"is_lts_enabled"`
	LogGroupName string `json:"log_group_name"`
	LogTopicName string `json:"log_topic_name"`
}

type obsInfoView struct {
	BucketName         string `json:"bucket_name"`
	FilePrefixName     string `json:"file_prefix_name"`
	IsOBSCreated       bool   `json:"is_obs_created"`
	IsAuthorizedBucket bool   `json:"is_authorized_bucket"`
	BucketLifecycle    int64  `json:"bucket_lifecycle"`
	CompressType       string `json:"compress_type,omitempty"`
	IsSortByService    bool   `json:"is_sort_by_service"`
}

// view is a tracker as the API shows it. The list shows the LTS group
// and stream IDs, the create response does not.
func (s *Service) view(ctx context.Context, k *tracker, withLTSIDs bool) (trackerView, error) {
	v := trackerView{
		ID: k.ID, CreateTime: k.Created.UnixMilli(), KMSID: k.KMSID, IsSupportValidate: k.Validate,
		AgencyName: agencyName, TrackerType: k.Type, DomainID: k.DomainID, ProjectID: k.ProjectID,
		TrackerName: k.Name, Status: k.Status, IsSupportEncryption: k.Encrypt,
		LTS: ltsView{IsLTSEnabled: k.LTS, LogGroupName: ltsGroup, LogTopicName: ltsSystemTopic},
		OBSInfo: obsInfoView{
			BucketName: k.Transfer.Bucket, FilePrefixName: k.Transfer.Prefix, IsOBSCreated: k.Transfer.Created,
			BucketLifecycle: k.Transfer.Lifecycle, CompressType: k.Transfer.Compress,
			IsSortByService: k.Transfer.SortByService == nil || *k.Transfer.SortByService,
		},
	}
	if k.Type == typeSystem {
		org := k.Organization
		v.IsOrganizationTracker = &org
		if len(k.Exclude) > 0 {
			v.ManagementEventSelector = &eventSelector{ExcludeService: slices.Clone(k.Exclude)}
		}
	} else {
		v.LTS.LogTopicName = k.Name
		name := k.DataBucket
		v.DataBucket = &dataBucket{DataBucketName: &name, DataEvent: slices.Clone(k.DataEvents)}
	}
	if withLTSIDs && k.LTS {
		v.GroupID, v.StreamID = s.derivedID(k.ID, "lts-group"), s.derivedID(k.ID, "lts-stream")
	}
	// A transfer bucket deleted since is the tracker's error.
	if k.Status == statusEnabled && k.Transfer.Bucket != "" {
		ok, err := s.bucketUsable(ctx, k.Transfer.Bucket)
		if err != nil {
			return v, err
		}
		if !ok {
			v.Status, v.Detail = statusError, detailNoBucket
		}
	}
	return v, nil
}

// derivedID is a UUID derived from parts and the data directory's vault
// key: the same on every read, different in every data directory.
func (s *Service) derivedID(parts ...string) string {
	m := hmac.New(sha256.New, s.ns)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	b := m.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x80 // version 8
	b[8] = b[8]&0x3f | 0x80 // RFC 9562 variant
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// bucketUsable reports whether a bucket exists and is not another
// account's.
func (s *Service) bucketUsable(ctx context.Context, name string) (bool, error) {
	if s.buckets == nil {
		return false, nil
	}
	account, ok, err := s.buckets.BucketAccount(ctx, name)
	if err != nil || !ok {
		return false, err
	}
	return account == "" || account == s.accountID(ctx), nil
}

// change is what a create or update asks of a tracker, checked.
type change struct {
	// createBucket is the transfer bucket to create (is_obs_created).
	createBucket string
}

// apply validates b's fields and merges them into k: PUT changes only
// the fields it sends, and an object it sends (obs_info,
// management_event_selector, data_bucket) replaces the stored one. It
// changes nothing it is not given, so a status-only PUT keeps the rest.
func (s *Service) apply(ctx context.Context, k *tracker, b *trackerBody, creating bool) (change, error) {
	c := change{}
	if b.AgencyName != nil && *b.AgencyName != agencyName {
		return c, invalid("agency_name is " + agencyName)
	}
	if b.IsLTSEnabled != nil {
		k.LTS = *b.IsLTSEnabled
	}
	if b.IsSupportValidate != nil {
		k.Validate = *b.IsSupportValidate
	}
	if k.Type == typeSystem {
		if b.DataBucket != nil {
			return c, errSystemDataBucket
		}
		if b.IsOrganizationTracker != nil {
			k.Organization = *b.IsOrganizationTracker
		}
		if b.ManagementEventSelector != nil {
			for _, svc := range b.ManagementEventSelector.ExcludeService {
				if svc != "KMS" {
					return c, invalid("exclude_service can only hold KMS")
				}
			}
			k.Exclude = slices.Compact(slices.Clone(b.ManagementEventSelector.ExcludeService))
		}
		if b.KMSID != nil {
			k.KMSID = *b.KMSID
		}
		if b.IsSupportEncryption != nil {
			k.Encrypt = *b.IsSupportEncryption
		}
		if k.Encrypt && k.KMSID == "" {
			return c, errKMSIDEmpty
		}
		if b.KMSID != nil && k.KMSID != "" && s.keys != nil {
			if _, err := s.keys.Check(ctx, k.Region, k.ProjectID, k.KMSID, "cts"); err != nil {
				return c, errKMSCheck
			}
		}
	} else if err := s.applyDataBucket(ctx, k, b.DataBucket, creating); err != nil {
		return c, err
	}
	if b.OBSInfo != nil {
		bucket, err := s.applyTransfer(ctx, k, b.OBSInfo)
		if err != nil {
			return c, err
		}
		c.createBucket = bucket
	}
	if k.Type == typeData && k.Transfer.Bucket != "" && k.Transfer.Bucket == k.DataBucket {
		return c, errTransferIsTracked
	}
	return c, nil
}

// applyDataBucket checks and sets a data tracker's bucket and events.
// The bucket is chosen at creation and never changes.
func (s *Service) applyDataBucket(ctx context.Context, k *tracker, d *dataBucket, creating bool) error {
	if d == nil {
		if creating {
			return errDataBucketEmpty
		}
		return nil
	}
	if d.DataBucketName != nil {
		name := *d.DataBucketName
		switch {
		case !creating && name != k.DataBucket:
			return errDataBucketChanged
		case name == "":
			return errDataBucketEmpty
		case !bucketNameRE.MatchString(name):
			return errBucketName
		}
		if creating {
			ok, err := s.bucketUsable(ctx, name)
			if err != nil {
				return readFailed(err)
			}
			if !ok {
				return errDataBucketMissing
			}
			k.DataBucket = name
		}
	} else if creating {
		return errDataBucketEmpty
	}
	if d.DataEvent != nil || creating {
		if len(d.DataEvent) == 0 {
			return errDataEventEmpty
		}
		var events []string
		for _, ev := range d.DataEvent {
			if ev != eventRead && ev != eventWrite {
				return errDataEvent
			}
			if !slices.Contains(events, ev) {
				events = append(events, ev)
			}
		}
		k.DataEvents = events
	}
	return nil
}

// applyTransfer checks a sent obs_info and makes it the tracker's. It
// returns the bucket to create when is_obs_created asks for a new one.
func (s *Service) applyTransfer(ctx context.Context, k *tracker, o *obsInfoBody) (string, error) {
	next := transfer{SortByService: o.IsSortByService}
	if o.BucketName != nil {
		next.Bucket = *o.BucketName
	}
	if o.FilePrefixName != nil {
		next.Prefix = *o.FilePrefixName
	}
	if next.Bucket != "" && !bucketNameRE.MatchString(next.Bucket) {
		return "", errBucketName
	}
	if !filePrefixRE.MatchString(next.Prefix) {
		return "", errFilePrefix
	}
	if o.CompressType != nil {
		switch c := strings.ToLower(*o.CompressType); c {
		case compressGzip, compressJSON:
			next.Compress = c
		default:
			return "", invalid("compress_type is gzip or json")
		}
	}
	if o.BucketLifecycle != nil && k.Type == typeData {
		if !slices.Contains(bucketLifecycles, *o.BucketLifecycle) {
			return "", invalid("bucket_lifecycle is 0, 30, 60, 90, 180 or 1095 days")
		}
		next.Lifecycle = *o.BucketLifecycle
	}
	create := ""
	if o.IsOBSCreated != nil && *o.IsOBSCreated && next.Bucket != "" {
		next.Created = true
		// Asking again for the bucket the tracker already made is no
		// new request.
		if next.Bucket != k.Transfer.Bucket || !k.Transfer.Created {
			if s.buckets != nil {
				_, exists, err := s.buckets.BucketAccount(ctx, next.Bucket)
				if err != nil {
					return "", readFailed(err)
				}
				if exists {
					return "", errBucketExists
				}
			}
			create = next.Bucket
		}
	}
	k.Transfer = next
	return create, nil
}

// canCreateBucket refuses c if it asks for a bucket that nobody would own,
// or that OBS would not make.
func (s *Service) canCreateBucket(ctx context.Context, c change) error {
	if c.createBucket == "" {
		return nil
	}
	owner := auth.FromContext(ctx).Owner()
	if s.buckets == nil || owner == "" {
		return errBucketCreateFailed
	}
	full, err := s.buckets.CanCreateBucket(ctx, owner, c.createBucket)
	switch {
	case full:
		return errBucketQuota
	case err != nil:
		s.log.WarnContext(ctx, "cts: the transfer bucket cannot be created", "bucket", c.createBucket, "error", err)
		return errBucketCreateFailed
	}
	return nil
}

// recordQuota records on the request's audit event the quota that a plan
// was refused for, if that is why.
func recordQuota(ctx context.Context, err error) {
	switch {
	case errors.Is(err, errTrackerLimit):
		quota.Refuse(ctx, quota.CTSDataTracker)
	case errors.Is(err, errBucketQuota):
		quota.Refuse(ctx, quota.OBSBuckets)
	}
}

// createTransferBucket creates the bucket is_obs_created asks for, as
// the caller. The plan has checked canCreateBucket.
func (s *Service) createTransferBucket(ctx context.Context, region, name string) error {
	if err := s.buckets.CreateBucket(ctx, auth.FromContext(ctx).Owner(), region, name); err != nil {
		s.log.WarnContext(ctx, "cts: creating the transfer bucket failed", "bucket", name, "error", err)
		return errBucketCreateFailed
	}
	return nil
}

// overlaps reports whether another of the project's data trackers
// follows one of k's operations on its bucket.
func overlaps(all []tracker, k *tracker) bool {
	for _, o := range all {
		if o.Type != typeData || o.ID == k.ID || o.DataBucket != k.DataBucket {
			continue
		}
		for _, ev := range k.DataEvents {
			if slices.Contains(o.DataEvents, ev) {
				return true
			}
		}
	}
	return false
}

// typeAndName reads a body's tracker_type and tracker_name. A system
// tracker's name defaults to system.
func typeAndName(b *trackerBody) (string, string, error) {
	if b.TrackerType == nil || (*b.TrackerType != typeSystem && *b.TrackerType != typeData) {
		return "", "", errTrackerType
	}
	typ, name := *b.TrackerType, ""
	if b.TrackerName != nil {
		name = *b.TrackerName
	}
	if typ == typeSystem {
		if name == "" {
			name = systemName
		}
		if name != systemName {
			return "", "", errSystemName
		}
		return typ, name, nil
	}
	switch {
	case name == systemName:
		return "", "", errDataNamedSystem
	case name == ltsSystemTopic || !dataTrackerNameRE.MatchString(name):
		return "", "", errTrackerName
	}
	return typ, name, nil
}

// planCreateTracker checks a create against what is stored, and returns
// the tracker to store, without its ID. It writes nothing and takes no
// lock. A tracker is created enabled; its status is UpdateTracker's.
func (s *Service) planCreateTracker(ctx context.Context, t tenant, b *trackerBody) (*tracker, change, error) {
	typ, name, err := typeAndName(b)
	if err != nil {
		return nil, change{}, err
	}
	if typ == typeSystem {
		// One that is still to be created exists for everybody who asks.
		existing, unmade, err := s.findSystemTracker(ctx, t)
		if err != nil {
			return nil, change{}, readFailed(err)
		}
		if existing != nil || unmade {
			return nil, change{}, errSystemExists
		}
	}
	k := s.newTracker(ctx, t, typ, name)
	c, err := s.apply(ctx, k, b, true)
	if err != nil {
		return nil, change{}, err
	}
	if typ == typeSystem {
		return k, c, s.canCreateBucket(ctx, c)
	}
	all, err := s.trackers(t).List(ctx, func(o tracker) bool { return o.Type == typeData })
	switch {
	case err != nil:
		return nil, change{}, readFailed(err)
	case slices.ContainsFunc(all, func(o tracker) bool { return o.Name == name }):
		return nil, change{}, errTrackerExists
	case overlaps(all, k):
		return nil, change{}, errBucketTracked
	case !s.quotas.Allows(quota.CTSDataTracker, len(all), 1):
		return nil, change{}, errTrackerLimit
	}
	k.Windows = openWindow(nil, k.Created, k.DataEvents)
	return k, c, s.canCreateBucket(ctx, c)
}

// handleCreateTracker is POST /v3/{project_id}/tracker.
func (s *Service) handleCreateTracker(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	var b trackerBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return invalid("send a JSON object with tracker_type and tracker_name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, c, err := s.planCreateTracker(ctx, t, &b)
	recordQuota(ctx, err)
	if err != nil {
		return err
	}
	if approval.Asked(ctx) {
		entries, err := s.createTrackerEntries(ctx, s.whereOf(ctx, t), k, c, "")
		if err != nil {
			return readFailed(err)
		}
		if err := approval.Confirm(ctx, actionCreateTracker, []string{""}, entries); err != nil {
			return err
		}
	}
	if c.createBucket != "" {
		if err := s.createTransferBucket(ctx, t.Region, c.createBucket); err != nil {
			return err
		}
	}
	k.ID = s.gen.UUID()
	// The first use of the project's trackers makes its system tracker.
	if k.Type == typeData {
		if _, err := s.systemTracker(ctx, t); err != nil {
			return readFailed(err)
		}
	}
	if err := s.trackers(t).Create(ctx, k.ID, *k); err != nil {
		return writeFailed(err)
	}
	if k.Type == typeSystem {
		// A new system tracker shows traces from now on.
		if err := s.setSystemWindows(ctx, t, func(ws []window) []window { return openWindow(ws, k.Created, nil) }); err != nil {
			return writeFailed(err)
		}
	}
	reqctx.From(ctx).SetResource(k.ID, k.Name)
	v, err := s.view(ctx, k, false)
	if err != nil {
		return readFailed(err)
	}
	return httpx.WriteJSON(w, http.StatusCreated, v)
}

// findTracker returns the tracker of that type and name, nil when there is
// none. unmade is findSystemTracker's. It takes no lock.
func (s *Service) findTracker(ctx context.Context, t tenant, typ, name string) (k *tracker, unmade bool, err error) {
	if typ == typeSystem {
		return s.findSystemTracker(ctx, t)
	}
	k, err = s.dataTracker(ctx, t, name)
	return k, false, err
}

// planUpdateTracker checks an update of old, as findTracker found it, and
// returns the tracker to store in its place; one that was unmade has no ID
// yet. It writes nothing, takes no lock and leaves old as it is.
func (s *Service) planUpdateTracker(ctx context.Context, t tenant, old *tracker, unmade bool, b *trackerBody) (*tracker, change, error) {
	if b.Status != nil && *b.Status != statusEnabled && *b.Status != statusDisabled {
		return nil, change{}, errStatus
	}
	k := &tracker{}
	switch {
	case old != nil:
		*k = *old
		k.Windows = slices.Clone(old.Windows)
	case unmade:
		k = s.newTracker(ctx, t, typeSystem, systemName)
	default:
		return nil, change{}, errTrackerNotFound
	}
	c, err := s.apply(ctx, k, b, false)
	if err != nil {
		return nil, change{}, err
	}
	if k.Type == typeData && b.DataBucket != nil && b.DataBucket.DataEvent != nil {
		all, err := s.trackers(t).List(ctx, nil)
		if err != nil {
			return nil, change{}, readFailed(err)
		}
		if overlaps(all, k) {
			return nil, change{}, errBucketTracked
		}
	}
	if b.Status != nil {
		k.Status = *b.Status
	}
	return k, c, s.canCreateBucket(ctx, c)
}

// handleUpdateTracker is PUT /v3/{project_id}/tracker. It answers 200
// with no body, as documented. The caller needs the permission on the
// tracker the body names; s.mu is held from the lookup to the change.
func (s *Service) handleUpdateTracker(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	var b trackerBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return cmp.Or(checkTrackers(r, actionUpdateTracker), error(invalid("send a JSON object with tracker_type and tracker_name")))
	}
	typ, name, err := typeAndName(&b)
	if err != nil {
		return cmp.Or(checkTrackers(r, actionUpdateTracker), err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, unmade, err := s.findTracker(ctx, t, typ, name)
	if err != nil {
		return readFailed(err)
	}
	if k != nil {
		reqctx.From(ctx).SetResource(k.ID, k.Name) // denied or not
	} else if unmade {
		reqctx.From(ctx).SetResource("", systemName) // it has no ID yet
	}
	if err := checkTrackers(r, actionUpdateTracker, k); err != nil {
		return err
	}
	before := k
	k, c, err := s.planUpdateTracker(ctx, t, before, unmade, &b)
	recordQuota(ctx, err)
	if err != nil {
		return err
	}
	if approval.Asked(ctx) {
		where := s.whereOf(ctx, t)
		of := trackerTarget(where, before)
		entries, err := s.updateTrackerEntries(ctx, before, k, c, &b, of)
		if err != nil {
			return readFailed(err)
		}
		if err := approval.Confirm(ctx, actionUpdateTracker, []string{of}, entries); err != nil {
			return err
		}
	}
	now := s.now().UTC()
	if typ == typeData {
		// A change of status or of the operations followed starts a new
		// window.
		if k.Status != before.Status || !slices.Equal(k.DataEvents, before.DataEvents) {
			k.Windows = closeWindow(k.Windows, now)
		}
		if k.Status == statusEnabled {
			k.Windows = openWindow(k.Windows, now, k.DataEvents)
		}
	}
	if c.createBucket != "" {
		if err := s.createTransferBucket(ctx, t.Region, c.createBucket); err != nil {
			return err
		}
	}
	if unmade {
		k.ID = s.gen.UUID()
		reqctx.From(ctx).SetResource(k.ID, k.Name)
	}
	if err := s.trackers(t).Put(ctx, k.ID, *k); err != nil {
		return writeFailed(err)
	}
	if typ == typeSystem {
		err := s.setSystemWindows(ctx, t, func(ws []window) []window {
			if k.Status == statusEnabled {
				return openWindow(ws, now, nil)
			}
			return closeWindow(ws, now)
		})
		if err != nil {
			return writeFailed(err)
		}
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// handleListTrackers is GET /v3/{project_id}/trackers: the system
// tracker first, then the data trackers in the order they were made,
// filtered by tracker_name and tracker_type.
func (s *Service) handleListTrackers(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	q := r.URL.Query()
	name, typ := q.Get("tracker_name"), q.Get("tracker_type")
	if typ != "" && typ != typeSystem && typ != typeData {
		return errTrackerType
	}
	all, err := s.listTrackers(ctx, t)
	if err != nil {
		return readFailed(err)
	}
	out := make([]trackerView, 0, len(all))
	for i := range all {
		k := &all[i]
		if (name != "" && k.Name != name) || (typ != "" && k.Type != typ) {
			continue
		}
		v, err := s.view(ctx, k, true)
		if err != nil {
			return readFailed(err)
		}
		out = append(out, v)
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Trackers []trackerView `json:"trackers"`
	}{out})
}

// listTrackers returns the project's trackers, the system tracker first
// (made on first use).
func (s *Service) listTrackers(ctx context.Context, t tenant) ([]tracker, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.systemTracker(ctx, t); err != nil {
		return nil, err
	}
	all, err := s.trackers(t).List(ctx, nil)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(all, func(a, b tracker) int {
		if (a.Type == typeSystem) != (b.Type == typeSystem) {
			if a.Type == typeSystem {
				return -1
			}
			return 1
		}
		return a.Created.Compare(b.Created)
	})
	return all, nil
}

// handleDeleteTracker is DELETE /v3/{project_id}/trackers?tracker_name=
// &tracker_type=. The type defaults to data; with no name, every data
// tracker goes. Deleting the system tracker hides the traces recorded
// from then on until it is created again. The caller needs the permission
// on every tracker that would go, or none does; s.mu is held from the
// lookup to the last delete.
func (s *Service) handleDeleteTracker(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	q := r.URL.Query()
	name, typ := q.Get("tracker_name"), q.Get("tracker_type")
	if typ == "" {
		typ = typeData
	}
	if typ != typeSystem && typ != typeData {
		return cmp.Or(checkTrackers(r, actionDeleteTracker), error(errTrackerType))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if typ == typeSystem {
		if name != "" && name != systemName {
			return cmp.Or(checkTrackers(r, actionDeleteTracker), error(errSystemName))
		}
		k, unmade, err := s.findSystemTracker(ctx, t)
		if err != nil {
			return readFailed(err)
		}
		if k != nil {
			reqctx.From(ctx).SetResource(k.ID, k.Name) // denied or not
		} else if unmade {
			reqctx.From(ctx).SetResource("", systemName) // it has no ID yet
		}
		if err := checkTrackers(r, actionDeleteTracker, k); err != nil {
			return err
		}
		if unmade {
			if k, err = s.systemTracker(ctx, t); err != nil {
				return readFailed(err)
			}
			reqctx.From(ctx).SetResource(k.ID, k.Name)
		}
		if k == nil {
			return errTrackerNotFound
		}
		// The window closes before the tracker goes, so a crash between
		// leaves a tracker that shows nothing new, never a deleted one
		// that does.
		now := s.now().UTC()
		if err := s.setSystemWindows(budget.Unlimited(ctx), t, func(ws []window) []window { return closeWindow(ws, now) }); err != nil {
			return writeFailed(err)
		}
		if err := s.trackers(t).Delete(ctx, k.ID); err != nil {
			return writeFailed(err)
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	victims, err := s.trackers(t).List(ctx, func(k tracker) bool { return k.Type == typeData && (name == "" || k.Name == name) })
	if err != nil {
		return readFailed(err)
	}
	found := make([]*tracker, len(victims))
	for i := range victims {
		found[i] = &victims[i]
	}
	if name != "" && len(victims) > 0 {
		reqctx.From(ctx).SetResource(victims[0].ID, victims[0].Name) // denied or not
	}
	if err := checkTrackers(r, actionDeleteTracker, found...); err != nil {
		return err
	}
	if name != "" && len(victims) == 0 {
		return errTrackerNotFound
	}
	for _, k := range victims {
		if err := s.trackers(t).Delete(ctx, k.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return writeFailed(err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// trackerShows reports whether the system tracker was enabled when e
// happened (D4).
func (sc *scope) trackerShows(e *audit.Event) bool {
	for _, w := range sc.system {
		if w.covers(e) {
			return true
		}
	}
	return false
}

// dataBucketOf is the bucket an OBS data event acted on: its resource is
// the bucket, or "<bucket>:<key>".
func dataBucketOf(e *audit.Event) string {
	id := e.Op.ResourceID
	if id == "" {
		id = e.Op.ResourceName
	}
	bucket, _, _ := strings.Cut(id, ":")
	return bucket
}

// dataEventOf is the data tracker operation an OBS data event is: READ
// or WRITE.
func dataEventOf(e *audit.Event) string {
	if e.Op.ReadOnly {
		return eventRead
	}
	return eventWrite
}

// dataTraces answers trace_type=data: the OBS data events on the bucket
// of the named data tracker (every data tracker of the project when no
// name is given) of the operations it followed, recorded while it
// existed and was enabled. The management filters do not apply to data
// traces.
func (s *Service) dataTraces(ctx context.Context, sc *scope, tq *traceQuery) ([]audit.Event, bool, error) {
	list, err := s.trackers(sc.tenant).List(ctx, func(k tracker) bool {
		return k.Type == typeData && (tq.trackerName == "" || k.Name == tq.trackerName)
	})
	if err != nil || len(list) == 0 {
		return nil, false, err
	}
	f := audit.Filter{Kinds: []string{audit.KindAPI}, Since: tq.since, Until: tq.until, Before: tq.before, Limit: tq.limit}
	return s.trail.Select(ctx, f, func(e *audit.Event) bool {
		if !isDataEvent(e) || !sc.ownsData(e) {
			return false
		}
		bucket, op := dataBucketOf(e), dataEventOf(e)
		for i := range list {
			if list[i].DataBucket != bucket {
				continue
			}
			for _, w := range list[i].Windows {
				if slices.Contains(w.Events, op) && w.covers(e) {
					return true
				}
			}
		}
		return false
	})
}

// ownsData reports whether an OBS data event is of the tenant's account.
// Buckets have no project, and their names are global, so the bucket
// and the account decide.
func (sc *scope) ownsData(e *audit.Event) bool {
	account := e.AccountID
	if account == "" {
		account = sc.primary
	}
	return account == sc.account
}
