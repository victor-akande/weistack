package rms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/recorder"
)

// Publisher sends a message to an SMN topic's subscribers. The SMN
// service implements it; ErrTopicGone (any error wrapping it, via
// TopicGone) means the topic no longer exists.
type Publisher interface {
	Publish(ctx context.Context, region, projectID, topicURN, subject, message string) (string, error)
}

// AgencyTrust checks a delivery's agency (B1.3).
type AgencyTrust interface {
	AgencyTrustsService(ctx context.Context, accountID, pathName, classicName string, principals ...string) (exists, trusts bool)
}

// Who an agency must be delegated to for Config to deliver as it. Huawei
// does not document the principal's name; these are WeiStack's choice
// (listed in the differences).
var (
	rmsClassicDomain = "op_svc_rms"
	rmsPrincipals    = []string{"service.RMS", "service.Config"}
)

// deliverer remembers the last refusal per account, so the log warns
// once per change of state rather than on every capture.
type deliverer struct {
	mu      sync.Mutex
	refused map[string]string
	locks   map[string]*sync.Mutex
}

// Notification types [user-rms_06_0301, 0302].
const (
	typeResourceChanged         = "ResourceChanged"
	typeResourceRelationChanged = "ResourceRelationChanged"
)

type notification struct {
	NotificationType         string `json:"notification_type"`
	NotificationCreationTime string `json:"notification_creation_time"`
	DomainID                 string `json:"domain_id"`
	Detail                   any    `json:"detail"`
}

type resourceDetail struct {
	ResourceID   string           `json:"resource_id"`
	ResourceType string           `json:"resource_type"`
	EventType    string           `json:"event_type"`
	CaptureTime  string           `json:"capture_time"`
	Resource     notifiedResource `json:"resource"`
}

type notifiedResource struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Type              string            `json:"type"`
	RegionID          string            `json:"region_id"`
	ProjectID         string            `json:"project_id"`
	ProjectName       string            `json:"project_name"`
	EpID              string            `json:"ep_id"`
	EpName            string            `json:"ep_name"`
	Checksum          string            `json:"checksum"`
	Created           string            `json:"created"`
	Updated           string            `json:"updated"`
	ProvisioningState string            `json:"provisioning_state"`
	Tags              map[string]string `json:"tags"`
	Properties        map[string]any    `json:"properties"`
}

type relationDetail struct {
	ResourceID       string `json:"resource_id"`
	ResourceType     string `json:"resource_type"`
	EventType        string `json:"event_type"`
	CaptureTime      string `json:"capture_time"`
	FromResourceID   string `json:"from_resource_id,omitempty"`
	FromResourceType string `json:"from_resource_type,omitempty"`
	RelationType     string `json:"relation_type,omitempty"`
}

// rmsTime is ISO 8601 UTC with milliseconds, as Huawei's examples.
func rmsTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// startCursor sets an account's SMN cursor to its newest history item
// when it has none, so enabling delivery sends what happens from now on,
// not the account's past (C3a).
func (s *Service) startCursor(ctx context.Context, account string) error {
	if _, ok, err := s.rec.DeliveryCursor(ctx, account, recorder.ChannelSMN); err != nil || ok {
		return err
	}
	top, err := s.rec.TopCommitSeq(ctx, account)
	if err != nil {
		return err
	}
	return s.rec.SetDeliveryCursor(ctx, account, recorder.ChannelSMN, top)
}

// deliveryBatch bounds one account's delivery run; the rest follows at
// the next capture (C-042-3).
const deliveryBatch = 500

// lockDelivery serialises one account's deliveries with each other and
// with a tracker change, so a cursor is never moved back (C-042-1). It
// is taken before the recorder's account lock, never inside it.
func (s *Service) lockDelivery(account string) func() {
	s.del.mu.Lock()
	if s.del.locks == nil {
		s.del.locks = map[string]*sync.Mutex{}
	}
	l, ok := s.del.locks[account]
	if !ok {
		l = &sync.Mutex{}
		s.del.locks[account] = l
	}
	s.del.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// deliverAll runs after every capture: each tracker with an SMN channel
// gets the history recorded since its cursor, in commit_seq order.
func (s *Service) deliverAll(ctx context.Context) {
	if s.Publisher == nil && s.Objects == nil || s.rec == nil {
		return
	}
	trackers, err := s.rec.Trackers(ctx)
	if err != nil {
		s.Logger.WarnContext(ctx, "config delivery: listing trackers", "error", err)
		return
	}
	for _, t := range trackers {
		if t.Channel.OBS != nil && s.Objects != nil {
			if err := s.snapshotAccount(ctx, t); err != nil && ctx.Err() == nil {
				s.Logger.WarnContext(ctx, "config snapshot failed; it is retried after the next capture",
					"stage", "writing the snapshot")
			}
			if err := s.chunkAccount(ctx, t); err != nil && ctx.Err() == nil {
				s.Logger.WarnContext(ctx, "config change file failed; it is retried after the next capture",
					"stage", "writing the change file")
			}
		}
		if t.Channel.SMN == nil || s.Publisher == nil {
			continue
		}
		if err := s.deliverAccount(ctx, t); err != nil && ctx.Err() == nil {
			// Only the stage and position are logged: an error's text
			// can carry request data (topic URNs, SMN's own errors).
			stage, seq := "reading the recorder's store", uint64(0)
			var pf publishFailure
			if errors.As(err, &pf) {
				stage, seq = "publishing to the topic", pf.seq
			}
			s.Logger.WarnContext(ctx, "config delivery failed; it is retried after the next capture",
				"stage", stage, "commit_seq", seq)
		}
	}
}

// deliverAccount publishes one account's undelivered history. The cursor
// moves after each item is published, so a failure or a restart sends
// an item again rather than losing it (at least once).
func (s *Service) deliverAccount(ctx context.Context, t recorder.Tracker) error {
	account := t.AccountID
	defer s.lockDelivery(account)()
	// The tracker may have changed since the capture listed it.
	t, ok, err := s.rec.GetTracker(ctx, account)
	if err != nil || !ok || t.Channel.SMN == nil {
		return err
	}
	ch := t.Channel.SMN
	if reason := s.deliveryRefusal(ctx, t); reason != "" {
		s.refuse(ctx, t, recorder.ChannelSMN, ch.TopicURN, reason)
		return nil
	}
	s.accepted(ctx, account, recorder.ChannelSMN)
	if err := s.startCursor(ctx, account); err != nil {
		return err
	}
	cur, _, err := s.rec.DeliveryCursor(ctx, account, recorder.ChannelSMN)
	if err != nil {
		return err
	}
	items, err := s.rec.HistoryAfter(ctx, account, cur.CommitSeq, deliveryBatch)
	if err != nil {
		return err
	}
	for _, h := range items {
		for _, msg := range notifications(account, h, s.now()) {
			raw, err := json.Marshal(msg)
			if err != nil {
				return err
			}
			if _, err := s.Publisher.Publish(ctx, ch.RegionID, ch.ProjectID, ch.TopicURN, msg.NotificationType, string(raw)); err != nil {
				return publishFailure{seq: h.CommitSeq, err: err}
			}
		}
		if err := s.rec.SetDeliveryCursor(ctx, account, recorder.ChannelSMN, h.CommitSeq); err != nil {
			return err
		}
	}
	return nil
}

// publishFailure is a delivery that the publisher refused.
type publishFailure struct {
	seq uint64
	err error
}

func (f publishFailure) Error() string {
	return fmt.Sprintf("publishing commit_seq %d: %v", f.seq, f.err)
}
func (f publishFailure) Unwrap() error { return f.err }

// notifications are a history item's messages: its change, then one per
// relation change.
func notifications(account string, h recorder.HistoryItem, now time.Time) []notification {
	captured := rmsTime(time.UnixMilli(h.CaptureTime))
	created := rmsTime(now)
	out := []notification{{
		NotificationType:         typeResourceChanged,
		NotificationCreationTime: created,
		DomainID:                 account,
		Detail: resourceDetail{
			ResourceID: h.ID, ResourceType: h.ResourceType(), EventType: h.ChangeType, CaptureTime: captured,
			Resource: resourceOf(h.Identity, h.Resource, h.Checksum),
		},
	}}
	for _, rc := range h.RelationChanges {
		// from_resource_* is the other end of the relationship, as in
		// Huawei's example (an assignment isContainedIn its pack).
		d := relationDetail{ResourceID: h.ID, ResourceType: h.ResourceType(), EventType: "CHANGE", CaptureTime: captured,
			RelationType: rc.RelationType}
		if rc.FromResourceID == h.ID {
			d.FromResourceID, d.FromResourceType = rc.ToResourceID, rc.ToResourceType
		} else {
			d.FromResourceID, d.FromResourceType = rc.FromResourceID, rc.FromResourceType
		}
		out = append(out, notification{
			NotificationType: typeResourceRelationChanged, NotificationCreationTime: created, DomainID: account, Detail: d,
		})
	}
	return out
}

// resourceOf is a recorded resource as notifications and snapshots
// show it, with empty maps rather than null.
func resourceOf(id recorder.Identity, r recorder.ResourceSnapshot, checksum string) notifiedResource {
	tags := r.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	props := r.Properties
	if props == nil {
		props = map[string]any{}
	}
	return notifiedResource{
		ID: id.ID, Name: r.Name, Provider: id.Provider, Type: id.Type, RegionID: id.Region, ProjectID: id.ProjectID,
		ProjectName: r.ProjectName, EpID: r.EpID, EpName: r.EpName, Checksum: checksum,
		Created: r.Created, Updated: r.Updated, ProvisioningState: r.ProvisioningState, Tags: tags, Properties: props,
	}
}

// deliveryRefusal re-checks, before each delivery, what PUT
// tracker-config checked (B1.3): the agency still exists and is delegated
// to Config, and the topic still exists in a project of the account.
// Empty means deliver.
func (s *Service) deliveryRefusal(ctx context.Context, t recorder.Tracker) string {
	if reason := s.agencyRefusal(ctx, t); reason != "" {
		return reason
	}
	ch := t.Channel.SMN
	region, project, ok, err := s.Topics.TopicProject(ctx, ch.TopicURN)
	if err != nil {
		return "topic: " + err.Error()
	}
	owner, owned := s.ProjectOwner(project, region)
	if !ok || !owned || owner != t.AccountID {
		return "topic " + ch.TopicURN + " does not exist in a project of the account"
	}
	return ""
}

// agencyRefusal checks the tracker's agency still exists and is
// delegated to Config; empty means it is.
func (s *Service) agencyRefusal(ctx context.Context, t recorder.Tracker) string {
	exists, trusts := s.Trust.AgencyTrustsService(ctx, t.AccountID, t.AgencyName, rmsClassicDomain, rmsPrincipals...)
	switch {
	case !exists:
		return fmt.Sprintf("agency %q does not exist", t.AgencyName)
	case !trusts:
		return fmt.Sprintf("agency %q is not delegated to Config (%s, or a trust policy for %s)", t.AgencyName, rmsClassicDomain, rmsPrincipals[0])
	}
	return ""
}

// refuse audits a skipped delivery on channel and warns once per new
// reason. Recording continues; the cursor stays, so nothing is lost.
func (s *Service) refuse(ctx context.Context, t recorder.Tracker, channel, resourceID, reason string) {
	key := t.AccountID + "/" + channel
	s.del.mu.Lock()
	changed := s.del.refused[key] != reason
	if s.del.refused == nil {
		s.del.refused = map[string]string{}
	}
	s.del.refused[key] = reason
	s.del.mu.Unlock()
	if changed {
		s.Logger.WarnContext(ctx, "config delivery refused; recording continues", "account_id", t.AccountID, "channel", channel, "reason", reason)
	}
	if s.Audit == nil {
		return
	}
	ev := audit.Event{
		Time:      s.now(),
		Kind:      audit.KindSystem,
		AccountID: t.AccountID,
		Op: audit.Op{
			Service:      audit.ServiceType("rms"),
			Operation:    taskDeliveryRefused,
			ResourceID:   resourceID,
			ResourceName: t.AgencyName,
		},
		Result:   audit.Result{Rating: audit.RatingWarning},
		Decision: audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByRefusal, Detail: reason},
	}
	if tr, ok := actions.LookupTrace("rms", taskDeliveryRefused); ok {
		ev.Op.TraceName, ev.Op.ResourceType = tr.Name, tr.Resource
		ev.Op.Derived = tr.Source == actions.Derived
	}
	if err := s.Audit.Record(context.WithoutCancel(ctx), ev); err != nil {
		s.Logger.ErrorContext(ctx, "config delivery: recording refusal", "error", err)
	}
}

// accepted clears a remembered refusal, logging the recovery once.
func (s *Service) accepted(ctx context.Context, account, channel string) {
	key := account + "/" + channel
	s.del.mu.Lock()
	_, was := s.del.refused[key]
	delete(s.del.refused, key)
	s.del.mu.Unlock()
	if was {
		s.Logger.InfoContext(ctx, "config delivery resumed", "account_id", account, "channel", channel)
	}
}

// taskDeliveryRefused is the audit operation of a delivery; it is recorded when one is refused.
const taskDeliveryRefused = "rms.notification.deliver"
