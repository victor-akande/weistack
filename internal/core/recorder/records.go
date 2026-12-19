// Package recorder implements WeiStack's Config (RMS) resource recorder core:
// frozen persisted records, RFC 8785 canonical JSON checksums, one-transaction
// per-account storage with gap-free commit sequences, diff-based capture,
// debounced mutation triggers, periodic sweeps, and retention pruning.
//
// No emulated service imports this package directly; the server drives it
// through the trigger middleware hook and the admin capture endpoint.
package recorder

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// RecordVersion is the persisted layout version of StateRecord, HistoryItem,
// Tombstone, and Tracker (B3). It changes only when the stored struct layout
// changes.
const RecordVersion = 1

// ReservedAccountName names the bootstrap administrator account created at
// first start. Under Q8 (b) / B1, only this account's recorder records
// unowned resources (resources whose AccountID is empty in accept mode).
const ReservedAccountName = identity.AccountName

// Resource states stored on StateRecord (A8).
const (
	StateNormal  = "Normal"
	StateDeleted = "Deleted"
)

// History change types.
const (
	ChangeCreate = "CREATE"
	ChangeUpdate = "UPDATE"
	ChangeDelete = "DELETE"
)

// History item sources (B2).
const (
	SourceCapture = "capture"
)

// Relation change actions recorded on HistoryItem.
const (
	RelationAdd    = "ADD"
	RelationRemove = "REMOVE"
)

// Limits and defaults from the Config specification (A15, Q9).
const (
	MaxHistoryRelations  = 1000
	MinRetentionDays     = 30
	MaxRetentionDays     = 2557
	DefaultRetentionDays = 2557
)

// Identity is the frozen identity tuple stored on every StateRecord,
// HistoryItem, and Tombstone (B4, A9).
//
// A resource reused after a DELETE receives a new GenerationID (B2). A name
// reused after an account, project, or region move has a distinct identity
// tuple and therefore its own history (B4).
type Identity struct {
	AccountID    string `json:"account_id"`
	Provider     string `json:"provider"`
	Type         string `json:"type"`
	Region       string `json:"region"`
	ProjectID    string `json:"project_id"`
	ID           string `json:"id"`
	GenerationID string `json:"generation_id"`
}

// ResourceType returns the "provider.type" form used by Config.
func (id Identity) ResourceType() string {
	return id.Provider + "." + id.Type
}

// InventoryType returns the inventory.Type for this identity.
func (id Identity) InventoryType() inventory.Type {
	return inventory.Type{Provider: id.Provider, Name: id.Type}
}

// StateKey returns the per-account state storage key for a resource
// (A9: provider, type, region, project, and ID).
func StateKey(provider, typ, region, projectID, id string) string {
	return provider + "." + typ + "/" + region + "/" + projectID + "/" + id
}

// StateKey returns the per-account state storage key for this identity.
func (id Identity) StateKey() string {
	return StateKey(id.Provider, id.Type, id.Region, id.ProjectID, id.ID)
}

// TombstoneKey returns the per-account tombstone storage key, including
// GenerationID so multiple deleted generations of a reused name stay distinct.
func TombstoneKey(id Identity) string {
	return id.StateKey() + "#" + id.GenerationID
}

// HistoryKey returns the lexicographically ordered per-account storage key for
// a commit sequence number.
func HistoryKey(commitSeq uint64) string {
	return fmt.Sprintf("%020d", commitSeq)
}

// Relation is one directed relationship between two resources, matching
// Config's ResourceRelation shape.
type Relation struct {
	RelationType     string `json:"relation_type"`
	FromResourceType string `json:"from_resource_type"`
	ToResourceType   string `json:"to_resource_type"`
	FromResourceID   string `json:"from_resource_id"`
	ToResourceID     string `json:"to_resource_id"`
}

// RelationChange records one added or removed relationship on a HistoryItem.
type RelationChange struct {
	Action string `json:"action"`
	Relation
}

// SortRelations returns a sorted copy of relations in canonical order.
func SortRelations(in []Relation) []Relation {
	if len(in) == 0 {
		return []Relation{}
	}
	out := slices.Clone(in)
	slices.SortFunc(out, compareRelation)
	return out
}

func compareRelation(a, b Relation) int {
	if c := strings.Compare(a.RelationType, b.RelationType); c != 0 {
		return c
	}
	if c := strings.Compare(a.FromResourceType, b.FromResourceType); c != 0 {
		return c
	}
	if c := strings.Compare(a.ToResourceType, b.ToResourceType); c != 0 {
		return c
	}
	if c := strings.Compare(a.FromResourceID, b.FromResourceID); c != 0 {
		return c
	}
	return strings.Compare(a.ToResourceID, b.ToResourceID)
}

// ResourceSnapshot is the frozen resource snapshot stored inside StateRecord
// and HistoryItem (B3).
type ResourceSnapshot struct {
	Name              string            `json:"name"`
	Tags              map[string]string `json:"tags"`
	Properties        map[string]any    `json:"properties"`
	Relations         []Relation        `json:"relations"`
	EpID              string            `json:"ep_id"`
	ProjectName       string            `json:"project_name"`
	EpName            string            `json:"ep_name"`
	Created           string            `json:"created,omitempty"`
	Updated           string            `json:"updated,omitempty"`
	ProvisioningState string            `json:"provisioning_state,omitempty"`
}

// normalized returns a copy of s with non-nil maps/slices and sorted relations.
func (s ResourceSnapshot) normalized() ResourceSnapshot {
	out := s
	if out.Tags == nil {
		out.Tags = map[string]string{}
	} else {
		out.Tags = maps.Clone(out.Tags)
	}
	if out.Properties == nil {
		out.Properties = map[string]any{}
	} else {
		out.Properties = maps.Clone(out.Properties)
	}
	out.Relations = SortRelations(out.Relations)
	return out
}

// StateRecord is the frozen last-recorded copy of a resource (B3, A8, B4).
type StateRecord struct {
	RecordVersion int `json:"record_version"`
	Identity
	Checksum       string           `json:"checksum"`
	ChecksumFields []string         `json:"checksum_fields"`
	State          string           `json:"state"`
	DeletedAt      *time.Time       `json:"deleted_at,omitempty"`
	ExpiresAt      *time.Time       `json:"expires_at,omitempty"`
	RetentionDays  int              `json:"retention_days"`
	Resource       ResourceSnapshot `json:"resource"`
}

// HistoryItem is one frozen recorded resource change (B2, B3, B4, A17).
type HistoryItem struct {
	RecordVersion int `json:"record_version"`
	Identity
	CommitSeq       uint64           `json:"commit_seq"`
	CaptureTime     int64            `json:"capture_time"`
	ChangeType      string           `json:"change_type"`
	Source          string           `json:"source"`
	Checksum        string           `json:"checksum"`
	Resource        ResourceSnapshot `json:"resource"`
	RelationChanges []RelationChange `json:"relation_changes,omitempty"`
	RequestID       string           `json:"request_id,omitempty"`
	DeletedAt       *time.Time       `json:"deleted_at,omitempty"`
	ExpiresAt       time.Time        `json:"expires_at"`
	RetentionDays   int              `json:"retention_days"`
}

// Tombstone records a deleted resource generation for retention and tracking
// until ExpiresAt passes (B4).
type Tombstone struct {
	RecordVersion int `json:"record_version"`
	Identity
	DeletedAt     time.Time `json:"deleted_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	RetentionDays int       `json:"retention_days"`
}

// Tracker holds an account's resource recorder configuration.
type Tracker struct {
	RecordVersion         int             `json:"record_version"`
	AccountID             string          `json:"account_id"`
	AgencyName            string          `json:"agency_name,omitempty"`
	RetentionPeriodInDays int             `json:"retention_period_in_days"`
	Selector              TrackerSelector `json:"selector"`
	Channel               TrackerChannel  `json:"channel"`
	UpdatedAt             time.Time       `json:"updated_at"`
}

// TrackerSelector selects which resource types the account records (A16).
type TrackerSelector struct {
	AllSupported  bool     `json:"all_supported"`
	ResourceTypes []string `json:"resource_types"`
}

// Matches reports whether s selects resource type t.
func (s TrackerSelector) Matches(t inventory.Type) bool {
	if _, known := inventory.Lookup(t); !known {
		return false
	}
	if s.AllSupported {
		return true
	}
	return slices.Contains(s.ResourceTypes, t.String())
}

// TrackerChannel holds the delivery channels configured on a Tracker.
type TrackerChannel struct {
	SMN *SMNChannel `json:"smn,omitempty"`
	OBS *OBSChannel `json:"obs,omitempty"`
}

// SMNChannel configures SMN change notifications.
type SMNChannel struct {
	RegionID  string `json:"region_id"`
	ProjectID string `json:"project_id"`
	TopicURN  string `json:"topic_urn"`
}

// OBSChannel configures OBS snapshot and notification chunk storage.
type OBSChannel struct {
	BucketName   string `json:"bucket_name"`
	BucketPrefix string `json:"bucket_prefix,omitempty"`
	RegionID     string `json:"region_id"`
}
