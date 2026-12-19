package recorder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// DefaultDebounceDelay is the debounce window after a mutating request (A4).
const DefaultDebounceDelay = time.Second

// DefaultSweepInterval is the default periodic sweep interval (-config-interval).
const DefaultSweepInterval = 5 * time.Minute

// CaptureSnapshot is the inventory data for one capture.
type CaptureSnapshot struct {
	// Resources are the resources reported by succeeding services.
	Resources []inventory.Resource
	// KnownTypes are the resource types whose owning service is enabled
	// and reported without error in this capture (A3). Types absent from
	// KnownTypes are treated as unknown and skipped.
	KnownTypes map[inventory.Type]bool
}

// Source collects a CaptureSnapshot for the recorder.
type Source interface {
	Collect(ctx context.Context) (CaptureSnapshot, error)
}

type inventorySource struct {
	inv *inventory.Inventory
	log *slog.Logger
}

// InventorySource adapts an *inventory.Inventory for the recorder using
// CollectPartial so that a failing service leaves its types unknown instead
// of aborting captures for healthy services (A3).
func InventorySource(inv *inventory.Inventory, log *slog.Logger) Source {
	return inventorySource{inv: inv, log: log}
}

func (s inventorySource) Collect(ctx context.Context) (CaptureSnapshot, error) {
	ps, err := s.inv.CollectPartial(ctx)
	if err != nil {
		return CaptureSnapshot{}, err
	}
	if s.log != nil {
		for _, re := range ps.Errors {
			s.log.WarnContext(ctx, "recorder inventory report failed; skipping its types for this capture",
				"service", re.Name, "error", re.Err)
		}
	}
	return CaptureSnapshot{
		Resources:  ps.Resources,
		KnownTypes: ps.KnownTypes,
	}, nil
}

// Options configures a Recorder.
type Options struct {
	Store  store.Store
	Source Source
	IDs    *ids.Generator
	Logger *slog.Logger
	// ReservedAccountID is the bootstrap administrator account's ID
	// (Q8 b, B1). Only this account's recorder records unowned resources.
	ReservedAccountID string
	// ProjectName resolves a resource's project_name at capture (A15).
	// Nil defaults to region when projectID is non-empty.
	ProjectName func(projectID, region string) string
	// EPName resolves a resource's ep_name at capture (A15).
	// Nil defaults to "default" for the default enterprise project ("0").
	EPName func(epID string) string
	// ChecksumFields overrides DefaultChecksumFields (for B3 upgrade tests).
	ChecksumFields []string
	// RetentionMaxDays caps per-item retention in days (-config-retention-max).
	// 0 means no cap (Q9).
	RetentionMaxDays int
	// Clock supplies wall time and timers. Nil uses real time.
	Clock Clock
	// DebounceDelay is the mutation trigger debounce window (default 1s).
	DebounceDelay time.Duration
	// SweepInterval is the periodic sweep interval (default 5m).
	SweepInterval time.Duration
	// LifecycleDelay is the emulator's -lifecycle-delay; follow-up capture
	// is scheduled at LifecycleDelay + 1s when transitional resources are seen.
	LifecycleDelay time.Duration
}

// AccountCaptureResult summarizes one account's capture.
type AccountCaptureResult struct {
	AccountID       string `json:"account_id"`
	Creates         int    `json:"creates"`
	Updates         int    `json:"updates"`
	Deletes         int    `json:"deletes"`
	HasTransitional bool   `json:"has_transitional,omitempty"`
}

// CaptureResult summarizes a capture across all tracked accounts.
type CaptureResult struct {
	Accounts        int  `json:"accounts"`
	Changes         int  `json:"changes"`
	Creates         int  `json:"creates"`
	Updates         int  `json:"updates"`
	Deletes         int  `json:"deletes"`
	HasTransitional bool `json:"-"`
}

// Recorder captures inventory snapshots by diff, persists per-account state,
// history and tombstones, and schedules debounced, follow-up and sweep runs.
type Recorder struct {
	store             store.Store
	source            Source
	ids               *ids.Generator
	log               *slog.Logger
	reservedAccountID string
	projectName       func(projectID, region string) string
	epName            func(epID string) string
	checksumFields    []string
	retentionMaxDays  int
	clock             Clock
	debounceDelay     time.Duration
	sweepInterval     time.Duration
	lifecycleDelay    time.Duration

	// acctMu guards per-account capture locks so one capture runs at a
	// time per account.
	acctMu    sync.Mutex
	acctLocks map[string]*sync.Mutex

	// pendingMu guards pending mutation triggers and request_id tracking (A17).
	pendingMu        sync.Mutex
	pendingMutations int
	pendingRequestID string

	// hookMu guards hooks, run after every successful CaptureAll.
	hookMu sync.Mutex
	hooks  []func(context.Context)

	// kick wakes Run after a mutation (Notify); it holds at most one
	// signal, so mutations during a capture coalesce into one re-run.
	kick chan struct{}
}

// New creates a Recorder with the given options.
func New(opts Options) (*Recorder, error) {
	if opts.Store == nil || opts.Source == nil {
		return nil, errors.New("recorder: Store and Source are required")
	}
	gen := opts.IDs
	if gen == nil {
		gen = ids.New()
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	clk := opts.Clock
	if clk == nil {
		clk = realClock{}
	}
	fields := opts.ChecksumFields
	if len(fields) == 0 {
		fields = ChecksumFieldsCopy()
	} else {
		fields = slices.Clone(fields)
	}
	debounce := opts.DebounceDelay
	if debounce <= 0 {
		debounce = DefaultDebounceDelay
	}
	sweep := opts.SweepInterval
	if sweep <= 0 {
		sweep = DefaultSweepInterval
	}
	return &Recorder{
		store:             opts.Store,
		source:            opts.Source,
		ids:               gen,
		log:               log,
		reservedAccountID: opts.ReservedAccountID,
		projectName:       opts.ProjectName,
		epName:            opts.EPName,
		checksumFields:    fields,
		retentionMaxDays:  opts.RetentionMaxDays,
		clock:             clk,
		debounceDelay:     debounce,
		sweepInterval:     sweep,
		lifecycleDelay:    opts.LifecycleDelay,
		acctLocks:         make(map[string]*sync.Mutex),
		kick:              make(chan struct{}, 1),
	}, nil
}

// SetTracker stores or replaces the recorder configuration for accountID.
func (r *Recorder) SetTracker(ctx context.Context, accountID string, t Tracker) error {
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = r.clock.Now().UTC()
	}
	return SetTracker(ctx, r.store, accountID, t)
}

// GetTracker returns the recorder configuration for accountID.
func (r *Recorder) GetTracker(ctx context.Context, accountID string) (Tracker, bool, error) {
	return GetTracker(ctx, r.store, accountID)
}

// DeleteTracker removes the recorder configuration for accountID.
func (r *Recorder) DeleteTracker(ctx context.Context, accountID string) error {
	return DeleteTracker(ctx, r.store, accountID)
}

func (r *Recorder) accountLock(accountID string) *sync.Mutex {
	r.acctMu.Lock()
	defer r.acctMu.Unlock()
	m, ok := r.acctLocks[accountID]
	if !ok {
		m = &sync.Mutex{}
		r.acctLocks[accountID] = m
	}
	return m
}

func (r *Recorder) consumePendingRequestID() string {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	var reqID string
	if r.pendingMutations == 1 {
		reqID = r.pendingRequestID
	}
	r.pendingMutations = 0
	r.pendingRequestID = ""
	return reqID
}

// CaptureAll runs one synchronous capture for every account that has a Tracker.
// When no account has a Tracker, it returns immediately without collecting the
// inventory (Q3 a, A5).
func (r *Recorder) CaptureAll(ctx context.Context) (CaptureResult, error) {
	return r.captureAllWithRequest(ctx, r.consumePendingRequestID())
}

func (r *Recorder) captureAllWithRequest(ctx context.Context, singleRequestID string) (CaptureResult, error) {
	trackers, err := ListTrackers(ctx, r.store)
	if err != nil {
		return CaptureResult{}, err
	}
	if len(trackers) == 0 {
		return CaptureResult{}, nil
	}
	snap, err := r.source.Collect(ctx)
	if err != nil {
		return CaptureResult{}, err
	}
	var out CaptureResult
	for _, tr := range trackers {
		res, err := r.captureAccountWithSnapshot(ctx, tr, snap, singleRequestID)
		if err != nil {
			return CaptureResult{}, err
		}
		out.Accounts++
		out.Creates += res.Creates
		out.Updates += res.Updates
		out.Deletes += res.Deletes
		out.Changes += res.Creates + res.Updates + res.Deletes
		if res.HasTransitional {
			out.HasTransitional = true
		}
	}
	r.runHooks(ctx)
	return out, nil
}

// CaptureAccount runs one synchronous capture for a single account if it has
// a Tracker. Returns a zero result without collecting if the account has none.
func (r *Recorder) CaptureAccount(ctx context.Context, accountID string) (AccountCaptureResult, error) {
	return r.captureAccountWithRequest(ctx, accountID, r.consumePendingRequestID())
}

func (r *Recorder) captureAccountWithRequest(ctx context.Context, accountID, singleRequestID string) (AccountCaptureResult, error) {
	tr, ok, err := GetTracker(ctx, r.store, accountID)
	if err != nil || !ok {
		return AccountCaptureResult{}, err
	}
	snap, err := r.source.Collect(ctx)
	if err != nil {
		return AccountCaptureResult{}, err
	}
	return r.captureAccountWithSnapshot(ctx, tr, snap, singleRequestID)
}

func (r *Recorder) captureAccountWithSnapshot(
	ctx context.Context, tr Tracker, snap CaptureSnapshot, singleRequestID string,
) (AccountCaptureResult, error) {
	lock := r.accountLock(tr.AccountID)
	lock.Lock()
	defer lock.Unlock()

	accountID := tr.AccountID
	res := AccountCaptureResult{AccountID: accountID}

	// Collect candidate resources belonging to this account, selected by
	// its tracker, and from a known (enabled + succeeding) service.
	candidates := make([]inventory.Resource, 0)
	for _, item := range snap.Resources {
		if !r.ownsResource(accountID, item) {
			continue
		}
		if !snap.KnownTypes[item.Type] {
			continue
		}
		if !tr.Selector.Matches(item.Type) {
			continue
		}
		if isTransitional(item) {
			res.HasTransitional = true
		}
		candidates = append(candidates, item)
	}

	captureTime := r.clock.Now().UTC()
	captureMS := captureTime.UnixMilli()
	retentionDays := r.effectiveRetentionDays(tr.RetentionPeriodInDays)
	expiresAt := captureTime.Add(time.Duration(retentionDays) * 24 * time.Hour)

	err := r.store.UpdateTx(ctx, func(tx store.Tx) error {
		existingRecs, err := tx.List(stateScope(accountID))
		if err != nil {
			return err
		}
		existing := make(map[string]StateRecord, len(existingRecs))
		for _, raw := range existingRecs {
			var sr StateRecord
			if err := json.Unmarshal(raw.Data, &sr); err != nil {
				return fmt.Errorf("recorder: decoding state %q: %w", raw.ID, err)
			}
			existing[raw.ID] = sr
		}

		var batch AccountBatch
		seen := make(map[string]bool, len(candidates))

		for _, item := range candidates {
			key := StateKey(item.Type.Provider, item.Type.Name, item.RegionID, item.ProjectID, item.ID)
			seen[key] = true
			resSnap := r.snapshotFromResource(item)

			prev, hadPrev := existing[key]
			if !hadPrev || prev.State == StateDeleted {
				// CREATE (new resource or re-created after DELETE -> new generation_id, B2).
				checksum, err := ComputeChecksum(resSnap, StateNormal, r.checksumFields)
				if err != nil {
					return err
				}
				ident := Identity{
					AccountID:    accountID,
					Provider:     item.Type.Provider,
					Type:         item.Type.Name,
					Region:       item.RegionID,
					ProjectID:    item.ProjectID,
					ID:           item.ID,
					GenerationID: r.ids.UUID(),
				}
				batch.StatePuts = append(batch.StatePuts, StateRecord{
					RecordVersion:  RecordVersion,
					Identity:       ident,
					Checksum:       checksum,
					ChecksumFields: slices.Clone(r.checksumFields),
					State:          StateNormal,
					RetentionDays:  retentionDays,
					Resource:       resSnap,
				})
				batch.HistoryItems = append(batch.HistoryItems, HistoryItem{
					RecordVersion:   RecordVersion,
					Identity:        ident,
					CaptureTime:     captureMS,
					ChangeType:      ChangeCreate,
					Source:          SourceCapture,
					Checksum:        checksum,
					Resource:        resSnap,
					RelationChanges: diffRelations(nil, resSnap.Relations),
					RequestID:       singleRequestID,
					ExpiresAt:       expiresAt,
					RetentionDays:   retentionDays,
				})
				res.Creates++
				continue
			}

			// Existing Normal resource: preserve relations to unknown-type
			// targets so a failed sibling service does not trigger a false UPDATE (A3).
			effectiveSnap := preserveUnknownRelations(resSnap, prev.Resource.Relations, snap.KnownTypes)

			compareFields := prev.ChecksumFields
			if len(compareFields) == 0 {
				compareFields = DefaultChecksumFields
			}
			compatChecksum, err := ComputeChecksum(effectiveSnap, StateNormal, compareFields)
			if err != nil {
				return err
			}
			currentChecksum, err := ComputeChecksum(effectiveSnap, StateNormal, r.checksumFields)
			if err != nil {
				return err
			}
			if compatChecksum == prev.Checksum {
				// B3 upgrade rule: unchanged under stored checksum_fields ->
				// write NO UPDATE; silently extend checksum_fields if needed.
				if !slices.Equal(prev.ChecksumFields, r.checksumFields) {
					prev.ChecksumFields = slices.Clone(r.checksumFields)
					prev.Checksum = currentChecksum
					prev.Resource = effectiveSnap
					batch.StatePuts = append(batch.StatePuts, prev)
				}
				continue
			}

			// UPDATE: keep GenerationID, record new checksum and relation diff.
			updatedState := StateRecord{
				RecordVersion:  RecordVersion,
				Identity:       prev.Identity,
				Checksum:       currentChecksum,
				ChecksumFields: slices.Clone(r.checksumFields),
				State:          StateNormal,
				RetentionDays:  retentionDays,
				Resource:       effectiveSnap,
			}
			batch.StatePuts = append(batch.StatePuts, updatedState)
			batch.HistoryItems = append(batch.HistoryItems, HistoryItem{
				RecordVersion:   RecordVersion,
				Identity:        prev.Identity,
				CaptureTime:     captureMS,
				ChangeType:      ChangeUpdate,
				Source:          SourceCapture,
				Checksum:        currentChecksum,
				Resource:        effectiveSnap,
				RelationChanges: diffRelations(prev.Resource.Relations, effectiveSnap.Relations),
				RequestID:       singleRequestID,
				ExpiresAt:       expiresAt,
				RetentionDays:   retentionDays,
			})
			res.Updates++
		}

		// Check missing previously-recorded Normal resources for DELETE (A3, A16, B4).
		existingKeys := make([]string, 0, len(existing))
		for k := range existing {
			existingKeys = append(existingKeys, k)
		}
		sort.Strings(existingKeys)

		for _, k := range existingKeys {
			if seen[k] {
				continue
			}
			prev := existing[k]
			if prev.State != StateNormal {
				continue
			}
			typ := prev.InventoryType()
			// A3: never DELETE when the owning service is disabled or failed.
			if !snap.KnownTypes[typ] {
				continue
			}
			// A16: narrowing the selector writes no DELETE.
			if !tr.Selector.Matches(typ) {
				continue
			}

			delSnap := prev.Resource.normalized()
			delSnap.Relations = []Relation{}
			delChecksum, err := ComputeChecksum(delSnap, StateDeleted, r.checksumFields)
			if err != nil {
				return err
			}
			delAt := captureTime
			expAt := expiresAt
			batch.StatePuts = append(batch.StatePuts, StateRecord{
				RecordVersion:  RecordVersion,
				Identity:       prev.Identity,
				Checksum:       delChecksum,
				ChecksumFields: slices.Clone(r.checksumFields),
				State:          StateDeleted,
				DeletedAt:      &delAt,
				ExpiresAt:      &expAt,
				RetentionDays:  retentionDays,
				Resource:       delSnap,
			})
			batch.TombstonePuts = append(batch.TombstonePuts, Tombstone{
				RecordVersion: RecordVersion,
				Identity:      prev.Identity,
				DeletedAt:     delAt,
				ExpiresAt:     expAt,
				RetentionDays: retentionDays,
			})
			batch.HistoryItems = append(batch.HistoryItems, HistoryItem{
				RecordVersion:   RecordVersion,
				Identity:        prev.Identity,
				CaptureTime:     captureMS,
				ChangeType:      ChangeDelete,
				Source:          SourceCapture,
				Checksum:        delChecksum,
				Resource:        delSnap,
				RelationChanges: diffRelations(prev.Resource.Relations, nil),
				RequestID:       singleRequestID,
				DeletedAt:       &delAt,
				ExpiresAt:       expAt,
				RetentionDays:   retentionDays,
			})
			res.Deletes++
		}

		if len(batch.StatePuts) == 0 && len(batch.HistoryItems) == 0 && len(batch.TombstonePuts) == 0 {
			return nil
		}
		_, err = writeAccountBatch(tx, accountID, batch)
		return err
	})
	if err != nil {
		return AccountCaptureResult{}, err
	}
	return res, nil
}

// ownsResource reports whether accountID's recorder owns item (Q8 b).
func (r *Recorder) ownsResource(accountID string, item inventory.Resource) bool {
	if item.AccountID == accountID {
		return true
	}
	return item.AccountID == "" && r.reservedAccountID != "" && accountID == r.reservedAccountID
}

func (r *Recorder) effectiveRetentionDays(trackerDays int) int {
	days := trackerDays
	if days <= 0 {
		days = DefaultRetentionDays
	}
	if r.retentionMaxDays > 0 && days > r.retentionMaxDays {
		days = r.retentionMaxDays
	}
	return days
}

func (r *Recorder) snapshotFromResource(item inventory.Resource) ResourceSnapshot {
	rels := make([]Relation, 0, len(item.Relations))
	fromType := item.Type.String()
	for _, ref := range item.Relations {
		rels = append(rels, Relation{
			RelationType:     string(ref.Relation),
			FromResourceType: fromType,
			ToResourceType:   ref.Type.String(),
			FromResourceID:   item.ID,
			ToResourceID:     ref.ID,
		})
	}
	epID := item.EnterpriseProjectID
	if epID == "" {
		epID = inventory.DefaultEnterpriseProject
	}
	var projectName string
	if r.projectName != nil {
		projectName = r.projectName(item.ProjectID, item.RegionID)
	} else if item.ProjectID != "" {
		projectName = item.RegionID
	}
	var epName string
	if r.epName != nil {
		epName = r.epName(epID)
	} else if epID == inventory.DefaultEnterpriseProject {
		epName = "default"
	}
	var props map[string]any
	if item.Properties != nil {
		props = maps.Clone(item.Properties)
	}
	return (ResourceSnapshot{
		Name:              item.Name,
		Tags:              item.Tags,
		Properties:        props,
		Relations:         rels,
		EpID:              epID,
		ProjectName:       projectName,
		EpName:            epName,
		Created:           formatRMSTime(item.Created),
		Updated:           formatRMSTime(item.Updated),
		ProvisioningState: string(item.State),
	}).normalized()
}

func formatRMSTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// preserveUnknownRelations carries forward recorded relations whose target
// resource type is currently unknown (disabled or failing service), so a
// sibling service failure does not cause spurious checksum changes (A3).
func preserveUnknownRelations(cur ResourceSnapshot, prevRels []Relation, knownTypes map[inventory.Type]bool) ResourceSnapshot {
	var extra []Relation
	for _, rel := range prevRels {
		if targetType, ok := inventory.ParseType(rel.ToResourceType); ok && !knownTypes[targetType] {
			if !slices.Contains(cur.Relations, rel) {
				extra = append(extra, rel)
			}
		}
	}
	if len(extra) == 0 {
		return cur
	}
	merged := make([]Relation, 0, len(cur.Relations)+len(extra))
	merged = append(merged, cur.Relations...)
	merged = append(merged, extra...)
	cur.Relations = SortRelations(merged)
	return cur
}

// diffRelations computes added and removed relations between two sorted
// relation slices, capped at MaxHistoryRelations (1,000, A15).
func diffRelations(oldRels, newRels []Relation) []RelationChange {
	oldSorted := SortRelations(oldRels)
	newSorted := SortRelations(newRels)
	oldSet := make(map[Relation]bool, len(oldSorted))
	for _, r := range oldSorted {
		oldSet[r] = true
	}
	newSet := make(map[Relation]bool, len(newSorted))
	for _, r := range newSorted {
		newSet[r] = true
	}
	var out []RelationChange
	for _, r := range oldSorted {
		if !newSet[r] {
			if len(out) >= MaxHistoryRelations {
				return out
			}
			out = append(out, RelationChange{Action: RelationRemove, Relation: r})
		}
	}
	for _, r := range newSorted {
		if !oldSet[r] {
			if len(out) >= MaxHistoryRelations {
				return out
			}
			out = append(out, RelationChange{Action: RelationAdd, Relation: r})
		}
	}
	return out
}

var transitionalStatuses = map[string]bool{
	"build":          true,
	"building":       true,
	"creating":       true,
	"deleting":       true,
	"updating":       true,
	"pending":        true,
	"pending_create": true,
	"pending_update": true,
	"pending_delete": true,
	"processing":     true,
	"starting":       true,
	"stopping":       true,
	"rebooting":      true,
	"rebuilding":     true,
	"resizing":       true,
	"migrating":      true,
	"attaching":      true,
	"detaching":      true,
	"extending":      true,
	"installing":     true,
}

func isTransitional(res inventory.Resource) bool {
	if res.State == inventory.Processing {
		return true
	}
	if status, ok := res.Properties["status"].(string); ok {
		return transitionalStatuses[strings.ToLower(strings.TrimSpace(status))]
	}
	return false
}
