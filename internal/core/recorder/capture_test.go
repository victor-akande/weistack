package recorder

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

type fakeSource struct {
	mu    sync.Mutex
	snap  CaptureSnapshot
	err   error
	calls atomic.Int32
}

func (f *fakeSource) Collect(_ context.Context) (CaptureSnapshot, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return CaptureSnapshot{}, f.err
	}
	known := make(map[inventory.Type]bool, len(f.snap.KnownTypes))
	for k, v := range f.snap.KnownTypes {
		known[k] = v
	}
	return CaptureSnapshot{
		Resources:  slices.Clone(f.snap.Resources),
		KnownTypes: known,
	}, nil
}

func (f *fakeSource) set(snap CaptureSnapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snap = snap
}

type fixedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fixedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fixedClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fixedClock) NewTimer(d time.Duration) Timer   { return realClock{}.NewTimer(d) }
func (c *fixedClock) NewTicker(d time.Duration) Ticker { return realClock{}.NewTicker(d) }

func newTestRecorder(t *testing.T, st store.Store, src Source, clk Clock, mutate func(*Options)) *Recorder {
	t.Helper()
	opts := Options{
		Store:             st,
		Source:            src,
		IDs:               ids.NewSeeded(42),
		ReservedAccountID: "acct-admin",
		Clock:             clk,
	}
	if mutate != nil {
		mutate(&opts)
	}
	rec, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return rec
}

func TestA5NoTrackerSkipsCollection(t *testing.T) {
	t.Parallel()
	st := store.NewMemory()
	defer st.Close()
	src := &fakeSource{snap: CaptureSnapshot{
		Resources:  []inventory.Resource{{Type: inventory.VPCs, ID: "vpc-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	}}
	rec := newTestRecorder(t, st, src, &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}, nil)

	res, err := rec.CaptureAll(t.Context())
	if err != nil {
		t.Fatalf("CaptureAll: %v", err)
	}
	if res.Accounts != 0 || res.Changes != 0 {
		t.Fatalf("CaptureAll with no tracker = %+v, want zero", res)
	}
	if src.calls.Load() != 0 {
		t.Fatalf("Source.Collect called %d times with no trackers, want 0 (A5)", src.calls.Load())
	}
}

func TestCaptureLifecycleAndRelationCap(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{}
	writers := NewWriters()
	rec := newTestRecorder(t, st, src, clk, func(o *Options) { o.Writers = writers })
	// capture captures after a request has created, updated or deleted srv-1.
	capture := func(request, change string) (CaptureResult, error) {
		c := writers.begin(as(t, request))
		writers.kind(c.note(store.Scope{Kind: "ecs.server"}, "srv-1"), change == ChangeCreate, change == ChangeDelete)
		c.end(true)
		return rec.CaptureAll(ctx)
	}

	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		RetentionPeriodInDays: 60,
		Selector:              TrackerSelector{AllSupported: true},
	}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}

	// 1. CREATE with >1,000 relations to verify A15 relation change cap.
	manyRels := make([]inventory.Ref, 1050)
	for i := range manyRels {
		manyRels[i] = inventory.Ref{Relation: inventory.IsAttachedTo, Type: inventory.EVSVolumes, ID: fmt.Sprintf("vol-%04d", i)}
	}
	src.set(CaptureSnapshot{
		Resources: []inventory.Resource{{
			Type:                inventory.ECSServers,
			ID:                  "srv-1",
			Name:                "web-1",
			AccountID:           "acct-admin",
			RegionID:            "ap-southeast-1",
			ProjectID:           "proj-1",
			EnterpriseProjectID: "0",
			Tags:                map[string]string{"env": "dev"},
			Properties:          map[string]any{"status": "ACTIVE"},
			Relations:           manyRels,
			State:               inventory.Succeeded,
		}},
		KnownTypes: map[inventory.Type]bool{inventory.ECSServers: true, inventory.EVSVolumes: true},
	})
	res, err := capture("req-create-1", ChangeCreate)
	if err != nil {
		t.Fatalf("capture 1: %v", err)
	}
	if res.Accounts != 1 || res.Creates != 1 || res.Updates != 0 || res.Deletes != 0 {
		t.Fatalf("capture 1 = %+v, want 1 create", res)
	}

	// 2. Identical capture writes nothing.
	clk.Advance(time.Minute)
	res, err = rec.CaptureAll(ctx)
	if err != nil || res.Changes != 0 {
		t.Fatalf("no-op capture = %+v, %v; want 0 changes", res, err)
	}

	// 3. UPDATE (tag change + single relation).
	clk.Advance(time.Minute)
	src.set(CaptureSnapshot{
		Resources: []inventory.Resource{{
			Type:                inventory.ECSServers,
			ID:                  "srv-1",
			Name:                "web-1",
			AccountID:           "acct-admin",
			RegionID:            "ap-southeast-1",
			ProjectID:           "proj-1",
			EnterpriseProjectID: "0",
			Tags:                map[string]string{"env": "prod"},
			Properties:          map[string]any{"status": "ACTIVE"},
			State:               inventory.Succeeded,
		}},
		KnownTypes: map[inventory.Type]bool{inventory.ECSServers: true, inventory.EVSVolumes: true},
	})
	res, err = capture("req-update-1", ChangeUpdate)
	if err != nil || res.Updates != 1 {
		t.Fatalf("capture 3 = %+v, %v; want 1 update", res, err)
	}

	// 4. DELETE.
	clk.Advance(time.Minute)
	src.set(CaptureSnapshot{
		Resources:  nil,
		KnownTypes: map[inventory.Type]bool{inventory.ECSServers: true, inventory.EVSVolumes: true},
	})
	res, err = capture("req-delete-1", ChangeDelete)
	if err != nil || res.Deletes != 1 {
		t.Fatalf("capture 4 = %+v, %v; want 1 delete", res, err)
	}

	hist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(hist) != 3 {
		t.Fatalf("history len = %d, err = %v; want 3", len(hist), err)
	}
	if hist[0].ChangeType != ChangeCreate || hist[0].CommitSeq != 1 || hist[0].RequestID != "req-create-1" {
		t.Fatalf("hist[0] = %+v", hist[0])
	}
	if len(hist[0].RelationChanges) != MaxHistoryRelations {
		t.Fatalf("hist[0] relation_changes len = %d, want capped at %d", len(hist[0].RelationChanges), MaxHistoryRelations)
	}
	if hist[0].Resource.ProjectName != "ap-southeast-1" || hist[0].Resource.EpName != "default" {
		t.Fatalf("project_name=%q ep_name=%q", hist[0].Resource.ProjectName, hist[0].Resource.EpName)
	}
	if hist[1].ChangeType != ChangeUpdate || hist[1].CommitSeq != 2 || hist[1].GenerationID != hist[0].GenerationID {
		t.Fatalf("hist[1] = %+v", hist[1])
	}
	if hist[2].ChangeType != ChangeDelete || hist[2].CommitSeq != 3 || hist[2].GenerationID != hist[0].GenerationID || hist[2].DeletedAt == nil {
		t.Fatalf("hist[2] = %+v", hist[2])
	}

	sr, ok, err := GetState(ctx, st, "acct-admin", StateKey("ecs", "cloudservers", "ap-southeast-1", "proj-1", "srv-1"))
	if err != nil || !ok || sr.State != StateDeleted || sr.DeletedAt == nil || sr.ExpiresAt == nil {
		t.Fatalf("deleted state = %+v, ok=%v, err=%v", sr, ok, err)
	}
	tombs, err := ListTombstones(ctx, st, "acct-admin")
	if err != nil || len(tombs) != 1 || tombs[0].GenerationID != hist[0].GenerationID {
		t.Fatalf("tombstones = %+v, err=%v", tombs, err)
	}
}

// TestA3FailedOrDisabledServiceWritesNoDelete checks A3: neither a failed
// service report nor a disabled service writes a DELETE.
func TestA3FailedOrDisabledServiceWritesNoDelete(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{}
	rec := newTestRecorder(t, st, src, clk, nil)

	if err := rec.SetTracker(ctx, "acct-admin", Tracker{Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}

	vpc := inventory.Resource{
		Type: inventory.VPCs, ID: "vpc-1", Name: "prod", AccountID: "acct-admin",
		RegionID: "ap-southeast-1", ProjectID: "p1",
		Relations: []inventory.Ref{{Relation: inventory.Contains, Type: inventory.ECSServers, ID: "srv-1"}},
	}
	srv := inventory.Resource{
		Type: inventory.ECSServers, ID: "srv-1", Name: "web", AccountID: "acct-admin",
		RegionID: "ap-southeast-1", ProjectID: "p1",
		Relations: []inventory.Ref{{Relation: inventory.IsContainedIn, Type: inventory.VPCs, ID: "vpc-1"}},
	}
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpc, srv},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true, inventory.ECSServers: true},
	})
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 2 {
		t.Fatalf("initial capture = %+v, %v", res, err)
	}

	// Simulate ECS failing (or disabled): ecs.cloudservers is NOT in KnownTypes,
	// and vpc no longer has the joined edge to srv-1.
	vpcNoEdge := vpc
	vpcNoEdge.Relations = nil
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpcNoEdge},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	if res, err := rec.CaptureAll(ctx); err != nil || res.Changes != 0 {
		t.Fatalf("capture with ECS failed/disabled = %+v, %v; want 0 changes (no DELETE and no spurious VPC UPDATE)", res, err)
	}

	// Verify srv-1 is still Normal in state and no tombstones exist.
	sr, ok, err := GetState(ctx, st, "acct-admin", StateKey("ecs", "cloudservers", "ap-southeast-1", "p1", "srv-1"))
	if err != nil || !ok || sr.State != StateNormal {
		t.Fatalf("srv-1 state = %+v, ok=%v, err=%v; want Normal", sr, ok, err)
	}
	if tombs, err := ListTombstones(ctx, st, "acct-admin"); err != nil || len(tombs) != 0 {
		t.Fatalf("tombstones = %+v, %v; want none", tombs, err)
	}

	// Also verify unknown types present in Resources are skipped entirely.
	src.set(CaptureSnapshot{
		Resources: []inventory.Resource{
			vpcNoEdge,
			{Type: inventory.EVSVolumes, ID: "vol-unknown", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"},
		},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	if res, err := rec.CaptureAll(ctx); err != nil || res.Changes != 0 {
		t.Fatalf("capture with unknown type = %+v, %v; want 0 changes", res, err)
	}
}

// TestB2DeleteThenRecreateGetsNewGenerationID verifies B2.
func TestB2DeleteThenRecreateGetsNewGenerationID(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{}
	rec := newTestRecorder(t, st, src, clk, nil)

	if err := rec.SetTracker(ctx, "acct-admin", Tracker{Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}

	kp := inventory.Resource{
		Type: inventory.KPSKeypairs, ID: "my-key", Name: "my-key", AccountID: "acct-admin",
		RegionID: "ap-southeast-1", ProjectID: "p1",
	}
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{kp},
		KnownTypes: map[inventory.Type]bool{inventory.KPSKeypairs: true},
	})
	if _, err := rec.CaptureAll(ctx); err != nil {
		t.Fatalf("create: %v", err)
	}

	clk.Advance(time.Minute)
	src.set(CaptureSnapshot{KnownTypes: map[inventory.Type]bool{inventory.KPSKeypairs: true}})
	if _, err := rec.CaptureAll(ctx); err != nil {
		t.Fatalf("delete: %v", err)
	}

	clk.Advance(time.Minute)
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{kp},
		KnownTypes: map[inventory.Type]bool{inventory.KPSKeypairs: true},
	})
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 1 {
		t.Fatalf("recreate = %+v, %v", res, err)
	}

	hist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(hist) != 3 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	if hist[0].GenerationID == "" || hist[2].GenerationID == "" {
		t.Fatal("missing generation_id")
	}
	if hist[0].GenerationID != hist[1].GenerationID {
		t.Fatalf("CREATE and DELETE had different generation_ids: %s vs %s", hist[0].GenerationID, hist[1].GenerationID)
	}
	if hist[2].GenerationID == hist[0].GenerationID {
		t.Fatalf("recreated resource reused generation_id %s (B2)", hist[2].GenerationID)
	}
}

// TestB3UpgradeRuleAndUnchecksummedFields verifies B3:
// 1. Adding an inventory field not in checksum_fields writes no UPDATE.
// 2. When a newer release adds a field to ChecksumFields, the first capture
// compares only stored checksum_fields, writes no UPDATE, and silently extends
// stored checksum_fields for subsequent captures.
func TestB3UpgradeRuleAndUnchecksummedFields(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{}

	// Start with an older release whose checksum_fields omitted "properties".
	oldFields := []string{"name", "tags", "relations", "ep_id", "state"}
	recOld := newTestRecorder(t, st, src, clk, func(o *Options) {
		o.ChecksumFields = oldFields
	})
	if err := recOld.SetTracker(ctx, "acct-admin", Tracker{Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}

	vpc := inventory.Resource{
		Type: inventory.VPCs, ID: "vpc-1", Name: "prod", AccountID: "acct-admin",
		RegionID: "ap-southeast-1", ProjectID: "p1",
	}
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpc},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	if res, err := recOld.CaptureAll(ctx); err != nil || res.Creates != 1 {
		t.Fatalf("initial capture = %+v, %v", res, err)
	}

	// Same checksum_fields, but inventory now populates Properties and Updated -> NO UPDATE.
	vpcWithProps := vpc
	vpcWithProps.Properties = map[string]any{"cidr": "10.0.0.0/16"}
	vpcWithProps.Updated = clk.Now().Add(time.Minute)
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpcWithProps},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	if res, err := recOld.CaptureAll(ctx); err != nil || res.Updates != 0 {
		t.Fatalf("adding unchecksummed inventory field wrote %d updates, want 0 (B3)", res.Updates)
	}

	// Upgrade to newer release with DefaultChecksumFields (which includes "properties").
	recNew := newTestRecorder(t, st, src, clk, func(o *Options) {
		o.ChecksumFields = DefaultChecksumFields
	})
	if res, err := recNew.CaptureAll(ctx); err != nil || res.Updates != 0 {
		t.Fatalf("first capture after upgrade wrote %d updates, want 0 (B3)", res.Updates)
	}

	// Stored checksum_fields was silently extended to DefaultChecksumFields.
	sr, ok, err := GetState(ctx, st, "acct-admin", StateKey("vpc", "vpcs", "ap-southeast-1", "p1", "vpc-1"))
	if err != nil || !ok || !slices.Equal(sr.ChecksumFields, DefaultChecksumFields) {
		t.Fatalf("stored checksum_fields = %v, want %v", sr.ChecksumFields, DefaultChecksumFields)
	}

	// Subsequent change to Properties IS now detected as an UPDATE.
	vpcChangedProps := vpcWithProps
	vpcChangedProps.Properties = map[string]any{"cidr": "10.1.0.0/16"}
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpcChangedProps},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	})
	if res, err := recNew.CaptureAll(ctx); err != nil || res.Updates != 1 {
		t.Fatalf("property change after silent extension = %+v, %v; want 1 update", res, err)
	}
}

// TestB4RetentionChangeAndReuseAfterMove verifies B4:
// - Changing tracker retention applies only to new items (existing items keep theirs).
// - -config-retention-max caps new items' retention.
// - Reusing a name after a project or region move has a separate identity tuple.
func TestB4RetentionChangeAndReuseAfterMove(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	t0 := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	clk := &fixedClock{now: t0}
	src := &fakeSource{}
	rec := newTestRecorder(t, st, src, clk, func(o *Options) {
		o.RetentionMaxDays = 100
	})

	// Tracker requests 365 days, capped to 100 by RetentionMaxDays.
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		RetentionPeriodInDays: 365,
		Selector:              TrackerSelector{AllSupported: true},
	}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}
	src.set(CaptureSnapshot{
		Resources: []inventory.Resource{{
			Type: inventory.KPSKeypairs, ID: "shared-name", Name: "shared-name",
			AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "proj-a",
		}},
		KnownTypes: map[inventory.Type]bool{inventory.KPSKeypairs: true},
	})
	if _, err := rec.CaptureAll(ctx); err != nil {
		t.Fatalf("capture 1: %v", err)
	}

	// Change tracker retention to 30 days and move/recreate name in proj-b.
	t1 := t0.Add(24 * time.Hour)
	clk.Advance(24 * time.Hour)
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		RetentionPeriodInDays: 30,
		Selector:              TrackerSelector{AllSupported: true},
	}); err != nil {
		t.Fatalf("SetTracker 30d: %v", err)
	}
	src.set(CaptureSnapshot{
		Resources: []inventory.Resource{
			{
				Type: inventory.KPSKeypairs, ID: "shared-name", Name: "shared-name",
				AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "proj-a",
			},
			{
				Type: inventory.KPSKeypairs, ID: "shared-name", Name: "shared-name",
				AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "proj-b",
			},
		},
		KnownTypes: map[inventory.Type]bool{inventory.KPSKeypairs: true},
	})
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 1 {
		t.Fatalf("capture 2 = %+v, %v; want 1 create in proj-b", res, err)
	}

	hist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(hist) != 2 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	// Item 1 kept its original 100-day (capped) retention and expires_at.
	if hist[0].RetentionDays != 100 || !hist[0].ExpiresAt.Equal(t0.Add(100*24*time.Hour)) {
		t.Fatalf("item 1 retention changed: days=%d expires=%s", hist[0].RetentionDays, hist[0].ExpiresAt)
	}
	// Item 2 uses the new 30-day retention and has a distinct identity tuple.
	if hist[1].RetentionDays != 30 || !hist[1].ExpiresAt.Equal(t1.Add(30*24*time.Hour)) {
		t.Fatalf("item 2 retention = days=%d expires=%s", hist[1].RetentionDays, hist[1].ExpiresAt)
	}
	if hist[0].ProjectID == hist[1].ProjectID || hist[0].GenerationID == hist[1].GenerationID {
		t.Fatalf("moved resource did not get separate identity: %+v vs %+v", hist[0].Identity, hist[1].Identity)
	}
}

// TestA16SelectorNarrowingAndWidening verifies A16.
func TestA16SelectorNarrowingAndWidening(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{}
	rec := newTestRecorder(t, st, src, clk, nil)

	vpc := inventory.Resource{Type: inventory.VPCs, ID: "vpc-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}
	srv := inventory.Resource{Type: inventory.ECSServers, ID: "srv-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}
	vol := inventory.Resource{Type: inventory.EVSVolumes, ID: "vol-1", AccountID: "acct-admin", RegionID: "ap-southeast-1", ProjectID: "p1"}
	src.set(CaptureSnapshot{
		Resources:  []inventory.Resource{vpc, srv, vol},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true, inventory.ECSServers: true, inventory.EVSVolumes: true},
	})

	// Start with vpc.vpcs and ecs.cloudservers selected.
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		Selector: TrackerSelector{AllSupported: false, ResourceTypes: []string{"vpc.vpcs", "ecs.cloudservers"}},
	}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 2 {
		t.Fatalf("initial capture = %+v, %v; want 2 creates (vpc, ecs)", res, err)
	}

	// Narrow selector to only vpc.vpcs -> NO DELETE for ecs.cloudservers.
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		Selector: TrackerSelector{AllSupported: false, ResourceTypes: []string{"vpc.vpcs"}},
	}); err != nil {
		t.Fatalf("SetTracker narrow: %v", err)
	}
	if res, err := rec.CaptureAll(ctx); err != nil || res.Deletes != 0 || res.Changes != 0 {
		t.Fatalf("narrowed capture = %+v, %v; want 0 deletes and 0 changes (A16)", res, err)
	}

	// Widen selector to add evs.volumes -> CREATE for evs.volumes.
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{
		Selector: TrackerSelector{AllSupported: false, ResourceTypes: []string{"vpc.vpcs", "evs.volumes"}},
	}); err != nil {
		t.Fatalf("SetTracker widen: %v", err)
	}
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 1 || res.Deletes != 0 {
		t.Fatalf("widened capture = %+v, %v; want 1 create (evs.volumes)", res, err)
	}
	hist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(hist) != 3 || hist[2].ChangeType != ChangeCreate || hist[2].ResourceType() != "evs.volumes" {
		t.Fatalf("history after widen = %+v, %v", hist, err)
	}
}

// TestQ8bUnownedResourcesOnlyInReservedAccount verifies Q8 (b).
func TestQ8bUnownedResourcesOnlyInReservedAccount(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	src := &fakeSource{snap: CaptureSnapshot{
		Resources: []inventory.Resource{
			{Type: inventory.VPCs, ID: "vpc-unowned", AccountID: "", RegionID: "ap-southeast-1", ProjectID: "p-any"},
			{Type: inventory.VPCs, ID: "vpc-other", AccountID: "acct-other", RegionID: "ap-southeast-1", ProjectID: "p-other"},
		},
		KnownTypes: map[inventory.Type]bool{inventory.VPCs: true},
	}}
	rec := newTestRecorder(t, st, src, clk, nil)

	for _, acct := range []string{"acct-admin", "acct-other"} {
		if err := rec.SetTracker(ctx, acct, Tracker{Selector: TrackerSelector{AllSupported: true}}); err != nil {
			t.Fatalf("SetTracker(%s): %v", acct, err)
		}
	}
	if res, err := rec.CaptureAll(ctx); err != nil || res.Accounts != 2 || res.Creates != 2 {
		t.Fatalf("CaptureAll = %+v, %v; want 2 accounts, 2 creates total", res, err)
	}

	adminHist, err := ListHistory(ctx, st, "acct-admin")
	if err != nil || len(adminHist) != 1 || adminHist[0].ID != "vpc-unowned" {
		t.Fatalf("admin history = %+v, %v; want only vpc-unowned", adminHist, err)
	}
	otherHist, err := ListHistory(ctx, st, "acct-other")
	if err != nil || len(otherHist) != 1 || otherHist[0].ID != "vpc-other" {
		t.Fatalf("other history = %+v, %v; want only vpc-other (not unowned)", otherHist, err)
	}
}

type funcReporter func(context.Context, func(inventory.Resource) error) error

func (f funcReporter) ReportResources(ctx context.Context, emit func(inventory.Resource) error) error {
	return f(ctx, emit)
}

// TestInventorySourcePartialCaptureA3 exercises InventorySource end-to-end
// over an *inventory.Inventory with fake service reporters: a failing service
// and a disabled service write no DELETE while healthy services still capture.
func TestInventorySourcePartialCaptureA3(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := store.NewMemory()
	defer st.Close()
	clk := &fixedClock{now: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}

	var (
		mu      sync.Mutex
		vpcList = []inventory.Resource{{
			Type: inventory.VPCs, ID: "vpc-1", Name: "main", AccountID: "acct-admin",
			RegionID: "ap-southeast-1", ProjectID: "p1", State: inventory.Succeeded,
		}}
		ecsList = []inventory.Resource{{
			Type: inventory.ECSServers, ID: "srv-1", Name: "web", AccountID: "acct-admin",
			RegionID: "ap-southeast-1", ProjectID: "p1", State: inventory.Succeeded,
			Relations: []inventory.Ref{{Relation: inventory.IsContainedIn, Type: inventory.VPCs, ID: "vpc-1"}},
		}}
		ecsErr error
	)

	inv := inventory.New(inventory.Options{
		Groups: []inventory.ReporterGroup{
			{
				Name:  "vpc",
				Types: inventory.TypesForService("vpc"),
				Reporters: []inventory.Reporter{funcReporter(func(_ context.Context, emit func(inventory.Resource) error) error {
					mu.Lock()
					items := slices.Clone(vpcList)
					mu.Unlock()
					for _, r := range items {
						if err := emit(r); err != nil {
							return err
						}
					}
					return nil
				})},
			},
			{
				Name:  "ecs",
				Types: inventory.TypesForService("ecs"),
				Reporters: []inventory.Reporter{funcReporter(func(_ context.Context, emit func(inventory.Resource) error) error {
					mu.Lock()
					err := ecsErr
					items := slices.Clone(ecsList)
					mu.Unlock()
					if err != nil {
						return err
					}
					for _, r := range items {
						if err := emit(r); err != nil {
							return err
						}
					}
					return nil
				})},
			},
		},
	})

	rec := newTestRecorder(t, st, InventorySource(inv, nil), clk, nil)
	if err := rec.SetTracker(ctx, "acct-admin", Tracker{Selector: TrackerSelector{AllSupported: true}}); err != nil {
		t.Fatalf("SetTracker: %v", err)
	}

	// Initial capture records both VPC and ECS server with joined relation.
	if res, err := rec.CaptureAll(ctx); err != nil || res.Creates != 2 {
		t.Fatalf("capture 1 = %+v, %v; want 2 creates", res, err)
	}

	// ECS fails while VPC renames: VPC gets UPDATE (preserving relation to srv-1), ECS gets no DELETE.
	mu.Lock()
	ecsErr = fmt.Errorf("ecs backend down")
	vpcList[0].Name = "main-renamed"
	mu.Unlock()

	if res, err := rec.CaptureAll(ctx); err != nil || res.Updates != 1 || res.Deletes != 0 {
		t.Fatalf("capture 2 (ecs failing) = %+v, %v; want 1 update, 0 deletes", res, err)
	}
	if sr, ok, err := GetState(ctx, st, "acct-admin", StateKey("ecs", "cloudservers", "ap-southeast-1", "p1", "srv-1")); err != nil || !ok || sr.State != StateNormal {
		t.Fatalf("srv-1 after ecs error = %+v, ok=%v, err=%v; want Normal", sr, ok, err)
	}

	// ECS recovers with srv-1 gone -> now DELETE is written.
	mu.Lock()
	ecsErr = nil
	ecsList = nil
	mu.Unlock()

	if res, err := rec.CaptureAll(ctx); err != nil || res.Deletes != 1 || res.Updates != 1 {
		t.Fatalf("capture 3 (ecs recovered, srv-1 deleted) = %+v, %v; want 1 delete and 1 vpc relation update", res, err)
	}

	// Disabled service (evs is not in Groups): seed an existing EVS Normal state and verify no DELETE.
	evsSnap := ResourceSnapshot{Name: "disk-1", EpID: "0"}
	evsSum, err := ComputeChecksum(evsSnap, StateNormal, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("ComputeChecksum: %v", err)
	}
	if _, err := CommitBatch(ctx, st, "acct-admin", AccountBatch{
		StatePuts: []StateRecord{{
			RecordVersion: RecordVersion,
			Identity: Identity{
				AccountID: "acct-admin", Provider: "evs", Type: "volumes",
				Region: "ap-southeast-1", ProjectID: "p1", ID: "vol-1", GenerationID: "gen-evs-1",
			},
			Checksum: evsSum, ChecksumFields: ChecksumFieldsCopy(), State: StateNormal, RetentionDays: 30, Resource: evsSnap,
		}},
	}); err != nil {
		t.Fatalf("seed evs state: %v", err)
	}
	if res, err := rec.CaptureAll(ctx); err != nil || res.Changes != 0 {
		t.Fatalf("capture 4 (disabled evs) = %+v, %v; want 0 changes", res, err)
	}
}
