package recorder

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

func TestCanonicalJSONRFC8785Numbers(t *testing.T) {
	t.Parallel()
	// Test vectors from RFC 8785 §3.2.2.3 and Appendix B.
	cases := []struct {
		in   any
		want string
	}{
		{0.0, "0"},
		{math.Copysign(0, -1), "0"},
		{1.0, "1"},
		{-1.0, "-1"},
		{100.0, "100"},
		{4.50, "4.5"},
		{0.002, "0.002"},
		{1e-6, "0.000001"},
		{1e-7, "1e-7"},
		{1e-27, "1e-27"},
		{1e20, "100000000000000000000"},
		{1e21, "1e+21"},
		{1e30, "1e+30"},
		{333333333.33333329, "333333333.3333333"},
		{int(42), "42"},
		{int64(-9007199254740991), "-9007199254740991"},
		{uint64(9007199254740991), "9007199254740991"},
		{json.Number("1.00"), "1"},
	}
	for _, tc := range cases {
		got, err := canonicalJSON(tc.in)
		if err != nil {
			t.Errorf("canonicalJSON(%v): %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("canonicalJSON(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := canonicalJSON(bad); err == nil {
			t.Errorf("canonicalJSON(%v) succeeded, want error", bad)
		}
	}
}

func TestCanonicalJSONRFC8785SortingAndStrings(t *testing.T) {
	t.Parallel()
	// RFC 8785 §3.2.3 sorting test vector: UTF-16 code unit order places
	// U+1F600 (0xD83D 0xDE00) before U+FB33 (0xFB33).
	obj := map[string]any{
		"\u20ac":              "Euro Sign",
		"\r":                  "Carriage Return",
		"1":                   "One",
		"\u0080":              "Control",
		"\ufb33":              "Hebrew Letter Dalet With Dagesh",
		"\U0001f600":          "Emoji: Grinning Face",
		"<>\"\\&\x00\b\f\n\t": "escaped",
	}
	got, err := canonicalJSON(obj)
	if err != nil {
		t.Fatalf("canonicalJSON: %v", err)
	}
	// UTF-16 order: "\r" (0x000D), "1" (0x0031), "<..." (0x003C), "\u0080" (0x0080),
	// "€" (0x20AC), "😀" (0xD83D 0xDE00), "\ufb33" (0xFB33).
	// U+0080 is not a control character < 0x20, so RFC 8785 emits it as raw UTF-8.
	wantRaw := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"<>\\\"\\\\&\\u0000\\b\\f\\n\\t\":\"escaped\",\"\u0080\":\"Control\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	if string(got) != wantRaw {
		t.Fatalf("canonicalJSON =\n%s\nwant:\n%s", got, wantRaw)
	}
}

func TestComputeChecksumDeterminismAndOrderIndependence(t *testing.T) {
	t.Parallel()
	relA := Relation{
		RelationType: "isAttachedTo", FromResourceType: "ecs.cloudservers", ToResourceType: "evs.volumes",
		FromResourceID: "srv-1", ToResourceID: "vol-1",
	}
	relB := Relation{
		RelationType: "isContainedIn", FromResourceType: "ecs.cloudservers", ToResourceType: "vpc.vpcs",
		FromResourceID: "srv-1", ToResourceID: "vpc-1",
	}
	snap1 := ResourceSnapshot{
		Name:       "web-1",
		Tags:       map[string]string{"b": "2", "a": "1"},
		Properties: map[string]any{"size": 40, "nested": map[string]any{"z": true, "a": nil}},
		Relations:  []Relation{relB, relA},
		EpID:       "0",
	}
	snap2 := ResourceSnapshot{
		Name:              "web-1",
		Tags:              map[string]string{"a": "1", "b": "2"},
		Properties:        map[string]any{"nested": map[string]any{"a": nil, "z": true}, "size": 40.0},
		Relations:         []Relation{relA, relB},
		EpID:              "0",
		ProjectName:       "ap-southeast-1", // not in DefaultChecksumFields
		EpName:            "default",        // not in DefaultChecksumFields
		ProvisioningState: "Succeeded",      // not in DefaultChecksumFields
		Updated:           "2026-12-19T00:00:00Z",
	}

	c1, err := ComputeChecksum(snap1, StateNormal, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("ComputeChecksum(snap1): %v", err)
	}
	c2, err := ComputeChecksum(snap2, StateNormal, nil)
	if err != nil {
		t.Fatalf("ComputeChecksum(snap2): %v", err)
	}
	if len(c1) != 64 {
		t.Fatalf("checksum length = %d, want 64 hex chars", len(c1))
	}
	if c1 != c2 {
		t.Fatalf("checksums differ for identical canonical payload:\nc1=%s\nc2=%s", c1, c2)
	}

	// Verify exact SHA-256 against manually constructed RFC 8785 JSON.
	expectedJSON := `{"ep_id":"0","name":"web-1","properties":{"nested":{"a":null,"z":true},"size":40},"relations":[` +
		`{"from_resource_id":"srv-1","from_resource_type":"ecs.cloudservers","relation_type":"isAttachedTo","to_resource_id":"vol-1","to_resource_type":"evs.volumes"},` +
		`{"from_resource_id":"srv-1","from_resource_type":"ecs.cloudservers","relation_type":"isContainedIn","to_resource_id":"vpc-1","to_resource_type":"vpc.vpcs"}` +
		`],"state":"Normal","tags":{"a":"1","b":"2"}}`
	sum := sha256.Sum256([]byte(expectedJSON))
	if want := hex.EncodeToString(sum[:]); c1 != want {
		t.Fatalf("checksum = %s, want %s", c1, want)
	}

	// Changing state changes checksum.
	cDel, err := ComputeChecksum(snap1, StateDeleted, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("ComputeChecksum(Deleted): %v", err)
	}
	if cDel == c1 {
		t.Fatal("Deleted state produced the same checksum as Normal")
	}

	// Nil maps/slices match empty maps/slices.
	emptyA, err := ComputeChecksum(ResourceSnapshot{Name: "x", EpID: "0"}, StateNormal, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("emptyA: %v", err)
	}
	emptyB, err := ComputeChecksum(ResourceSnapshot{
		Name: "x", EpID: "0", Tags: map[string]string{}, Properties: map[string]any{}, Relations: []Relation{},
	}, StateNormal, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("emptyB: %v", err)
	}
	if emptyA != emptyB {
		t.Fatalf("nil vs empty collections gave different checksums: %s vs %s", emptyA, emptyB)
	}

	// Unknown checksum field is rejected.
	if _, err := ComputeChecksum(snap1, StateNormal, []string{"name", "unknown_field"}); err == nil {
		t.Fatal("expected error for unknown checksum field")
	}
}

func TestFrozenRecordsRoundTripJSON(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 8, 0, 0, 123000000, time.UTC)
	exp := now.Add(30 * 24 * time.Hour)
	ident := Identity{
		AccountID:    "0123456789abcdef0123456789abcdef",
		Provider:     "vpc",
		Type:         "vpcs",
		Region:       "ap-southeast-1",
		ProjectID:    "fedcba9876543210fedcba9876543210",
		ID:           "vpc-1",
		GenerationID: "11111111-2222-4333-8444-555555555555",
	}
	snap := ResourceSnapshot{
		Name:        "prod",
		Tags:        map[string]string{"env": "prod"},
		Properties:  map[string]any{"cidr": "10.0.0.0/16"},
		Relations:   []Relation{},
		EpID:        "0",
		ProjectName: "ap-southeast-1",
		EpName:      "default",
	}
	sum, err := ComputeChecksum(snap, StateNormal, DefaultChecksumFields)
	if err != nil {
		t.Fatalf("ComputeChecksum: %v", err)
	}

	st := StateRecord{
		RecordVersion:  RecordVersion,
		Identity:       ident,
		Checksum:       sum,
		ChecksumFields: ChecksumFieldsCopy(),
		State:          StateNormal,
		RetentionDays:  DefaultRetentionDays,
		Resource:       snap,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal StateRecord: %v", err)
	}
	var gotState StateRecord
	if err := json.Unmarshal(raw, &gotState); err != nil {
		t.Fatalf("unmarshal StateRecord: %v", err)
	}
	if !reflect.DeepEqual(gotState, st) {
		t.Fatalf("StateRecord round-trip mismatch:\ngot:  %+v\nwant: %+v", gotState, st)
	}

	hi := HistoryItem{
		RecordVersion: RecordVersion,
		Identity:      ident,
		CommitSeq:     7,
		CaptureTime:   now.UnixMilli(),
		ChangeType:    ChangeDelete,
		Source:        SourceCapture,
		Checksum:      sum,
		Resource:      snap,
		RequestID:     "req-123",
		DeletedAt:     &now,
		ExpiresAt:     exp,
		RetentionDays: 30,
	}
	raw, err = json.Marshal(hi)
	if err != nil {
		t.Fatalf("marshal HistoryItem: %v", err)
	}
	var gotHI HistoryItem
	if err := json.Unmarshal(raw, &gotHI); err != nil {
		t.Fatalf("unmarshal HistoryItem: %v", err)
	}
	if !reflect.DeepEqual(gotHI, hi) {
		t.Fatalf("HistoryItem round-trip mismatch:\ngot:  %+v\nwant: %+v", gotHI, hi)
	}

	tomb := Tombstone{
		RecordVersion: RecordVersion,
		Identity:      ident,
		DeletedAt:     now,
		ExpiresAt:     exp,
		RetentionDays: 30,
	}
	raw, err = json.Marshal(tomb)
	if err != nil {
		t.Fatalf("marshal Tombstone: %v", err)
	}
	var gotTomb Tombstone
	if err := json.Unmarshal(raw, &gotTomb); err != nil {
		t.Fatalf("unmarshal Tombstone: %v", err)
	}
	if !reflect.DeepEqual(gotTomb, tomb) {
		t.Fatalf("Tombstone round-trip mismatch:\ngot:  %+v\nwant: %+v", gotTomb, tomb)
	}

	tr := Tracker{
		RecordVersion:         RecordVersion,
		AccountID:             ident.AccountID,
		AgencyName:            "rms_tracker_agency",
		RetentionPeriodInDays: 90,
		Selector:              TrackerSelector{AllSupported: false, ResourceTypes: []string{"vpc.vpcs"}},
		Channel: TrackerChannel{
			SMN: &SMNChannel{RegionID: "ap-southeast-1", ProjectID: ident.ProjectID, TopicURN: "urn:smn:ap-southeast-1:p:t"},
			OBS: &OBSChannel{BucketName: "cfg", BucketPrefix: "p", RegionID: "ap-southeast-1"},
		},
		UpdatedAt: now,
	}
	raw, err = json.Marshal(tr)
	if err != nil {
		t.Fatalf("marshal Tracker: %v", err)
	}
	var gotTr Tracker
	if err := json.Unmarshal(raw, &gotTr); err != nil {
		t.Fatalf("unmarshal Tracker: %v", err)
	}
	if !reflect.DeepEqual(gotTr, tr) {
		t.Fatalf("Tracker round-trip mismatch:\ngot:  %+v\nwant: %+v", gotTr, tr)
	}
	if !tr.Selector.Matches(inventory.VPCs) || tr.Selector.Matches(inventory.ECSServers) {
		t.Fatalf("selector matching failed: %+v", tr.Selector)
	}
	if !(TrackerSelector{AllSupported: true}).Matches(inventory.ECSServers) {
		t.Fatal("AllSupported selector did not match ecs.cloudservers")
	}
	if (TrackerSelector{AllSupported: true}).Matches(inventory.Type{Provider: "foo", Name: "bar"}) {
		t.Fatal("AllSupported selector matched uncatalogued type")
	}
}
