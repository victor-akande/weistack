package rms

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/services/obs"
)

// chunkItems is a change file's notifications.
func (f *fakeObjects) chunkItems(t *testing.T, key string) []map[string]any {
	t.Helper()
	f.mu.Lock()
	raw := f.objects[key]
	f.mu.Unlock()
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Items []map[string]any `json:"notification_items"`
	}
	if err := json.Unmarshal(plain, &out); err != nil {
		t.Fatal(err)
	}
	return out.Items
}

// TestChunksToOBS: every ChunkInterval the changes since the last file
// are written, one file per resource type, in Huawei's model and key
// layout [user-rms_06_0600, user-rms_06_0305], each announced with
// NotificationArchiveCompleted.
func TestChunksToOBS(t *testing.T) {
	// The recorder stamps changes with the real clock, to the second in
	// file names.
	start := time.Now().UTC().Truncate(time.Second)
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil), eipRes())
	e.capture(t)
	if got := e.objs.takeChunks(); len(got) != 0 {
		t.Fatalf("change files before the interval: %v", got)
	}
	e.pub.take()

	e.advance(6 * time.Hour)
	e.vpc.set(vpcRes("web-2", nil), eipRes())
	e.capture(t)
	keys := e.objs.takeChunks()
	if len(keys) != 2 {
		t.Fatalf("change files = %v, want one per type", keys)
	}
	end := time.Now().UTC()
	var vpcKey string
	for _, k := range keys {
		// The folder is the date of the last change, which ends the name.
		stamp := strings.TrimSuffix(k[strings.LastIndex(k, "_")+1:], ".json.gz")
		last, err := time.Parse("2006-01-02T150405Z", stamp)
		if err != nil {
			t.Errorf("key %s: %v", k, err)
			continue
		}
		if last.Before(start) || last.After(end) {
			t.Errorf("key %s: last change %s, want between %s and %s", k, last, start, end)
		}
		wantDir := "config/RMSLogs/" + acctID + "/Notification/" + last.Format("2006/1/2") + "/NotificationChunk/" + acctID + "_Notification_"
		if !strings.HasPrefix(k, wantDir) || !strings.HasSuffix(k, "Z.json.gz") {
			t.Errorf("key %s, want under %s", k, wantDir)
		}
		if strings.Contains(k, "_NotificationChunk_VPC_VPCS_") {
			vpcKey = k
		}
	}
	if vpcKey == "" {
		t.Fatalf("no VPC change file in %v", keys)
	}
	items := e.objs.chunkItems(t, vpcKey)
	var events []string
	for _, it := range items {
		d, _ := it["detail"].(map[string]any)
		if it["notification_type"] != "ResourceChanged" || it["domain_id"] != acctID || d["resource_type"] != "vpc.vpcs" {
			t.Errorf("item %v", it)
		}
		events = append(events, d["event_type"].(string))
	}
	if got := strings.Join(events, ","); got != "CREATE,UPDATE" {
		t.Errorf("VPC changes = %s, want CREATE,UPDATE", got)
	}

	var announced []string
	for _, m := range e.pub.take() {
		if m.subject == typeNotificationArchiveCompleted {
			d, _ := m.body["detail"].(map[string]any)
			if d["bucket_name"] != "ours" {
				t.Errorf("announcement %v", m.body)
			}
			announced = append(announced, d["object_key"].(string))
		}
	}
	if len(announced) != 2 {
		t.Errorf("NotificationArchiveCompleted for %v, want both files", announced)
	}

	// Nothing changed: the next file is not written early, and a quiet
	// interval writes none.
	e.capture(t)
	e.advance(6 * time.Hour)
	e.capture(t)
	if got := e.objs.takeChunks(); len(got) != 0 {
		t.Fatalf("change files with no changes: %v", got)
	}
}

// Change files need a topic too, as on Huawei [user-rms_04_0400].
func TestChunksNeedTopic(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enableOBSOnly(t)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	e.advance(6 * time.Hour)
	e.vpc.set(vpcRes("web-2", nil))
	e.capture(t)
	if got := e.objs.takeChunks(); len(got) != 0 {
		t.Fatalf("change files without a topic: %v", got)
	}
}

func (e *env) enableOBSOnly(t *testing.T) {
	t.Helper()
	body := `{"channel": {"obs": {"bucket_name": "ours", "region_id": "` + testRegion + `"}},
  "selector": {"all_supported": true, "resource_types": []}, "agency_name": "rms_tracker_agency"}`
	if code, out := e.do(t, http.MethodPut, base+acctID+"/tracker-config", body); code != http.StatusOK {
		t.Fatalf("PUT tracker-config: %d %s", code, out)
	}
}

// A bucket that refuses the write holds the change files; once it is
// fixed, the changes are written and nothing is lost.
func TestChunksRefusedThenWritten(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	e.objs.take()
	e.advance(6 * time.Hour)
	e.objs.mu.Lock()
	e.objs.fail = obs.ErrBucketGone
	e.objs.mu.Unlock()
	e.vpc.set(vpcRes("web-2", nil))
	e.capture(t)
	if got := e.objs.takeChunks(); len(got) != 0 {
		t.Fatalf("written to a gone bucket: %v", got)
	}
	e.objs.mu.Lock()
	e.objs.fail = nil
	e.objs.mu.Unlock()
	e.advance(time.Minute)
	e.capture(t)
	keys := e.objs.takeChunks()
	if len(keys) != 1 {
		t.Fatalf("after the fix: %v", keys)
	}
	var events []string
	for _, it := range e.objs.chunkItems(t, keys[0]) {
		events = append(events, it["detail"].(map[string]any)["event_type"].(string))
	}
	if got := strings.Join(events, ","); got != "CREATE,UPDATE" {
		t.Errorf("changes = %s, want CREATE,UPDATE", got)
	}
}

// C-047-2: announcements queued for a topic are dropped when it is
// removed or changed;
// deleting the recorder drops them too.
func TestArchiveWorkClearedOnChange(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.pub.mu.Lock()
	e.pub.fail = errors.New("topic down")
	e.pub.mu.Unlock()
	e.capture(t) // a snapshot, its announcement queued
	var pending []pendingAnnouncement
	if ok, _ := e.svc.rec.DeliveryRecord(context.Background(), acctID, recordAnnouncements, &pending); !ok || len(pending) == 0 {
		t.Fatalf("nothing queued while the topic was down")
	}
	e.pub.mu.Lock()
	e.pub.fail = nil
	e.pub.mu.Unlock()

	e.enableOBSOnly(t) // the topic removed
	if ok, _ := e.svc.rec.DeliveryRecord(context.Background(), acctID, recordAnnouncements, &pending); ok {
		t.Fatalf("still queued after the topic changed: %+v", pending)
	}

	e.pub.mu.Lock()
	e.pub.fail = errors.New("topic down")
	e.pub.mu.Unlock()
	e.enable(t) // a topic again
	e.advance(25 * time.Hour)
	e.capture(t)
	if ok, _ := e.svc.rec.DeliveryRecord(context.Background(), acctID, recordAnnouncements, &pending); !ok {
		t.Fatalf("nothing queued for the new topic")
	}
	if code, out := e.do(t, http.MethodDelete, base+acctID+"/tracker-config", ""); code != http.StatusOK {
		t.Fatalf("DELETE: %d %s", code, out)
	}
	if ok, _ := e.svc.rec.DeliveryRecord(context.Background(), acctID, recordAnnouncements, &pending); ok {
		t.Fatalf("still queued after the recorder was deleted: %+v", pending)
	}
}
