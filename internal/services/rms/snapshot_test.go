package rms

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/services/obs"
)

// fakeObjects is a bucket store: what was written, and an error to give.
type fakeObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
	keys    []string
	keyless []bool
	fail    error
	chunks  []string
	// failAfter, when above zero, fails writes after that many succeed.
	failAfter int
}

func (f *fakeObjects) WriteObject(_ context.Context, account, bucket, key string, body []byte, contentType string, keyless bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	if f.failAfter > 0 && len(f.keys) >= f.failAfter {
		return errors.New("disk full")
	}
	if account != acctID || bucket != "ours" || contentType != "application/gzip" {
		return fmt.Errorf("unexpected write %s %s %s", account, bucket, contentType)
	}
	if f.objects == nil {
		f.objects = map[string][]byte{}
	}
	f.objects[key] = body
	if strings.Contains(key, "/NotificationChunk/") {
		// Change files are counted apart: takeChunks.
		f.chunks = append(f.chunks, key)
		return nil
	}
	f.keys = append(f.keys, key)
	f.keyless = append(f.keyless, keyless)
	return nil
}

func (f *fakeObjects) takeChunks() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.chunks
	f.chunks = nil
	return out
}

func (f *fakeObjects) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.keys
	f.keys = nil
	return out
}

func (f *fakeObjects) file(t *testing.T, key string) snapshotFile {
	t.Helper()
	f.mu.Lock()
	raw := f.objects[key]
	f.mu.Unlock()
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%s is not gzip: %v", key, err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var out snapshotFile
	if err := json.Unmarshal(plain, &out); err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	return out
}

type snapshotEnv struct {
	*deliveryEnv
	objs *fakeObjects
	mu   sync.Mutex
	now  time.Time
}

func (e *snapshotEnv) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func newSnapshotEnv(t *testing.T) *snapshotEnv {
	t.Helper()
	e := &snapshotEnv{objs: &fakeObjects{}, now: deliveryNow}
	d := &deliveryEnv{pub: &fakePublisher{}, trust: &fakeTrust{exists: true, trusts: true}, sink: &fakeSink{}}
	d.env = newEnvWith(t, func(deps *Deps) {
		deps.Publisher, deps.Trust, deps.Audit, deps.Objects = d.pub, d.trust, d.sink, e.objs
		deps.SnapshotInterval = 24 * time.Hour
		deps.Now = func() time.Time {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.now
		}
	})
	e.deliveryEnv = d
	return e
}

// TestSnapshotToOBS: the first capture after the bucket is set writes a
// snapshot of the account's resources [user-rms_06_0400], announced on
// the topic [user-rms_06_0304]; the next waits for the interval.
func TestSnapshotToOBS(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", map[string]string{"env": "prod"}), eipRes(), foreignRes())
	e.capture(t)

	keys := e.objs.take()
	if len(keys) != 1 {
		t.Fatalf("wrote %v, want one part", keys)
	}
	key := keys[0]
	wantPrefix := "config/RMSLogs/" + acctID + "/Snapshot/2026/12/19/" + acctID + "_Snapshot_" + testRegion + "_ResourceSnapshot_2026-12-19T120000_"
	if !strings.HasPrefix(key, wantPrefix) || !strings.HasSuffix(key, "_part-1.json.gz") {
		t.Fatalf("key %q, want %s..._part-1.json.gz", key, wantPrefix)
	}
	f := e.objs.file(t, key)
	if f.SnapshotID == "" || !strings.Contains(key, f.SnapshotID) || f.SnapshotTime != "2026-12-19T12:00:00.000Z" {
		t.Fatalf("snapshot header: %+v", f)
	}
	ids := map[string]snapshotItem{}
	for _, it := range f.Items {
		ids[it.Resource.ID] = it
	}
	if len(f.Items) != 2 || ids["vpc-1"].Resource.Tags["env"] != "prod" || ids["vpc-9"].Resource.ID != "" {
		t.Fatalf("items: %+v", f.Items)
	}
	if rels := ids["eip-1"].Relations; len(rels) == 0 || rels[0].ToResourceID != "vpc-1" {
		t.Fatalf("eip relations: %+v", rels)
	}
	if e.objs.keyless[0] {
		t.Fatal("a snapshot allowed a keyless bucket without KeylessBuckets")
	}

	var done []published
	for _, m := range e.pub.take() {
		if m.subject == typeSnapshotArchiveCompleted {
			done = append(done, m)
		}
	}
	if len(done) != 1 {
		t.Fatalf("SnapshotArchiveCompleted messages: %+v", done)
	}
	d := detail(t, done[0])
	if d["snapshot_id"] != f.SnapshotID || d["bucket_name"] != "ours" || d["region_id"] != testRegion {
		t.Fatalf("announcement: %v", d)
	}
	if ks, _ := d["object_keys"].([]any); len(ks) != 1 || ks[0] != key {
		t.Fatalf("announced keys %v, want %s", d["object_keys"], key)
	}

	// Not due again within the interval.
	e.advance(23 * time.Hour)
	e.capture(t)
	if got := e.objs.take(); len(got) != 0 {
		t.Fatalf("a second snapshot within the interval: %v", got)
	}
	// Due after it; a deleted resource is left out.
	e.advance(time.Hour)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	keys = e.objs.take()
	if len(keys) != 1 {
		t.Fatalf("after the interval: %v", keys)
	}
	if f2 := e.objs.file(t, keys[0]); len(f2.Items) != 1 || f2.Items[0].Resource.ID != "vpc-1" || f2.SnapshotID == f.SnapshotID {
		t.Fatalf("second snapshot: %+v", f2)
	}
}

// TestSnapshotParts: more than 2,000 resources take more than one file.
func TestSnapshotParts(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	res := make([]inventory.Resource, snapshotPartSize+1)
	for i := range res {
		r := vpcRes(fmt.Sprintf("v%d", i), nil)
		r.ID = fmt.Sprintf("vpc-%05d", i)
		res[i] = r
	}
	e.vpc.set(res...)
	e.capture(t)
	keys := e.objs.take()
	if len(keys) != 2 || !strings.HasSuffix(keys[1], "_part-2.json.gz") {
		t.Fatalf("keys: %v", keys)
	}
	if a, b := e.objs.file(t, keys[0]), e.objs.file(t, keys[1]); len(a.Items) != snapshotPartSize || len(b.Items) != 1 || a.SnapshotID != b.SnapshotID {
		t.Fatalf("parts of %d and %d items", len(a.Items), len(b.Items))
	}
}

// TestSnapshotRefused: a bucket that is gone, not the account's or
// KMS-encrypted, or an agency no longer delegated, refuses the snapshot
// with an audit event; it is written once the cause is fixed.
func TestSnapshotRefused(t *testing.T) {
	for _, c := range []struct {
		name    string
		breakIt func(e *snapshotEnv)
		fix     func(e *snapshotEnv)
		want    string
	}{
		{"bucket gone", func(e *snapshotEnv) { e.objs.fail = obs.ErrBucketGone }, func(e *snapshotEnv) { e.objs.fail = nil }, "does not exist"},
		{"not the account's", func(e *snapshotEnv) { e.objs.fail = obs.ErrNotAccountBucket }, func(e *snapshotEnv) { e.objs.fail = nil }, "not a bucket of the account"},
		{"KMS bucket", func(e *snapshotEnv) { e.objs.fail = obs.ErrBucketKMS }, func(e *snapshotEnv) { e.objs.fail = nil }, "KMS key"},
		{"agency", func(e *snapshotEnv) { e.trust.set(true, false) }, func(e *snapshotEnv) { e.trust.set(true, true) }, "not delegated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newSnapshotEnv(t)
			e.enable(t)
			c.breakIt(e)
			e.vpc.set(vpcRes("web", nil))
			e.capture(t)
			if got := e.objs.take(); len(got) != 0 {
				t.Fatalf("written while refused: %v", got)
			}
			e.sink.mu.Lock()
			var found bool
			for _, ev := range e.sink.events {
				found = found || ev.Decision.Outcome == audit.OutcomeRefused && strings.Contains(ev.Decision.Detail, c.want) && ev.Op.ResourceID == "ours"
			}
			e.sink.mu.Unlock()
			if !found {
				t.Fatalf("no refusal audited with %q", c.want)
			}
			c.fix(e)
			e.capture(t)
			if got := e.objs.take(); len(got) != 1 {
				t.Fatalf("after the fix: %v", got)
			}
		})
	}
}

// TestSnapshotNewBucket: changing the bucket brings the next snapshot
// forward to the next capture.
func TestSnapshotNewBucket(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	if got := e.objs.take(); len(got) != 1 {
		t.Fatalf("first snapshot: %v", got)
	}
	e.advance(time.Hour)
	moved := strings.Replace(trackerBodyJSON, `"bucket_prefix": "config"`, `"bucket_prefix": "config2"`, 1)
	if code, body := e.do(t, "PUT", base+acctID+"/tracker-config", moved); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	e.capture(t)
	if got := e.objs.take(); len(got) != 1 || !strings.HasPrefix(got[0], "config2/") {
		t.Fatalf("after a new prefix: %v", got)
	}
}

// C-046-2: an announcement the topic refused is sent at a later capture.
func TestSnapshotAnnouncementRetried(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.pub.mu.Lock()
	e.pub.fail = errors.New("topic down")
	e.pub.mu.Unlock()
	e.capture(t)
	if got := e.objs.take(); len(got) != 1 {
		t.Fatalf("snapshot: %v", got)
	}
	e.pub.mu.Lock()
	e.pub.fail = nil
	e.pub.mu.Unlock()
	e.capture(t)
	var n int
	for _, m := range e.pub.take() {
		if m.subject == typeSnapshotArchiveCompleted {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("SnapshotArchiveCompleted sent %d times after the topic recovered, want 1", n)
	}
	if got := e.objs.take(); len(got) != 0 {
		t.Fatalf("a second snapshot: %v", got)
	}
}

// C-046-4: a snapshot that failed part-way is written again under the
// same ID and keys, not a new one.
func TestSnapshotRetrySameID(t *testing.T) {
	e := newSnapshotEnv(t)
	e.enable(t)
	res := make([]inventory.Resource, snapshotPartSize+1)
	for i := range res {
		r := vpcRes(fmt.Sprintf("v%d", i), nil)
		r.ID = fmt.Sprintf("vpc-%05d", i)
		res[i] = r
	}
	e.vpc.set(res...)
	e.objs.failAfter = 1
	e.capture(t)
	first := e.objs.take()
	if len(first) != 1 {
		t.Fatalf("before the failure: %v", first)
	}
	e.objs.failAfter = 0
	e.advance(time.Minute)
	e.capture(t)
	again := e.objs.take()
	if len(again) != 2 || again[0] != first[0] {
		t.Fatalf("retry wrote %v, want %s and its part 2", again, first[0])
	}
}
