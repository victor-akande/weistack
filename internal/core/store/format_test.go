package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

var testScope = Scope{Region: "ap-southeast-1", ProjectID: "0123456789abcdef0123456789abcdef", Kind: "vpc.vpc"}

func TestNewFileRecordsTheFormat(t *testing.T) {
	t.Parallel()
	b, err := OpenBolt(filepath.Join(t.TempDir(), "new.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if v, err := b.Format(); err != nil || v != FormatVersion {
		t.Fatalf("Format() = %d, %v; want %d", v, err, FormatVersion)
	}
}

// writeV01 writes a file the way v0.1 did: scope buckets, no metadata.
func writeV01(t *testing.T, path string) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		bkt, err := tx.CreateBucket([]byte(mustKey(t, testScope)))
		if err != nil {
			return err
		}
		return bkt.Put([]byte("vpc-1"), encodeBolt(1, 1, []byte(`{"name":"old"}`)))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustKey(t *testing.T, s Scope) string {
	t.Helper()
	k, err := s.key()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestV01FileIsFormatOne(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)

	b, err := openBolt(path, 1, nil)
	if err != nil {
		t.Fatalf("opening a v0.1 file: %v", err)
	}
	defer b.Close()
	if v, err := b.Format(); err != nil || v != 1 {
		t.Fatalf("Format() = %d, %v; want 1", v, err)
	}
	rec, err := b.Get(context.Background(), testScope, "vpc-1")
	if err != nil || string(rec.Data) != `{"name":"old"}` {
		t.Fatalf("v0.1 record = %+v, %v", rec, err)
	}
	// Format 1 is current: nothing to back up.
	if _, err := os.Stat(path + ".format1.bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a backup was made of a current file: %v", err)
	}
}

func TestNewerFormatIsRefused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	b, err := openBolt(path, 5, map[uint64]migration{1: noop, 2: noop, 3: noop, 4: noop})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = OpenBolt(path)
	if !errors.Is(err, ErrNewerFormat) || !strings.Contains(err.Error(), "format 5") || !strings.Contains(err.Error(), "up to format 2") {
		t.Fatalf("opening a newer file: %v", err)
	}
	// Refusing leaves the file alone and releases it.
	if b, err := openBolt(path, 5, nil); err != nil {
		t.Fatalf("reopening with the newer release: %v", err)
	} else {
		_ = b.Close()
	}
}

func noop(*bolt.Tx) error { return nil }

func TestMigrationBacksUpThenUpgradesStepByStep(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)

	var ran []uint64
	steps := map[uint64]migration{
		1: func(*bolt.Tx) error { ran = append(ran, 1); return nil },
		2: func(tx *bolt.Tx) error {
			ran = append(ran, 2)
			// A step may rewrite records.
			return tx.Bucket([]byte(mustKey(t, testScope))).Put([]byte("vpc-1"), encodeBolt(1, 2, []byte(`{"name":"new"}`)))
		},
	}
	b, err := openBolt(path, 3, steps)
	if err != nil {
		t.Fatalf("upgrading: %v", err)
	}
	if v, _ := b.Format(); v != 3 || len(ran) != 2 || ran[0] != 1 || ran[1] != 2 {
		t.Fatalf("format %d after steps %v", v, ran)
	}
	rec, _ := b.Get(context.Background(), testScope, "vpc-1")
	if string(rec.Data) != `{"name":"new"}` {
		t.Fatalf("migrated record = %s", rec.Data)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	// The backup is the file as it was, still readable as format 1.
	backup, err := OpenBolt(path + ".format1.bak")
	if err != nil {
		t.Fatalf("opening the backup: %v", err)
	}
	defer backup.Close()
	old, _ := backup.Get(context.Background(), testScope, "vpc-1")
	if string(old.Data) != `{"name":"old"}` {
		t.Fatalf("backup record = %s", old.Data)
	}
}

// upgradeV01 upgrades the file at path, and checks the copy of the original
// that the upgrade left at backup.
func upgradeV01(t *testing.T, path, backup string) {
	t.Helper()
	b, err := OpenBolt(path)
	if err != nil {
		t.Fatalf("upgrading: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	err = SnapshotFile(backup, func(s Snapshot) error {
		if s.Format != 1 {
			t.Errorf("%s is format %d, want 1", backup, s.Format)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("the copy of the original: %v", err)
	}
	if _, err := os.Stat(path + ".format1.bak.tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the unfinished copy is still there: %v", err)
	}
}

// TestUpgradeAfterAKilledCopy: a start killed while it copied the original
// leaves only the temporary file, which the next start replaces.
func TestUpgradeAfterAKilledCopy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)
	if err := os.WriteFile(path+".format1.bak.tmp", bytes.Repeat([]byte("torn"), 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	upgradeV01(t, path, path+".format1.bak")
}

// TestFailedCopyStopsTheUpgrade: without a whole copy under its name,
// nothing is upgraded.
func TestFailedCopyStopsTheUpgrade(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)
	if err := os.MkdirAll(filepath.Join(path+".format1.bak.tmp", "kept"), 0o700); err != nil { // the copy cannot be written
		t.Fatal(err)
	}
	if _, err := OpenBolt(path); err == nil || !strings.Contains(err.Error(), "backing up") {
		t.Fatalf("upgrading without a copy: %v", err)
	}
	if _, err := os.Stat(path + ".format1.bak"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed copy has the final name: %v", err)
	}
	b, err := openBolt(path, 1, nil)
	if err != nil {
		t.Fatalf("the original after a failed copy: %v", err)
	}
	_ = b.Close()
}

// TestCopyFollowsNoLink: a link under the temporary name is replaced, and
// the file it names stays as it is.
func TestCopyFollowsNoLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, other := filepath.Join(dir, "weistack.db"), filepath.Join(dir, "other")
	writeV01(t, path)
	if err := os.WriteFile(other, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path+".format1.bak.tmp"); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	upgradeV01(t, path, path+".format1.bak")
	if got, err := os.ReadFile(other); err != nil || string(got) != "mine" {
		t.Errorf("the file behind the link holds %d bytes, %v", len(got), err)
	}
	if info, err := os.Lstat(path + ".format1.bak"); err != nil || !info.Mode().IsRegular() {
		t.Errorf("the copy is no regular file: %v, %v", info, err)
	}
}

// TestTornCopyIsKept: earlier releases wrote the copy under its final name.
// One they left torn stays as it is, and a whole one is made beside it.
func TestTornCopyIsKept(t *testing.T) {
	t.Parallel()
	whole := filepath.Join(t.TempDir(), "whole.db")
	writeV01(t, whole)
	raw, err := os.ReadFile(whole)
	if err != nil {
		t.Fatal(err)
	}
	page := os.Getpagesize()
	for name, size := range map[string]int{"empty": 0, "in the first page": 100, "one page": page, "two pages": 2 * page, "three pages": 3 * page} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "weistack.db")
			writeV01(t, path)
			torn := path + ".format1.bak"
			if err := os.WriteFile(torn, raw[:size], 0o600); err != nil {
				t.Fatal(err)
			}
			upgradeV01(t, path, torn+".2")
			if got, err := os.ReadFile(torn); err != nil || !bytes.Equal(got, raw[:size]) {
				t.Errorf("the torn copy changed: %d bytes, %v; want %d", len(got), err, size)
			}
		})
	}
}

// TestWholeCopyIsUsedAgain: a start killed between the copy and the upgrade
// does not make a second copy.
func TestWholeCopyIsUsedAgain(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)
	fail := map[uint64]migration{1: func(*bolt.Tx) error { return errors.New("killed") }}
	if _, err := openBolt(path, 2, fail); err == nil {
		t.Fatal("the upgrade did not fail")
	}
	before, err := os.ReadFile(path + ".format1.bak")
	if err != nil {
		t.Fatal(err)
	}
	upgradeV01(t, path, path+".format1.bak")
	if after, err := os.ReadFile(path + ".format1.bak"); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the copy changed: %v", err)
	}
	if _, err := os.Stat(path + ".format1.bak.2"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a second copy was made: %v", err)
	}
}

// TestSizeFallsWithDeletes: the pages of deleted records do not count, just
// after the delete and after the file is opened again, and new records use
// them before the file grows.
func TestSizeFallsWithDeletes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "weistack.db")
	b, err := OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	empty := b.Size()
	const n, size = 200, 10 << 10
	data := bytes.Repeat([]byte("x"), size)
	fill := func() {
		t.Helper()
		for i := range n {
			if _, err := b.Create(ctx, testScope, strconv.Itoa(i), data); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill()
	full := b.Size()
	if full < empty+n*size {
		t.Fatalf("Size with %d records of %d bytes = %d, empty %d", n, size, full, empty)
	}
	for i := range n {
		if err := b.Delete(ctx, testScope, strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	freed := b.Size()
	if freed > full-n*size || freed <= 0 {
		t.Errorf("Size after deleting everything = %d, before %d", freed, full)
	}
	file, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	if b, err = OpenBolt(path); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got := b.Size(); got > full-n*size || got <= 0 {
		t.Errorf("Size after opening the file again = %d, before %d", got, freed)
	}
	fill()
	again, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Size() != file.Size() {
		t.Errorf("the file grew from %d to %d bytes for records that fit in its free pages", file.Size(), again.Size())
	}
}

func TestFailedMigrationKeepsTheLastGoodFormat(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)

	steps := map[uint64]migration{
		1: noop,
		2: func(*bolt.Tx) error { return errors.New("disk on fire") },
	}
	_, err := openBolt(path, 3, steps)
	if err == nil || !strings.Contains(err.Error(), "from format 2 to 3") || !strings.Contains(err.Error(), ".format1.bak") ||
		!strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("failed migration: %v", err)
	}
	// Step 1 committed; step 2 rolled back. A fixed release resumes there.
	b, err := openBolt(path, 2, steps)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if v, _ := b.Format(); v != 2 {
		t.Fatalf("format after a failed step = %d, want 2", v)
	}
}

func TestMissingMigrationStep(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	writeV01(t, path)
	if _, err := openBolt(path, 2, nil); err == nil || !strings.Contains(err.Error(), "no upgrade from format 1 to 2") {
		t.Fatalf("missing step: %v", err)
	}
}

func TestResetAndDumpLeaveTheFormatAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b, err := OpenBolt(filepath.Join(t.TempDir(), "weistack.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Create(ctx, testScope, "vpc-1", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	dump, err := b.Dump(ctx)
	if err != nil || len(dump) != 1 {
		t.Fatalf("Dump = %v, %v; want only the VPC scope", dump, err)
	}
	if _, ok := dump[metaBucket]; ok {
		t.Fatal("Dump shows the metadata")
	}
	if err := b.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := b.Format(); err != nil || v != FormatVersion {
		t.Fatalf("format after Reset = %d, %v", v, err)
	}
}

func TestCorruptFormatRecord(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Update(func(tx *bolt.Tx) error {
		meta, _ := tx.CreateBucket([]byte(metaBucket))
		return meta.Put(formatKey, []byte("short"))
	})
	_ = db.Close()
	if _, err := OpenBolt(path); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt format record: %v", err)
	}
}

func TestFormat1To2Migration(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "weistack.db")
	srvScope := Scope{Region: "ap-southeast-1", ProjectID: "0123456789abcdef0123456789abcdef", Kind: "ecs.server"}
	volScope := Scope{Region: "ap-southeast-1", ProjectID: "0123456789abcdef0123456789abcdef", Kind: "evs.volume"}

	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvJSON := `{
		"id":"srv-1","name":"web","availability_zone":"ap-southeast-1a",
		"enterprise_project_id":"ep-1","image_id":"img-1","image_name":"ubuntu",
		"created":"2026-11-10T09:30:00Z","updated":"2026-11-10T09:31:00Z",
		"root_volume":{"id":"vol-root","type":"GPSSD","size":40,"device":"/dev/vda","kms_key_id":""},
		"data_volumes":[
			{"id":"vol-data-1","type":"SSD","size":100,"device":"/dev/vdb","kms_key_id":"kms-1"},
			{"id":"vol-data-2","type":"SAS","size":200,"device":"/dev/vdc","kms_key_id":""}
		]
	}`
	err = db.Update(func(tx *bolt.Tx) error {
		if err := writeFormat(tx, 1); err != nil {
			return err
		}
		bkt, err := tx.CreateBucket([]byte(mustKey(t, srvScope)))
		if err != nil {
			return err
		}
		return bkt.Put([]byte("srv-1"), encodeBolt(7, 3, []byte(srvJSON)))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	b, err := OpenBolt(path)
	if err != nil {
		t.Fatalf("OpenBolt: %v", err)
	}
	if v, err := b.Format(); err != nil || v != 2 {
		t.Fatalf("Format() = %d, %v; want 2", v, err)
	}
	if _, err := os.Stat(path + ".format1.bak"); err != nil {
		t.Fatalf("missing .format1.bak: %v", err)
	}

	ctx := context.Background()
	srvRec, err := b.Get(ctx, srvScope, "srv-1")
	if err != nil {
		t.Fatal(err)
	}
	if srvRec.Version != 4 {
		t.Fatalf("server version = %d, want 4", srvRec.Version)
	}
	var srvMap map[string]any
	if err := json.Unmarshal(srvRec.Data, &srvMap); err != nil {
		t.Fatal(err)
	}
	if _, ok := srvMap["root_volume"]; ok {
		t.Fatal("root_volume still present on migrated server")
	}
	if _, ok := srvMap["data_volumes"]; ok {
		t.Fatal("data_volumes still present on migrated server")
	}

	checkVol := func(id, name, volType string, size int, device string, bootable bool, bootIdx int, imgID, imgName, kmsID string) {
		t.Helper()
		rec, err := b.Get(ctx, volScope, id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		var v format2Volume
		if err := json.Unmarshal(rec.Data, &v); err != nil {
			t.Fatal(err)
		}
		if v.ID != id || v.Name != name || v.Status != "in-use" || v.SizeGB != size || v.VolumeType != volType ||
			v.AvailabilityZone != "ap-southeast-1a" || v.Bootable != bootable || v.ImageID != imgID ||
			v.ImageName != imgName || v.KMSKeyID != kmsID || v.EnterpriseProjectID != "ep-1" ||
			v.CreatedAt != "2026-11-10T09:30:00Z" || v.UpdatedAt != "2026-11-10T09:31:00Z" {
			t.Fatalf("migrated volume %s = %+v", id, v)
		}
		if len(v.Attachments) != 1 {
			t.Fatalf("attachments = %+v", v.Attachments)
		}
		a := v.Attachments[0]
		if a.ID != id || a.ServerID != "srv-1" || a.Device != device || a.BootIndex != bootIdx ||
			!a.DeleteOnTermination || a.AttachedAt != "2026-11-10T09:30:00Z" {
			t.Fatalf("attachment = %+v", a)
		}
	}
	checkVol("vol-root", "web-volume-0000", "GPSSD", 40, "/dev/vda", true, 0, "img-1", "ubuntu", "")
	checkVol("vol-data-1", "web-volume-0001", "SSD", 100, "/dev/vdb", false, -1, "", "", "kms-1")
	checkVol("vol-data-2", "web-volume-0002", "SAS", 200, "/dev/vdc", false, -1, "", "", "")
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	// A format-2 file opened by format-1 code is refused with ErrNewerFormat.
	if _, err := openBolt(path, 1, nil); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("openBolt(format 1) = %v, want ErrNewerFormat", err)
	}
}

// A second program on the same file is told why it cannot open it.
func TestOpenBoltInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "weistack.db")
	b, err := OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	_, err = OpenBolt(path)
	if err == nil || !strings.Contains(err.Error(), "weistack.db: timeout: another program has it open") {
		t.Fatalf("opening an open database: %v", err)
	}
}
