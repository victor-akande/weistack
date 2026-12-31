package ecs

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/evs"
)

// lazyKeys is fakeKeys with a default key made on first use, as KMS's.
type lazyKeys struct {
	fakeKeys
	made bool
}

func (k *lazyKeys) Check(ctx context.Context, region, project, keyID, service string) (string, error) {
	if keyID == "" {
		k.made = true
	}
	return k.fakeKeys.Check(ctx, region, project, keyID, service)
}

func (k *lazyKeys) DefaultKeyID(_ context.Context, _, _, service string) (string, error) {
	if !k.made {
		return "", nil
	}
	return service + "-default-key", nil
}

const (
	plainDisk   = `{"volumetype":"SSD","size":40}`
	defaultDisk = `{"volumetype":"SSD","size":40,"metadata":{"__system__encrypted":"1"}}`
)

func keyedDisk(id string) string {
	return fmt.Sprintf(`{"volumetype":"SSD","size":40,"metadata":{"__system__encrypted":"1","__system__cmkid":%q}}`, id)
}

// ecs:KmsKeyId and evs:Encrypted on createServers (#195) cover the system
// disk and every data disk; a refused create makes no server, no disk and
// no default key.
func TestCreateServersDiskConditionKeys(t *testing.T) {
	t.Parallel()
	const action = "ecs:cloudServers:createServers"
	onlyGood := allowIf(action, "ForAllValues:StringEquals", "ecs:KmsKeyId", "good")
	notGood := allowAllDenyIf(action, "StringEquals", "ecs:KmsKeyId", "good")
	encrypted := allowIf(action, "Bool", "evs:Encrypted", "true")
	noPlain := allowAllDenyIf(action, "Bool", "evs:Encrypted", "false")
	for _, c := range []struct {
		name, doc, root, data string
		want                  int
	}{
		{"only good: both disks", onlyGood, keyedDisk("good"), keyedDisk("good"), http.StatusOK},
		{"only good: another on the system disk", onlyGood, keyedDisk("other"), keyedDisk("good"), http.StatusForbidden},
		{"only good: another on a data disk", onlyGood, keyedDisk("good"), keyedDisk("other"), http.StatusForbidden},
		{"only good: the default key", onlyGood, keyedDisk("good"), defaultDisk, http.StatusForbidden},
		{"only good: no key", onlyGood, plainDisk, plainDisk, http.StatusForbidden},
		{"not good: long form", notGood, plainDisk, keyedDisk("ap-southeast-1:acct:key/good"), http.StatusForbidden},
		{"not good: the default key", notGood, defaultDisk, plainDisk, http.StatusOK},
		{"literal star: the default key", allowIf(action, "ForAllValues:StringEquals", "ecs:KmsKeyId", "*"), defaultDisk, defaultDisk, http.StatusForbidden},
		{"deny by pattern: the default key", allowAllDenyIf(action, "StringMatch", "ecs:KmsKeyId", "*-*"), defaultDisk, plainDisk, http.StatusForbidden},
		{"encrypted: all", encrypted, defaultDisk, keyedDisk("good"), http.StatusOK},
		{"encrypted: plain system disk", encrypted, plainDisk, keyedDisk("good"), http.StatusForbidden},
		{"encrypted: plain data disk", encrypted, keyedDisk("good"), plainDisk, http.StatusForbidden},
		{"no plain: mixed", noPlain, keyedDisk("good"), plainDisk, http.StatusForbidden},
		{"no plain: all encrypted", noPlain, defaultDisk, defaultDisk, http.StatusOK},
		// Allowed, then refused by the service for an unusable key.
		{"disabled key", allowIf(action, "StringEquals", "ecs:KmsKeyId", "off"), keyedDisk("off"), keyedDisk("off"), http.StatusBadRequest},
		{"no KMS permission needed", allowAllECS, keyedDisk("good"), defaultDisk, http.StatusOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newTagRig(t, store.NewMemory())
			keys := &lazyKeys{}
			g.e.svc.keys = keys
			n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
			body := n.serverBody("root_volume", c.root, "data_volumes", "["+c.data+"]")
			code, out, _ := g.do(t, c.doc, http.MethodPost, "/v1.1/{project}/cloudservers", body)
			if code != c.want {
				t.Fatalf("create = %d %s, want %d", code, out, c.want)
			}
			if code != http.StatusForbidden {
				return
			}
			if keys.made {
				t.Error("a refused create made the default key")
			}
			servers, err := g.e.svc.ListServers(t.Context(), testTenant, ListServersFilter{})
			if err != nil || len(servers) != 0 {
				t.Errorf("a refused create left servers: %v, %v", servers, err)
			}
			disks, err := g.e.volumes.DisksByServer(t.Context(), testTenant.evs())
			if err != nil || len(disks) != 0 {
				t.Errorf("a refused create left disks: %v, %v", disks, err)
			}
		})
	}
}

// ecs:cloudServers:attach supplies the encryption and key of the volume
// it attaches.
func TestAttachDiskConditionKeys(t *testing.T) {
	t.Parallel()
	const action = "ecs:cloudServers:attach"
	g := newTagRig(t, store.NewMemory())
	g.e.svc.keys = &lazyKeys{}
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	// Encrypted disks of another server give volumes with a known key.
	holder := g.e.mustServer(t, n, "root_volume", keyedDisk("good"), "data_volumes", "["+keyedDisk("good")+","+plainDisk+"]")
	target := g.e.mustServer(t, n)
	disks, err := g.e.volumes.DisksOf(t.Context(), testTenant.evs(), holder)
	if err != nil {
		t.Fatal(err)
	}
	var keyed, plain evs.Disk
	for _, d := range disks {
		switch {
		case d.BootIndex == 0:
		case d.KMSKeyID == "good":
			keyed = d
		default:
			plain = d
		}
	}
	if keyed.VolumeID == "" || plain.VolumeID == "" {
		t.Fatalf("disks = %+v", disks)
	}
	path := serversPath + "/" + target + "/attachvolume"
	attach := func(doc, volume string) int {
		t.Helper()
		code, _, _ := g.do(t, doc, http.MethodPost, path, fmt.Sprintf(`{"volumeAttachment":{"volumeId":%q}}`, volume))
		return code
	}
	// Past authorization, a volume in use elsewhere is a 400.
	const allowed, denied = http.StatusBadRequest, http.StatusForbidden
	onlyGood := allowIf(action, "StringEquals", "ecs:KmsKeyId", "good")
	encrypted := allowIf(action, "Bool", "evs:Encrypted", "true")
	for _, c := range []struct {
		name, doc, volume string
		want              int
	}{
		{"key matches", onlyGood, keyed.VolumeID, allowed},
		{"no key", onlyGood, plain.VolumeID, denied},
		{"encrypted", encrypted, keyed.VolumeID, allowed},
		{"not encrypted", encrypted, plain.VolumeID, denied},
		{"no such volume", encrypted, "00000000-0000-0000-0000-000000000000", denied},
		{"unconditional", allowAllECS, plain.VolumeID, allowed},
	} {
		if got := attach(c.doc, c.volume); got != c.want {
			t.Errorf("%s: attach = %d, want %d", c.name, got, c.want)
		}
	}
	// A body that does not decode is checked on the server alone.
	if code, _, _ := g.do(t, encrypted, http.MethodPost, path, `{`); code != denied {
		t.Errorf("a broken body = %d, want %d", code, denied)
	}
}
