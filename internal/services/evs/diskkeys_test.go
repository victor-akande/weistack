package evs

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
)

// lazyKeys knows the keys "good" and "other", the disabled "off", and a
// default key made on first use, as KMS's.
type lazyKeys struct {
	fakeKeys
	made bool
}

func (k *lazyKeys) Check(_ context.Context, _, _, keyID, service string) (string, error) {
	switch cmk.BareID(keyID) {
	case "":
		k.made = true
		return service + "-default-key", nil
	case "good", "other":
		return cmk.BareID(keyID), nil
	case "off":
		return "", cmk.ErrDisabled
	}
	return "", cmk.ErrNotFound
}

func (k *lazyKeys) DefaultKeyID(_ context.Context, _, _, service string) (string, error) {
	if !k.made {
		return "", nil
	}
	return service + "-default-key", nil
}

// evs:KmsKeyId and evs:Encrypted on CreateVolume (#195); a refused create
// makes no volume and no default key.
func TestCreateVolumeDiskConditionKeys(t *testing.T) {
	t.Parallel()
	const (
		action  = "evs:volumes:create"
		keyed   = "11111111-1111-4111-8111-111111111111"
		plain   = "22222222-2222-4222-8222-222222222222"
		enc     = `"metadata":{"__system__encrypted":"1"}`
		withKey = `"metadata":{"__system__encrypted":"1","__system__cmkid":%q}`
	)
	key := func(id string) string { return fmt.Sprintf(withKey, id) }
	from := func(volume string) string { return fmt.Sprintf(`"snapshot_id":"snap-%s"`, volume) }
	const none = `"description":"plain"`
	onlyGood := allowIf(action, "StringEquals", "evs:KmsKeyId", "good")
	ifExists := allowIf(action, "StringEqualsIfExists", "evs:KmsKeyId", "good")
	notGood := allowAllDenyIf(action, "StringEquals", "evs:KmsKeyId", "good")
	encrypted := allowIf(action, "Bool", "evs:Encrypted", "true")
	noPlain := allowAllDenyIf(action, "Bool", "evs:Encrypted", "false")
	for _, c := range []struct {
		name, doc, fields string
		want              int
	}{
		{"only good", onlyGood, key("good"), http.StatusAccepted},
		{"only good: another", onlyGood, key("other"), http.StatusForbidden},
		{"only good: the default key", onlyGood, enc, http.StatusForbidden},
		{"only good: no key", onlyGood, none, http.StatusForbidden},
		{"only good: snapshot of it", onlyGood, from(keyed), http.StatusAccepted},
		{"only good: plain snapshot", onlyGood, from(plain), http.StatusForbidden},
		{"if exists: a default key not made yet", ifExists, enc, http.StatusForbidden},
		{"literal star: a default key not made yet", allowIf(action, "StringEquals", "evs:KmsKeyId", "*"), enc, http.StatusForbidden},
		{"any key: a default key not made yet", allowIf(action, "StringMatch", "evs:KmsKeyId", "*"), enc, http.StatusAccepted},
		{"deny by pattern: a default key not made yet", allowAllDenyIf(action, "StringMatch", "evs:KmsKeyId", "*-*"), enc, http.StatusForbidden},
		{"if exists: no key", ifExists, none, http.StatusAccepted},
		{"not good", notGood, key("good"), http.StatusForbidden},
		{"not good: long form", notGood, key("ap-southeast-1:acct:key/good"), http.StatusForbidden},
		{"not good: snapshot of it", notGood, from(keyed), http.StatusForbidden},
		{"not good: another", notGood, key("other"), http.StatusAccepted},
		{"encrypted: default key", encrypted, enc, http.StatusAccepted},
		{"encrypted: plain", encrypted, none, http.StatusForbidden},
		{"encrypted: explicit 0", encrypted, `"metadata":{"__system__encrypted":"0"}`, http.StatusForbidden},
		{"no plain: plain", noPlain, none, http.StatusForbidden},
		{"no plain: encrypted snapshot", noPlain, from(keyed), http.StatusAccepted},
		// Allowed, then refused by the service for an unusable key.
		{"disabled key", allowIf(action, "StringEquals", "evs:KmsKeyId", "off"), key("off"), http.StatusBadRequest},
		{"no KMS permission needed", allowAllEVS, key("good"), http.StatusAccepted},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newTagRig(t, store.NewMemory())
			keys := &lazyKeys{}
			g.svc.keys = keys
			ctx := t.Context()
			for id, k := range map[string]string{keyed: "good", plain: ""} {
				seedVolume(t, g, id, "src", nil)
				if _, err := g.svc.volumes(tagTestTenant).Update(ctx, id, func(v *volume) error {
					v.KMSKeyID = k
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if err := g.svc.snapshots(tagTestTenant).Create(ctx, "snap-"+id, snapshot{
					ID: "snap-" + id, Status: statusAvailable, VolumeID: id, SizeGB: 20,
					VolumeType: "GPSSD", AvailabilityZone: "ap-southeast-1a",
				}); err != nil {
					t.Fatal(err)
				}
			}
			before, err := g.svc.volumes(tagTestTenant).List(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":20,` + c.fields + `}}`
			code, out, _ := g.do(t, c.doc, http.MethodPost, v21Path("/cloudvolumes"), body)
			if code != c.want {
				t.Fatalf("create = %d %s, want %d", code, out, c.want)
			}
			if code != http.StatusForbidden {
				return
			}
			if keys.made {
				t.Error("a refused create made the default key")
			}
			after, err := g.svc.volumes(tagTestTenant).List(ctx, nil)
			if err != nil || len(after) != len(before) {
				t.Errorf("a refused create left %d volumes, want %d (%v)", len(after), len(before), err)
			}
		})
	}
}

// The default key is made for a volume that is created, and not for one that
// is refused, also when that is for the quota.
func TestDefaultKeyIsMadeLast(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	keys := &lazyKeys{}
	g.svc.keys = keys
	create := func(count int) (int, string) {
		code, out, _ := g.do(t, allowAllEVS, http.MethodPost, v21Path("/cloudvolumes"), fmt.Sprintf(
			`{"volume":{"name":"d","count":%d,"availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":20,"metadata":{"__system__encrypted":"1"}}}`, count))
		return code, out
	}

	quotas := g.svc.quotas
	g.svc.quotas = quotas.With(quota.EVSVolumes, 0)
	if code, out := create(1); code < 400 || keys.made {
		t.Fatalf("over the quota: %d %s, the key made: %v", code, out, keys.made)
	}
	g.svc.quotas = quotas
	if code, out := create(2); code != http.StatusAccepted || !keys.made {
		t.Fatalf("create = %d %s, the key made: %v", code, out, keys.made)
	}
	vols, err := g.svc.volumes(tagTestTenant).List(t.Context(), nil)
	if err != nil || len(vols) != 2 {
		t.Fatalf("%d volumes, %v", len(vols), err)
	}
	for _, v := range vols {
		if v.KMSKeyID != "evs-default-key" {
			t.Errorf("%s is encrypted with %q", v.Name, v.KMSKeyID)
		}
	}
}
