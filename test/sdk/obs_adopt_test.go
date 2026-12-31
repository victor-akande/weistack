package sdk

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-obs/obs"
)

// TestOBSAdoptAcrossModes makes a bucket with an unknown key in accept
// mode, restarts in enforce mode, where nobody reaches it, adopts it with
// weistack obs adopt, and uses it through the OBS SDK in both modes.
func TestOBSAdoptAcrossModes(t *testing.T) {
	if emulatorBin == "" {
		t.Skip("needs an emulator binary of its own; WEISTACK_ADDR names a shared one")
	}
	t.Parallel()
	const bucket, content = "sdk-adopt", "made without a known key"
	dir := t.TempDir()
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"WEISTACK_PERSIST=1", "WEISTACK_DATA_DIR=" + filepath.Join(dir, "data"), "WEISTACK_TLS_DIR=" + filepath.Join(dir, "tls"),
		"WEISTACK_ADMIN_ACCESS_KEY=" + adminAK, "WEISTACK_ADMIN_SECRET_KEY=" + adminSK,
	}
	var e *emulator
	restart := func(mode string) {
		t.Helper()
		if e != nil {
			if err := e.stop(); err != nil {
				t.Fatal(err)
			}
		}
		if e, err = launch(emulatorBin, port, append(env, "WEISTACK_IAM="+mode)...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = e.stop() })
	admin := func() *obs.ObsClient { return newOBSWithKey(t, e.addr, adminAK, adminSK, obs.SignatureObs, false) }
	stranger := func() *obs.ObsClient {
		return newOBSWithKey(t, e.addr, "AKNOBODYKNOWS", fakeSecret, obs.SignatureObs, false)
	}
	head := func(c *obs.ObsClient) int {
		_, err := c.HeadBucket(bucket)
		if err == nil {
			return 200
		}
		if e, ok := err.(obs.ObsError); ok {
			return e.StatusCode
		}
		t.Fatalf("HeadBucket: %v", err)
		return 0
	}

	restart("accept")
	c := stranger()
	if _, err := c.CreateBucket(&obs.CreateBucketInput{Bucket: bucket}); err != nil {
		t.Fatal(err)
	}
	put := &obs.PutObjectInput{Body: strings.NewReader(content)}
	put.Bucket, put.Key = bucket, "k"
	if _, err := c.PutObject(put); err != nil {
		t.Fatal(err)
	}

	restart("enforce")
	if code := head(admin()); code != 403 {
		t.Fatalf("before adoption the administrator gets %d, want 403", code)
	}
	adopt := exec.Command(emulatorBin, "obs", "adopt", bucket)
	adopt.Env = append(append(adopt.Environ(), env...), "WEISTACK_PORT="+port)
	if out, err := adopt.CombinedOutput(); err != nil {
		t.Fatalf("weistack obs adopt: %v\n%s", err, out)
	}

	for _, mode := range []string{"", "enforce", "accept"} {
		if mode != "" {
			restart(mode)
		}
		c := admin()
		list, err := c.ListBuckets(nil)
		if err != nil || len(list.Buckets) != 1 || list.Buckets[0].Name != bucket {
			t.Fatalf("mode %q: ListBuckets = %+v, %v", mode, list, err)
		}
		get := &obs.GetObjectInput{}
		get.Bucket, get.Key = bucket, "k"
		out, err := c.GetObject(get)
		if err != nil {
			t.Fatalf("mode %q: GetObject: %v", mode, err)
		}
		_ = out.Body.Close()
		if out.ContentLength != int64(len(content)) {
			t.Errorf("mode %q: the object has %d bytes, want %d", mode, out.ContentLength, len(content))
		}
		if code := head(stranger()); code != 403 {
			t.Errorf("mode %q: the unknown key gets %d, want 403", mode, code)
		}
	}
}
