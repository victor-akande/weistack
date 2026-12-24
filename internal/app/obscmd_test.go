package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
)

// adoptEnv is a data directory with the administrator's keys fixed, for
// instances and commands in either mode.
type adoptEnv struct{ data, tls string }

const adoptAK, adoptSK = "ADOPTADMINKEY0000000", "ADOPTADMINSECRET000000000000000000000000"

func (a adoptEnv) vars(mode string) map[string]string {
	return map[string]string{
		"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": a.data, "WEISTACK_TLS_DIR": a.tls, "WEISTACK_IAM": mode,
		"WEISTACK_ADMIN_ACCESS_KEY": adoptAK, "WEISTACK_ADMIN_SECRET_KEY": adoptSK,
		"WEISTACK_AUDIT_RETENTION": "876000h",
	}
}

// run runs weistack obs ARGS against inst.
func (a adoptEnv) run(inst *instance, args ...string) (string, error) {
	_, port, _ := net.SplitHostPort(inst.addr)
	vars := a.vars("enforce")
	var out bytes.Buffer
	err := Run(context.Background(), Env{
		Args: append(append([]string{"obs"}, args...), "-port", port), Getenv: func(k string) string { return vars[k] },
		Stdout: &out, Stderr: io.Discard,
	})
	return out.String(), err
}

// obsDo sends an OBS request, signed as the administrator if signed.
func obsDo(t *testing.T, inst *instance, method, path, body string, signed bool) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, "http://"+inst.addr+"/obs"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if signed {
		sigcheck.SignV2(req, "OBS", adoptAK, adoptSK, path, time.Now())
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(got)
}

func TestOBSAdoptCommand(t *testing.T) {
	t.Parallel()
	a := adoptEnv{data: t.TempDir(), tls: t.TempDir()}
	accept := startInstance(t, a.vars("accept"))
	for _, path := range []string{"/first-bucket", "/second-bucket"} {
		if code, body := obsDo(t, accept, http.MethodPut, path, "", false); code != http.StatusOK {
			t.Fatalf("PUT %s = %d %s", path, code, body)
		}
	}
	// A key can hold any text when a pre-signed URL carries it.
	if code, body := obsDo(t, accept, http.MethodPut, "/third-bucket?AccessKeyId=AK%1B%5B2J", "", false); code != http.StatusOK {
		t.Fatalf("PUT /third-bucket = %d %s", code, body)
	}
	if _, err := a.run(accept, "adopt", "-all"); err == nil || !strings.Contains(err.Error(), "WeiStack.0409") {
		t.Errorf("adopting in accept mode: %v, want WeiStack.0409", err)
	}
	out, err := a.run(accept, "adopt", "-dry-run")
	if err != nil || !strings.Contains(out, "dry run: 3 of 3 can be adopted") {
		t.Errorf("a dry run in accept mode = %q, %v", out, err)
	}
	if code, _ := obsDo(t, accept, http.MethodGet, "/first-bucket", "", false); code != http.StatusOK {
		t.Errorf("after the dry run, its maker gets %d", code)
	}
	if err := accept.stop(t); err != nil {
		t.Fatal(err)
	}

	inst := startInstance(t, a.vars("enforce"))
	if code, _ := obsDo(t, inst, http.MethodGet, "/first-bucket", "", true); code != http.StatusForbidden {
		t.Fatalf("before adoption = %d, want 403", code)
	}
	for _, args := range [][]string{{}, {"list"}, {"adopt"}, {"adopt", "a", "-all"}} {
		if _, err := a.run(inst, args...); ExitCode(err) != exitUsage {
			t.Errorf("obs %q: %v, want a usage error", args, err)
		}
	}
	out, err = a.run(inst, "adopt", "-dry-run")
	if err != nil || !strings.Contains(out, "first-bucket") || !strings.Contains(out, "dry run: 3 of 3 can be adopted") || strings.Contains(out, "\x1b") {
		t.Fatalf("dry run = %q, %v", out, err)
	}
	if out, err = a.run(inst, "adopt", "second-bucket", "-output", "json"); err != nil {
		t.Fatal(err)
	}
	var got struct {
		DryRun  bool `json:"dry_run"`
		Buckets []struct {
			Name      string `json:"name"`
			Owner     string `json:"owner"`
			AdoptedBy string `json:"adopted_by"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.DryRun || len(got.Buckets) != 1 ||
		got.Buckets[0].Name != "second-bucket" || got.Buckets[0].Owner != "anonymous" || got.Buckets[0].AdoptedBy == "" {
		t.Fatalf("adopting one = %q, %v", out, err)
	}
	if _, err := a.run(inst, "adopt", "second-bucket"); ExitCode(err) != exitAPI || !strings.Contains(err.Error(), "has adopted it") {
		t.Errorf("adopting it again: %v", err)
	}
	if out, err = a.run(inst, "adopt", "-all"); err != nil || !strings.Contains(out, "adopted 2 for account") {
		t.Errorf("adopting the rest = %q, %v", out, err)
	}
	if out, err = a.run(inst, "adopt", "-all"); err != nil || out != "no buckets to adopt\n" {
		t.Errorf("adopting again = %q, %v", out, err)
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if evs := auditEvents(t, a.data, audit.Filter{Operation: "bucket.adopting"}); len(evs) != 3 {
		t.Errorf("%d bucket.adopting events, want 3", len(evs))
	}
}

// An IAM user's inactive key is unknown to requests, but not nobody's.
func TestOBSAdoptLeavesInactiveKeysBuckets(t *testing.T) {
	t.Parallel()
	a := adoptEnv{data: t.TempDir(), tls: t.TempDir()}
	accept := startInstance(t, a.vars("accept"))
	post := func(method, path, body string, out any) {
		t.Helper()
		code, got := accept.send(t, method, path, []byte(body))
		if code/100 != 2 {
			t.Fatalf("%s %s = %d %s", method, path, code, got)
		}
		if out != nil {
			if err := json.Unmarshal([]byte(got), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var user struct {
		User struct {
			ID string `json:"user_id"`
		} `json:"user"`
	}
	post(http.MethodPost, "/iam/v5/users", `{"name":"dev"}`, &user)
	var key struct {
		Key struct {
			ID string `json:"access_key_id"`
		} `json:"access_key"`
	}
	keys := "/iam/v5/users/" + user.User.ID + "/access-keys"
	post(http.MethodPost, keys, `{}`, &key)
	post(http.MethodPut, keys+"/"+key.Key.ID, `{"status":"inactive"}`, nil)
	if code, body := obsDo(t, accept, http.MethodPut, "/inactive-bucket?AccessKeyId="+key.Key.ID, "", false); code != http.StatusOK {
		t.Fatalf("PUT = %d %s", code, body)
	}
	if err := accept.stop(t); err != nil {
		t.Fatal(err)
	}
	inst := startInstance(t, a.vars("enforce"))
	if out, err := a.run(inst, "adopt", "-all"); err != nil || out != "no buckets to adopt\n" {
		t.Errorf("adopt -all = %q, %v", out, err)
	}
	if out, err := a.run(inst, "adopt", "-dry-run"); err != nil || !strings.Contains(out, "key_inactive") || !strings.Contains(out, "0 of 1") {
		t.Errorf("the dry run = %q, %v; want the bucket and why", out, err)
	}
	if _, err := a.run(inst, "adopt", "inactive-bucket"); err == nil || !strings.Contains(err.Error(), "inactive") {
		t.Errorf("adopt inactive-bucket: %v", err)
	}
}

// TestAdoptReleasedData adopts the bucket every release's data holds,
// made with an unknown key, reads the release's object, and does so again
// after a restart. The stored owner stays, for earlier releases.
func TestAdoptReleasedData(t *testing.T) {
	t.Parallel()
	for version, dir := range releaseFixtures(t) {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			a := adoptEnv{data: copyFixture(t, dir), tls: t.TempDir()}
			raw, err := os.ReadFile(filepath.Join(a.data, "ids.json"))
			if err != nil {
				t.Fatal(err)
			}
			var ids fixtureIDs
			if err := json.Unmarshal(raw, &ids); err != nil {
				t.Fatal(err)
			}
			object := "/" + ids.Bucket + "/" + ids.Object
			inst := startInstance(t, a.vars("enforce"))
			if code, body := obsDo(t, inst, http.MethodGet, object, "", true); code != http.StatusForbidden {
				t.Fatalf("before adoption = %d %s, want 403", code, body)
			}
			if out, err := a.run(inst, "adopt", ids.Bucket); err != nil {
				t.Fatalf("adopting = %q, %v", out, err)
			}
			for range 2 {
				if code, body := obsDo(t, inst, http.MethodGet, object, "", true); code != http.StatusOK || !strings.HasPrefix(body, "written by WeiStack v") {
					t.Fatalf("the release's object = %d %q", code, body)
				}
				if err := inst.stop(t); err != nil {
					t.Fatal(err)
				}
				inst = startInstance(t, a.vars("enforce"))
			}
			if err := inst.stop(t); err != nil {
				t.Fatal(err)
			}
			db, err := store.OpenBolt(filepath.Join(a.data, databaseFile))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			rec, err := db.Get(context.Background(), store.Scope{Region: "_", ProjectID: store.Global, Kind: "obs.bucket"}, ids.Bucket)
			if err != nil || !strings.Contains(string(rec.Data), `"owner":"`+ids.BucketOwner+`"`) {
				t.Errorf("the stored bucket = %s, %v; want the owner %s", rec.Data, err, ids.BucketOwner)
			}
		})
	}
}
