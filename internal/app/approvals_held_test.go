package app

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// A request that was open before a rule came does not get past it.
func TestHeldRequestOnARealServer(t *testing.T) {
	t.Parallel()
	tls := t.TempDir()
	r := startRuled(t, tls, t.TempDir()).populate(t)
	vpcs := "/vpc/v1/" + backupProject + "/vpcs"
	body, send := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "http://"+r.inst.addr+vpcs, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Sdk-Content-Sha256", "UNSIGNED-PAYLOAD")
	req.Header.Set("Content-Type", "application/json")
	sigcheck.SignSDKHMAC(req, r.user.creds.AccessKey, r.user.creds.SecretKey, vpcs, nil, time.Now())
	type answer struct {
		code int
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- answer{err: err}
			return
		}
		_ = res.Body.Close()
		done <- answer{code: res.StatusCode}
	}()
	if _, err := send.Write([]byte(`{"vpc":{"name":"late",`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // for the request to reach its handler
	r.wantEpoch(t, applyRules(t, tls, `{"version":1,"rules":[{"id":"all","actions":["*:*:*"]}]}`))
	time.Sleep(200 * time.Millisecond) // longer than a decision holds
	_, _ = send.Write([]byte(`"cidr":"10.1.0.0/16"}}`))
	_ = send.Close()
	if got := <-done; got.err != nil || got.code < http.StatusBadRequest {
		t.Errorf("the held request: %+v, want a refusal", got)
	}
	if n := jsonCount(t, r.admin.mustDo(t, http.MethodGet, vpcs, "", http.StatusOK), "vpcs"); n != 1 {
		t.Errorf("%d VPCs, want the first only", n)
	}
}

func jsonCount(t *testing.T, body, list string) int {
	t.Helper()
	var out map[string][]json.RawMessage
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return len(out[list])
}

// A server that started without rules refuses when an authority arrives
// that says there are some, and cannot be read: a start on it refuses
// too.
func TestDamagedAuthorityArrives(t *testing.T) {
	t.Parallel()
	rules := filepath.Join(authority.DirName, "rules.json")
	for name, tt := range map[string]struct {
		spoil func(dir string) error
		init  bool // there was an authority without rules
	}{
		"edited":              {func(d string) error { return os.WriteFile(filepath.Join(d, rules), []byte(vpcRule+" "), 0o600) }, false},
		"edited, after init":  {func(d string) error { return os.WriteFile(filepath.Join(d, rules), []byte(vpcRule+" "), 0o600) }, true},
		"open to others":      {func(d string) error { return os.Chmod(filepath.Join(d, rules), 0o644) }, false},
		"open, after an init": {func(d string) error { return os.Chmod(filepath.Join(d, rules), 0o644) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if strings.HasPrefix(name, "open") && runtime.GOOS == "windows" {
				t.Skip("no modes")
			}
			tls, stage := t.TempDir(), t.TempDir()
			if tt.init {
				if err := authority.Init(authority.Options{TLSDir: tls}); err != nil {
					t.Fatal(err)
				}
			}
			r := startRuled(t, tls, t.TempDir()).populate(t)
			applyRules(t, stage, vpcRule)
			if err := tt.spoil(stage); err != nil {
				t.Fatal(err)
			}
			if tt.init {
				if err := os.Rename(filepath.Join(tls, authority.DirName), filepath.Join(tls, "before")); err != nil {
					t.Fatal(err)
				}
			}
			for _, n := range []string{authority.DirName, authority.WitnessName} {
				if err := os.Rename(filepath.Join(stage, n), filepath.Join(tls, n)); err != nil {
					t.Fatal(err)
				}
			}
			r.wantHeld(t, "damaged", approval.CodeUnavailable)
			if _, out := r.inst.get(t, "/_weistack/health"); !strings.Contains(out, `"ready":false`) {
				t.Errorf("health: %s", out)
			}
			if out := r.admin.mustDo(t, http.MethodGet, "/_weistack/approvals", "", http.StatusOK); !strings.Contains(out, `"available":false`) {
				t.Errorf("the list: %s", out)
			}

			if err := os.WriteFile(filepath.Join(tls, rules), []byte(vpcRule), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(tls, rules), 0o600); err != nil {
				t.Fatal(err)
			}
			r.wantHeld(t, "repaired", approval.CodeNeeded)
		})
	}
}
