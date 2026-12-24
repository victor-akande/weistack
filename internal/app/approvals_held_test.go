package app

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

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
