package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
)

func TestConfigTriggerCountsOnlySuccessfulMutations(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, &fakeService{name: "vpc"})
	pending := func() int { return h.srv.recorder.PendingMutations() }

	steps := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/vpc/v1/" + testProject + "/things", 0},        // a read
		{http.MethodPost, "/vpc/v1/things/resource_instances/action", 0}, // a query sent as POST
		{http.MethodDelete, "/vpc/v1/echo", 0},                           // refused (501)
		{http.MethodPost, "/_weistack/reset", 0},                         // the admin API
		{http.MethodPost, "/vpc/v1/operations/AssumeAgency", 0},          // these three only issue credentials
		{http.MethodPost, "/vpc/v1/operations/KeystoneCreateUserToken", 0},
		{http.MethodPost, "/vpc/v1/operations/CreateTemporaryAccessKey", 0},
		{http.MethodPost, "/vpc/v1/echo", 1}, // a successful mutation
		{http.MethodPost, "/vpc/v1/echo", 2},
		{http.MethodPost, "/vpc/v1/operations/CreatePermanentAccessKey", 3}, // stored by IAM
	}
	for _, st := range steps {
		res := h.do(t, st.method, st.path, strings.NewReader("{}"), host("localhost"))
		_ = res.Body.Close()
		if got := pending(); got != st.want {
			t.Fatalf("%s %s (status %d): pending = %d, want %d", st.method, st.path, res.StatusCode, got, st.want)
		}
	}
}

func TestConfigCaptureEndpoint(t *testing.T) {
	t.Parallel()
	vpc := reportingService{&fakeService{name: "vpc"}, []inventory.Resource{
		{Type: inventory.VPCs, ID: "vpc-1", Name: "prod", AccountID: "acct-1", RegionID: "ap-southeast-1", ProjectID: testProject},
	}}
	h := newHarness(t, nil, vpc)

	capture := func() string {
		res := h.do(t, http.MethodPost, "/_weistack/config/capture", nil, host("localhost"))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("capture status = %d: %s", res.StatusCode, readBody(t, res))
		}
		return readBody(t, res)
	}

	// No account records yet: nothing is collected or written (Q3 a, A5).
	if got := capture(); !strings.Contains(got, `"accounts":0`) {
		t.Fatalf("capture without a recorder = %s", got)
	}

	if err := h.srv.recorder.SetTracker(t.Context(), "acct-1", recorder.Tracker{
		RetentionPeriodInDays: 30, Selector: recorder.TrackerSelector{AllSupported: true},
	}); err != nil {
		t.Fatal(err)
	}
	if got := capture(); !strings.Contains(got, `"accounts":1`) || !strings.Contains(got, `"creates":1`) {
		t.Fatalf("first capture = %s, want one CREATE", got)
	}
	if got := capture(); !strings.Contains(got, `"changes":0`) {
		t.Fatalf("second capture = %s, want no changes", got)
	}
	hist, err := recorder.ListHistory(t.Context(), h.store, "acct-1")
	if err != nil || len(hist) != 1 || hist[0].ChangeType != recorder.ChangeCreate || hist[0].CommitSeq != 1 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
}
