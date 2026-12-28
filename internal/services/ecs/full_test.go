package ecs

import (
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TestFullStoreRefusesOtherJobs: on a full store only the job of a delete
// that starts something is stored. A server that is already being deleted
// could otherwise be deleted again and again, one job each time.
func TestFullStoreRefusesOtherJobs(t *testing.T) {
	t.Parallel()
	var full atomic.Bool
	data := budget.New(math.MaxInt64 / 2)
	data.Track(func() int64 {
		if full.Load() {
			return data.Max()
		}
		return 0
	})
	e := newEnvWith(t, budget.Store(store.NewMemory(), data), "")
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	first, second, stopped := e.mustServer(t, n), e.mustServer(t, n), e.mustServer(t, n)
	want := func(what, path, body string, status int) {
		t.Helper()
		got, out := e.call(t, http.MethodPost, path, body)
		if got != status || (status == http.StatusInsufficientStorage && !strings.Contains(string(out), "WeiStack.0507")) {
			t.Errorf("%s = %d %s, want %d", what, got, out, status)
		}
	}
	deletion := func(ids ...string) string {
		return `{"servers":[{"id":"` + strings.Join(ids, `"},{"id":"`) + `"}]}`
	}
	want("stopping a server", actionPath, actionBody("os-stop", "SOFT", stopped), http.StatusOK)
	e.settle(t)

	full.Store(true)
	want("starting a server", actionPath, actionBody("os-start", "", stopped), http.StatusInsufficientStorage)
	want("stopping a server", actionPath, actionBody("os-stop", "SOFT", first), http.StatusInsufficientStorage)
	want("rebooting a server", actionPath, actionBody("reboot", "SOFT", first), http.StatusInsufficientStorage)
	want("resizing a server", serversPath+"/"+stopped+"/resize", `{"resize":{"flavorRef":"s6.xlarge.2"}}`, http.StatusInsufficientStorage)

	want("a delete", serversPath+"/delete", deletion(first), http.StatusOK)
	want("the same delete again", serversPath+"/delete", deletion(first), http.StatusInsufficientStorage)
	want("a delete with one more server", serversPath+"/delete", deletion(first, second), http.StatusOK)
	want("both again", serversPath+"/delete", deletion(first, second), http.StatusInsufficientStorage)
	if jobs := len(e.deleteJobs(t)); jobs != 2 {
		t.Errorf("%d delete jobs, want 2", jobs)
	}
	e.settle(t)
	for _, id := range []string{first, second} {
		if status, out := e.call(t, http.MethodGet, serversPath+"/"+id, ""); status != http.StatusNotFound {
			t.Errorf("a deleted server = %d %s", status, out)
		}
	}
}
