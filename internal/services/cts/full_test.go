package cts

import (
	"math"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TestFullStoreDeletesSystemTracker: the record that the system tracker was
// deleted is new when its windows never changed.
func TestFullStoreDeletesSystemTracker(t *testing.T) {
	t.Parallel()
	mem := store.NewMemory()
	t.Cleanup(func() { _ = mem.Close() })
	var full atomic.Bool
	data := budget.New(math.MaxInt64 / 2)
	data.Track(func() int64 {
		if full.Load() {
			return data.Max()
		}
		return 0
	})
	e := newEnvWith(t, envOptions{store: budget.Store(mem, data)})
	if n := len(e.trackers(t, "").Trackers); n != 1 {
		t.Fatalf("%d trackers, want the system tracker", n)
	}
	full.Store(true)
	if status, out := e.call(t, http.MethodDelete, "/v3/{project}/trackers?tracker_type=system", ""); status != http.StatusNoContent {
		t.Fatalf("deleting the system tracker on a full store = %d %s", status, out)
	}
	if n := len(e.trackers(t, "").Trackers); n != 0 {
		t.Errorf("%d trackers after the delete, want none", n)
	}
}
