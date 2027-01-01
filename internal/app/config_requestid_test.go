package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TestHistoryOfAKeyWhoseTimeIsOver: the request that finds such a key, and so
// removes its record, did not delete it.
func TestHistoryOfAKeyWhoseTimeIsOver(t *testing.T) {
	t.Parallel()
	for _, finds := range []string{"list-keys", "describe-key"} {
		t.Run(finds, func(t *testing.T) {
			t.Parallel()
			in := newAuthzInstance(t)
			rec, err := recorder.New(recorder.Options{Store: in.store, Source: recorder.InventorySource(nil, nil)})
			if err != nil {
				t.Fatal(err)
			}
			if err := rec.SetTracker(t.Context(), in.common["account"], recorder.Tracker{
				RetentionPeriodInDays: 7, Selector: recorder.TrackerSelector{AllSupported: true},
			}); err != nil {
				t.Fatal(err)
			}
			kms := func(op, body string) string {
				t.Helper()
				w := in.do(t, in.admin, "kms POST /v1.0/"+authzProject+"/kms/"+op, body, nil)
				if w.Code != http.StatusOK && op != "describe-key" {
					t.Fatalf("%s: %d %s", op, w.Code, w.Body)
				}
				return w.Body.String()
			}
			capture := func() { in.do(t, in.admin, "_weistack POST /config/capture", "", nil) }
			var made struct {
				Info struct {
					ID string `json:"key_id"`
				} `json:"key_info"`
			}
			if err := json.Unmarshal([]byte(kms("create-key", `{"key_alias":"k1"}`)), &made); err != nil {
				t.Fatal(err)
			}
			id := `{"key_id":"` + made.Info.ID + `"}`
			kms("schedule-key-deletion", `{"key_id":"`+made.Info.ID+`","pending_days":"7"}`)
			capture()

			// The date moves, as the clock cannot.
			keys := store.Scope{Region: authzRegion, ProjectID: store.Global, Kind: "kms.key"}
			r, err := in.store.Get(t.Context(), keys, made.Info.ID)
			if err != nil {
				t.Fatal(err)
			}
			var data map[string]any
			if err := json.Unmarshal(r.Data, &data); err != nil {
				t.Fatal(err)
			}
			if data["deletion_at"] == nil {
				t.Fatalf("no deletion date in %s", r.Data)
			}
			data["deletion_at"] = "2020-01-01T00:00:00Z"
			raw, _ := json.Marshal(data)
			if _, err := in.store.Put(t.Context(), keys, made.Info.ID, raw); err != nil {
				t.Fatal(err)
			}

			kms(finds, id)
			if _, err := in.store.Get(t.Context(), keys, made.Info.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the record is still there: %v", err)
			}
			capture()
			items, err := recorder.ListHistory(t.Context(), in.store, in.common["account"])
			if err != nil {
				t.Fatal(err)
			}
			deleted := 0
			for _, item := range items {
				if item.ChangeType == recorder.ChangeDelete && item.ID == made.Info.ID {
					deleted++
					if item.RequestID != "" {
						t.Errorf("the deletion names request %s", item.RequestID)
					}
				}
			}
			if deleted != 1 {
				t.Errorf("%d deletions in the history, want 1", deleted)
			}
		})
	}
}

// TestHistoryNamesTheRequest runs every flow with Config recording and a
// capture after each step: what a step creates, changes and deletes has its
// request ID, in every service (#466).
func TestHistoryNamesTheRequest(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	named := map[string]bool{} // change and type
	t.Run("flows", func(t *testing.T) {
		for _, flow := range authzFlows {
			t.Run(flow.name, func(t *testing.T) {
				t.Parallel()
				in := newAuthzInstance(t)
				rec, err := recorder.New(recorder.Options{Store: in.store, Source: recorder.InventorySource(nil, nil)})
				if err != nil {
					t.Fatal(err)
				}
				if err := rec.SetTracker(t.Context(), in.common["account"], recorder.Tracker{
					RetentionPeriodInDays: 7, Selector: recorder.TrackerSelector{AllSupported: true},
				}); err != nil {
					t.Fatal(err)
				}
				seen := 0
				capture := func() []recorder.HistoryItem {
					t.Helper()
					in.settle(t)
					if w := in.do(t, in.admin, "_weistack POST /config/capture", "", nil); w.Code != http.StatusOK {
						t.Fatalf("capture: %d %s", w.Code, w.Body)
					}
					items, err := recorder.ListHistory(t.Context(), in.store, in.common["account"])
					if err != nil {
						t.Fatal(err)
					}
					defer func() { seen = len(items) }()
					return items[seen:]
				}
				capture() // what was there before
				sd := in.side("a", in.admin)
				for _, s := range flow.steps {
					e := sd.asAdmin(t, s)
					for _, item := range capture() {
						if item.RequestID != "" {
							mu.Lock()
							named[item.ChangeType+" "+item.Provider+"."+item.Type] = true
							mu.Unlock()
						}
						if item.RequestID != e.Links.RequestID {
							t.Errorf("%s: %s of %s.%s %s has the request ID %q, want %q", s.req, item.ChangeType, item.Provider, item.Type, item.Resource.Name, item.RequestID, e.Links.RequestID)
						}
					}
				}
			})
		}
	})
	for _, info := range inventory.Types() {
		for _, change := range []string{recorder.ChangeCreate, recorder.ChangeDelete} {
			if change == recorder.ChangeDelete && info.Type == inventory.KMSKeys {
				continue // a key goes when its time comes, with no request
			}
			if !named[change+" "+info.Type.String()] {
				t.Errorf("no flow gives a request ID to %s of %s", change, info.Type)
			}
		}
	}
}
