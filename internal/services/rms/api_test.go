package rms

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/testutil/golden"
)

func goldenPath(name string) string { return filepath.Join("testdata", "golden", name+".json") }

// check compares a response with its golden file. With RMS_GOLDEN_DUMP
// set it writes the response instead, for a person to review and turn
// into a golden file.
func check(t *testing.T, name string, code int, body []byte) {
	t.Helper()
	if dir := os.Getenv("RMS_GOLDEN_DUMP"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), body, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d", name, code)
		return
	}
	golden.Assert(t, goldenPath(name), code, body)
}

// TestRecorderLifecycle walks the documented flow: no recorder, enable
// it, capture, read every family, change a resource, read history,
// disable it, and read what stays.
func TestRecorderLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.vpc.set(vpcRes("prod", map[string]string{"env": "prod"}), eipRes(), imageRes(), foreignRes())
	acct := base + acctID

	code, body := e.do(t, http.MethodGet, acct+"/tracker-config", "")
	check(t, "tracker_show_none", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/resources/vpc-1/history", "")
	check(t, "history_not_enabled", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/resources/vpc-1/relations?direction=in", "")
	check(t, "relations_not_enabled", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources", "")
	check(t, "tracked_list_empty", code, body)

	code, body = e.do(t, http.MethodGet, acct+"/all-resources", "")
	check(t, "all_list", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/all-resources/vpc-1", "")
	check(t, "all_show", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/all-resources/count", "")
	check(t, "all_count", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/all-resources/summary", "")
	check(t, "all_summary", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/all-resources/tags", "")
	check(t, "all_tags", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/provider/vpc/type/vpcs/resources", "")
	check(t, "type_list", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/provider/vpc/type/vpcs/resources/vpc-1", "")
	check(t, "type_show", code, body)

	code, body = e.do(t, http.MethodPut, acct+"/tracker-config", trackerBodyJSON)
	check(t, "tracker_put", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracker-config", "")
	check(t, "tracker_show", code, body)
	e.capture(t)

	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources", "")
	check(t, "tracked_list", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources/eip-1", "")
	check(t, "tracked_show", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/resources/vpc-1/relations?direction=in", "")
	check(t, "relations_in", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/all-resources/eip-1/relations?direction=out", "")
	check(t, "relations_detail_out", code, body)

	// A change, then a deletion.
	e.vpc.set(vpcRes("prod-2", map[string]string{"env": "prod"}), eipRes(), imageRes(), foreignRes())
	e.capture(t)
	e.vpc.set(eipRes(), imageRes(), foreignRes())
	e.capture(t)

	code, body = e.do(t, http.MethodGet, acct+"/resources/vpc-1/history?chronological_order=Forward", "")
	check(t, "history_forward", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources/count?resource_deleted=true", "")
	check(t, "tracked_count_deleted", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources/summary", "")
	check(t, "tracked_summary", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/tracked-resources/tags?resource_deleted=true", "")
	check(t, "tracked_tags", code, body)

	code, body = e.do(t, http.MethodDelete, acct+"/tracker-config", "")
	check(t, "tracker_delete", code, body)
	code, body = e.do(t, http.MethodDelete, acct+"/tracker-config", "")
	check(t, "tracker_delete_none", code, body)
	// What was recorded stays readable (A7).
	code, body = e.do(t, http.MethodGet, acct+"/resources/vpc-1/history?limit=1", "")
	check(t, "history_after_delete", code, body)

	code, body = e.do(t, http.MethodGet, acct+"/providers?limit=1", "")
	check(t, "providers", code, body)
	code, body = e.do(t, http.MethodGet, acct+"/regions", "")
	check(t, "regions", code, body)
}

// TestPaginationWalksEveryResource follows next_marker to the end.
func TestPaginationWalksEveryResource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var rs []inventory.Resource
	const n = 7
	for i := range n {
		r := vpcRes("vpc", nil)
		r.ID = fmt.Sprintf("vpc-%d", i)
		rs = append(rs, r)
	}
	e.vpc.set(rs...)
	seen := map[string]bool{}
	marker := ""
	for pages := 0; ; pages++ {
		if pages > n {
			t.Fatal("the walk does not end")
		}
		var out struct {
			Resources []entity `json:"resources"`
			PageInfo  struct {
				CurrentCount int     `json:"current_count"`
				NextMarker   *string `json:"next_marker"`
			} `json:"page_info"`
		}
		e.get(t, "/all-resources?limit=3"+marker, &out)
		if out.PageInfo.CurrentCount != len(out.Resources) {
			t.Fatalf("current_count %d for %d", out.PageInfo.CurrentCount, len(out.Resources))
		}
		for _, r := range out.Resources {
			if seen[r.ID] {
				t.Fatalf("%s twice", r.ID)
			}
			seen[r.ID] = true
		}
		if out.PageInfo.NextMarker == nil {
			break
		}
		marker = "&marker=" + *out.PageInfo.NextMarker
	}
	if len(seen) != n {
		t.Fatalf("saw %d of %d", len(seen), n)
	}
}

// TestWeiStackHistoryView reads /_weistack/config/history: the fields
// Huawei's history hides (A17, B2), paged by commit_seq. The service's
// last resource goes, so its DELETE needs the type known with none left.
func TestWeiStackHistoryView(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.vpc.set(vpcRes("prod", nil))
	e.enable(t)
	e.capture(t)
	e.vpc.set(vpcRes("prod-2", nil))
	e.capture(t)
	e.vpc.set()
	e.capture(t)

	type item struct {
		CommitSeq    uint64 `json:"commit_seq"`
		GenerationID string `json:"generation_id"`
		Source       string `json:"source"`
		ChangeType   string `json:"change_type"`
		ID           string `json:"id"`
	}
	var got []item
	after := ""
	for range 4 {
		code, body := e.do(t, http.MethodGet, "/_weistack/config/history?resource_id=vpc-1&limit=1"+after, "")
		if code != http.StatusOK {
			t.Fatalf("%d %s", code, body)
		}
		var page struct {
			Items     []item  `json:"items"`
			NextAfter *uint64 `json:"next_after"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatal(err)
		}
		got = append(got, page.Items...)
		if page.NextAfter == nil {
			break
		}
		after = fmt.Sprintf("&after=%d", *page.NextAfter)
	}
	want := []string{"CREATE", "UPDATE", "DELETE"}
	if len(got) != len(want) {
		t.Fatalf("%d items: %+v", len(got), got)
	}
	for i, it := range got {
		if it.ChangeType != want[i] || it.Source != "capture" || it.ID != "vpc-1" || it.GenerationID == "" || it.GenerationID != got[0].GenerationID {
			t.Errorf("item %d: %+v", i, it)
		}
		if i > 0 && it.CommitSeq <= got[i-1].CommitSeq {
			t.Errorf("commit_seq does not grow: %+v", got)
		}
	}
	if code, body := e.do(t, http.MethodGet, "/_weistack/config/history?limit=0", ""); code != http.StatusBadRequest {
		t.Errorf("limit=0: %d %s", code, body)
	}
}

// TestHosts reaches Config on the region-less host the SDKs use, on the
// regional one and by path.
func TestHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	path := "/v1/resource-manager/domains/" + acctID + "/regions"
	for _, c := range []struct{ host, path string }{
		{"rms.myhuaweicloud.com", path},
		{"rms." + testRegion + ".myhuaweicloud.com", path},
		{"localhost", "/rms" + path},
	} {
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("%s%s: %d %s", c.host, c.path, w.Code, w.Body)
		}
	}
}

// TestKeylessBucket accepts, in -iam=accept, a bucket made with a key
// WeiStack does not know, as CTS's trackers do.
func TestKeylessBucket(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	body := strings.Replace(trackerBodyJSON, `"ours"`, `"keyless"`, 1)
	if code, out := e.do(t, http.MethodPut, base+acctID+"/tracker-config", body); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
}
