package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/server"
)

// obsCases are those of objects, which the inventory does not hold.
var obsCases = map[string]alongCase{
	"delete": {checked: "obs:object:deleteObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		return http.MethodDelete, "/obs/orders/may", "", e.object(t)
	}},
	"batch delete": {checked: "obs:object:deleteObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		return http.MethodPost, "/obs/orders?delete", batchOf("none", "may"), e.object(t)
	}},
	"overwrite": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		return http.MethodPut, "/obs/orders/may", "changed", e.object(t)
	}},
	"copy over": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		still := e.object(t)
		e.mustOBS(t, http.MethodPut, "/orders/other", "another")
		return http.MethodPut, "/obs/orders/may" + copyOf + "/orders/other", "", still
	}},
	"copy from": {checked: "obs:object:getObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		still := e.object(t)
		e.mustOBS(t, http.MethodPut, "/orders/other", "another")
		return http.MethodPut, "/obs/orders/may" + copyOf + "/orders/other", "", still
	}},
	"start an upload": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		e.object(t)
		return http.MethodPost, "/obs/orders/may?uploads", "", func() bool {
			return !strings.Contains(e.mustOBS(t, http.MethodGet, "/orders?uploads", ""), "<Upload>")
		}
	}},
	"upload a part": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		e.object(t)
		upload := "/orders/may?uploadId=" + e.upload(t, "/orders/may")
		etag := e.part(t, upload, "part one")
		return http.MethodPut, "/obs" + upload + "&partNumber=1", `{"another":"part"}`, func() bool {
			return strings.Contains(e.mustOBS(t, http.MethodGet, upload, ""), etag)
		}
	}},
	"finish an upload": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		still := e.object(t)
		upload := "/orders/may?uploadId=" + e.upload(t, "/orders/may")
		return http.MethodPost, "/obs" + upload, completion(e.part(t, upload, "part one")), still
	}},
	"delete a bucket": {checked: "obs:bucket:deleteBucket", takes: []string{"gone obs.buckets"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.mustOBS(t, http.MethodPut, "/orders", "")
			return http.MethodDelete, "/obs/orders", "", nil
		}},
}

// object makes one, and tells whether it is still what it was.
func (e approvalEnv) object(t *testing.T) func() bool {
	t.Helper()
	e.mustOBS(t, http.MethodPut, "/orders", "")
	e.mustOBS(t, http.MethodPut, "/orders/may", "the original")
	return func() bool {
		_, out := e.obs(e.admin, http.MethodGet, "/orders/may", "")
		return out == "the original"
	}
}

// upload starts a multipart upload, and returns its ID.
func (e approvalEnv) upload(t *testing.T, path string) string {
	t.Helper()
	_, id, _ := strings.Cut(e.mustOBS(t, http.MethodPost, path+"?uploads", ""), "<UploadId>")
	id, _, ok := strings.Cut(id, "</UploadId>")
	if !ok {
		t.Fatal("no multipart upload")
	}
	return id
}

// part uploads part 1 of an upload, and returns its ETag.
func (e approvalEnv) part(t *testing.T, upload, body string) string {
	t.Helper()
	e.mustOBS(t, http.MethodPut, upload+"&partNumber=1", body)
	_, etag, _ := strings.Cut(e.mustOBS(t, http.MethodGet, upload, ""), "<ETag>")
	etag, _, _ = strings.Cut(etag, "</ETag>")
	etag = strings.Trim(strings.ReplaceAll(etag, "&#34;", `"`), `"`)
	if etag == "" {
		t.Fatal("the part has no ETag")
	}
	return etag
}

func completion(etag string) string {
	return "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
}

func batchOf(keys ...string) string {
	return "<Delete><Object><Key>" + strings.Join(keys, "</Key></Object><Object><Key>") + "</Key></Object></Delete>"
}

// Each action on an object has a lister, or a reason why no call of it can
// be approved.
func TestEveryObjectActionIsDecided(t *testing.T) {
	t.Parallel()
	listers := newApprovalEnv(t, "").listers
	for _, a := range actions.All() {
		if strings.HasPrefix(a.Name, "obs:object:") && listers[a.Name] == nil && server.WhyNotApprovable(a.Name) == "" {
			t.Errorf("%s has no lister, and no reason why it cannot be approved", a.Name)
		}
	}
}

// An approval is for the object that a person saw. One that was written
// since is another, with the same bytes too, and so is another source of a
// copy or another part.
func TestReplacedObjectNeedsANewApproval(t *testing.T) {
	t.Parallel()
	const original = "the original"
	type change func(t *testing.T, e approvalEnv, upload string)
	again := func(t *testing.T, e approvalEnv, _ string) { e.mustOBS(t, http.MethodPut, "/orders/may", original) }
	written := map[string]change{
		"by an upload":        func(t *testing.T, e approvalEnv, _ string) { e.mustOBS(t, http.MethodPut, "/orders/may", "newer") },
		"with the same bytes": again,
		"by a copy": func(t *testing.T, e approvalEnv, _ string) {
			e.mustOBS(t, http.MethodPut, "/orders/may", "", "X-Obs-Copy-Source", "/orders/other")
		},
		"by a finished upload": func(t *testing.T, e approvalEnv, _ string) {
			other := "/orders/may?uploadId=" + e.upload(t, "/orders/may")
			e.mustOBS(t, http.MethodPost, other, completion(e.part(t, other, "newer")))
		},
		"by nothing": func(t *testing.T, e approvalEnv, _ string) { e.mustOBS(t, http.MethodDelete, "/orders/may", "") },
	}
	for name, tt := range map[string]struct {
		call    func(e approvalEnv, upload, etag string) (int, string)
		changes map[string]change
	}{
		"delete": {
			call: func(e approvalEnv, _, _ string) (int, string) {
				return e.obs(e.user, http.MethodDelete, "/orders/may", "")
			},
			changes: written,
		},
		"batch delete": {
			call: func(e approvalEnv, _, _ string) (int, string) {
				return e.obs(e.user, http.MethodPost, "/orders?delete", batchOf("other", "may", "none"))
			},
			changes: map[string]change{
				"one key": again,
				"a key that held nothing": func(t *testing.T, e approvalEnv, _ string) {
					e.mustOBS(t, http.MethodPut, "/orders/none", "something")
				},
			},
		},
		"upload": {
			call: func(e approvalEnv, _, _ string) (int, string) {
				return e.obs(e.user, http.MethodPut, "/orders/may", "mine")
			},
			changes: written,
		},
		"copy": {
			call: func(e approvalEnv, _, _ string) (int, string) {
				return e.obs(e.user, http.MethodPut, "/orders/may", "", "X-Obs-Copy-Source", "/orders/other")
			},
			changes: map[string]change{
				"what it replaces": again,
				"its source": func(t *testing.T, e approvalEnv, _ string) {
					e.mustOBS(t, http.MethodPut, "/orders/other", "another")
				},
			},
		},
		"part": {
			call: func(e approvalEnv, upload, _ string) (int, string) {
				return e.obs(e.user, http.MethodPut, upload+"&partNumber=1", "{}")
			},
			changes: map[string]change{
				"the part": func(t *testing.T, e approvalEnv, upload string) { e.part(t, upload, "part one") },
			},
		},
		"finish an upload": {
			call: func(e approvalEnv, upload, etag string) (int, string) {
				return e.obs(e.user, http.MethodPost, upload, completion(etag))
			},
			changes: map[string]change{
				"what it replaces": again,
				"a part":           func(t *testing.T, e approvalEnv, upload string) { e.part(t, upload, "part one") },
				"a part that it drops": func(t *testing.T, e approvalEnv, upload string) {
					e.mustOBS(t, http.MethodPut, upload+"&partNumber=2", "part two")
				},
			},
		},
	} {
		for changed, do := range tt.changes {
			for _, when := range []string{"while it waits", "once it is approved"} {
				t.Run(name+"/"+changed+"/"+when, func(t *testing.T) {
					t.Parallel()
					e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:putObject","obs:object:deleteObject"]}`)
					e.object(t)
					e.mustOBS(t, http.MethodPut, "/orders/other", "another")
					upload := "/orders/may?uploadId=" + e.upload(t, "/orders/may")
					etag := e.part(t, upload, "part one")
					held := func() string {
						t.Helper()
						code, out := tt.call(e, upload, etag)
						if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
							t.Fatalf("%d %s, want 403 %s", code, out, approval.CodeNeeded)
						}
						return out
					}
					first := held()
					if when == "once it is approved" {
						e.approve(t, first)
						do(t, e, upload)
					} else {
						do(t, e, upload)
						e.approve(t, first)
					}
					now, _ := e.obs(e.admin, http.MethodGet, "/orders/may", "")
					second := held()
					if after, _ := e.obs(e.admin, http.MethodGet, "/orders/may", ""); after != now {
						t.Fatalf("a refused call changed the object: %d, was %d", after, now)
					}
					e.approve(t, second)
					if code, out := tt.call(e, upload, etag); code/100 != 2 || strings.Contains(out, "<Error>") {
						t.Fatalf("approved as it is now: %d %s", code, out)
					}
				})
			}
		}
	}
}

// What a person sees of each call on an object.
func TestObjectCallsAreShown(t *testing.T) {
	t.Parallel()
	const size = "12 bytes, written "
	for name, want := range map[string][]string{
		"delete":           {"may", "deleted " + size},
		"batch delete":     {"none", "uses nothing is there", "may", "deleted " + size},
		"overwrite":        {"may", "replaced " + size},
		"copy over":        {"may", "replaced " + size, "other", "uses 7 bytes, written "},
		"start an upload":  {"may", "uses starts an upload and replaces nothing yet"},
		"upload a part":    {"may", "uses the upload "},
		"finish an upload": {"may", "replaced " + size, "uses the upload "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			c := obsCases[name]
			method, path, body, _ := c.prepare(t, e)
			e.rules.use(t, `{"id":"r","actions":["`+c.checked+`"]}`)
			_, _ = e.call(method, path, body)
			var got []string
			for _, x := range e.waiting(t) {
				switch {
				case x.For == "" && x.Action == "":
					t.Errorf("it belongs to nothing: %+v", x)
				case x.For == "":
					got = append(got, x.Name)
				case x.URN == "": // the bucket
					if x.Name != "orders" {
						t.Errorf("in bucket %q", x.Name)
					}
				default:
					if x.Hash == "" || x.URN != x.Of {
						t.Errorf("not pinned: %+v", x)
					}
					got = append(got, x.Effect+" "+x.Name)
				}
			}
			ok := len(got) == len(want)
			for i := 0; ok && i < len(want); i++ {
				ok = strings.HasPrefix(got[i], want[i])
			}
			if !ok {
				t.Errorf("shown %q, want %q", got, want)
			}
		})
	}
}

// A batch counts each object twice: as what the call is on, and as what is
// there. One over the limit is refused whole.
func TestBatchLimit(t *testing.T) {
	t.Parallel()
	most := approval.DefaultLimits.Targets / 2
	e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:deleteObject"]}`)
	still := e.object(t)
	keys := []string{"may"}
	for i := range most {
		keys = append(keys, fmt.Sprint("k", i))
	}
	if code, out := e.obs(e.user, http.MethodPost, "/orders?delete", batchOf(keys...)); code != http.StatusForbidden || !strings.Contains(out, approval.CodeUnavailable) {
		t.Errorf("%d keys: %d %s, want %s", len(keys), code, out, approval.CodeUnavailable)
	}
	e.nothingWaits(t)
	body := batchOf(keys[:most]...)
	if len(body) > audit.MaxBodyBytes {
		t.Fatalf("the batch has %d bytes", len(body))
	}
	_, out := e.obs(e.user, http.MethodPost, "/orders?delete", body)
	if !still() {
		t.Fatal("a refused batch deleted an object")
	}
	e.approve(t, out)
	if code, out := e.obs(e.user, http.MethodPost, "/orders?delete", body); code != http.StatusOK || strings.Count(out, "<Deleted>") != most || still() {
		t.Errorf("approved: %d %s", code, out)
	}
}

// obsLister is the lister that OBS has for an action.
func (e approvalEnv) obsLister(t *testing.T, action string) approval.Lister {
	t.Helper()
	for _, s := range e.services {
		if l, ok := s.(approval.DependentLister); ok && s.Name() == "obs" {
			return l.ApprovalListers()[action]
		}
	}
	t.Fatal("OBS has no listers")
	return nil
}

// Of an approved batch, one key is written after the gate has looked. None
// goes, also not those before it.
func TestRefusedBatchDeletesNothing(t *testing.T) {
	t.Parallel()
	const action = "obs:object:deleteObject"
	var e approvalEnv
	var lister approval.Lister
	armed := false
	e = newApprovalEnvWith(t, `{"id":"r","actions":["`+action+`"]}`, envOptions{plant: map[string]approval.Lister{
		action: func(ctx context.Context, w approval.Where, r approval.Request, x approval.Target) ([]approval.Target, error) {
			out, err := lister(ctx, w, r, x)
			if armed && strings.HasSuffix(x.URN, "/may") {
				armed = false
				e.mustOBS(t, http.MethodPut, "/orders/may", "newer")
			}
			return out, err
		},
	}})
	lister = e.obsLister(t, action)
	e.object(t)
	e.mustOBS(t, http.MethodPut, "/orders/other", "another")
	batch := func() (int, string) { return e.obs(e.user, http.MethodPost, "/orders?delete", batchOf("other", "may")) }
	_, out := batch()
	e.approve(t, out)
	armed = true
	if code, out := batch(); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) || armed {
		t.Fatalf("%d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	for key, want := range map[string]string{"other": "another", "may": "newer"} {
		if code, out := e.obs(e.admin, http.MethodGet, "/orders/"+key, ""); out != want {
			t.Errorf("%s is now %d %s", key, code, out)
		}
	}
}

// A bucket that is made while its delete is looked at is no error of
// WeiStack's.
func TestDeleteOfABucketMadeMeanwhile(t *testing.T) {
	t.Parallel()
	const action = "obs:bucket:deleteBucket"
	var e approvalEnv
	var lister approval.Lister
	armed := false
	e = newApprovalEnvWith(t, `{"id":"r","actions":["`+action+`"]}`, envOptions{plant: map[string]approval.Lister{
		action: func(ctx context.Context, w approval.Where, r approval.Request, x approval.Target) ([]approval.Target, error) {
			out, err := lister(ctx, w, r, x)
			if armed {
				armed = false
				e.mustOBS(t, http.MethodPut, "/orders", "")
			}
			return out, err
		},
	}})
	lister = e.obsLister(t, action)
	for _, tt := range []struct {
		made bool
		want string
	}{{false, approval.ReasonMissing}, {true, approval.CodeUnavailable}} {
		armed = tt.made
		if code, out := e.obs(e.user, http.MethodDelete, "/orders", ""); code != http.StatusForbidden || !strings.Contains(out, tt.want) {
			t.Errorf("made meanwhile %t: %d %s, want 403 %s", tt.made, code, out, tt.want)
		}
	}
	e.mustOBS(t, http.MethodHead, "/orders", "")
}

// The AWS SDKs name the operation in the query of a plain upload.
func TestUploadByAnSDKCanBeApproved(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:putObject"]}`)
	still := e.object(t)
	for _, query := range []string{"x-id=putobject", "x-id=PutObject&x-id=PutObject", "x-id=PutObject&a=b"} {
		if code, out := e.obs(e.user, http.MethodPut, "/orders/may?"+query, "plain text"); code != http.StatusForbidden || !strings.Contains(out, approval.CodeUnavailable) {
			t.Errorf("%s: %d %s, want 403 %s", query, code, out, approval.CodeUnavailable)
		}
	}
	put := func() (int, string) {
		return e.obs(e.user, http.MethodPut, "/orders/may?x-id=PutObject", "plain text")
	}
	code, out := put()
	if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) || !still() {
		t.Fatalf("%d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	e.approve(t, out)
	if code, out := put(); code != http.StatusOK {
		t.Errorf("approved: %d %s", code, out)
	}
	if got := e.mustOBS(t, http.MethodGet, "/orders/may", ""); got != "plain text" {
		t.Errorf("the object is now %q", got)
	}
}

// A person is told how many parts go with the end of an upload.
func TestDroppedPartsAreShown(t *testing.T) {
	t.Parallel()
	for dropped, want := range []string{"8 bytes", "8 bytes, drops 1 other part", "8 bytes, drops 2 other parts"} {
		e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:putObject"]}`)
		e.mustOBS(t, http.MethodPut, "/orders", "")
		upload := "/orders/new?uploadId=" + e.upload(t, "/orders/new")
		etag := e.part(t, upload, "part one")
		for i := range dropped {
			e.mustOBS(t, http.MethodPut, fmt.Sprintf("%s&partNumber=%d", upload, i+2), "more")
		}
		_, _ = e.obs(e.user, http.MethodPost, upload, completion(etag))
		var names []string
		for _, x := range e.waiting(t) {
			names = append(names, x.Name)
		}
		if all := strings.Join(names, "\n") + "\n"; !strings.Contains(all, "1 of its parts, "+want+"\n") || !strings.Contains(all, "nothing: this makes a new object\n") {
			t.Errorf("%d dropped: %q", dropped, names)
		}
	}
}

// A write to an encrypted bucket also uses a key, which its own approval
// lists.
func TestEncryptedCopyCanBeApproved(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:putObject"]}`)
	e.object(t)
	header := []string{"X-Obs-Server-Side-Encryption", "kms", "X-Obs-Copy-Source", "/orders/other"}
	e.mustOBS(t, http.MethodPut, "/orders/other", "another", header[:2]...)
	for asked := 0; ; asked++ {
		code, out := e.obs(e.user, http.MethodPut, "/orders/may", "", header...)
		if code == http.StatusOK {
			break
		}
		if asked == 3 || !strings.Contains(out, approval.CodeNeeded) {
			t.Fatalf("asked %d times: %d %s", asked, code, out)
		}
		e.approve(t, out)
	}
	if got := e.mustOBS(t, http.MethodGet, "/orders/may", ""); got != "another" {
		t.Errorf("the copy reads %q", got)
	}
}

// A write that is refused when its body is already there leaves none, and
// an upload that could not be finished can be, once that is approved.
func TestRefusedWriteLeavesNothing(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"overwrite", "copy over", "copy from", "start an upload", "upload a part", "finish an upload"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			c := obsCases[name]
			method, path, body, still := c.prepare(t, e)
			before := e.bodies(t)
			if tried, why := e.confirms(t, c.checked, method, path, body); !tried || why != "" {
				t.Fatalf("its handler was not the one to refuse: %t %s", tried, why)
			}
			if after := e.bodies(t); after != before {
				t.Errorf("%d bodies, were %d", after, before)
			}
			if !still() {
				t.Error("it was done")
			}
			// What the handler asked for waits. Approved, it is done.
			for _, id := range e.pending(t) {
				e.approve(t, "waiting as "+id+":")
			}
			if code, out := e.call(method, path, body); code/100 != 2 || still() {
				t.Errorf("approved: %d %s", code, out)
			}
		})
	}
}

// bodies counts what is stored of objects and parts.
func (e approvalEnv) bodies(t *testing.T) (n int) {
	t.Helper()
	if err := filepath.WalkDir(e.objects, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// pending are the IDs of the approvals that wait.
func (e approvalEnv) pending(t *testing.T) (ids []string) {
	t.Helper()
	var list struct {
		Approvals []struct{ ID, State string }
	}
	if err := json.Unmarshal([]byte(e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals", "")), &list); err != nil {
		t.Fatal(err)
	}
	for _, a := range list.Approvals {
		if a.State == string(approval.Pending) {
			ids = append(ids, a.ID)
		}
	}
	return ids
}
