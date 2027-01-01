package obs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// TestBucketAnswersOnItsOwnRegionsEndpoint: another region's endpoint has
// no such bucket, except to list the buckets and to say where one is (#363).
func TestBucketAnswersOnItsOwnRegionsEndpoint(t *testing.T) {
	t.Parallel()
	const own, other = "obs.af-south-1.myhuaweicloud.com", "obs.ap-southeast-3.myhuaweicloud.com"
	e := newEnv(t)
	at := func(auth, method, host, path, body string) resp {
		t.Helper()
		return e.do(t, req{Method: method, Host: host, Path: path, Auth: auth, Body: body})
	}
	mustStatus(t, at(alice, http.MethodPut, own, "/shop", ""), http.StatusOK)
	mustStatus(t, at(alice, http.MethodPut, own, "/shop/a", "1"), http.StatusOK)
	mustStatus(t, at(alice, http.MethodPut, own, "/a.obs.af-south-1", ""), http.StatusOK)

	for _, tt := range []struct{ method, host, path string }{
		{http.MethodGet, other, "/shop/a"},
		{http.MethodGet, "shop." + other, "/a"},
		{http.MethodPut, "shop." + other, "/b"},
		{http.MethodDelete, other, "/shop/a"},
		{http.MethodGet, other, "/shop"},
		{http.MethodDelete, other, "/shop"},
		{http.MethodGet, other, "/shop?encryption"},
		{http.MethodPost, other, "/shop/b?uploads"},
		{http.MethodGet, "a.obs.af-south-1." + other, "/a"}, // the bucket a.obs.af-south-1
	} {
		res := at(alice, tt.method, tt.host, tt.path, "")
		wantError(t, res, http.StatusNotFound, "NoSuchBucket")
		if hint := res.Header.Get(apierr.HintHeader); !strings.Contains(hint, own) {
			t.Errorf("%s %s%s: hint %q does not name %s", tt.method, tt.host, tt.path, hint, own)
		}
	}
	mustStatus(t, at(alice, http.MethodHead, other, "/shop", ""), http.StatusNotFound)

	// Nor is an object copied from there.
	mustStatus(t, at(alice, http.MethodPut, other, "/copies", ""), http.StatusOK)
	copied := func(host string) resp {
		t.Helper()
		return e.do(t, req{Method: http.MethodPut, Host: host, Path: "/copies/a", Auth: alice, Headers: map[string]string{"x-obs-copy-source": "/shop/a"}})
	}
	wantError(t, copied(other), http.StatusNotFound, "NoSuchBucket")
	mustStatus(t, copied("obs.localhost"), http.StatusOK)

	// Another account does not learn where the bucket is.
	res := at(bob, http.MethodGet, other, "/shop/a", "")
	wantError(t, res, http.StatusNotFound, "NoSuchBucket")
	if hint := res.Header.Get(apierr.HintHeader); hint != "" {
		t.Errorf("another account's hint = %q, want none", hint)
	}

	for _, ok := range []struct{ host, path, want string }{
		{own, "/shop/a", "1"},
		{"shop." + own, "/a", "1"},
		{"obs.localhost:8780", "/shop/a", "1"}, // names no region
		{"shop.obs.localhost", "/a", "1"},
		{"shop.obs.myhuaweicloud.com", "/a", "1"},
		{other, "/shop?location", "af-south-1"},
		{other, "/", "<Name>shop</Name>"},
	} {
		if res := mustStatus(t, at(alice, http.MethodGet, ok.host, ok.path, ""), http.StatusOK); !strings.Contains(res.Body, ok.want) {
			t.Errorf("GET %s%s = %q, want %q in it", ok.host, ok.path, res.Body, ok.want)
		}
	}
}

// TestServicePortServesEveryRegionsBuckets: a -service-ports listener
// ignores the region in the host, so a bucket made there is used there.
func TestServicePortServesEveryRegionsBuckets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, tt := range []struct{ method, region string }{
		{http.MethodPut, "af-south-1"}, {http.MethodHead, "af-south-1"}, {http.MethodHead, testRegion}, {http.MethodHead, "eu-west-101"},
	} {
		r := httptest.NewRequest(tt.method, "/shop", nil)
		r.Host = "obs." + tt.region + ".myhuaweicloud.com:9000"
		r.Header.Set("Authorization", alice)
		w := httptest.NewRecorder()
		e.svc.serve(w, r.WithContext(reqctx.With(r.Context(), &reqctx.Info{Region: testRegion})))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", tt.method, r.Host, w.Code, w.Body)
		}
	}
}
