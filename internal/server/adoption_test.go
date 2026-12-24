package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/adoption"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// fakeBuckets adopts any bucket but "gone" and "taken".
type fakeBuckets struct {
	got      []adoption.Request
	previews int
	adopted  int
}

func (f *fakeBuckets) PreviewAdoption(_ context.Context, names []string) ([]adoption.Bucket, error) {
	f.previews++
	out := []adoption.Bucket{}
	for _, name := range names {
		out = append(out, adoption.Bucket{Name: name, Status: adoption.WouldAdopt})
	}
	return out, nil
}

func (f *fakeBuckets) AdoptBuckets(_ context.Context, req adoption.Request) ([]adoption.Bucket, error) {
	f.got = append(f.got, req)
	out := []adoption.Bucket{}
	for _, name := range req.Buckets {
		switch name {
		case "gone":
			return nil, fmt.Errorf("%w: %q", adoption.ErrNotFound, name)
		case "taken":
			return nil, fmt.Errorf("%w: %q", adoption.ErrRefused, name)
		}
		out = append(out, adoption.Bucket{
			Name: name, Status: adoption.Adopted, Owner: "anonymous", Region: "ap-southeast-1", Created: enforceNow,
			AdoptedBy: req.Account, AdoptedAt: &enforceNow,
		})
	}
	if len(out) > 0 {
		if err := req.Announce(out); err != nil {
			return nil, err
		}
	}
	f.adopted += len(out)
	return out, nil
}

func newAdoptionEnv(t *testing.T, mode string) (*auditEnv, *fakeBuckets) {
	t.Helper()
	fake := &fakeBuckets{}
	return newAuditEnv(t, mode, func(o *Options) { o.Buckets = fake }), fake
}

func postAdopt(e *auditEnv, body, ak, sk string) *httptest.ResponseRecorder {
	r := request(http.MethodPost, "http://localhost/_weistack/obs/adopt", body)
	if ak != "" {
		sigcheck.SignSDKHMAC(r, ak, sk, r.URL.Path, []byte(body), enforceNow)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w
}

func TestAdoptBuckets(t *testing.T) {
	t.Parallel()
	e, fake := newAdoptionEnv(t, config.IAMEnforce)
	admin := func(body string) *httptest.ResponseRecorder {
		return postAdopt(e, body, enforceAdmin.AccessKey, enforceAdmin.SecretKey)
	}

	if w := admin(`{"buckets":["a"],"dry_run":true}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dry_run":true`) {
		t.Fatalf("dry run = %d %s", w.Code, w.Body)
	}
	if evs := e.sink.systemEvents("bucket.adopting"); len(evs) != 0 {
		t.Errorf("a dry run recorded %+v", evs)
	}
	if w := admin(`{"buckets":["a","b"]}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"adopted_by":"`+enforceAccount.ID+`"`) {
		t.Fatalf("adopting = %d %s", w.Code, w.Body)
	}
	request := e.sink.last(t)
	if request.Op.Operation != "AdoptBuckets" || !request.Actor.Verified || request.Actor.AccessKeyID != enforceAdmin.AccessKey {
		t.Errorf("the request's event = %+v", request)
	}
	evs := e.sink.systemEvents("bucket.adopting")
	if len(evs) != 2 || evs[1].Op.ResourceID != "b" || evs[1].AccountID != enforceAccount.ID ||
		evs[1].Links.Origin == "" || evs[1].Links.Origin != request.Links.RequestID {
		t.Errorf("bucket.adopting = %+v", evs)
	}

	calls := len(fake.got)
	for _, body := range []string{``, `{}`, `{"buckets":[]}`, `{"dry_run":true}`, `{"buckets":["a"],"all":true}`, `{"all":true,"dryrun":true}`, `{"all":true} {}`, `[]`} {
		if w := admin(body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "WeiStack.0400") {
			t.Errorf("body %q = %d %s, want 400", body, w.Code, w.Body)
		}
	}
	if len(fake.got) != calls {
		t.Errorf("a refused body reached OBS: %+v", fake.got[calls:])
	}
	if w := admin(`{"buckets":["gone"]}`); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "WeiStack.0404") {
		t.Errorf("a missing bucket = %d %s", w.Code, w.Body)
	}
	if w := admin(`{"buckets":["taken"]}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "WeiStack.0409") {
		t.Errorf("a bucket that cannot be adopted = %d %s", w.Code, w.Body)
	}
}

// Only the administrator's permanent key adopts, and only in enforce mode.
func TestAdoptBucketsNeedsTheAdministrator(t *testing.T) {
	t.Parallel()
	const body, secret = `{"all":true}`, "0123456789abcdef"
	e, fake := newAdoptionEnv(t, config.IAMEnforce)
	other := identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: "partner"}
	if err := e.srv.dir.AddAccount(other, identity.Credentials{AccessKey: "PARTNERKEY0000000000", SecretKey: secret}); err != nil {
		t.Fatal(err)
	}
	primary := enforceAccount.ID
	for ak, p := range map[string]identity.Principal{
		"AGENCYKEY00000000000": {AccountID: primary, AgencyID: "a", AgencyName: "weistack-agent-bot", SessionName: "s", Temporary: true},
		"TEMPADMIN00000000000": {AccountID: primary, Admin: true, Temporary: true},
		"NARROWADMIN000000000": {AccountID: primary, Admin: true, Session: &identity.Session{}},
		"DERIVEDADMIN00000000": {AccountID: primary, Admin: true, Via: &identity.Lineage{}},
		"ELSEWHEREADMIN000000": {AccountID: other.ID, Admin: true},
		"ADMINASAGENCY0000000": {AccountID: primary, Admin: true, AgencyID: "a"},
	} {
		if err := e.srv.dir.Register(ak, p, secret); err != nil {
			t.Fatal(err)
		}
		if w := postAdopt(e, body, ak, secret); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "WeiStack.0403") {
			t.Errorf("%s = %d %s, want 403", ak, w.Code, w.Body)
		}
		if ev := e.sink.last(t); ev.Decision.Outcome != audit.OutcomeDenied {
			t.Errorf("%s: decision %+v", ak, ev.Decision)
		}
	}
	for _, c := range [][3]string{
		{"PARTNERKEY0000000000", secret, "WeiStack.0403"}, // another account's root user
		{userKey, userSecret, "WeiStack.0403"},
		{"", "", "APIGW.0305"},
		{enforceAdmin.AccessKey, "wrong", "APIGW.0301"},
	} {
		if w := postAdopt(e, body, c[0], c[1]); !strings.Contains(w.Body.String(), c[2]) {
			t.Errorf("key %q = %d %s, want %s", c[0], w.Code, w.Body, c[2])
		}
	}

	accept, fakeAccept := newAdoptionEnv(t, config.IAMAccept)
	for _, ak := range []string{"", enforceAdmin.AccessKey} {
		if w := postAdopt(accept, `{"all":true,"dry_run":true}`, ak, enforceAdmin.SecretKey); w.Code != http.StatusOK {
			t.Errorf("accept mode, key %q: dry run = %d %s", ak, w.Code, w.Body)
		}
		w := postAdopt(accept, body, ak, enforceAdmin.SecretKey)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "WeiStack.0409") {
			t.Errorf("accept mode, key %q = %d %s, want 409", ak, w.Code, w.Body)
		}
	}
	if n := len(fake.got) + len(fakeAccept.got); n != 0 {
		t.Errorf("%d refused requests reached OBS", n)
	}
}

// flakySink stops recording at a system event, or only when flushed, as
// a log whose disk fills up does.
type flakySink struct {
	*capture
	failAt  int // the system event that fails, from 1; 0 is none
	flushes error
	n       int
}

var errDiskFull = errors.New("the disk is full")

func (f *flakySink) Record(ctx context.Context, e audit.Event) error {
	if e.Kind == audit.KindSystem {
		if f.n++; f.n == f.failAt {
			return errDiskFull
		}
	}
	return f.capture.Record(ctx, e)
}

func (f *flakySink) Flush(context.Context) error { return f.flushes }

// An adoption whose events cannot all be recorded adopts nothing and
// never answers 200; a dry run still answers.
func TestAdoptBucketsNeedsTheAuditLog(t *testing.T) {
	t.Parallel()
	for name, sink := range map[string]*flakySink{
		"failed before":      {capture: &capture{err: errDiskFull}},
		"the first event":    {capture: &capture{}, failAt: 1},
		"the second event":   {capture: &capture{}, failAt: 2},
		"writing the events": {capture: &capture{}, flushes: errDiskFull},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeBuckets{}
			e := newAuditEnv(t, config.IAMEnforce, func(o *Options) { o.Buckets, o.Audit = fake, sink })
			w := postAdopt(e, `{"buckets":["a","b"]}`, enforceAdmin.AccessKey, enforceAdmin.SecretKey)
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "WeiStack.0503") || fake.adopted != 0 {
				t.Errorf("adopting = %d %s, %d adopted", w.Code, w.Body, fake.adopted)
			}
			if w := postAdopt(e, `{"all":true,"dry_run":true}`, enforceAdmin.AccessKey, enforceAdmin.SecretKey); w.Code != http.StatusOK {
				t.Errorf("dry run = %d %s", w.Code, w.Body)
			}
		})
	}
}
