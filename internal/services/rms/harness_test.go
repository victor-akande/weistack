package rms

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
)

const (
	testRegion  = "ap-southeast-1"
	testProject = "0123456789abcdef0123456789abcdef"
	otherProj   = "fedcba9876543210fedcba9876543210"
	acctID      = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	otherID     = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	topicURN    = "urn:smn:" + testRegion + ":" + testProject + ":config-changes"
	otherURN    = "urn:smn:" + testRegion + ":" + otherProj + ":theirs"
	base        = "/rms/v1/resource-manager/domains/"
)

var created = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// reporter is a VPC that reports what the test sets.
type reporter struct {
	mu        sync.Mutex
	resources []inventory.Resource
}

func (f *reporter) Name() string      { return "vpc" }
func (f *reporter) Version() string   { return "v1" }
func (f *reporter) Routes(chi.Router) {}

func (f *reporter) set(rs ...inventory.Resource) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resources = rs
}

func (f *reporter) ReportResources(_ context.Context, emit func(inventory.Resource) error) error {
	f.mu.Lock()
	rs := append([]inventory.Resource(nil), f.resources...)
	f.mu.Unlock()
	for _, r := range rs {
		if err := emit(r); err != nil {
			return err
		}
	}
	return nil
}

type fakeBuckets map[string]string // bucket: owner

func (b fakeBuckets) BucketAccount(_ context.Context, name string) (string, bool, error) {
	owner, ok := b[name]
	return owner, ok, nil
}

type fakeTopics map[string][2]string // urn: region, project

func (f fakeTopics) TopicProject(_ context.Context, urn string) (string, string, bool, error) {
	v, ok := f[urn]
	return v[0], v[1], ok, nil
}

type fakeAgencies map[string]string // account/name

func (f fakeAgencies) FindAgency(_ context.Context, account, name string) (string, time.Duration, bool) {
	_, ok := f[account+"/"+name]
	return "agency-id", time.Hour, ok
}

func projectOwner(projectID, _ string) (string, bool) {
	switch projectID {
	case testProject:
		return acctID, true
	case otherProj:
		return otherID, true
	}
	return "", false
}

type env struct {
	srv *server.Server
	vpc *reporter
	svc *Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith is newEnv with the service's Deps changed by opt first.
func newEnvWith(t *testing.T, opt func(*Deps)) *env {
	t.Helper()
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Region = testRegion
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	creds := func() identity.Credentials {
		c, err := identity.NewCredentials()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	dir := identity.NewDirectory(identity.Account{ID: acctID, Name: "weistack"}, creds())
	if err := dir.AddAccount(identity.Account{ID: otherID, Name: "other"}, creds()); err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		Logger: log, Accounts: dir, ProjectOwner: projectOwner, Region: testRegion,
		Buckets:  fakeBuckets{"ours": acctID, "theirs": otherID, "keyless": ""},
		Topics:   fakeTopics{topicURN: {testRegion, testProject}, otherURN: {testRegion, otherProj}},
		Agencies: fakeAgencies{acctID + "/rms_tracker_agency": ""},
	}
	if opt != nil {
		opt(&deps)
	}
	svc, err := New(deps)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	e := &env{vpc: &reporter{}, svc: svc}
	e.srv, err = server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st,
		Engine: lifecycle.New(lifecycle.Options{Delay: time.Hour}), IDs: ids.NewSeeded(1),
		Services: []server.Service{e.vpc, svc}, Directory: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) do(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return e.doWith(t, method, path, body, "")
}

// doWith is do with an X-Language header, when lang is not empty.
func (e *env) doWith(t *testing.T, method, path, body, lang string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	r.Host = "localhost"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if lang != "" {
		r.Header.Set("X-Language", lang)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	out, err := io.ReadAll(w.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return w.Code, out
}

// get calls GET under the primary account and decodes a 200.
func (e *env) get(t *testing.T, path string, dst any) {
	t.Helper()
	code, body := e.do(t, http.MethodGet, base+acctID+path, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	if dst != nil {
		if err := json.Unmarshal(body, dst); err != nil {
			t.Fatalf("GET %s: %v: %s", path, err, body)
		}
	}
}

func (e *env) capture(t *testing.T) {
	t.Helper()
	if code, body := e.do(t, http.MethodPost, "/_weistack/config/capture", ""); code != http.StatusOK {
		t.Fatalf("capture: %d %s", code, body)
	}
}

const trackerBodyJSON = `{
  "channel": {
    "smn": {"region_id": "` + testRegion + `", "project_id": "` + testProject + `", "topic_urn": "` + topicURN + `"},
    "obs": {"bucket_name": "ours", "bucket_prefix": "config", "region_id": "` + testRegion + `"}
  },
  "selector": {"all_supported": true, "resource_types": []},
  "retention_period_in_days": 30,
  "agency_name": "rms_tracker_agency"
}`

func (e *env) enable(t *testing.T) {
	t.Helper()
	if code, body := e.do(t, http.MethodPut, base+acctID+"/tracker-config", trackerBodyJSON); code != http.StatusOK {
		t.Fatalf("PUT tracker-config: %d %s", code, body)
	}
}

// The test inventory: a VPC with an EIP in it, an image no account
// owns, and a VPC of another account.
func vpcRes(name string, tags map[string]string) inventory.Resource {
	return inventory.Resource{
		Type: inventory.VPCs, ID: "vpc-1", Name: name, AccountID: acctID, RegionID: testRegion, ProjectID: testProject,
		Created: created, Updated: created, State: inventory.Succeeded, Tags: tags,
	}
}

func eipRes() inventory.Resource {
	return inventory.Resource{
		Type: inventory.EIPPublicIPs, ID: "eip-1", Name: "web-ip", AccountID: acctID, RegionID: testRegion, ProjectID: testProject,
		Created: created, Updated: created, State: inventory.Succeeded,
		Relations: []inventory.Ref{{Relation: inventory.IsContainedIn, Type: inventory.VPCs, ID: "vpc-1"}},
	}
}

func imageRes() inventory.Resource {
	return inventory.Resource{
		Type: inventory.IMSImages, ID: "image-1", Name: "ubuntu", RegionID: testRegion, ProjectID: testProject,
		Created: created, Updated: created, State: inventory.Succeeded,
	}
}

func foreignRes() inventory.Resource {
	return inventory.Resource{
		Type: inventory.VPCs, ID: "vpc-9", Name: "theirs", AccountID: otherID, RegionID: testRegion, ProjectID: otherProj,
		Created: created, Updated: created, State: inventory.Succeeded,
	}
}

// encodeMarkerRaw encodes a marker that does not name a position.
func encodeMarkerRaw(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s + "...."))
}
