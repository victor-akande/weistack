package app

import (
	"crypto/md5" //nolint:gosec // OBS's batch delete requires a Content-MD5.
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// routeContract is what a route must declare: which operation it is, the
// action Huawei documents for it, the resource that action is checked
// on, whether it writes, and the tag condition keys it supplies.
//
// TestEveryRouteIsAuthorized shows that a route has a check. The
// contract says which check it must be, from a source other than the
// code, so that a route given a sibling's action fails.
type routeContract struct {
	// route is the service, method and path pattern.
	route string
	// op is the operation the route names before authorizing.
	op string
	// actions are the actions the route may check, separated by spaces
	// and sorted: several when the body chooses, "" when none is needed.
	actions string
	// resources are the resources named to the policy check, as
	// type=where, in order: {vpc_id} is that path parameter, body.key_id
	// that body field, and * every resource of the type, as for a list or
	// a resource not made yet. "" is none. unsettled marks a route whose
	// resource comes from the body or from stored state, which a probe
	// does not reach: TestResourceScopes tries those on real resources,
	// which it must cover.
	resources string
	// write is true for an operation Huawei lists as writing (access
	// level Write, Tagging or Permission_management), which is audited
	// as a write trace.
	write bool
	// tagKeys are the tag condition keys the actions supply, of
	// ResourceTag, RequestTag and TagKeys.
	tagKeys string
	// page is the page the actions were read on, under
	// https://support.huaweicloud.com/intl/en-us/ with .html added. ""
	// marks an unverified entry: no page read names the route's action,
	// or the pages do not agree, and the entry only records what
	// WeiStack does.
	page string
}

// unsettled is routeContract.resources for a route whose resource a probe
// does not reach.
const unsettled = "?"

// The entries not checked against Huawei's pages. A change that adds one
// changes a number here, so the gap cannot grow unnoticed.
const (
	unverifiedRoutes = 36 // no page: see routeContract.page
	unsettledRoutes  = 80 // resource not compared here: see routeContract.resources
)

// contractKey is the key ID the probe's body names, for KMS's routes.
const contractKey = "0d0466b0-ac9e-4ee5-8a5c-08b5ee2e5ab3"

// contractBody is the probe's body.
const contractBody = `{"key_id":"` + contractKey + `"}`

// contractParam is the value the probe gives a path parameter: one that
// names the parameter, so that a denial shows which one was resolved.
func contractParam(name string) string { return "param-" + name }

// denialSealer keeps the last denial's explanation instead of sealing it.
type denialSealer struct{ last string }

func (s *denialSealer) Seal(secret, _ string) ([]byte, error) {
	s.last = secret
	return []byte("sealed"), nil
}

func (s *denialSealer) Open([]byte, string) (string, error) { return "", nil }

// take returns the resources of the last denial and forgets it.
func (s *denialSealer) take(t *testing.T) []string {
	t.Helper()
	if s.last == "" {
		return nil
	}
	var e struct {
		Context struct {
			Resources []string `json:"resources"`
		} `json:"context"`
	}
	if err := json.Unmarshal([]byte(s.last), &e); err != nil {
		t.Fatalf("denial %s: %v", s.last, err)
	}
	s.last = ""
	return e.Context.Resources
}

// contractResources writes URNs in routeContract.resources's form.
func contractResources(t *testing.T, urns []string) string {
	t.Helper()
	out := make([]string, 0, len(urns))
	for _, s := range urns {
		u, ok := authz.ParseURN(s)
		if !ok {
			t.Fatalf("malformed resource name %q", s)
		}
		parts := strings.Split(u.Path, "/")
		for i, p := range parts {
			if name, ok := strings.CutPrefix(p, contractParam("")); ok {
				parts[i] = "{" + name + "}"
			}
		}
		where := strings.Join(parts, "/")
		if where == contractKey {
			where = "body.key_id"
		}
		out = append(out, u.Type+"="+where)
	}
	return strings.Join(out, " ")
}

// contractTagKeys are the tag keys the named actions supply.
func contractTagKeys(names []string) string {
	var res, req, keys bool
	for _, n := range names {
		k := actions.TagKeysOf(n)
		res, req, keys = res || len(k.ResourceTag) > 0, req || k.RequestTag, keys || k.Keys
	}
	var out []string
	for _, k := range []struct {
		on   bool
		name string
	}{{res, "ResourceTag"}, {req, "RequestTag"}, {keys, "TagKeys"}} {
		if k.on {
			out = append(out, k.name)
		}
	}
	return strings.Join(out, " ")
}

// TestRouteContracts compares every route with its entry in
// routeContracts: a route without one, an entry without a route, and any
// difference between the two fail.
func TestRouteContracts(t *testing.T) {
	contracts := make(map[string]routeContract, len(routeContracts))
	unverified, unsettledCount := 0, 0
	for _, c := range routeContracts {
		if _, dup := contracts[c.route]; dup {
			t.Errorf("%s: two contracts", c.route)
		}
		contracts[c.route] = c
		if c.page == "" {
			unverified++
		}
		if c.resources == unsettled {
			unsettledCount++
		}
	}
	if unverified != unverifiedRoutes || unsettledCount != unsettledRoutes {
		t.Errorf("%d contracts are unverified and %d have unsettled resources; the constants say %d and %d",
			unverified, unsettledCount, unverifiedRoutes, unsettledRoutes)
	}
	t.Logf("%d routes: %d actions verified against a page, %d unverified; %d resources compared, %d unsettled",
		len(contracts), len(contracts)-unverified, unverified, len(contracts)-unsettledCount, unsettledCount)

	// Without a gate, a route records every action it declares, also
	// one its handler checks.
	seen := map[string]bool{}
	probeRoutesWith(t, probeOptions{body: contractBody, param: contractParam}, func(p probe) {
		if p.service == "obs" {
			return // one catch-all route: TestOBSContracts
		}
		name := p.service + " " + p.method + " " + p.route
		seen[name] = true
		c, ok := contracts[name]
		if !ok {
			t.Errorf("%s: no contract; add one to routeContracts, with its action from Huawei's page", name)
			return
		}
		declared := slices.Clone(p.info.Draft().Actions)
		slices.Sort(declared)
		if a := ownOnly[name]; a != "" && slices.Equal(declared, []string{a}) {
			declared = nil // no permission: see ownOnly
		}
		if got := strings.Join(slices.Compact(declared), " "); got != c.actions {
			t.Errorf("%s: declares %q, contract %q (%s)", name, got, c.actions, c.page)
		}
		if got := p.info.Operation(); got != c.op {
			t.Errorf("%s: operation %q, contract %q", name, got, c.op)
		}
		if got := contractTagKeys(declared); got != c.tagKeys {
			t.Errorf("%s: supplies tag keys %q, contract %q", name, got, c.tagKeys)
		}
		ops := []string{c.op}
		if more, ok := routeOperations[name]; ok {
			ops = more
		}
		for _, op := range ops {
			if tr, ok := actions.LookupTrace(p.info.Draft().AuthzService, op); !ok || tr.ReadOnly == c.write {
				t.Errorf("%s: %s is traced %v as read-only %v, contract write %v", name, op, ok, tr.ReadOnly, c.write)
			}
		}
	})
	for name := range contracts {
		if !seen[name] {
			t.Errorf("contract for %q, which does not exist", name)
		}
	}

	// With a gate that refuses, the denial names what was really checked.
	sealer := &denialSealer{}
	probeRoutesWith(t, probeOptions{body: contractBody, param: contractParam, grants: noGrants{}, sealer: sealer}, func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		denied := sealer.take(t)
		c, ok := contracts[name]
		if !ok {
			return
		}
		allowed := strings.Fields(c.actions)
		for _, a := range p.gate.Checked() {
			if !slices.Contains(allowed, a) {
				t.Errorf("%s: checked %s, contract %q", name, a, c.actions)
			}
		}
		if got := contractResources(t, denied); c.resources != unsettled && got != c.resources {
			t.Errorf("%s: checked on %q, contract %q", name, got, c.resources)
		}
	})
}

// obsContract is the contract of one OBS operation: OBS serves every
// request through one route, and the method, path, query and headers
// choose the operation.
type obsContract struct {
	op, method, target string
	// copySource is the x-obs-copy-source header.
	copySource string
	body       string
	// action was read in the API table of
	// usermanual-permissions/iam_11_0011.
	action   string
	resource string
	write    bool
	// unverified marks an operation the table has no row for, or whose
	// row does not settle the action: the action only records what WeiStack
	// checks.
	unverified bool
}

// unverifiedOBSOperations counts the entries marked unverified. Two of
// them, PostObject and CopyPart, answer 501 and check nothing.
const unverifiedOBSOperations = 6

// obsContracts are the operations OBS serves.
var obsContracts = []obsContract{
	{op: "ListBuckets", method: http.MethodGet, target: "/", action: "obs:bucket:listAllMyBuckets", resource: "bucket=*"},
	{op: "CreateBucket", method: http.MethodPut, target: "/bucket", action: "obs:bucket:createBucket", resource: "bucket=bucket", write: true},
	{op: "HeadBucket", method: http.MethodHead, target: "/bucket", action: "obs:bucket:headBucket", resource: "bucket=bucket"},
	{op: "DeleteBucket", method: http.MethodDelete, target: "/bucket", action: "obs:bucket:deleteBucket", resource: "bucket=bucket", write: true},
	{op: "GetBucketLocation", method: http.MethodGet, target: "/bucket?location", action: "obs:bucket:getBucketLocation", resource: "bucket=bucket"},
	{op: "ListObjects", method: http.MethodGet, target: "/bucket", action: "obs:bucket:listBucket", resource: "bucket=bucket"},
	{op: "ListObjectsV2", method: http.MethodGet, target: "/bucket?list-type=2", action: "obs:bucket:listBucket", resource: "bucket=bucket"},
	{op: "ListMultipartUploads", method: http.MethodGet, target: "/bucket?uploads", action: "obs:bucket:listBucketMultipartUploads", resource: "bucket=bucket"},
	{op: "PutBucketEncryption", method: http.MethodPut, target: "/bucket?encryption", action: "obs:bucket:putEncryptionConfiguration", resource: "bucket=bucket", write: true},
	{op: "DeleteBucketEncryption", method: http.MethodDelete, target: "/bucket?encryption", action: "obs:bucket:putEncryptionConfiguration", resource: "bucket=bucket", write: true},
	{op: "GetBucket?encryption", method: http.MethodGet, target: "/bucket?encryption", action: "obs:bucket:getEncryptionConfiguration", resource: "bucket=bucket"},
	{op: "GetBucket?acl", method: http.MethodGet, target: "/bucket?acl", action: "obs:bucket:getBucketAcl", resource: "bucket=bucket"},
	{op: "GetBucket?policy", method: http.MethodGet, target: "/bucket?policy", action: "obs:bucket:getBucketPolicy", resource: "bucket=bucket"},
	{op: "GetBucket?lifecycle", method: http.MethodGet, target: "/bucket?lifecycle", action: "obs:bucket:getLifecycleConfiguration", resource: "bucket=bucket"},
	{op: "GetBucket?cors", method: http.MethodGet, target: "/bucket?cors", action: "obs:bucket:getBucketCORS", resource: "bucket=bucket"},
	{op: "GetBucket?tagging", method: http.MethodGet, target: "/bucket?tagging", action: "obs:bucket:getBucketTagging", resource: "bucket=bucket"},
	{op: "GetBucket?website", method: http.MethodGet, target: "/bucket?website", action: "obs:bucket:getBucketWebsite", resource: "bucket=bucket"},
	{op: "GetBucket?versioning", method: http.MethodGet, target: "/bucket?versioning", action: "obs:bucket:getBucketVersioning", resource: "bucket=bucket"},
	{op: "GetBucket?logging", method: http.MethodGet, target: "/bucket?logging", action: "obs:bucket:getBucketLogging", resource: "bucket=bucket"},
	{op: "GetBucket?quota", method: http.MethodGet, target: "/bucket?quota", action: "obs:bucket:getBucketQuota", resource: "bucket=bucket"},
	{op: "GetBucket?customdomain", method: http.MethodGet, target: "/bucket?customdomain", action: "obs:bucket:getBucketCustomDomainConfiguration", resource: "bucket=bucket"},
	{op: "GetBucket?storageClass", method: http.MethodGet, target: "/bucket?storageClass", action: "obs:bucket:headBucket", resource: "bucket=bucket", unverified: true},
	{op: "GetBucket?storagePolicy", method: http.MethodGet, target: "/bucket?storagePolicy", action: "obs:bucket:getBucketStoragePolicy", resource: "bucket=bucket", unverified: true},
	{op: "GetBucket?notification", method: http.MethodGet, target: "/bucket?notification", action: "obs:bucket:headBucket", resource: "bucket=bucket", unverified: true},
	{op: "GetBucket?requestPayment", method: http.MethodGet, target: "/bucket?requestPayment", action: "obs:bucket:headBucket", resource: "bucket=bucket", unverified: true},
	{op: "GetBucket?storageinfo", method: http.MethodGet, target: "/bucket?storageinfo", action: "obs:bucket:getBucketStorage", resource: "bucket=bucket"},
	{op: "PutObject", method: http.MethodPut, target: "/bucket/key", action: "obs:object:putObject", resource: "object=bucket/key", write: true},
	{op: "CopyObject", method: http.MethodPut, target: "/bucket/key", copySource: "/other/source", action: "obs:object:putObject", resource: "object=bucket/key", write: true},
	{op: "PostObject", method: http.MethodPost, target: "/bucket", write: true, unverified: true},
	{op: "GetObject", method: http.MethodGet, target: "/bucket/key", action: "obs:object:getObject", resource: "object=bucket/key"},
	{op: "HeadObject", method: http.MethodHead, target: "/bucket/key", action: "obs:object:getObject", resource: "object=bucket/key"},
	{op: "DeleteObject", method: http.MethodDelete, target: "/bucket/key", action: "obs:object:deleteObject", resource: "object=bucket/key", write: true},
	{op: "DeleteObjects", method: http.MethodPost, target: "/bucket?delete", body: "<Delete><Object><Key>key</Key></Object></Delete>", action: "obs:object:deleteObject", resource: "object=bucket/key", write: true},
	{op: "InitiateMultipartUpload", method: http.MethodPost, target: "/bucket/key?uploads", action: "obs:object:putObject", resource: "object=bucket/key", write: true},
	{op: "UploadPart", method: http.MethodPut, target: "/bucket/key?partNumber=1&uploadId=u", action: "obs:object:putObject", resource: "object=bucket/key", write: true},
	{op: "CopyPart", method: http.MethodPut, target: "/bucket/key?partNumber=1&uploadId=u", copySource: "/other/source", write: true, unverified: true},
	{op: "CompleteMultipartUpload", method: http.MethodPost, target: "/bucket/key?uploadId=u", action: "obs:object:putObject", resource: "object=bucket/key", write: true},
	{op: "AbortMultipartUpload", method: http.MethodDelete, target: "/bucket/key?uploadId=u", action: "obs:object:abortMultipartUpload", resource: "object=bucket/key", write: true},
	{op: "ListParts", method: http.MethodGet, target: "/bucket/key?uploadId=u", action: "obs:object:listMultipartUploadParts", resource: "object=bucket/key"},
}

// TestOBSContracts calls each OBS operation as a principal without
// permissions and compares what it was checked for with its contract.
func TestOBSContracts(t *testing.T) {
	b := newRouteBench(t, noGrants{})
	r := b.routes[slices.IndexFunc(b.routes, func(mr benchRoute) bool { return mr.service == "obs" })].router
	// DeleteObjects checks each key, once it has found the bucket.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/bucket", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("creating the bucket: %d %s", w.Code, w.Body)
	}

	unverified := 0
	seen := map[string]bool{}
	for _, c := range obsContracts {
		if seen[c.op] {
			t.Errorf("%s: two contracts", c.op)
		}
		seen[c.op] = true
		sealer := &denialSealer{}
		gate := authz.NewGate(authz.GateOptions{
			Principal: b.principal,
			Account:   b.account.ID, Provider: b.grants, Sealer: sealer, Log: b.log,
		})
		req := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
		if c.body != "" {
			sum := md5.Sum([]byte(c.body)) //nolint:gosec // OBS's batch delete requires a Content-MD5.
			req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
		}
		if c.copySource != "" {
			req.Header.Set("x-obs-copy-source", c.copySource)
		}
		info := &reqctx.Info{RequestID: "r", Service: "obs", Region: b.region}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(authz.WithGate(reqctx.With(req.Context(), info), gate)))

		if got := info.Operation(); got != c.op {
			t.Errorf("%s %s: operation %q, contract %q", c.method, c.target, got, c.op)
		}
		if tr, ok := actions.LookupTrace("obs", c.op); !ok || tr.ReadOnly == c.write {
			t.Errorf("%s: traced %v as read-only %v, contract write %v", c.op, ok, tr.ReadOnly, c.write)
		}
		if got := contractResources(t, sealer.take(t)); got != c.resource {
			t.Errorf("%s: checked on %q, contract %q", c.op, got, c.resource)
		}
		if c.unverified {
			unverified++
		}
		if got := strings.Join(gate.Checked(), " "); got != c.action {
			t.Errorf("%s: checked %q, contract %q", c.op, got, c.action)
		}
	}
	if unverified != unverifiedOBSOperations {
		t.Errorf("%d operations are unverified, the constant says %d", unverified, unverifiedOBSOperations)
	}
	t.Logf("%d OBS operations: %d actions verified against a page, %d unverified", len(obsContracts), len(obsContracts)-unverified, unverified)
	for _, op := range routeOperations["obs GET /*"] {
		if !seen[op] {
			t.Errorf("%s: no contract; add one to obsContracts, with its action from Huawei's page", op)
		}
		delete(seen, op)
	}
	for op := range seen {
		t.Errorf("contract for the OBS operation %q, which is not served", op)
	}
}
