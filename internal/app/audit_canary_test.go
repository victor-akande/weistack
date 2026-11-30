package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// The canary test sends secrets WeiStack must never keep, each a unique
// string starting with canaryPrefix, to every route: in every field
// audit.SecretNames lists (at the top level, in an object and in an
// array), in query strings and in the token headers. It then looks for
// the prefix everywhere the audit log can be read or copied to: the
// segment files, GET /_weistack/audit, weistack audit tail, the request
// log and a backup. Secrets WeiStack itself returns (keys, private keys,
// secret values) are collected from the responses and looked for too.
//
// A service's trace PR adds a canaryFlow for its per-operation secret
// paths, in an init function of its own test file:
//
//	func init() {
//		canaryFlows["kms sign"] = func(t *testing.T, c *canaryClient) {
//			c.mustDo(t, http.MethodPost, "/kms/v1.0/"+c.project+"/kms/sign",
//				`{"key_id":"...","message":"`+c.canary()+`"}`, http.StatusOK)
//		}
//	}

const (
	// canaryPrefix starts every secret canary; it must appear nowhere in
	// the audit log or what holds it.
	canaryPrefix = "zqcanary"
	// keptPrefix starts canaries in fields that are not secret, which
	// the log must keep: proof that bodies are kept at all.
	keptPrefix = "zqkept"
	// minObservedSecret is the length below which a secret seen in a
	// response is too short to look for without false matches.
	minObservedSecret = 12
	// minKeptShare: at least one route in this many must keep a stripped
	// request body in the sweep, or the sweep tests nothing.
	minKeptShare = 2
)

// canaryFlow sends requests through c, using c.canary() for every value
// the log must not keep.
type canaryFlow func(t *testing.T, c *canaryClient)

// canaryFlows are the flows TestAuditCanary runs after its sweep of
// every route, by name.
var canaryFlows = map[string]canaryFlow{
	"vpc create keeps its body": func(t *testing.T, c *canaryClient) {
		c.kept = keptPrefix + "-vpc-description"
		c.mustDo(t, http.MethodPost, "/vpc/v1/"+c.project+"/vpcs",
			`{"vpc":{"name":"canary-vpc","cidr":"10.0.0.0/16","description":"`+c.kept+`","password":"`+c.canary()+`"}}`, http.StatusOK)
	},
	"csms secret values": func(t *testing.T, c *canaryClient) {
		base := "/kms/v1/" + c.project + "/secrets"
		c.mustDo(t, http.MethodPost, base, `{"name":"canary-secret","secret_string":"`+c.canary()+`"}`, http.StatusOK)
		c.mustDo(t, http.MethodPost, base+"/canary-secret/versions", `{"secret_string":"`+c.canary()+`"}`, http.StatusOK)
		c.mustDo(t, http.MethodGet, base+"/canary-secret/versions/latest", "", http.StatusOK)
		c.mustDo(t, http.MethodPost, base+"/canary-secret/backup", "", http.StatusOK)
	},
	"kps private keys": func(t *testing.T, c *canaryClient) {
		c.mustDo(t, http.MethodPost, "/kms/v3/"+c.project+"/keypairs", `{"keypair":{"name":"canary-keypair"}}`, http.StatusOK)
	},
}

// canaryClient sends requests to a WeiStack under -iam=enforce, signed
// as its administrator, and collects the secrets the responses carry.
type canaryClient struct {
	inst    *instance
	creds   identity.Credentials
	project string
	// kept is a canaryFlow's non-secret canary the log must keep; ""
	// when the flows set none.
	kept string

	mu       sync.Mutex
	n        int
	observed map[string]bool
}

// canary returns a new secret canary.
func (c *canaryClient) canary() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return canaryPrefix + strconv.Itoa(c.n) + "x"
}

// do sends a request with body as JSON (none when ""), signed by the
// administrator unless unsigned, with extra headers, and returns the
// status and body.
func (c *canaryClient) do(t *testing.T, method, target, body string, unsigned bool, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+c.inst.addr+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	if !unsigned {
		sigcheck.SignSDKHMAC(req, c.creds.AccessKey, c.creds.SecretKey, req.URL.Path, []byte(body), time.Now())
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	c.observe(out)
	return res.StatusCode, string(out)
}

// mustDo is do, signed, failing the test unless the status is want.
func (c *canaryClient) mustDo(t *testing.T, method, target, body string, want int) string {
	t.Helper()
	status, out := c.do(t, method, target, body, false, nil)
	if status != want {
		t.Fatalf("%s %s = %d %s, want %d", method, target, status, out, want)
	}
	return out
}

// observe collects the strings a JSON response holds directly under a
// secret name ("private_key": "..."). An object under one (CSMS's
// "secret" envelope) holds IDs and names, which are no secret.
func (c *canaryClient) observe(body []byte) {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var walk func(v any, secret bool)
	walk = func(v any, secret bool) {
		switch x := v.(type) {
		case string:
			if secret && len(x) >= minObservedSecret && !strings.HasPrefix(x, canaryPrefix) && x != audit.HiddenValue {
				c.observed[x] = true
			}
		case []any:
			for _, e := range x {
				walk(e, secret)
			}
		case map[string]any:
			for k, e := range x {
				walk(e, audit.IsSecretName(k))
			}
		}
	}
	walk(v, false)
}

// canaryBody is a JSON object with a canary in every secret field, at
// the top level, in an object and in an array.
func (c *canaryClient) canaryBody() string {
	fields := func() map[string]string {
		m := map[string]string{}
		for _, n := range audit.SecretNames() {
			m[n] = c.canary()
		}
		return m
	}
	b, err := json.Marshal(map[string]any{"nested": fields(), "list": []any{fields()}})
	if err != nil {
		panic(err)
	}
	top, err := json.Marshal(fields())
	if err != nil {
		panic(err)
	}
	return string(top[:len(top)-1]) + "," + string(b[1:])
}

// canaryQuery is a query string carrying canaries, under names that
// look like credentials.
func (c *canaryClient) canaryQuery() string {
	q := url.Values{}
	for _, k := range []string{"password", "token", "X-Auth-Token", "X-Security-Token", "Signature", "AccessKeyId", "secret"} {
		q.Set(k, c.canary())
	}
	return q.Encode()
}

// TestAuditCanary: no secret sent to or returned by any route reaches
// the audit log, its views, the request log or a backup.
func TestAuditCanary(t *testing.T) {
	t.Parallel()
	checkCanaries(t, canaryFlows)
}

// checkCanaries runs the sweep of every route, then flows, and looks
// for the canaries.
func checkCanaries(t *testing.T, flows map[string]canaryFlow) {
	t.Helper()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"], vars["WEISTACK_LOG_LEVEL"] = "enforce", tls, "debug"
	inst := startInstance(t, vars)
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	c := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}

	// Every route, as probeRoutes finds them.
	type route struct{ service, method, path string }
	var routes []route
	probeRoutes(t, "{}", func(p probe) {
		path := strings.ReplaceAll(p.route, "{project_id}", c.project)
		path = paramRE.ReplaceAllString(strings.ReplaceAll(path, "/*", "/bucket/key"), "p1")
		routes = append(routes, route{p.service, p.method, "/" + p.service + path})
	})
	for _, r := range routes {
		c.do(t, r.method, r.path+"?"+c.canaryQuery(), c.canaryBody(), false, nil)
		c.do(t, r.method, r.path, c.canaryBody(), true, http.Header{"X-Auth-Token": {c.canary()}})
		c.do(t, r.method, r.path, c.canaryBody(), false, http.Header{"X-Security-Token": {c.canary()}})
	}
	names := make([]string, 0, len(flows))
	for name := range flows {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		flows[name](t, c)
	}

	// The admin API's view, newest first, page by page.
	var api bytes.Buffer
	for marker := ""; ; {
		q := "/_weistack/audit?limit=" + strconv.Itoa(audit.MaxQueryLimit)
		if marker != "" {
			q += "&marker=" + marker
		}
		out := c.mustDo(t, http.MethodGet, q, "", http.StatusOK)
		api.WriteString(out)
		var page struct {
			NextMarker string `json:"next_marker"`
		}
		if err := json.Unmarshal([]byte(out), &page); err != nil {
			t.Fatal(err)
		}
		if marker = page.NextMarker; marker == "" {
			break
		}
	}
	// CTS's view: every trace ListTraces shows, reads included, page by
	// page.
	ctsBase := "/cts/v3/" + c.project
	c.mustDo(t, http.MethodPut, ctsBase+"/configuration", `{"is_sync_global_trace":true,"is_support_read_only":true}`, http.StatusNoContent)
	from := strconv.FormatInt(time.Now().Add(-2*time.Hour).UnixMilli(), 10)
	var ctsView bytes.Buffer
	traces := 0
	for next := ""; ; {
		q := ctsBase + "/traces?trace_type=system&limit=200&from=" + from
		if next != "" {
			q += "&next=" + next
		}
		out := c.mustDo(t, http.MethodGet, q, "", http.StatusOK)
		ctsView.WriteString(out)
		var page struct {
			Traces   []json.RawMessage `json:"traces"`
			MetaData struct {
				Marker string `json:"marker"`
			} `json:"meta_data"`
		}
		if err := json.Unmarshal([]byte(out), &page); err != nil {
			t.Fatal(err)
		}
		traces += len(page.Traces)
		if next = page.MetaData.Marker; next == "" {
			break
		}
	}
	if traces == 0 {
		t.Error("CTS ListTraces shows no trace of the sweep")
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	places := map[string][]byte{
		"GET /_weistack/audit": api.Bytes(), "the request log": []byte(inst.stdout.String()),
		"CTS ListTraces": ctsView.Bytes(),
	}
	segs, err := filepath.Glob(filepath.Join(data, auditDir, "*.seg"))
	if err != nil || len(segs) == 0 {
		t.Fatalf("segments: %v, %v", segs, err)
	}
	for _, s := range segs {
		raw, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		places["segment "+filepath.Base(s)] = raw
	}
	last, err := audit.LastSeqIn(filepath.Join(data, auditDir))
	if err != nil {
		t.Fatal(err)
	}
	cmdVars := map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": tls}
	tail := runMain(t, cmdVars, "audit", "tail", "-output", "json", "-n", strconv.FormatUint(last+1, 10))
	if tail.code != exitOK || strings.Count(tail.stdout, "\n") < int(last) {
		t.Fatalf("audit tail: code %d, %d lines for %d events", tail.code, strings.Count(tail.stdout, "\n"), last)
	}
	places["weistack audit tail"] = []byte(tail.stdout)
	// The sweep reaches the stripping: a route whose handler reads the
	// body keeps it, with the canaries hidden.
	kept := 0
	for line := range strings.Lines(tail.stdout) {
		if strings.Contains(line, `"request":"{`) && strings.Contains(line, audit.HiddenValue) {
			kept++
		}
	}
	if kept < len(routes)/minKeptShare {
		t.Errorf("%d events keep a stripped request body, for %d routes: the sweep no longer reaches the handlers", kept, len(routes))
	}
	archive := filepath.Join(t.TempDir(), "canary.tar.gz")
	if _, err := runCommand(t, cmdVars, "backup", archive); err != nil {
		t.Fatal(err)
	}
	places["the backup"] = unpackBackup(t, archive)

	c.mu.Lock()
	observed := make([]string, 0, len(c.observed))
	for s := range c.observed {
		observed = append(observed, s)
	}
	c.mu.Unlock()
	for place, b := range places {
		if i := bytes.Index(b, []byte(canaryPrefix)); i >= 0 {
			t.Errorf("%s holds a canary: …%s…", place, snippet(b, i))
		}
		for _, s := range observed {
			if i := bytes.Index(b, []byte(s)); i >= 0 {
				t.Errorf("%s holds a secret a response returned: …%s…", place, snippet(b, i))
			}
		}
	}

	// The positive control: bodies are kept, stripped.
	if c.kept == "" {
		return
	}
	if !bytes.Contains(places["weistack audit tail"], []byte(c.kept)) {
		t.Errorf("no event keeps the request body holding %q", c.kept)
	}
	evs := auditEvents(t, data, audit.Filter{Operation: "CreateVpc", Limit: audit.MaxQueryLimit})
	found := false
	for _, e := range evs {
		if strings.Contains(e.Request, c.kept) {
			found = true
			if !strings.Contains(e.Request, `"password":"`+audit.HiddenValue+`"`) || e.Response == "" {
				t.Errorf("CreateVpc event: request %s, response %q", e.Request, e.Response)
			}
		}
	}
	if !found {
		t.Errorf("no CreateVpc event keeps its request body: %+v", evs)
	}
	if len(observed) == 0 {
		t.Error("no response returned a secret to look for: the flows no longer reach the services")
	}
}

// unpackBackup returns every file of a backup archive, uncompressed and
// joined.
func unpackBackup(t *testing.T, archive string) []byte {
	t.Helper()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var all bytes.Buffer
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&all, "\n== %s\n", h.Name)
		if _, err := io.Copy(&all, tr); err != nil { //nolint:gosec // a test's own archive
			t.Fatal(err)
		}
		files++
	}
	if files == 0 {
		t.Fatal("the backup holds no files")
	}
	return all.Bytes()
}

// snippet returns the bytes around b[i], for a failure message.
func snippet(b []byte, i int) string {
	const around = 80
	lo, hi := max(0, i-around), min(len(b), i+around)
	return string(b[lo:hi])
}
