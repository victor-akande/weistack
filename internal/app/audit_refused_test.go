package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/server"
)

// TestAuditNamesTheOperationOfRefusedRequests calls every route with a
// token WeiStack never issued, and checks that each event, refused
// before the service's router ran, still names the operation the route
// serves (#142). The routes whose operation their body or query selects
// (routeOperations, OBS's catch-all) name theirs in the handler, so
// their refusals name none. A create's refusal names the resource its
// body asked for.
func TestAuditNamesTheOperationOfRefusedRequests(t *testing.T) {
	t.Parallel()
	tls := t.TempDir()
	inst := startInstance(t, map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": tls, "WEISTACK_PROJECT_ID": backupProject})
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	c := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}

	want := map[string]string{}  // "service METHOD route" -> operation
	named := map[string]string{} // ... -> the name a create's body asks for
	type call struct{ method, path, body string }
	var calls []call
	probeRoutes(t, "{}", func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		if _, selected := routeOperations[name]; selected || p.service == "obs" {
			return
		}
		path := paramRE.ReplaceAllString(strings.ReplaceAll(p.route, "{project_id}", c.project), "p1")
		if server.NoCredentialsNeeded(p.service, httptest.NewRequest(p.method, path, nil)) {
			if _, open := openRoutes[name]; !open {
				t.Errorf("%s: skipped by NoCredentialsNeeded but not in openRoutes", name)
			}
			return
		}
		want[name] = p.info.Operation()
		body := "{}"
		if tr, ok := actions.LookupTrace(p.info.Draft().AuthzService, p.info.Operation()); ok && tr.RequestName != "" {
			named[name] = "zqname-" + p.info.Operation()
			body = nest(tr.RequestName, named[name])
		}
		calls = append(calls, call{p.method, "/" + p.service + path, body})
	})
	for _, cl := range calls {
		status, _ := c.do(t, cl.method, cl.path, cl.body, true, http.Header{"X-Auth-Token": {"not-a-token"}})
		if status != http.StatusUnauthorized {
			t.Fatalf("%s %s with a bad token = %d, want 401", cl.method, cl.path, status)
		}
	}

	got, gotNames := map[string]string{}, map[string]string{}
	for marker := ""; ; {
		q := "/_weistack/audit?limit=" + strconv.Itoa(audit.MaxQueryLimit)
		if marker != "" {
			q += "&marker=" + marker
		}
		var page struct {
			Events     []audit.Event `json:"events"`
			NextMarker string        `json:"next_marker"`
		}
		if err := json.Unmarshal([]byte(c.mustDo(t, http.MethodGet, q, "", http.StatusOK)), &page); err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			if e.Decision.By != audit.ByAuthentication || e.Op.Route == "" {
				continue
			}
			service, _, _ := strings.Cut(strings.TrimPrefix(e.Op.Path, "/"), "/")
			got[service+" "+e.Op.Method+" "+e.Op.Route] = e.Op.Operation
			gotNames[service+" "+e.Op.Method+" "+e.Op.Route] = e.Op.ResourceName
		}
		if marker = page.NextMarker; marker == "" {
			break
		}
	}
	for name, op := range want {
		g, ok := got[name]
		switch {
		case !ok:
			t.Errorf("%s: the refusal names no route", name)
		case g != op:
			t.Errorf("%s: the refusal names %q, the route serves %q", name, g, op)
		}
	}
	swept := map[string]bool{}
	for _, asked := range named {
		swept[strings.TrimPrefix(asked, "zqname-")] = true
	}
	for _, tr := range actions.Traces() {
		if tr.RequestName != "" && !swept[tr.Operation] {
			t.Errorf("%s %s has a request name, but no route serves it", tr.Service, tr.Operation)
		}
	}
	for name, asked := range named {
		if g := gotNames[name]; g != asked {
			t.Errorf("%s: the refusal names resource %q, the request asked for %q", name, g, asked)
		}
	}
}

// nest returns a JSON object holding value at path ("vpc.name").
func nest(path, value string) string {
	v, _ := json.Marshal(value)
	out := string(v)
	keys := strings.Split(path, ".")
	for i := len(keys) - 1; i >= 0; i-- {
		out = `{"` + keys[i] + `":` + out + `}`
	}
	return out
}
