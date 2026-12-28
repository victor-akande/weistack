package app

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/mcp"
)

// catalogueGaps are the routes the operation catalogue leaves out: they
// name their operation in their handler, from the request, so no route
// table can say which they are. docs/agents.md lists them.
var catalogueGaps = map[string]bool{
	"obs": true, // every OBS operation: S3-style, one catch-all route
}

var catalogueParamRE = regexp.MustCompile(`\{([a-zA-Z0-9_]+)(:[^}]*)?\}`)

// TestOperationCatalogueCoversEveryRoute checks that every route `weistack
// mcp` can call is in GET /_weistack/operations, with the operation and
// the IAM actions its route checks.
func TestOperationCatalogueCoversEveryRoute(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": t.TempDir()})
	res, err := http.Get("http://" + inst.addr + "/_weistack/operations") //nolint:noctx // a test against a local instance
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("operations without credentials = %d %s", res.StatusCode, raw)
	}
	var cat mcp.Catalogue
	if err := json.Unmarshal(raw, &cat); err != nil {
		t.Fatal(err)
	}
	if cat.IAM != "enforce" || cat.Region == "" {
		t.Errorf("catalogue iam %q region %q", cat.IAM, cat.Region)
	}
	byRoute := map[string]mcp.Operation{}
	for _, op := range cat.Operations {
		key := op.Method + " " + op.Path
		if _, dup := byRoute[key]; dup {
			t.Errorf("%s is in the catalogue twice", key)
		}
		byRoute[key] = op
	}

	probed := 0
	probeRoutes(t, "{}", func(p probe) {
		if catalogueGaps[p.service] {
			return
		}
		probed++
		key := p.method + " /" + p.service + catalogueParamRE.ReplaceAllString(p.route, "{$1}")
		op, ok := byRoute[key]
		if !ok {
			t.Errorf("%s (%s) is not in the catalogue", key, p.info.Operation())
			return
		}
		if op.Operation != p.info.Operation() {
			t.Errorf("%s: catalogue says %s, the route runs %s", key, op.Operation, p.info.Operation())
		}
		// Every action the route checked is in the catalogue, which also
		// names those a different body would check (#221).
		for _, a := range p.info.Draft().Actions {
			if !slices.Contains(op.Actions, a) {
				t.Errorf("%s: catalogue actions %v, the route checks %s", key, op.Actions, a)
			}
		}
	})
	t.Logf("probed %d routes, catalogue has %d", probed, len(byRoute))
	if probed == 0 || len(byRoute) != probed {
		t.Errorf("probed %d routes, catalogue has %d", probed, len(byRoute))
	}
}

// noActionOperations change something yet check no IAM action of their
// own.
var noActionOperations = map[string]bool{
	"cts.UpdateConfiguration": true, // its API page: no permission needed
	// A user's own token, password and information.
	"iam.KeystoneCreateUserToken":    true,
	"iam.KeystoneUpdateUserPassword": true,
	"iam.UpdateUserInformation":      true,
	// The links in a subscription's confirmation message.
	"smn.ConfirmSubscription":     true,
	"smn.UnsubscribeSubscription": true,
}

// TestCatalogueNamesEveryActionOfARoute checks that every operation that
// changes something names the IAM actions it checks, including routes
// whose body picks the action (#221), and that an agent's search finds
// them by those actions' words.
func TestCatalogueNamesEveryActionOfARoute(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": t.TempDir()})
	res, err := http.Get("http://" + inst.addr + "/_weistack/operations") //nolint:noctx // a test against a local instance
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var cat mcp.Catalogue
	if err := json.NewDecoder(res.Body).Decode(&cat); err != nil {
		t.Fatal(err)
	}
	for _, op := range cat.Operations {
		if !op.ReadOnly && len(op.Actions) == 0 && !noActionOperations[op.Service+"."+op.Operation] {
			t.Errorf("%s %s (%s) names no IAM action", op.Method, op.Path, op.Operation)
		}
	}
	for query, want := range map[string]string{
		"reboot": "BatchAction", "reboot server": "BatchAction", "start server": "BatchAction",
		"stop server": "BatchAction", "restart instance": "InstanceAction",
		// C-044-3: the words run together are the name, plural or not.
		"create server": "CreateServers", "list vpc": "ListVpcs", "create vpc": "CreateVpc",
		// Everyday words for what the catalogue calls something else.
		"delete database": "DeleteInstance", "list databases": "ListInstances", "create mysql": "CreateInstance",
		"create postgres": "CreateInstance", "delete db": "DeleteInstance", "delete postgresql": "DeleteInstance",
		"restart database": "InstanceAction", "database backup": "CreateManualBackup",
		"delete disk": "DeleteVolume", "list disks": "ListVolumes", "attach disk": "AttachServerVolume",
		"create vm": "CreateServers", "delete virtual machines": "DeleteServers",
		"create network": "CreateVpc", "create firewall": "CreateSecurityGroup", "create elastic ip": "CreatePublicip",
		"delete network": "DeleteVpc", "list networks": "ListVpcs",
	} {
		got := []string{}
		for _, op := range cat.Search(query) {
			got = append(got, op.Operation)
		}
		if len(got) == 0 || got[0] != want {
			t.Errorf("search %q = %v, want %s first", query, got, want)
		}
	}
}

// actionBodies pick each action of the routes whose body chooses it
// (C-044-4): every action a route checks for one of them must be in the
// catalogue.
var actionBodies = []string{
	`{"action":"create","tags":[{"key":"k","value":"v"}]}`,
	`{"action":"delete","tags":[{"key":"k","value":"v"}]}`,
	`{"os-start":{"servers":[{"id":"p1"}]}}`,
	`{"os-stop":{"servers":[{"id":"p1"}]}}`,
	`{"reboot":{"type":"SOFT","servers":[{"id":"p1"}]}}`,
	`{"restart":{}}`,
	`{"resize_flavor":{"spec_code":"rds.mysql.n1.large.2"}}`,
	`{"enlarge_volume":{"size":100}}`,
}

func TestCatalogueHasEveryBodysAction(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": t.TempDir()})
	res, err := http.Get("http://" + inst.addr + "/_weistack/operations") //nolint:noctx // a test against a local instance
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var cat mcp.Catalogue
	if err := json.NewDecoder(res.Body).Decode(&cat); err != nil {
		t.Fatal(err)
	}
	byRoute := map[string]mcp.Operation{}
	for _, op := range cat.Operations {
		byRoute[op.Method+" "+op.Path] = op
	}
	seen := map[string]bool{}
	for _, body := range actionBodies {
		probeRoutes(t, body, func(p probe) {
			if catalogueGaps[p.service] {
				return
			}
			key := p.method + " /" + p.service + catalogueParamRE.ReplaceAllString(p.route, "{$1}")
			for _, a := range p.info.Draft().Actions {
				seen[a] = true
				if op, ok := byRoute[key]; ok && !slices.Contains(op.Actions, a) {
					t.Errorf("%s with %s checks %s, which the catalogue does not name (%v)", key, body, a, op.Actions)
				}
			}
		})
	}
	// The bodies did reach the branches they are for.
	for _, a := range []string{"kms:cmk:deleteTag", "ecs:cloudServers:stop", "ecs:cloudServers:reboot", "vpc:vpcs:deleteTags"} {
		if !seen[a] {
			t.Errorf("no body reached %s", a)
		}
	}
}

// TestDescribeResultsFit checks that describing any operation, in every
// service that has one of its name, stays under the size of a tool's
// result (#220). A result carries its JSON twice: as text and as
// structured content.
func TestDescribeResultsFit(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_TLS_DIR": t.TempDir()})
	res, err := http.Get("http://" + inst.addr + "/_weistack/operations") //nolint:noctx // a test against a local instance
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var cat mcp.Catalogue
	if err := json.NewDecoder(res.Body).Decode(&cat); err != nil {
		t.Fatal(err)
	}
	byName := map[string]mcp.OperationsOut{}
	bodies := 0
	for _, op := range cat.Operations {
		if len(op.Body) > 0 {
			bodies++
		}
		op.Allowed = "depends"
		name := strings.ToLower(op.Operation)
		byName[name] = mcp.OperationsOut{Operations: append(byName[name].Operations, op)}
	}
	if bodies == 0 {
		t.Fatal("no operation in the catalogue has a body")
	}
	largest, size := "", 0
	for name, out := range byName {
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if 2*len(raw) > size {
			largest, size = name, 2*len(raw)
		}
	}
	t.Logf("%d operations with a body; the largest result, %s, is %d bytes", bodies, largest, size)
	if size > mcp.MaxResult {
		t.Errorf("describing %s returns %d bytes, more than %d", largest, size, mcp.MaxResult)
	}
}
