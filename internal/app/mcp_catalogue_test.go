package app

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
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
		if want := p.info.Draft().Actions; len(want) > 0 && !slices.Equal(op.Actions, want[:len(op.Actions)]) {
			t.Errorf("%s: catalogue actions %v, the route checks %v", key, op.Actions, want)
		}
	})
	t.Logf("probed %d routes, catalogue has %d", probed, len(byRoute))
	if probed == 0 || len(byRoute) != probed {
		t.Errorf("probed %d routes, catalogue has %d", probed, len(byRoute))
	}
}
