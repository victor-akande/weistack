package app

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/mcp"
)

// permissionsOf asks POST /_weistack/permissions as agent name.
func (e agentEnv) permissionsOf(t *testing.T, name string, actions ...string) map[string]string {
	t.Helper()
	f := e.readAgentFile(t, name)
	caller, err := mcp.NewCaller(f, f.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"actions": actions})
	if err != nil {
		t.Fatal(err)
	}
	status, _, got, err := caller.Do(t.Context(), http.MethodPost, "/_weistack/permissions", "", body, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("permissions as %s = %d %s %v", name, status, got, err)
	}
	var res struct {
		IAM         string `json:"iam"`
		Permissions []struct {
			Action     string `json:"action"`
			Permission string `json:"permission"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(got, &res); err != nil || res.IAM != "enforce" {
		t.Fatalf("permissions = %s (%v)", got, err)
	}
	out := map[string]string{}
	for _, p := range res.Permissions {
		out[p.Action] = p.Permission
	}
	return out
}

func TestPermissionsOfTheCaller(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t)
	e.mustRun(t, "create", "reader", "-policy", "readonly")
	e.mustRun(t, "create", "ops", "-policy", "operator")
	// A policy that allows creating subnets in one VPC only.
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:subnets:create"],"Resource":["vpc:*:*:vpc:one"]},` +
		`{"Effect":"Allow","Action":["vpc:vpcs:list"]}]}`
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRun(t, "create", "narrow", "-policy-file", file)

	want := map[string]map[string]string{
		"reader": {
			"vpc:vpcs:list": "allowed", "vpc:vpcs:create": "denied", "eip:publicIps:list": "allowed",
			// Option A (2026-12-03): a readonly agent decodes its own denials.
			"sts::decodeAuthorizationMessage": "allowed",
			"iam:users:listUsersV5":           "denied", "no:such:action": "unknown",
		},
		"ops": {
			"vpc:vpcs:create": "allowed", "sts::decodeAuthorizationMessage": "allowed", "iam:users:listUsersV5": "denied",
		},
		"narrow": {
			"vpc:subnets:create": "depends", "vpc:vpcs:list": "allowed", "vpc:vpcs:create": "denied",
		},
	}
	for agent, perms := range want {
		var actions []string
		for a := range perms {
			actions = append(actions, a)
		}
		got := e.permissionsOf(t, agent, actions...)
		for a, p := range perms {
			if got[a] != p {
				t.Errorf("%s %s = %q, want %q", agent, a, got[a], p)
			}
		}
	}

	// A wrong signature is refused; a signed request needs actions.
	bad := e.admin
	bad.SecretKey = "not-the-secret"
	body := `{"actions":["vpc:vpcs:list"]}`
	if status, got := e.do(t, bad, "", http.MethodPost, "/_weistack/permissions", body); status != http.StatusUnauthorized {
		t.Errorf("a wrong signature = %d %s", status, got)
	}
	if status, got := e.do(t, e.admin, "", http.MethodPost, "/_weistack/permissions", `{"actions":[]}`); status != http.StatusBadRequest {
		t.Errorf("no actions = %d %s", status, got)
	}
	// The administrator may do everything.
	if status, got := e.do(t, e.admin, "", http.MethodPost, "/_weistack/permissions", body); status != http.StatusOK || !strings.Contains(got, `"allowed"`) {
		t.Errorf("as the administrator = %d %s", status, got)
	}
}
