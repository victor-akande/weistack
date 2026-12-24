package kps

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// TestKeypairPermissionsAreScoped: an operation whose body names key pairs
// is checked on each of them, so a statement limited to one key pair
// applies: a Deny refuses it whatever else is allowed, and an Allow is
// enough for it alone. A batch with one refused item does nothing.
func TestKeypairPermissionsAreScoped(t *testing.T) {
	t.Parallel()
	pub, priv := mustGenTestRSA(t)
	protection := &keyProtectionWire{PrivateKey: priv, Encryption: &encryptionWire{Type: "default"}}
	newKeypair := func(name string) createKeypairRequest {
		return createKeypairRequest{Keypair: &createKeypairAction{Name: name, Scope: "domain", PublicKey: pub, KeyProtection: protection}}
	}
	associate := func(name string) associateKeypairRequest {
		return associateKeypairRequest{KeypairName: name, Server: &ecsServerInfoWire{ID: "free"}}
	}
	const base = "/v3/{project}/keypairs"
	for _, tc := range []struct {
		name, action, path string
		body               any
		keypair, other     string // named by the request; other is not in every one
		want               int
	}{
		{"create", "create", "", newKeypair("new"), "new", "", http.StatusOK},
		{"batch import", "create", "/batch-import", []createKeypairRequest{newKeypair("new2"), newKeypair("new")}, "new", "new2", http.StatusOK},
		{"import private key", "importPrivateKey", "/private-key/import", importPrivateKeyRequest{Keypair: &importPrivateKeyAction{Name: "k1", KeyProtection: protection}}, "k1", "", http.StatusOK},
		{"export private key", "exportPrivateKey", "/private-key/export", json.RawMessage(`{"keypair":{"name":"k1"}}`), "k1", "", http.StatusOK},
		{"batch export", "exportPrivateKey", "/private-key/batch-export", json.RawMessage(`[{"keypair":{"name":"k2"}},{"keypair":{"name":"k1"}}]`), "k1", "k2", http.StatusOK},
		{"associate", "bind", "/associate", associate("k1"), "k1", "", http.StatusAccepted},
		{"batch associate", "bind", "/batch-associate", batchAssociateRequest{BatchKeypairs: []associateKeypairRequest{associate("k2"), associate("k1")}}, "k1", "k2", http.StatusAccepted},
		{"disassociate", "unbind", "/disassociate", disassociateKeypairRequest{Server: &disassociateServerInfoWire{ID: "bound"}}, "k1", "", http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			urn := func(name string) string { return `"kps:*:*:SSHKeyPair:` + name + `"` }
			statement := func(effect string, resources ...string) string {
				return `{"Effect":"` + effect + `","Action":["kps:SSHKeyPair:` + tc.action + `"],"Resource":[` + strings.Join(resources, ",") + `]}`
			}
			named := []string{urn(tc.keypair)}
			if tc.other != "" {
				named = append(named, urn(tc.other))
			}
			for what, c := range map[string]struct {
				statements string
				want       int
			}{
				"allow all, deny the key pair":         {statement("Allow", `"*"`) + "," + statement("Deny", urn(tc.keypair)), http.StatusForbidden},
				"allow all, deny another":              {statement("Allow", `"*"`) + "," + statement("Deny", urn("elsewhere")), tc.want},
				"allow the key pairs named":            {statement("Allow", named...), tc.want},
				"allow every key pair":                 {statement("Allow", urn("*")), tc.want},
				"allow all but the key pair":           {statement("Allow", append(slices.Clone(named[1:]), urn("elsewhere"))...), http.StatusForbidden},
				"allow another action's key pair only": {strings.Replace(statement("Allow", named...), tc.action, "get", 1), http.StatusForbidden},
			} {
				e := newEnv(t)
				for _, name := range []string{"k1", "k2"} {
					if code, out := e.call(t, http.MethodPost, base, mustJSON(t, newKeypair(name))); code != http.StatusOK {
						t.Fatalf("create %s = %d %s", name, code, out)
					}
				}
				e.servers.add("free", "free", "")
				e.servers.add("bound", "bound", "k1")
				code, out := e.callHolding(t, staticGrants{doc: `{"Version":"5.0","Statement":[` + c.statements + `]}`}, base+tc.path, mustJSON(t, tc.body))
				if code != c.want {
					t.Errorf("%s = %d %.40q, want %d", what, code, out, c.want)
				}
				if c.want != http.StatusForbidden {
					continue
				}
				if names, tasks := e.stored(t); !slices.Equal(names, []string{"k1", "k2"}) || tasks != 0 {
					t.Errorf("%s: refused, but left key pairs %v and %d tasks", what, names, tasks)
				}
			}
		})
	}
}

// callHolding sends a POST under enforcement, as a user holding grants.
func (e *env) callHolding(t *testing.T, grants authz.Provider, path, body string) (int, string) {
	t.Helper()
	r := chi.NewRouter()
	e.kms.Routes(r)
	p := identity.Principal{AccountID: e.dir.Account().ID, UserID: "u1", UserName: "u1"}
	req := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "r1", Service: "kms", Region: testRegion})
	ctx = auth.WithIdentity(ctx, auth.Identity{Known: true, Principal: p})
	gate := authz.NewGate(authz.GateOptions{Principal: p, Account: p.AccountID, Provider: grants, Sealer: e.vault, Log: e.svc.log})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
	return w.Code, w.Body.String()
}

// stored returns the names of the stored key pairs and the number of tasks.
func (e *env) stored(t *testing.T) ([]string, int) {
	t.Helper()
	kps, err := e.svc.keypairs(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := e.svc.tasks(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(kps))
	for i, kp := range kps {
		names[i] = kp.Name
	}
	slices.Sort(names)
	return names, len(tasks)
}

// TestUnbindsOnlyTheKeyPairChecked: a key pair bound to the server after
// permission to unbind the previous one was checked stays bound.
func TestUnbindsOnlyTheKeyPairChecked(t *testing.T) {
	t.Parallel()
	const doc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kps:*:*"]},
		{"Effect":"Deny","Action":["kps:SSHKeyPair:unbind"],"Resource":["kps:*:*:SSHKeyPair:prod"]}]}`
	const path, body = "/v3/{project}/keypairs/disassociate", `{"server":{"id":"s1"}}`
	for _, tc := range []struct {
		before, after, want string
		enforced, fails     bool
	}{
		{"dev", "dev", "", true, false},
		{"dev", "prod", "prod", true, true},
		{"", "prod", "prod", true, true},
		{"dev", "prod", "", false, false},
	} {
		e := newEnv(t)
		e.servers.add("s1", "s1", tc.before)
		var code int
		var out string
		if tc.enforced {
			code, out = e.callHolding(t, staticGrants{doc: doc}, path, body)
		} else {
			var raw []byte
			code, raw = e.call(t, http.MethodPost, path, body)
			out = string(raw)
		}
		if code != http.StatusAccepted {
			t.Fatalf("unbinding = %d %s", code, out)
		}
		if err := e.servers.SetKeyName(t.Context(), testRegion, testProject, "s1", tc.after); err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		if got := e.servers.keyName("s1"); got != tc.want {
			t.Errorf("%+v: the server is bound to %q", tc, got)
		}
		failed, err := e.svc.failedTasks(testTenant).List(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.fails && (len(failed) != 1 || failed[0].ErrorCode != errOtherKeyBound.Code) || !tc.fails && len(failed) != 0 {
			t.Errorf("%+v: failed tasks %+v", tc, failed)
		}
	}
}
