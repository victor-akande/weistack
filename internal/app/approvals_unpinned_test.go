package app

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
)

const approvalProject = "0123456789abcdef0123456789abcdef"

// testRules is an ApprovalSource whose rules a test can change.
type testRules struct {
	mu    sync.Mutex
	rules *approval.Rules
	epoch int
}

func (r *testRules) Current() (*approval.Rules, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rules, strconv.Itoa(r.epoch), nil
}

// use puts rules in force, or none.
func (r *testRules) use(t *testing.T, rules string) {
	t.Helper()
	var parsed *approval.Rules
	if rules != "" {
		var err error
		if parsed, err = approval.ParseRules([]byte(`{"version":1,"rules":[` + rules + `]}`)); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules, r.epoch = parsed, r.epoch+1
}

// approvalEnv is every service under -iam=enforce with approval rules, an
// administrator, and a user who may do everything.
type approvalEnv struct {
	srv         *server.Server
	admin, user identity.Credentials
	account     identity.Account
	services    []server.Service
	hosted      map[string][]inventory.Reporter
	listers     map[string]approval.Lister
	asked       *askedListers
	rules       *testRules
	engine      *lifecycle.Engine
	clock       *lifecycle.FakeClock // nil: the system's
	// restart stops this server and starts another on the same data.
	restart func(*testing.T) approvalEnv
}

// envOptions change what newApprovalEnvWith makes.
type envOptions struct {
	// held makes what comes after a request wait for e.finish.
	held bool
	// plant are listers that no service has.
	plant map[string]approval.Lister
	// serve takes the place of the service of the same name.
	serve server.Service
}

// heldFor is how long the engine waits in a held env.
const heldFor = time.Minute

// finish runs everything that is due after a request, and waits for it.
func (e approvalEnv) finish(t *testing.T) {
	t.Helper()
	if e.clock != nil {
		e.clock.Advance(heldFor)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := e.engine.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

func newApprovalEnv(t *testing.T, rules string) approvalEnv {
	t.Helper()
	return newApprovalEnvWith(t, rules, envOptions{})
}

func newApprovalEnvWith(t *testing.T, rules string, o envOptions) approvalEnv {
	t.Helper()
	source := &testRules{}
	source.use(t, rules)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Region: "ap-southeast-1", SeedDir: t.TempDir(), IAM: config.IAMEnforce}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	gen, dir, objects := ids.New(), identity.NewDirectory(acct, admin), t.TempDir()
	e := approvalEnv{admin: admin, account: acct, rules: source}
	if o.held {
		e.clock = lifecycle.NewFakeClock(time.Now())
	}
	var start func(t *testing.T, e approvalEnv) approvalEnv
	start = func(t *testing.T, e approvalEnv) approvalEnv {
		t.Helper()
		opts := lifecycle.Options{Logger: log}
		if e.clock != nil {
			opts.Clock, opts.Delay = e.clock, heldFor
		}
		e.engine = lifecycle.New(opts)
		if e.services, e.hosted, err = buildServices(t.Context(), cfg, approvalProject, objects, st, nil,
			e.engine, gen, log, dir, vlt, audit.DirReader(t.TempDir()), audit.Discard); err != nil {
			t.Fatal(err)
		}
		if o.serve != nil {
			e.services[slices.IndexFunc(e.services, func(s server.Service) bool { return s.Name() == o.serve.Name() })] = o.serve
		}
		if e.listers, err = approvalListers(e.services, e.hosted); err != nil {
			t.Fatal(err)
		}
		e.asked = &askedListers{last: map[string]func() ([]approval.Target, error){}, gave: map[string]map[string]bool{}}
		maps.Copy(e.listers, o.plant)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); e.engine.Run(ctx) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		if e.srv, err = server.New(server.Options{
			Config: cfg, ProjectID: approvalProject, Logger: log, Store: st, Engine: e.engine, IDs: gen,
			Services: e.services, HostedReporters: e.hosted, Directory: dir, Tokens: tokenChecker(e.services),
			Permissions: permissions(e.services), Accounts: accounts(e.services), Sealer: vlt, Audit: audit.Discard,
			Temporary: temporary(e.services), Agents: agentsOf(e.services),
			Approvals: source, Dependents: e.asked.note(e.listers),
		}); err != nil {
			t.Fatal(err)
		}
		e.restart = func(t *testing.T) approvalEnv {
			t.Helper()
			stop()
			return start(t, e)
		}
		return e
	}
	e = start(t, e)
	id := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3/users", `{"user":{"name":"ann"}}`), "user", "id")
	k := e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+id+`"}}`)
	e.user = identity.Credentials{AccessKey: jsonField(t, k, "credential", "access"), SecretKey: jsonField(t, k, "credential", "secret")}
	policy := e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`)
	e.must(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+jsonField(t, policy, "policy", "policy_id")+"/attach-user", `{"user_id":"`+id+`"}`)
	return e
}

// askedListers notes what a server's listers are asked and give.
type askedListers struct {
	mu   sync.Mutex
	last map[string]func() ([]approval.Target, error) // the last question, to ask again
	gave map[string]map[string]bool                   // by the action checked
	hide string                                       // the action of which the gate is told less
	hid  bool                                         // it was
}

// less is got with one thing changed that a person would have seen: a hash,
// or an entry that is left out.
func less(got []approval.Target, x approval.Target) ([]approval.Target, bool) {
	got = slices.Clone(got)
	if i := slices.IndexFunc(got, func(d approval.Target) bool { return d.Hash != "" }); i >= 0 {
		got[i].Hash = approval.HashOf("what it was before")
		return got, true
	}
	i := slices.IndexFunc(got, func(d approval.Target) bool { return d.URN != "" })
	if i < 0 {
		return got, false
	}
	return append(slices.Delete(got, i, i+1), approval.Nothing(x)...), true
}

func (a *askedListers) note(listers map[string]approval.Lister) map[string]approval.Lister {
	out := make(map[string]approval.Lister, len(listers))
	for action, list := range listers {
		out[action] = func(ctx context.Context, w approval.Where, r approval.Request, x approval.Target) ([]approval.Target, error) {
			got, err := list(ctx, w, r, x)
			a.mu.Lock()
			defer a.mu.Unlock()
			a.last[action] = func() ([]approval.Target, error) { return list(context.WithoutCancel(ctx), w, r, x) }
			if a.gave[action] == nil {
				a.gave[action] = map[string]bool{}
			}
			for _, d := range got {
				if d.Action != "" {
					a.gave[action][d.Action] = true
				}
			}
			if err == nil && a.hide == action {
				got, a.hid = less(got, x)
			}
			return got, err
		}
	}
	return out
}

func (e approvalEnv) do(c identity.Credentials, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "localhost"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// must sends the administrator's request, which rules never hold back.
func (e approvalEnv) must(t *testing.T, want int, method, path, body string) string {
	t.Helper()
	code, out := e.do(e.admin, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

// refused sends the user's request, which must answer 403 and code.
func (e approvalEnv) refused(t *testing.T, code, method, path, body string) string {
	t.Helper()
	status, out := e.do(e.user, method, path, body)
	if status != http.StatusForbidden || !strings.Contains(out, code) {
		t.Fatalf("%s %s = %d %s, want 403 %s", method, path, status, out, code)
	}
	return out
}

// approve answers yes to whatever the 0901 in out names.
func (e approvalEnv) approve(t *testing.T, out string) {
	t.Helper()
	_, id, _ := strings.Cut(out, "waiting as ")
	id, _, _ = strings.Cut(id, ":")
	set := jsonField(t, e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", ""), "set")
	e.must(t, http.StatusOK, http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"set":"`+set+`"}`)
}

func (e approvalEnv) await(t *testing.T, path, want string) {
	t.Helper()
	var out string
	for range 500 {
		if _, out = e.do(e.admin, http.MethodGet, path, ""); strings.Contains(out, want) {
			return
		}
		if e.clock != nil {
			e.finish(t)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: %s, want %s", path, out, want)
}

// network makes a VPC with a subnet, and server a server in it.
func (e approvalEnv) network(t *testing.T) (vpc, subnet string) {
	t.Helper()
	const base = "/vpc/v1/" + approvalProject
	vpc = jsonField(t, e.must(t, http.StatusOK, http.MethodPost, base+"/vpcs", `{"vpc":{"name":"n","cidr":"10.0.0.0/16"}}`), "vpc", "id")
	e.await(t, base+"/vpcs/"+vpc, `"status":"OK"`)
	subnet = jsonField(t, e.must(t, http.StatusOK, http.MethodPost, base+"/subnets",
		`{"subnet":{"name":"s","cidr":"10.0.0.0/24","gateway_ip":"10.0.0.1","vpc_id":"`+vpc+`"}}`), "subnet", "id")
	e.await(t, base+"/subnets/"+subnet, `"status":"ACTIVE"`)
	return vpc, subnet
}

func serverBody(vpc, subnet, more string) string {
	return `{"server":{"name":"web","imageRef":"455b5860-f96d-5d89-baaa-ec6adb758c5b","flavorRef":"s6.large.2","vpcid":"` + vpc +
		`","nics":[{"subnet_id":"` + subnet + `"}],"root_volume":{"volumetype":"SSD"},"availability_zone":"ap-southeast-1a"` + more + `}}`
}

func (e approvalEnv) server(t *testing.T, vpc, subnet string) string {
	t.Helper()
	const base = "/ecs/v1/" + approvalProject + "/cloudservers"
	_, id, _ := strings.Cut(e.must(t, http.StatusOK, http.MethodPost, base, serverBody(vpc, subnet, "")), `"serverIds":["`)
	id, _, _ = strings.Cut(id, `"`)
	e.await(t, base+"/"+id, `"status":"ACTIVE"`)
	return id
}

// A server's delete destroys disks, and a disk attached after a person has
// approved it would go unseen. So a rule on either refuses it.
func TestServerDeleteIsRefusedWhileItsDisksAreNotListed(t *testing.T) {
	t.Parallel()
	for name, rule := range map[string]string{
		"on the disks":      `"actions":["evs:volumes:delete"]`,
		"on another disk":   `"actions":["evs:volumes:delete"],"resources":["evs:*:*:volume:another"]`,
		"on the snapshots":  `"actions":["evs:snapshots:delete"]`,
		"on elastic IPs":    `"actions":["eip:publicIps:delete"]`,
		"on the server":     `"actions":["ecs:cloudServers:deleteServers"]`,
		"on something else": `"actions":["rds:instance:deleteInstance"]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, `{"id":"r",`+rule+`}`)
			const p = approvalProject
			vpc, subnet := e.network(t)
			id := e.server(t, vpc, subnet)
			server := "/ecs/v1/" + p + "/cloudservers/" + id
			body := `{"servers":[{"id":"` + id + `"}],"delete_volume":true}`
			if name == "on something else" {
				if code, out := e.do(e.user, http.MethodPost, "/ecs/v1/"+p+"/cloudservers/delete", body); code != http.StatusOK {
					t.Fatalf("a rule on databases: %d %s", code, out)
				}
				return
			}
			e.refused(t, approval.CodeUnavailable, http.MethodPost, "/ecs/v1/"+p+"/cloudservers/delete", body)
			if out := e.must(t, http.StatusOK, http.MethodGet, server, ""); !strings.Contains(out, `"status":"ACTIVE"`) {
				t.Errorf("the server after the refusal: %s", out)
			}
			if out := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals", ""); strings.Contains(out, "ap-") {
				t.Errorf("something waits: %s", out)
			}
		})
	}
}

// A key pair's name, and a KMS key's alias, can come to mean another key
// between the approval and the use.
func TestKeyPairsThatCannotBePinned(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["ecs:serverKeypairs:create","kps:SSHKeyPair:create","kps:SSHKeyPair:bind"]}`)
	const p = approvalProject
	kms := "/kms/v1.0/" + p + "/kms/"
	newKey := func(alias string) string {
		return jsonField(t, e.must(t, http.StatusOK, http.MethodPost, kms+"create-key", `{"key_alias":"`+alias+`"}`), "key_info", "key_id")
	}
	rename := func(id, alias string) {
		e.must(t, http.StatusOK, http.MethodPost, kms+"update-key-alias", `{"key_id":"`+id+`","key_alias":"`+alias+`"}`)
	}
	first, second := newKey("team"), newKey("spare")
	body := func(name string) string {
		return `{"keypair":{"name":"` + name + `","key_protection":{"encryption":{"type":"kms","kms_key_name":"team"}}}}`
	}

	nova := "/ecs/v2.1/" + p + "/os-keypairs"
	e.refused(t, approval.CodeUnavailable, http.MethodPost, nova, `{"keypair":{"name":"nova"}}`)

	kps := "/kms/v3/" + p + "/keypairs"
	e.approve(t, e.refused(t, approval.CodeNeeded, http.MethodPost, kps, body("kps")))
	e.approve(t, e.refused(t, approval.CodeNeeded, http.MethodPost, kps, body("kps"))) // now with the key's ID
	rename(first, "old")
	rename(second, "team")
	e.refused(t, approval.CodeNeeded, http.MethodPost, kps, body("kps"))
	rename(second, "spare")
	rename(first, "team")

	if out := e.must(t, http.StatusOK, http.MethodGet, kps, ""); strings.Contains(out, `"name":"nova"`) || strings.Contains(out, `"name":"kps"`) {
		t.Errorf("a key pair was made: %s", out)
	}
	e.must(t, http.StatusOK, http.MethodPost, kps, `{"keypair":{"name":"web"}}`)
	e.refused(t, approval.CodeUnavailable, http.MethodPost, kps+"/associate", `{"keypair_name":"web","server":{"id":"0123456789abcdef"}}`)
}

// An EIP can be attached and let go by other actions than its own, in each
// version of the API, and a disk attached by the call that makes it.
func TestEveryWayToAttachIsRefused(t *testing.T) {
	t.Parallel()
	const (
		p    = approvalProject
		port = "11111111-2222-4333-8444-555555555555"
	)
	for name, on := range map[string]string{"attach": "eip:publicIps:associateInstance", "let go": "eip:publicIps:disassociateInstance"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, `{"id":"r","actions":["`+on+`"]}`)
			id := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, "/vpc/v1/"+p+"/publicips",
				`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":1,"share_type":"PER"}}`), "publicip", "id")
			v1, v3 := "/vpc/v1/"+p+"/publicips/"+id, "/vpc/v3/"+p+"/eip/publicips/"+id
			e.refused(t, approval.CodeUnavailable, http.MethodPut, v1, `{"publicip":{"port_id":"`+port+`"}}`)
			e.refused(t, approval.CodeUnavailable, http.MethodPut, v1, `{"publicip":{"port_id":""}}`)
			e.refused(t, approval.CodeUnavailable, http.MethodPut, v3, `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"`+port+`"}}`)
			e.refused(t, approval.CodeUnavailable, http.MethodPut, v3, `{"publicip":{"associate_instance_type":"","associate_instance_id":""}}`)
			if name == "attach" {
				e.refused(t, approval.CodeUnavailable, http.MethodPost, "/ecs/v1/"+p+"/cloudservers", `{"server":{"name":"web","publicip":{"id":"`+id+`"}}}`)
			}
			if code, out := e.do(e.user, http.MethodPut, v1, `{"publicip":{"alias":"a"}}`); code != http.StatusOK {
				t.Errorf("a new alias: %d %s", code, out)
			}
		})
	}

	e := newApprovalEnv(t, `{"id":"r","actions":["ecs:cloudServers:attach"]}`)
	disk := `{"volume":{"name":"d","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10},`
	for _, pad := range []int{0, audit.MaxBodyBytes} { // the name is then where nobody has read
		e.refused(t, approval.CodeUnavailable, http.MethodPost, "/evs/v2.1/"+p+"/cloudvolumes", disk+strings.Repeat(" ", pad)+`"server_id":"`+port+`"}`)
	}
}
