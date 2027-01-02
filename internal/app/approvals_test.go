package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/service"
)

const (
	vpcRule  = `{"version":1,"rules":[{"id":"networks","actions":["vpc:vpcs:delete"]}]}`
	diskRule = `{"version":1,"rules":[{"id":"disks","actions":["evs:volumes:delete"]},{"id":"buckets","actions":["obs:bucket:deleteBucket"]}]}`
)

// ruled is a real server that reads its rules from its TLS directory.
type ruled struct {
	inst      *instance
	tls, data string
	admin     *canaryClient
	user      *canaryClient // may do everything, as far as policy goes
	vpc       string
}

func startRuled(t *testing.T, tls, data string) *ruled {
	t.Helper()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"] = "enforce", tls
	r := &ruled{inst: startInstance(t, vars), tls: tls, data: data}
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	r.admin = &canaryClient{inst: r.inst, creds: creds, project: backupProject, observed: map[string]bool{}}
	return r
}

// populate makes a user and a VPC.
func (r *ruled) populate(t *testing.T) *ruled {
	t.Helper()
	id := jsonField(t, r.admin.mustDo(t, http.MethodPost, "/iam/v3/users", `{"user":{"name":"ann"}}`, http.StatusCreated), "user", "id")
	key := r.admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+id+`"}}`, http.StatusCreated)
	policy := r.admin.mustDo(t, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`, http.StatusCreated)
	r.admin.mustDo(t, http.MethodPost, "/iam/v5/policies/"+jsonField(t, policy, "policy", "policy_id")+"/attach-user", `{"user_id":"`+id+`"}`, http.StatusOK)
	r.user = &canaryClient{inst: r.inst, project: backupProject, observed: map[string]bool{},
		creds: identity.Credentials{AccessKey: jsonField(t, key, "credential", "access"), SecretKey: jsonField(t, key, "credential", "secret")}}
	r.vpc = jsonField(t, r.admin.mustDo(t, http.MethodPost, "/vpc/v1/"+backupProject+"/vpcs", `{"vpc":{"name":"n","cidr":"10.0.0.0/16"}}`, http.StatusOK), "vpc", "id")
	computeAwait(t, r.admin, "/vpc/v1/"+backupProject+"/vpcs/"+r.vpc, `"status":"OK"`) // or a delete is refused
	return r
}

// remove is the call that vpcRule names.
func (r *ruled) remove(t *testing.T) (int, string) {
	t.Helper()
	return r.user.do(t, http.MethodDelete, "/vpc/v1/"+backupProject+"/vpcs/"+r.vpc, "", false, nil)
}

func (r *ruled) wantHeld(t *testing.T, when, code string) string {
	t.Helper()
	status, out := r.remove(t)
	if status != http.StatusForbidden || !strings.Contains(out, code) {
		t.Fatalf("%s: %d %s, want 403 %s", when, status, out, code)
	}
	return out
}

// shownHash is what an answer to an approval says was shown.
func shownHash(details string) string {
	sum := sha256.Sum256([]byte(details))
	return hex.EncodeToString(sum[:])
}

func (r *ruled) approve(t *testing.T, out string) {
	t.Helper()
	_, id, _ := strings.Cut(out, "waiting as ")
	id, _, _ = strings.Cut(id, ":")
	shown := shownHash(r.admin.mustDo(t, http.MethodGet, "/_weistack/approvals/"+id+"/details", "", http.StatusOK))
	r.admin.mustDo(t, http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`, http.StatusOK)
}

func applyRules(t *testing.T, tls, rules string) (epoch string) {
	t.Helper()
	epoch, err := authority.Apply(authority.Options{TLSDir: tls}, []byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	return epoch
}

// wantEpoch checks that the administrator's list says which rules are in
// force: a command that changed them asks for it.
func (r *ruled) wantEpoch(t *testing.T, want string) {
	t.Helper()
	if got := jsonField(t, r.admin.mustDo(t, http.MethodGet, "/_weistack/approvals", "", http.StatusOK), "epoch"); got != want {
		t.Errorf("the server's epoch is %q, want %q", got, want)
	}
}

// changes are the recorded changes of the rules, oldest first.
func (r *ruled) changes(t *testing.T) (out []string) {
	t.Helper()
	var page struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(r.admin.mustDo(t, http.MethodGet, "/_weistack/audit?kind=system&limit=1000", "", http.StatusOK)), &page); err != nil {
		t.Fatal(err)
	}
	for _, e := range slices.Backward(page.Events) {
		if e.Op.Operation == authority.OpRulesChanged || e.Op.Operation == authority.OpAuthorityReset {
			if e.Approval != nil {
				t.Errorf("%s has an approval: %+v", e.Op.Operation, e.Approval)
			}
			out = append(out, e.Op.Operation+" "+e.Decision.Detail)
		}
	}
	return out
}

func (r *ruled) awaitChanges(t *testing.T, n int) []string {
	t.Helper()
	var got []string
	for range 1000 {
		if got = r.changes(t); len(got) >= n && journalIsEmpty(t, r.tls) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d changes are recorded, want %d: %q", len(got), n, got)
	return nil
}

func journalIsEmpty(t *testing.T, tls string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tls, authority.DirName, "authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Journal []authority.Entry `json:"journal"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return len(rec.Journal) == 0
}

// startFails starts a server that must refuse, with exit code 5.
func startFails(t *testing.T, vars map[string]string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	env := map[string]string{"WEISTACK_PORT": "0", "WEISTACK_LIFECYCLE_DELAY": "0"}
	for k, v := range vars {
		env[k] = v
	}
	err := Run(ctx, Env{Getenv: func(k string) string { return env[k] }, Stdout: io.Discard, Stderr: io.Discard})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitData {
		t.Fatalf("the start: %v, want exit code %d", err, exitData)
	}
	return err.Error()
}

// Rules on disk hold back a real call, take effect while the server runs,
// and each change is in the audit log once.
func TestRulesOnDisk(t *testing.T) {
	t.Parallel()
	tls, data := t.TempDir(), t.TempDir()
	applyRules(t, tls, vpcRule)
	r := startRuled(t, tls, data).populate(t)
	r.approve(t, r.wantHeld(t, "a rule on disk", approval.CodeNeeded))
	if got := r.awaitChanges(t, 1); len(got) != 1 || !strings.Contains(got[0], "approval.rules_changed journal=") || !strings.Contains(got[0], " rules=1 sha256=") || !strings.Contains(got[0], " at=20") {
		t.Fatalf("changes = %q", got)
	}

	// Other rules while it runs: the approval ends, and the call is free.
	r.wantEpoch(t, applyRules(t, tls, diskRule))
	if status, out := r.remove(t); status != http.StatusNoContent {
		t.Fatalf("a call that no rule names now: %d %s", status, out)
	}
	if got := r.awaitChanges(t, 2); len(got) != 2 || !strings.Contains(got[1], " rules=2 ") {
		t.Fatalf("changes = %q", got)
	}
	epoch, err := authority.Reset(authority.Options{TLSDir: tls})
	if err != nil {
		t.Fatal(err)
	}
	r.wantEpoch(t, epoch)
	if got := r.awaitChanges(t, 3); !strings.HasPrefix(got[2], "approval.authority_reset ") || !strings.HasSuffix(got[2], "rules_removed=2") {
		t.Fatalf("changes = %q", got)
	}
	if err := r.inst.stop(t); err != nil {
		t.Fatal(err)
	}
	applyRules(t, tls, vpcRule) // while no server runs
	r = startRuled(t, tls, data)
	if got := r.awaitChanges(t, 4); len(got) != 4 {
		t.Fatalf("after another start: %q", got)
	}
}

// Rules need credential checks. A server without them does not start,
// also with a way of its own to say so.
func TestRulesNeedEnforce(t *testing.T) {
	t.Parallel()
	tls := t.TempDir()
	applyRules(t, tls, vpcRule)
	if out := startFails(t, map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_IAM": "accept"}); !strings.Contains(out, "-iam=enforce") || !strings.Contains(out, "init -reset") {
		t.Errorf("the reason: %s", out)
	}
}

// TestAuthorityStartupMatrix is the start table seen from outside: with
// rules, what is missing, damaged or open to others stops a start, and
// makes a running server refuse what the rules name and nothing else.
// Once it is repaired, both go on.
func TestAuthorityStartupMatrix(t *testing.T) {
	t.Parallel()
	const missing, damaged = "the approvals record is missing", "missing or changed"
	record, rules := filepath.Join(authority.DirName, "authority.json"), filepath.Join(authority.DirName, "rules.json")
	write := func(name, body string) func(string) error {
		return func(tls string) error { return os.WriteFile(filepath.Join(tls, name), []byte(body), 0o600) }
	}
	remove := func(names ...string) func(string) error {
		return func(tls string) error {
			for _, n := range names {
				if err := os.RemoveAll(filepath.Join(tls, n)); err != nil {
					return err
				}
			}
			return nil
		}
	}
	mode := func(name string, m fs.FileMode) func(string) error {
		return func(tls string) error { return os.Chmod(filepath.Join(tls, name), m) }
	}
	for name, tt := range map[string]struct {
		spoil func(tls string) error
		why   string
		unix  bool
	}{
		"record missing":    {spoil: remove(record), why: missing},
		"directory missing": {spoil: remove(authority.DirName), why: missing},
		"rules missing":     {spoil: remove(rules), why: damaged},
		"rules changed":     {spoil: write(rules, diskRule), why: damaged},
		"record damaged":    {spoil: write(record, "{"), why: "the approvals record is damaged"},
		"a newer record":    {spoil: write(record, `{"format":3}`), why: "a newer WeiStack"},
		"open to others":    {spoil: mode(authority.DirName, 0o755), why: "must be 0700", unix: true},
		"record is open":    {spoil: mode(record, 0o644), why: "must be 0600", unix: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.unix && runtime.GOOS == "windows" {
				t.Skip("no modes")
			}
			tls := t.TempDir()
			applyRules(t, tls, vpcRule)
			r := startRuled(t, tls, t.TempDir()).populate(t)
			first := r.wantHeld(t, "before", approval.CodeNeeded)
			r.approve(t, first)
			r.awaitChanges(t, 1) // the server writes no more
			good := treeOf(t, tls)

			if err := tt.spoil(tls); err != nil {
				t.Fatal(err)
			}
			if out := startFails(t, map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_IAM": "enforce"}); !strings.Contains(out, tt.why) {
				t.Errorf("a start: %s, want %q", out, tt.why)
			}
			if out := r.wantHeld(t, "while it runs", approval.CodeUnavailable); strings.Contains(out, tls) || strings.Contains(out, tt.why) {
				t.Errorf("the client learns the cause: %s", out)
			}
			if out := r.admin.mustDo(t, http.MethodGet, "/_weistack/approvals", "", http.StatusOK); !strings.Contains(out, tt.why) {
				t.Errorf("the administrator does not: %s", out)
			}
			if status, out := r.user.do(t, http.MethodGet, "/vpc/v1/"+backupProject+"/vpcs/"+r.vpc, "", false, nil); status != http.StatusOK {
				t.Errorf("a call that no rule names: %d %s", status, out)
			}

			for _, n := range []string{authority.DirName, authority.WitnessName} {
				if err := os.RemoveAll(filepath.Join(tls, n)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(tls, authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			for n, body := range good {
				if strings.HasPrefix(n, authority.DirName) {
					if err := os.WriteFile(filepath.Join(tls, n), []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			// What was approved before has ended.
			if again := r.wantHeld(t, "repaired", approval.CodeNeeded); again == first {
				t.Errorf("the same approval waits again: %s", again)
			}
			if err := startRuled(t, tls, t.TempDir()).inst.stop(t); err != nil {
				t.Errorf("a start once it is repaired: %v", err)
			}
		})
	}
}

// treeOf reads the files of a directory, by their path in it.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		name, _ := filepath.Rel(dir, p)
		out[name] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A server without rules is as it was, and leaves nothing behind: with no
// record of rules, and with one that has none.
func TestServerWithoutRulesIsAsBefore(t *testing.T) {
	t.Parallel()
	for name, initialized := range map[string]bool{"no record": false, "a record without rules": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tls := t.TempDir()
			if initialized {
				if err := authority.Init(authority.Options{TLSDir: tls}); err != nil {
					t.Fatal(err)
				}
			}
			before := treeOf(t, tls)
			r := startRuled(t, tls, t.TempDir()).populate(t)
			if status, out := r.remove(t); status != http.StatusNoContent {
				t.Errorf("a call: %d %s", status, out)
			}
			if _, out := r.inst.get(t, "/_weistack/health"); strings.Contains(out, "approvals") {
				t.Errorf("health: %s", out)
			}
			if err := r.inst.stop(t); err != nil {
				t.Fatal(err)
			}
			for n, body := range treeOf(t, tls) {
				if strings.HasPrefix(n, authority.DirName) && before[n] != body {
					t.Errorf("%s was written", n)
				}
			}
			events, _, err := audit.QueryDir(t.Context(), filepath.Join(r.data, auditDir), audit.Filter{Limit: audit.MaxQueryLimit})
			if err != nil || len(events) == 0 {
				t.Fatalf("the audit log: %d events, %v", len(events), err)
			}
			for _, e := range events {
				if strings.HasPrefix(e.Op.Operation, "approval.") || e.Approval != nil || e.Decision.Approval != "" {
					t.Errorf("recorded: %+v", e)
				}
			}
		})
	}
}

// The server checks root's witness only when it runs as the installed service.
func TestServerRootWitnessOnlyForInstalledService(t *testing.T) {
	witnessFile := filepath.Join(t.TempDir(), "approvals.json")
	if err := os.WriteFile(witnessFile, []byte("{\"format\":1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origWitness := approvalsRootWitness
	origIso := newServerIsolationSource
	t.Cleanup(func() {
		approvalsRootWitness = origWitness
		newServerIsolationSource = origIso
	})
	approvalsRootWitness = witnessFile

	t.Run("installed-service-refuses-missing-record", func(t *testing.T) {
		stateDir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dataDir := filepath.Join(stateDir, "data")
		tlsDir := filepath.Join(stateDir, "tls")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(tlsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		newServerIsolationSource = func() isolationSource {
			return diskIsolationSource{fakeIsolationSource{
				marker: service.Marker{UID: 998, StateDir: stateDir},
				uid:    998,
			}}
		}
		out := startFails(t, map[string]string{
			"WEISTACK_IAM":      "enforce",
			"WEISTACK_DATA_DIR": dataDir,
			"WEISTACK_TLS_DIR":  tlsDir,
		})
		if !strings.Contains(out, "the approvals record is missing") {
			t.Fatalf("installed service error = %q, want missing approvals record", out)
		}
	})

	t.Run("non-service-server-ignores-root-witness", func(t *testing.T) {
		newServerIsolationSource = func() isolationSource {
			return fakeIsolationSource{
				markerFn: func(string) (service.Marker, error) { return service.Marker{}, os.ErrNotExist },
				uid:      1000,
			}
		}
		tlsDir, dataDir := t.TempDir(), t.TempDir()
		r := startRuled(t, tlsDir, dataDir)
		if err := r.inst.stop(t); err != nil {
			t.Fatalf("non-service server failed to stop cleanly: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(tlsDir, authority.DirName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("non-service server must not create authority directory: %v", err)
		}
	})
}

// Whether this is the installed service does not depend on where the data is.
func TestIsInstalledService(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	marker := service.Marker{UID: 998, StateDir: state}
	tls := filepath.Join(state, "tls")
	for _, tc := range []struct {
		name string
		src  fakeIsolationSource
		tls  string
		want bool
	}{
		{"the service", fakeIsolationSource{marker: marker, uid: 998}, tls, true},
		{"written in another way", fakeIsolationSource{marker: marker, uid: 998}, state + "//tls/", true},
		{"another TLS directory", fakeIsolationSource{marker: marker, uid: 998}, filepath.Join(state, "tls2"), false},
		{"another user", fakeIsolationSource{marker: marker, uid: 1000}, tls, false},
		{"root", fakeIsolationSource{marker: service.Marker{StateDir: state}}, tls, false},
		{"no state directory", fakeIsolationSource{marker: service.Marker{UID: 998}, uid: 998}, "tls", false},
		{"windows", fakeIsolationSource{osName: "windows", marker: marker, uid: 998}, tls, false},
		{"no marker", fakeIsolationSource{uid: 998, markerFn: func(string) (service.Marker, error) { return marker, os.ErrNotExist }}, tls, false},
	} {
		if got := isInstalledService(config.Config{TLSDir: tc.tls}, tc.src); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The service refuses a missing record also when its data is elsewhere.
func TestServerRootWitnessWithDataElsewhere(t *testing.T) {
	origWitness, origIso := approvalsRootWitness, newServerIsolationSource
	t.Cleanup(func() { approvalsRootWitness, newServerIsolationSource = origWitness, origIso })
	approvalsRootWitness = filepath.Join(t.TempDir(), "approvals.json")
	state, other := t.TempDir(), t.TempDir()
	data, tls := filepath.Join(state, "data"), filepath.Join(state, "tls")
	if err := errors.Join(
		os.WriteFile(approvalsRootWitness, []byte("{\"format\":1}\n"), 0o644),
		os.Chmod(other, 0o700), os.Symlink(other, data), os.Mkdir(tls, 0o700),
	); err != nil {
		t.Fatal(err)
	}
	newServerIsolationSource = func() isolationSource {
		return diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 998, StateDir: state}, uid: 998}}
	}
	out := startFails(t, map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": tls})
	if !strings.Contains(out, "the approvals record is missing") {
		t.Fatalf("the start says %q", out)
	}
}

// The service says once, at its start, that root does not know of its record.
func TestServerWarnsWithoutRootWitness(t *testing.T) {
	const warning = "the service's safeguards for them are missing: run weistack service install again"
	for _, tc := range []struct {
		name                     string
		rules, witness, serviced bool
		want                     int
	}{
		{"a record without a witness", true, false, true, 1},
		{"both", true, true, true, 0},
		{"neither", false, false, true, 0},
		{"not the service", true, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origWitness, origIso := approvalsRootWitness, newServerIsolationSource
			t.Cleanup(func() { approvalsRootWitness, newServerIsolationSource = origWitness, origIso })
			approvalsRootWitness = filepath.Join(t.TempDir(), "approvals.json")
			state := t.TempDir()
			tls := filepath.Join(state, "tls")
			if err := os.Mkdir(tls, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.rules {
				applyRules(t, tls, vpcRule)
			}
			if tc.witness {
				if err := os.WriteFile(approvalsRootWitness, []byte("{\"format\":1}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			uid := 1000
			if tc.serviced {
				uid = 998
			}
			newServerIsolationSource = func() isolationSource {
				return diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 998, StateDir: state}, uid: uid}}
			}
			var log safeBuffer
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			env := map[string]string{"WEISTACK_PORT": "0", "WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": tls}
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, Env{Getenv: func(k string) string { return env[k] }, Stdout: &log, Stderr: io.Discard, OnReady: func(net.Addr) { cancel() }})
			}()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(log.String(), warning); got != tc.want {
				t.Errorf("%d warnings, want %d:\n%s", got, tc.want, log.String())
			}
		})
	}
}
