package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// agentEnv is a WeiStack under -iam=enforce and the weistack agent
// command pointed at it, with agent files in a directory of the test's.
type agentEnv struct {
	inst   *instance
	vars   map[string]string
	port   string
	dir    string
	admin  identity.Credentials
	agents string
}

func newAgentEnv(t *testing.T) agentEnv {
	t.Helper()
	return newAgentEnvWith(t, nil)
}

// newAgentEnvWith is newAgentEnv with extra WEISTACK_* settings.
func newAgentEnvWith(t *testing.T, extra map[string]string) agentEnv {
	t.Helper()
	tls := t.TempDir()
	vars := map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": tls}
	for k, v := range extra {
		vars[k] = v
	}
	inst := startInstance(t, vars)
	_, port, _ := net.SplitHostPort(inst.addr)
	admin, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	return agentEnv{inst: inst, vars: vars, port: port, dir: tls, admin: admin, agents: t.TempDir()}
}

// run runs weistack agent args, with the flags that reach the instance.
func (e agentEnv) run(args ...string) (string, error) {
	var out bytes.Buffer
	err := Run(context.Background(), Env{
		Args:   append(append([]string{"agent"}, args...), "-port", e.port, "-agents-dir", e.agents),
		Getenv: func(k string) string { return e.vars[k] },
		Stdout: &out, Stderr: io.Discard,
	})
	return out.String(), err
}

func (e agentEnv) mustRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := e.run(args...)
	if err != nil {
		t.Fatalf("weistack agent %s: %v", strings.Join(args, " "), err)
	}
	return out
}

// do sends a request signed with creds (and a security token, for a
// session), and returns the status and body.
func (e agentEnv) do(t *testing.T, creds identity.Credentials, token, method, path, body string) (int, string) {
	t.Helper()
	return e.doWith(t, creds, token, method, path, body, nil)
}

// doWith is do, passing the response headers to headers when it is set.
func (e agentEnv) doWith(t *testing.T, creds identity.Credentials, token, method, path, body string, headers func(http.Header)) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+e.inst.addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Security-Token", token)
	}
	sigcheck.SignSDKHMAC(req, creds.AccessKey, creds.SecretKey, req.URL.Path, []byte(body), time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	if headers != nil {
		headers(res.Header)
	}
	return res.StatusCode, string(out)
}

// readAgentFile reads an agent's file, checking it is private.
func (e agentEnv) readAgentFile(t *testing.T, name string) agentFile {
	t.Helper()
	path := filepath.Join(e.agents, name+".json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("agent file mode = %o, want 600", mode)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	var f agentFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// session is an agent's temporary credentials.
type session struct {
	creds identity.Credentials
	token string
}

// assume starts a session with the agent file's bootstrap key, and
// returns the status and the session.
func (e agentEnv) assume(t *testing.T, f agentFile) (int, session) {
	t.Helper()
	body := fmt.Sprintf(`{"agency_urn":%q,"agency_session_name":"test","duration_seconds":%d}`, f.AgencyURN, f.TTLSeconds)
	status, out := e.do(t, identity.Credentials{AccessKey: f.AccessKey, SecretKey: f.SecretKey}, "",
		http.MethodPost, "/sts/v5/agencies/assume", body)
	var res struct {
		Credentials struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
			SecurityToken   string `json:"security_token"`
		} `json:"credentials"`
	}
	if status == http.StatusOK {
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("assume: %s: %v", out, err)
		}
	}
	return status, session{
		creds: identity.Credentials{AccessKey: res.Credentials.AccessKeyID, SecretKey: res.Credentials.SecretAccessKey},
		token: res.Credentials.SecurityToken,
	}
}

func (e agentEnv) mustAssume(t *testing.T, f agentFile) session {
	t.Helper()
	status, s := e.assume(t, f)
	if status != http.StatusOK {
		t.Fatalf("assume with the bootstrap key = %d, want 200", status)
	}
	return s
}

func (e agentEnv) listVPCs(t *testing.T, s session, project string) int {
	t.Helper()
	status, _ := e.do(t, s.creds, s.token, http.MethodGet, "/vpc/v1/"+project+"/vpcs", "")
	return status
}

func (e agentEnv) createVPC(t *testing.T, s session, project, name string) int {
	t.Helper()
	status, _ := e.do(t, s.creds, s.token, http.MethodPost, "/vpc/v1/"+project+"/vpcs",
		`{"vpc":{"name":"`+name+`","cidr":"10.0.0.0/16"}}`)
	return status
}

// names returns the names of the IAM resources a v5 list holds, under
// key and field.
func (e agentEnv) names(t *testing.T, path, key, field string) []string {
	t.Helper()
	status, out := e.do(t, e.admin, "", http.MethodGet, path, "")
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, status, out)
	}
	var list map[string]json.RawMessage
	var items []map[string]any
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(list[key], &items); err != nil {
		t.Fatalf("GET %s: %s: %v", path, out, err)
	}
	var names []string
	for _, item := range items {
		names = append(names, fmt.Sprint(item[field]))
	}
	return names
}

// leftovers lists what an agent create left behind: users, agencies and
// policies named for agents, agent records and agent files.
func (e agentEnv) leftovers(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, l := range []struct{ path, key, field string }{
		{"/iam/v5/users", "users", "user_name"},
		{"/iam/v5/agencies", "agencies", "agency_name"},
		{"/iam/v5/policies", "policies", "policy_name"},
	} {
		for _, n := range e.names(t, l.path, l.key, l.field) {
			if strings.HasPrefix(n, agents.Prefix) {
				out = append(out, l.key+":"+n)
			}
		}
	}
	listed := e.mustRun(t, "list", "-output", "json")
	var recs struct {
		Agents []agents.Record `json:"agents"`
	}
	if err := json.Unmarshal([]byte(listed), &recs); err != nil {
		t.Fatal(err)
	}
	for _, a := range recs.Agents {
		out = append(out, "agent:"+a.Name)
	}
	files, _ := os.ReadDir(e.agents)
	for _, f := range files {
		out = append(out, "file:"+f.Name())
	}
	return out
}

func TestAgentReadonly(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)

	out := e.mustRun(t, "create", "reader", "-policy", "readonly", "-output", "json")
	var created struct {
		agents.Record
		File string `json:"file"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("create -output json = %q: %v", out, err)
	}
	if created.Name != "reader" || created.Policy != agentPolicyReadonly || created.TTLSeconds != int(agentTTLDefault/time.Second) ||
		created.File != filepath.Join(e.agents, "reader.json") {
		t.Errorf("created = %+v", created)
	}
	f := e.readAgentFile(t, "reader")
	if f.AgencyName != agents.IdentityName("reader") || f.ProjectID == "" || f.AccountID == "" || f.AccessKey == "" ||
		f.SecretKey == "" || !strings.Contains(f.CA, "BEGIN CERTIFICATE") || f.Endpoint != "http://127.0.0.1:"+e.port {
		t.Errorf("agent file = %+v", f)
	}

	boot := session{creds: identity.Credentials{AccessKey: f.AccessKey, SecretKey: f.SecretKey}}
	if status := e.listVPCs(t, boot, f.ProjectID); status != http.StatusForbidden {
		t.Errorf("the bootstrap key lists VPCs: %d, want 403", status)
	}
	s := e.mustAssume(t, f)
	if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusOK {
		t.Errorf("a readonly session lists VPCs: %d, want 200", status)
	}
	if status := e.createVPC(t, s, f.ProjectID, "nope"); status != http.StatusForbidden {
		t.Errorf("a readonly session creates a VPC: %d, want 403", status)
	}
	if status, _ := e.do(t, s.creds, s.token, http.MethodGet, "/iam/v5/users", ""); status != http.StatusForbidden {
		t.Errorf("a readonly session lists IAM users: %d, want 403", status)
	}

	// The text output names the agent, its policy and file, and warns.
	text := e.mustRun(t, "create", "reader2", "-ttl", "30m", "-policy", "readonly")
	for _, want := range []string{"reader2", "readonly", filepath.Join(e.agents, "reader2.json"), "warning"} {
		if !strings.Contains(text, want) {
			t.Errorf("create output %q lacks %q", text, want)
		}
	}
	// A ttl under an hour: the agency allows an hour, the agent asks for
	// less.
	f2 := e.readAgentFile(t, "reader2")
	if f2.TTLSeconds != int((30*time.Minute)/time.Second) {
		t.Errorf("ttl_seconds = %d", f2.TTLSeconds)
	}
	e.mustAssume(t, f2)

	list := e.mustRun(t, "list")
	if !strings.Contains(list, "NAME") || !strings.Contains(list, "reader2") || !strings.Contains(list, "active") {
		t.Errorf("list = %q", list)
	}
	if _, err := e.run("create", "reader", "-policy", "readonly"); err == nil {
		t.Error("a second agent of the same name was made")
	}
}

func TestAgentOperator(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.mustRun(t, "create", "op", "-policy", "operator")
	f := e.readAgentFile(t, "op")
	s := e.mustAssume(t, f)
	if status := e.createVPC(t, s, f.ProjectID, "made-by-agent"); status != http.StatusOK {
		t.Errorf("an operator session creates a VPC: %d, want 200", status)
	}
	if status, out := e.do(t, s.creds, s.token, http.MethodPost, "/iam/v5/users", `{"name":"someone"}`); status != http.StatusForbidden {
		t.Errorf("an operator session creates an IAM user: %d %s, want 403", status, out)
	}
}

// TestAgentOperatorAssumesNoAgency: an operator agent keeps to its own
// policy. It assumes no agency, not even one that trusts the account, in
// either API, and neither does one made by an earlier release, whose
// policy does not deny it.
func TestAgentOperatorAssumesNoAgency(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	urn := e.openAgency(t, "manager", allowEverything)
	assume := func(s session) map[string]int {
		sts, _ := e.do(t, s.creds, s.token, http.MethodPost, "/sts/v5/agencies/assume", `{"agency_urn":"`+urn+`","agency_session_name":"s1"}`)
		classic, _ := e.do(t, s.creds, s.token, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens",
			`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"manager","domain_id":"`+e.accountID(t)+`"}}}}`)
		return map[string]int{"STS": sts, "classic IAM": classic}
	}
	refused := func(which string, s session) {
		t.Helper()
		for api, code := range assume(s) {
			if code != http.StatusForbidden {
				t.Errorf("%s assumes an agency through %s: %d, want 403", which, api, code)
			}
		}
	}

	e.mustRun(t, "create", "op", "-policy", "operator")
	f := e.readAgentFile(t, "op")
	s := e.mustAssume(t, f)
	refused("an operator agent", s)

	// The policy earlier releases gave it.
	var list struct {
		Policies []struct {
			ID   string `json:"policy_id"`
			Name string `json:"policy_name"`
		}
	}
	if err := json.Unmarshal([]byte(e.call(t, http.StatusOK, e.admin, http.MethodGet, "/iam/v5/policies?policy_type=custom", "")), &list); err != nil {
		t.Fatal(err)
	}
	const before = `{"Version":"5.0","Statement":[{"Effect":"Allow","NotAction":["iam:*:*"]}]}`
	old := 0
	for _, p := range list.Policies {
		if p.Name == "weistack-agent-op-operator" {
			doc, _ := json.Marshal(before)
			e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v5/policies/"+p.ID+"/versions", `{"policy_document":`+string(doc)+`,"set_as_default":true}`)
			old++
		}
	}
	if old != 1 {
		t.Fatalf("%d operator policies in %+v", old, list)
	}
	s = e.mustAssume(t, f)
	if status := e.createVPC(t, s, f.ProjectID, "made-by-agent"); status != http.StatusOK {
		t.Fatalf("the earlier policy lets it create a VPC: %d", status)
	}
	refused("an earlier operator agent", s)

	// Rights of the administrator's own choice may include assuming.
	for name, c := range map[string]struct {
		statement string
		want      int
	}{
		"assumes": {`{"Effect":"Allow","Action":["sts:agencies:assume"]}`, http.StatusOK},
		"stays":   {`{"Effect":"Allow","NotAction":["iam:*:*"]},{"Effect":"Deny","Action":["sts:agencies:assume","iam:tokens:assume"]}`, http.StatusForbidden},
	} {
		doc := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(doc, []byte(`{"Version":"5.0","Statement":[`+c.statement+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		e.mustRun(t, "create", name, "-policy-file", doc)
		if got := assume(e.mustAssume(t, e.readAgentFile(t, name)))["STS"]; got != c.want {
			t.Errorf("the custom agent %q assumes an agency: %d, want %d", name, got, c.want)
		}
	}
}

func TestAgentCustomPolicy(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	doc := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(doc, []byte(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:create"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRun(t, "create", "custom", "-policy-file", doc)
	f := e.readAgentFile(t, "custom")
	s := e.mustAssume(t, f)
	if status := e.createVPC(t, s, f.ProjectID, "custom"); status != http.StatusOK {
		t.Errorf("a session of a policy allowing vpc:vpcs:create creates a VPC: %d, want 200", status)
	}
	if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusForbidden {
		t.Errorf("a session of a policy allowing only vpc:vpcs:create lists VPCs: %d, want 403", status)
	}
	// Revoking now deletes the policies made for the agent.
	e.mustRun(t, "revoke", "custom", "-now")
	if left := e.leftovers(t); len(left) > 0 {
		t.Errorf("after revoke -now: %v", left)
	}
}

func TestAgentSuspendResume(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.mustRun(t, "create", "sus", "-policy", "readonly")
	f := e.readAgentFile(t, "sus")
	s := e.mustAssume(t, f)

	out := e.mustRun(t, "suspend", "sus", "-reason", "looping")
	if !strings.Contains(out, "suspended") || !strings.Contains(out, "looping") {
		t.Errorf("suspend = %q", out)
	}
	if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusUnauthorized && status != http.StatusForbidden {
		t.Errorf("a suspended agent's session lists VPCs: %d, want 401 or 403", status)
	}
	if status, _ := e.assume(t, f); status == http.StatusOK {
		t.Error("a suspended agent started a session")
	}
	if list := e.mustRun(t, "list"); !strings.Contains(list, "suspended (by administrator: looping)") {
		t.Errorf("list = %q", list)
	}

	if out := e.mustRun(t, "resume", "sus"); !strings.Contains(out, "active") {
		t.Errorf("resume = %q", out)
	}
	if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusOK {
		t.Errorf("a resumed agent's session lists VPCs: %d, want 200", status)
	}
	e.mustAssume(t, f)
}

func TestAgentRevoke(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.mustRun(t, "create", "gone", "-policy", "readonly")
	f := e.readAgentFile(t, "gone")
	s := e.mustAssume(t, f)

	out := e.mustRun(t, "revoke", "gone")
	if !strings.Contains(out, "run until") {
		t.Errorf("revoke = %q", out)
	}
	if _, err := os.Stat(filepath.Join(e.agents, "gone.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the agent file stays after revoke: %v", err)
	}
	if status, _ := e.assume(t, f); status == http.StatusOK {
		t.Error("a revoked agent's bootstrap key started a session")
	}
	if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusOK {
		t.Errorf("a revoked agent's live session lists VPCs: %d, want 200 until it expires", status)
	}
	if list := e.mustRun(t, "list"); !strings.Contains(list, "revoked, retires at") {
		t.Errorf("list = %q", list)
	}

	if out := e.mustRun(t, "revoke", "gone", "-now"); !strings.Contains(out, "ended now") {
		t.Errorf("revoke -now = %q", out)
	}
	if status := e.listVPCs(t, s, f.ProjectID); status == http.StatusOK {
		t.Error("a session survived revoke -now")
	}
	if left := e.leftovers(t); len(left) > 0 {
		t.Errorf("after revoke -now: %v", left)
	}
}

func TestAgentCreateRefusals(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	long := strings.Repeat("a", agentMaxName+1)
	below := (agentTTLMin - time.Minute).String()
	above := (agentTTLMax + time.Hour).String()
	for _, args := range [][]string{
		{"create", "bad name", "-policy", "readonly"},
		{"create", "bad/name", "-policy", "readonly"},
		{"create", long, "-policy", "readonly"},
		{"create", "", "-policy", "readonly"},
		{"create", "ok", "-policy", "readonly", "-ttl", below},
		{"create", "ok", "-policy", "readonly", "-ttl", above},
		{"create", "ok", "-policy", "readonly", "-ttl", "soon"},
		{"create", "ok", "-policy", "admin"},
		{"create", "ok"},
		{"create", "ok", "-policy", "readonly", "-policy-file", "x.json"},
		{"create"},
	} {
		_, err := e.run(args...)
		if ExitCode(err) != exitUsage {
			t.Errorf("agent %q: %v (exit %d), want a usage error", args, err, ExitCode(err))
		}
	}
	if left := e.leftovers(t); len(left) > 0 {
		t.Errorf("refused creates left %v", left)
	}
	// The longest name works.
	e.mustRun(t, "create", strings.Repeat("a", agentMaxName), "-policy", "readonly", "-ttl", agentTTLMax.String())
}

func TestAgentCreateFailureLeavesNothing(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	// A policy already holds the name the bootstrap user's policy needs,
	// so create fails after making the user, the agency and the custom
	// policy.
	taken := `{"policy_name":"` + agents.IdentityName("half") + `-assume","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:vpcs:list\"]}]}"}`
	if status, out := e.do(t, e.admin, "", http.MethodPost, "/iam/v5/policies", taken); status != http.StatusCreated {
		t.Fatalf("creating the policy in the way = %d %s", status, out)
	}
	doc := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(doc, []byte(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:list"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := e.run("create", "half", "-policy-file", doc)
	if ExitCode(err) != exitAPI {
		t.Fatalf("create with its policy name taken: %v (exit %d), want an API error", err, ExitCode(err))
	}
	left := e.leftovers(t)
	if len(left) != 1 || left[0] != "policies:"+agents.IdentityName("half")+"-assume" {
		t.Errorf("a failed create left %v; want only the policy in its way", left)
	}
}

func TestAgentCommandUsage(t *testing.T) {
	t.Parallel()
	run := func(args ...string) error {
		return Run(context.Background(), Env{Args: append([]string{"agent"}, args...), Getenv: func(string) string { return "" },
			Stdout: io.Discard, Stderr: io.Discard})
	}
	for _, args := range [][]string{{}, {"nothing"}, {"suspend"}, {"resume", "a", "b"}, {"revoke"}, {"list", "extra"}} {
		if err := run(args...); ExitCode(err) != exitUsage {
			t.Errorf("agent %q: %v, want a usage error", args, err)
		}
	}
	if err := run("-h"); err != nil {
		t.Errorf("agent -h: %v", err)
	}
}
