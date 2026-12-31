package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/server"
)

func TestRulesTestText(t *testing.T) {
	t.Parallel()

	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"objects","actions":["obs:object:deleteObject"]},
		{"id":"disks","actions":["evs:volumes:delete"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := approval.Analyze(rs, approval.AnalyzeOptions{
		Baseline:     approval.Starter(),
		BaselineName: "the starter",
		WhyNotApprovable: func(action string) string {
			if action == "obs:object:deleteObject" {
				return "WeiStack cannot tell whether it is still the same object"
			}
			return ""
		},
		AlsoHolds: []approval.Taken{
			{Action: "ecs:cloudServers:deleteServers", Also: []string{"evs:volumes:delete"}, Always: true},
		},
	})
	got := formatRulesAnalysis(a, false)
	missing := strings.Join(a.Baseline.Missing, ", ")
	want := fmt.Sprintf(
		"rule objects                1 action   obs:object:deleteObject\n"+
			"  does not cover: overwriting. obs:object:putObject replaces an object without asking; name it too to stop that\n"+
			"  cannot be approved: obs:object:deleteObject, because WeiStack cannot tell whether it is still the same object. Only the administrator can make this call\n"+
			"rule disks                  1 action   evs:volumes:delete\n"+
			"  also holds back: ecs:cloudServers:deleteServers, always, because a server's system disk goes with it (evs:volumes:delete)\n"+
			"changing actions            %d: 2 covered, 0 partly, %d not\n"+
			"against the starter         missing: %s\n"+
			"This does not say your rules are complete. It says what they leave out.\n",
		a.Coverage.Total, a.Coverage.Not, missing,
	)
	if got != want {
		t.Fatalf("formatRulesAnalysis:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// The commands must say what the server would do, not only what a caller of
// Analyze passes in.
func TestRulesOptionsKnowTheServer(t *testing.T) {
	t.Parallel()

	opt := rulesOptions(approval.Starter(), "the starter")
	if opt.WhyNotApprovable == nil || opt.WhyNotApprovable("obs:object:abortMultipartUpload") == "" {
		t.Error("rules test does not say that obs:object:abortMultipartUpload cannot be approved")
	}
	size := fmt.Sprintf("over %d KiB", audit.MaxBodyBytes>>10)
	if why := opt.WhyNotApprovable("obs:object:putObject"); !strings.Contains(why, size) || !strings.Contains(approval.StarterNote(), size) {
		t.Errorf("the limit of an upload is %s: rules test says %q, and the starter %q", size, why, approval.StarterNote())
	}
	if got, want := len(opt.TakesAlong), len(server.TakesAlong()); got != want || want == 0 {
		t.Errorf("TakesAlong has %d rows, want the server's %d", got, want)
	}
	if got, want := len(opt.AlsoHolds), len(server.AlsoHolds()); got != want {
		t.Errorf("AlsoHolds has %d rows, want the server's %d", got, want)
	}
}

func TestRulesApplyText(t *testing.T) {
	t.Parallel()

	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"objects","actions":["obs:object:deleteObject"]},
		{"id":"disks","actions":["evs:volumes:delete"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := approval.Analyze(rs, approval.AnalyzeOptions{
		Baseline:     approval.Starter(),
		BaselineName: "the starter",
		AlsoHolds: []approval.Taken{
			{Action: "ecs:cloudServers:deleteServers", Also: []string{"evs:volumes:delete"}, Always: true},
		},
	})

	got := formatRulesPlan(a, []string{"objects", "disks"}, nil, []string{"old"})
	want := formatRulesAnalysis(a, false) +
		"added                       objects, disks\n" +
		"removed                     none\n" +
		"changed                     old\n"
	if got != want {
		t.Fatalf("formatRulesPlan:\n%s\nwant:\n%s", got, want)
	}

	const saved = "Saved. The rules take effect when the server starts.\n"
	for _, tt := range []struct {
		rules        int
		inForce      bool
		silent, note string
		want         string
	}{
		{1, true, "", "a note", "In force now.\na note\n"},
		{1, false, "", "", saved},
		{2, false, "http://127.0.0.1:1", "", "No server answered on http://127.0.0.1:1.\n" + saved},
		{0, true, "", "", "No approval rules are in force now.\n"},
		{0, false, "", "", "Saved. The server starts without approval rules.\n"},
	} {
		if got := formatRulesResult(tt.rules, tt.inForce, tt.silent, tt.note); got != tt.want {
			t.Errorf("formatRulesResult = %q, want %q", got, tt.want)
		}
	}
}

func TestApprovalsRulesCommandsOffline(t *testing.T) {
	t.Parallel()

	tls := filepath.Join(t.TempDir(), "tls")

	// starter prints valid JSON to stdout and the note to stderr.
	code, out, errOut := approvals(t, tls, "", "rules", "starter")
	if code != exitOK {
		t.Fatalf("starter: exit %d, err %q", code, errOut)
	}
	if _, err := approval.ParseRules([]byte(out)); err != nil {
		t.Fatalf("starter stdout is not valid rules: %v", err)
	}
	if errOut != approval.StarterNote() {
		t.Fatalf("starter stderr:\ngot:\n%s\nwant:\n%s", errOut, approval.StarterNote())
	}

	// show with no rules prints "No rules." on stderr.
	code, out, errOut = approvals(t, tls, "", "rules", "show")
	if code != exitOK || out != "" || errOut != "No rules.\n" {
		t.Fatalf("show empty: exit %d, out %q, err %q", code, out, errOut)
	}

	// rules test from stdin, -uncovered, -strict, -output json, and size limit.
	code, out, errOut = approvals(t, tls, testApprovalRules, "rules", "test", "-f", "-")
	if code != exitOK || !strings.Contains(out, "rule databases") || !strings.Contains(out, "against the starter") || errOut != "" {
		t.Fatalf("test stdin: exit %d, out %q, err %q", code, out, errOut)
	}
	code, _, _ = approvals(t, tls, testApprovalRules, "rules", "test", "-f", "-", "-strict")
	if code != exitInternal {
		t.Fatalf("test -strict on partial rules: exit %d, want %d", code, exitInternal)
	}
	code, _, _ = approvals(t, tls, string(approval.StarterJSON()), "rules", "test", "-f", "-", "-strict")
	if code != exitOK {
		t.Fatalf("test -strict on starter: exit %d, want %d", code, exitOK)
	}
	code, out, _ = approvals(t, tls, testApprovalRules, "rules", "test", "-f", "-", "-uncovered")
	if code != exitOK || !strings.Contains(out, "uncovered:\n") {
		t.Fatalf("test -uncovered: exit %d, out %q", code, out)
	}
	code, out, _ = approvals(t, tls, testApprovalRules, "rules", "test", "-f", "-", "-output", "json")
	var parsed approval.Analysis
	if code != exitOK || json.Unmarshal([]byte(out), &parsed) != nil || len(parsed.Rules) != 1 {
		t.Fatalf("test -output json: exit %d, out %q", code, out)
	}
	// A rule for some callers is warned about, by test and by apply.
	const forSome = `{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"],"principals":["agent:*"]},
		{"id":"disks","actions":["evs:volumes:delete"],"principals":["agent:*"]}]}`
	const warning = "if the callers in principals have IAM rights, they can make or change another identity, which is not held: leave principals out, unless their policy allows no IAM actions"
	code, out, _ = approvals(t, tls, forSome, "rules", "test", "-f", "-")
	if code != exitOK || strings.Count(out, warning) != 1 || !strings.Contains(out, "\nwarning for databases, disks: "+warning+"\n") {
		t.Fatalf("test, some principals: exit %d, out %q", code, out)
	}
	code, out, _ = approvals(t, tls, forSome, "rules", "test", "-f", "-", "-output", "json")
	parsed = approval.Analysis{}
	if code != exitOK || json.Unmarshal([]byte(out), &parsed) != nil || !slices.Contains(parsed.Rules[0].Warnings, warning) {
		t.Fatalf("test -output json, some principals: exit %d, out %q", code, out)
	}
	code, out, errOut = approvals(t, t.TempDir(), forSome, "rules", "apply", "-")
	if warned, _, saved := strings.Cut(out, "Saved."); code != exitOK || !saved || !strings.Contains(warned, "warning for databases, disks: "+warning+"\n") {
		t.Fatalf("apply, some principals: exit %d, out %q, err %q", code, out, errOut)
	}
	tooBig := testApprovalRules + strings.Repeat(" ", approval.MaxRulesBytes)
	code, _, errOut = approvals(t, tls, tooBig, "rules", "test", "-f", "-")
	if code != exitUsage || !strings.Contains(errOut, strconv.Itoa(approval.MaxRulesBytes)) {
		t.Fatalf("oversize rules: exit %d, err %q", code, errOut)
	}

	// apply on a stopped server writes the exact bytes and prints the non-service note.
	rulesFile := filepath.Join(t.TempDir(), "rules.json")
	rulesContent := "{\n  \"version\": 1,\n  \"rules\": [\n    {\"id\": \"databases\", \"actions\": [\"rds:instance:deleteInstance\"]}\n  ]\n}\n"
	if err := os.WriteFile(rulesFile, []byte(rulesContent), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = approvals(t, tls, "", "rules", "apply", rulesFile)
	if code != exitOK || errOut != "" ||
		!strings.Contains(out, "added                       databases\n") ||
		!strings.Contains(out, "Saved. The rules take effect when the server starts.\n") ||
		!strings.Contains(out, "it runs without them and does not say so.") {
		t.Fatalf("apply offline: exit %d, out %q, err %q", code, out, errOut)
	}

	// show returns the exact bytes applied.
	code, out, errOut = approvals(t, tls, "", "rules", "show")
	if code != exitOK || out != rulesContent || errOut != "" {
		t.Fatalf("show after apply: exit %d, out %q, err %q", code, out, errOut)
	}

	// apply empty rules omits the downgrade note.
	code, out, errOut = approvals(t, tls, `{"version":1,"rules":[]}`, "rules", "apply", "-")
	if code != exitOK || errOut != "" || strings.Contains(out, "Note:") || !strings.Contains(out, "removed                     databases\n") {
		t.Fatalf("apply empty: exit %d, out %q, err %q", code, out, errOut)
	}

	// status on a stopped server reads from disk.
	code, out, errOut = approvals(t, tls, "", "status")
	if code != exitOK || errOut != "" || !strings.Contains(out, "Mode        administrator\n") || !strings.Contains(out, "Available   no (no administrator keys that this user can read in ") {
		t.Fatalf("status offline: exit %d, out %q, err %q", code, out, errOut)
	}
}

// startApprovalServer starts a real WeiStack server in enforce mode with
// its own temp data and TLS directories, returning its port and cleanup.
func startApprovalServer(t *testing.T, tlsDir string) (port int, admin identity.Credentials) {
	t.Helper()
	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		var out, errOut bytes.Buffer
		done <- Run(ctx, Env{
			Args:   []string{"-host", "127.0.0.1", "-port", "0", "-iam", "enforce", "-project-id", approvalProject, "-tls-dir", tlsDir, "-data-dir", dataDir, "-lifecycle-delay", "0"},
			Getenv: func(string) string { return "" },
			Stdout: &out, Stderr: &errOut,
			OnReady: func(addr net.Addr) {
				ready <- addr.(*net.TCPAddr).Port
			},
		})
	}()
	select {
	case port = <-ready:
	case err := <-done:
		t.Fatalf("server exited before ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server exited with error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("server did not stop")
		}
	})
	creds, err := readJSON[identity.Credentials](filepath.Join(tlsDir, adminCredentialsFile))
	if err != nil {
		t.Fatalf("reading admin creds: %v", err)
	}
	return port, creds
}

func TestApprovalsRulesAndStatusRunningServer(t *testing.T) {
	tls := filepath.Join(t.TempDir(), "tls")
	port, admin := startApprovalServer(t, tls)

	runCmd := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		full := append([]string{"approvals"}, args...)
		full = append(full, "-port", strconv.Itoa(port), "-tls-dir", tls)
		code := Main(context.Background(), Env{
			Args:   full,
			Getenv: func(string) string { return "" },
			Stdout: &out, Stderr: &errOut,
			stdin: strings.NewReader(stdin),
		})
		return code, out.String(), errOut.String()
	}

	// Apply rules while server is running -> "In force now."
	code, out, errOut := runCmd(testApprovalRules, "rules", "apply", "-")
	if code != exitOK || errOut != "" || !strings.Contains(out, "In force now.\n") {
		t.Fatalf("apply live: exit %d, out %q, err %q", code, out, errOut)
	}

	// Status shows 1 rule, epoch 2, available yes, waiting 0.
	code, out, errOut = runCmd("", "status")
	if code != exitOK || errOut != "" ||
		!strings.Contains(out, "Mode        administrator\n") ||
		!strings.Contains(out, "Available   yes\n") ||
		!strings.Contains(out, "Rules       1 (epoch 2)\n") ||
		!strings.Contains(out, "Waiting     0\n") {
		t.Fatalf("status live: exit %d, out %q, err %q", code, out, errOut)
	}

	// JSON status matches GET /_weistack/approvals.
	code, out, errOut = runCmd("", "status", "-output", "json")
	var list approvalListResp
	if code != exitOK || errOut != "" || json.Unmarshal([]byte(out), &list) != nil || !list.Available || list.Rules != 1 {
		t.Fatalf("status json: exit %d, out %q, err %q", code, out, errOut)
	}

	// Trigger a real pending approval on RDS delete so status lists it.
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	user := createAllAccessUser(t, base, admin)
	dbID := createRDSInstance(t, base, admin)
	statusCode, body := signedRequest(t, user, http.MethodDelete, base+"/rds/v3/0123456789abcdef0123456789abcdef/instances/"+dbID, "")
	if statusCode != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("expected 0901 on RDS delete, got %d %s", statusCode, body)
	}

	code, out, errOut = runCmd("", "status")
	if code != exitOK || errOut != "" ||
		!strings.Contains(out, "Waiting     1\n") ||
		!strings.Contains(out, "rds DELETE") ||
		!strings.Contains(out, "1 resource  until ") {
		t.Fatalf("status with pending: exit %d, out %q, err %q", code, out, errOut)
	}

	// init -reset while the server is running: no rule is left.
	code, out, errOut = runCmd("yes\n", "init", "-reset")
	if code != exitOK || errOut != "" || !strings.HasSuffix(out, "\nNo approval rules are in force now.\n") {
		t.Fatalf("init -reset live: exit %d, out %q, err %q", code, out, errOut)
	}
	if got := approvalRules(t, tls); got != nil {
		t.Fatalf("expected nil rules after reset, got %+v", got)
	}
}

func signedRequest(t *testing.T, creds identity.Credentials, method, rawURL, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	sigcheck.SignSDKHMAC(req, creds.AccessKey, creds.SecretKey, req.URL.Path, []byte(body), time.Now())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := readAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func readAll(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}

func createAllAccessUser(t *testing.T, base string, admin identity.Credentials) identity.Credentials {
	t.Helper()
	code, body := signedRequest(t, admin, http.MethodPost, base+"/iam/v3/users", `{"user":{"name":"builder"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create user: %d %s", code, body)
	}
	uid := jsonField(t, body, "user", "id")
	code, body = signedRequest(t, admin, http.MethodPost, base+"/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create key: %d %s", code, body)
	}
	creds := identity.Credentials{AccessKey: jsonField(t, body, "credential", "access"), SecretKey: jsonField(t, body, "credential", "secret")}
	code, body = signedRequest(t, admin, http.MethodPost, base+"/iam/v5/policies",
		`{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`)
	if code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", code, body)
	}
	pid := jsonField(t, body, "policy", "policy_id")
	code, body = signedRequest(t, admin, http.MethodPost, base+"/iam/v5/policies/"+pid+"/attach-user", `{"user_id":"`+uid+`"}`)
	if code != http.StatusOK {
		t.Fatalf("attach policy: %d %s", code, body)
	}
	return creds
}

var testRDSSeq atomic.Int64

func createRDSInstance(t *testing.T, base string, admin identity.Credentials) string {
	t.Helper()
	n := strconv.FormatInt(testRDSSeq.Add(1), 10)
	const proj = "0123456789abcdef0123456789abcdef"
	code, body := signedRequest(t, admin, http.MethodPost, base+"/vpc/v1/"+proj+"/vpcs", `{"vpc":{"name":"v-`+n+`","cidr":"10.0.0.0/16"}}`)
	if code != http.StatusOK {
		t.Fatalf("create vpc: %d %s", code, body)
	}
	vpcID := jsonField(t, body, "vpc", "id")
	code, body = signedRequest(t, admin, http.MethodPost, base+"/vpc/v1/"+proj+"/subnets",
		`{"subnet":{"name":"s-`+n+`","cidr":"10.0.1.0/24","gateway_ip":"10.0.1.1","vpc_id":"`+vpcID+`"}}`)
	if code != http.StatusOK {
		t.Fatalf("create subnet: %d %s", code, body)
	}
	subnetID := jsonField(t, body, "subnet", "id")
	code, body = signedRequest(t, admin, http.MethodPost, base+"/vpc/v1/"+proj+"/security-groups", `{"security_group":{"name":"sg-`+n+`"}}`)
	if code != http.StatusOK {
		t.Fatalf("create sg: %d %s", code, body)
	}
	sgID := jsonField(t, body, "security_group", "id")
	code, body = signedRequest(t, admin, http.MethodPost, base+"/rds/v3/"+proj+"/instances",
		`{"name":"orders-db-`+n+`","datastore":{"type":"PostgreSQL","version":"14"},"flavor_ref":"rds.pg.n1.large.2","volume":{"type":"CLOUDSSD","size":40},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a","vpc_id":"`+vpcID+`","subnet_id":"`+subnetID+`","security_group_id":"`+sgID+`","password":"Password123!"}`)
	if code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("create rds: %d %s", code, body)
	}
	return jsonField(t, body, "instance", "id")
}
