package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/service"
)

const testApprovalRules = `{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`

// noServerPort returns a port on which no WeiStack answers: it hangs up at
// once, until the test ends. On the default port, a test could reach a
// WeiStack that the developer runs; on a closed one, that of another test.
func noServerPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// approvals runs weistack approvals on a TLS directory, as Main does, with
// no server running.
func approvals(t *testing.T, tls, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	port := noServerPort(t)
	page := ""
	if len(args) > 0 && (args[0] == "enroll" || args[0] == "recover") && !slices.Contains(args, "-approvals-port") {
		page = openTestPage(t, tls) // they make no code without one
	}
	var out, errOut bytes.Buffer
	code = Main(context.Background(), Env{
		Args: append([]string{"approvals"}, args...),
		Getenv: func(k string) string {
			return map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": port, "WEISTACK_APPROVALS_PORT": page}[k]
		},
		Stdout: &out, Stderr: &errOut, stdin: strings.NewReader(stdin),
	})
	return code, out.String(), errOut.String()
}

// approvalRules is what a start on tls has in force.
func approvalRules(t *testing.T, tls string) *approval.Rules {
	t.Helper()
	a, err := authority.Open(authority.Options{TLSDir: tls})
	if err != nil {
		t.Fatal(err)
	}
	rules, _, err := a.Current()
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func applyApprovalRules(t *testing.T, tls string) {
	t.Helper()
	if _, err := authority.Apply(authority.Options{TLSDir: tls}, []byte(testApprovalRules)); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalsInitCommand(t *testing.T) {
	t.Parallel()
	const (
		ready     = "The approvals record is ready.\n"
		saved     = "Saved. The server starts without approval rules.\n"
		question  = "This removes every approval rule. Calls will not wait for a person until you apply rules again.\nType yes to go on:\n"
		unchanged = "Nothing was changed.\n"
	)
	tls := filepath.Join(t.TempDir(), "tls")
	record := filepath.Join(tls, authority.DirName, "authority.json")
	for _, run := range []string{"first", "second"} {
		if code, out, errOut := approvals(t, tls, "", "init"); code != exitOK || out != ready || errOut != "" {
			t.Fatalf("%s run: exit %d, %q, %q", run, code, out, errOut)
		}
	}
	applyApprovalRules(t, tls)
	if code, _, _ := approvals(t, tls, "", "init"); code != exitOK || approvalRules(t, tls) == nil {
		t.Fatalf("init on rules: exit %d, rules %v", code, approvalRules(t, tls))
	}

	before, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, answer := range []string{"", "no\n", "Yes\n", "yes please\n", "\nyes\n", "y\n"} {
		code, out, errOut := approvals(t, tls, answer, "init", "-reset")
		if code != exitInternal || out != question+unchanged || errOut != "" {
			t.Errorf("answer %q: exit %d, %q, %q", answer, code, out, errOut)
		}
		if after, _ := os.ReadFile(record); !bytes.Equal(before, after) || approvalRules(t, tls) == nil {
			t.Fatalf("answer %q changed the record", answer)
		}
	}
	code, out, errOut := approvals(t, tls, "no\n", "init", "-reset", "-output", "json")
	var e jsonErrorEnvelope
	if json.Unmarshal([]byte(strings.TrimPrefix(errOut, question)), &e) != nil || code != exitInternal || out != "" || e.Error.Message != "Nothing was changed." {
		t.Errorf("no, as JSON: exit %d, %q, %q", code, out, errOut)
	}
	if code, out, _ := approvals(t, tls, "yes\n", "init", "-reset=false"); code != exitOK || out != ready || approvalRules(t, tls) == nil {
		t.Errorf("-reset=false: exit %d, %q", code, out)
	}

	if code, out, errOut := approvals(t, tls, "yes\n", "init", "-reset"); code != exitOK || out != question+saved || errOut != "" || approvalRules(t, tls) != nil {
		t.Fatalf("yes: exit %d, %q, %q", code, out, errOut)
	}

	// A damaged record: the message names the way out, which works.
	if err := os.WriteFile(record, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = approvals(t, tls, "", "init")
	if want := "weistack: " + record + ": the approvals record is damaged; put the file back, or run "; code != exitData || out != "" || !strings.HasPrefix(errOut, want) {
		t.Fatalf("damaged: exit %d, %q, %q", code, out, errOut)
	}
	if code, out, _ := approvals(t, tls, "yes", "init", "--reset"); code != exitOK || out != question+saved || approvalRules(t, tls) != nil {
		t.Fatalf("reset of a damaged record: exit %d, %q", code, out)
	}

	for _, args := range [][]string{{}, {"nothing"}, {"init", "file"}, {"init", "-reset=x"}, {"init", "-nothing"}, {"check", "x"}} {
		if code, _, _ := approvals(t, tls, "yes\n", args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

// TestApprovalsCheckCommand: it says nothing and makes nothing, whatever
// the settings are.
func TestApprovalsCheckCommand(t *testing.T) {
	orig := newServiceSystem
	t.Cleanup(func() { newServiceSystem = orig })
	newServiceSystem = func() *service.System { // no service is installed
		sys := service.RealSystem()
		sys.Lstat = func(string) (service.FileMeta, error) { return service.FileMeta{}, os.ErrNotExist }
		return sys
	}
	tls := filepath.Join(t.TempDir(), "tls")
	var out bytes.Buffer
	code := Main(context.Background(), Env{
		Args:   []string{"approvals", "check"},
		Getenv: func(k string) string { return map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": "none"}[k] },
		Stdout: &out, Stderr: &out,
	})
	if code != exitOK || out.Len() != 0 {
		t.Fatalf("exit %d, %q", code, &out)
	}
	if _, err := os.Lstat(tls); !os.IsNotExist(err) {
		t.Fatalf("it made %s: %v", tls, err)
	}
	if _, _, errOut := approvals(t, tls, "", "-h"); strings.Contains(errOut, "check") || !strings.Contains(errOut, "init") {
		t.Fatalf("the usage is %q", errOut)
	}
}

func TestApprovalsCommandsRootWitness(t *testing.T) {
	if approvalsRootWitness != service.ApprovalsPath {
		t.Errorf("the service looks for root's witness at %s, and root writes %s", approvalsRootWitness, service.ApprovalsPath)
	}
	witnessFile := filepath.Join(t.TempDir(), "approvals.json")
	if err := os.WriteFile(witnessFile, []byte("{\"format\":1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origWitness := approvalsRootWitness
	t.Cleanup(func() { approvalsRootWitness = origWitness })
	approvalsRootWitness = witnessFile

	t.Run("non-service-commands-ignore-root-witness", func(t *testing.T) {
		tls := filepath.Join(t.TempDir(), "tls")
		if code, _, errOut := approvals(t, tls, "", "init"); code != exitOK {
			t.Fatalf("non-service init failed: exit %d, stderr %q", code, errOut)
		}
		tls2 := filepath.Join(t.TempDir(), "tls2")
		code, out, errOut := approvals(t, tls2, "", "status")
		if code != exitOK || errOut != "" || strings.Contains(out, "the approvals record is missing") {
			t.Fatalf("non-service status: exit %d, out %q, err %q", code, out, errOut)
		}
	})

	t.Run("service-commands-respect-root-witness", func(t *testing.T) {
		tls := filepath.Join(t.TempDir(), "tls")
		port := noServerPort(t)
		runChild := func(stdin string, args ...string) (int, string, string) {
			var out, errOut bytes.Buffer
			code := Main(context.Background(), Env{
				Args: append([]string{"approvals"}, args...),
				Getenv: func(k string) string {
					return map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": port}[k]
				},
				Stdout:  &out,
				Stderr:  &errOut,
				stdin:   strings.NewReader(stdin),
				service: &serviceRuntime{},
			})
			return code, out.String(), errOut.String()
		}

		code, _, errOut := runChild("", "init")
		if code != exitData || !strings.Contains(errOut, "the approvals record is missing") {
			t.Fatalf("service init with root witness and no record: exit %d, err %q", code, errOut)
		}

		code, out, errOut := runChild("", "status", "-output", "json")
		var statusResp approvalListResp
		if code != exitOK || errOut != "" || json.Unmarshal([]byte(out), &statusResp) != nil ||
			statusResp.Available || !strings.Contains(statusResp.Reason, "the approvals record is missing") {
			t.Fatalf("service status with root witness and no record: exit %d, out %q, err %q", code, out, errOut)
		}

		code, out, errOut = runChild("yes\n", "init", "-reset")
		if code != exitOK || errOut != "" || !strings.Contains(out, "Saved.") {
			t.Fatalf("service init -reset with root witness: exit %d, out %q, err %q", code, out, errOut)
		}
	})
}
