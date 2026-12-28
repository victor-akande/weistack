package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/mcp"
)

// mcpClient connects the SDK's own client to `weistack mcp` for agent
// name, in memory, speaking protocol version (the latest when "").
func (e agentEnv) mcpClient(t *testing.T, name, version string) *sdk.ClientSession {
	t.Helper()
	f := e.readAgentFile(t, name)
	caller, err := mcp.NewCaller(f, f.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.New(t.Context(), f, caller, "test")
	if err != nil {
		t.Fatal(err)
	}
	ct, st := sdk.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.MCP().Run(ctx, st) }()
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1.2"}, nil)
	cs, err := client.Connect(ctx, ct, &sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("connecting at %q: %v", version, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// callTool calls a tool and decodes its structured result into out.
func callTool(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any, out any) *sdk.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if out == nil {
		return res
	}
	var raw []byte
	switch {
	case res.StructuredContent != nil:
		raw, err = json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
	case len(res.Content) == 1:
		// An error result carries its JSON as text.
		if text, ok := res.Content[0].(*sdk.TextContent); ok {
			raw = []byte(text.Text)
		}
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, out) // a tool's own error is text, not JSON
	}
	return res
}

// agentEvents returns the audit events of operation op that carry agent
// context.
func (e agentEnv) agentEvents(t *testing.T, op string) []audit.Event {
	t.Helper()
	status, body := e.do(t, e.admin, "", "GET", "/_weistack/audit?limit="+strconv.Itoa(audit.MaxQueryLimit), "")
	if status != 200 {
		t.Fatalf("audit = %d %s", status, body)
	}
	var page struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, ev := range page.Events {
		if ev.Op.Operation == op && ev.Agent != nil {
			out = append(out, ev)
		}
	}
	return out
}

// findString returns the first string value of key anywhere in v.
func findString(v any, key string) string {
	switch v := v.(type) {
	case map[string]any:
		if s, ok := v[key].(string); ok {
			return s
		}
		for _, x := range v {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range v {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	}
	return ""
}

func newMCPEnv(t *testing.T) agentEnv {
	t.Helper()
	e := newAgentEnv(t)
	e.vars["WEISTACK_AUDIT_SYNC"] = "true"
	return e
}

func TestMCPActsAsTheAgent(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t)
	e.mustRun(t, "create", "bot", "-policy", "readonly")

	for _, version := range []string{"", "2025-11-25"} {
		t.Run("protocol "+version, func(t *testing.T) {
			cs := e.mcpClient(t, "bot", version)
			const wantIsolation = "WeiStack reports isolation Checked, unverified; ask the user to run weistack doctor."
			if initRes := cs.InitializeResult(); initRes == nil || !strings.HasSuffix(initRes.Instructions, wantIsolation) {
				t.Errorf("initialize instructions = %+v, want suffix %q", initRes, wantIsolation)
			}
			tools, err := cs.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range tools.Tools {
				names = append(names, tool.Name)
				readOnly := tool.Annotations != nil && tool.Annotations.ReadOnlyHint
				if readOnly != (tool.Name != mcp.ToolCall) {
					t.Errorf("%s: readOnlyHint = %v", tool.Name, readOnly)
				}
			}
			slices.Sort(names)
			want := []string{mcp.ToolCall, mcp.ToolDescribe, mcp.ToolExplain, mcp.ToolActivity, mcp.ToolQuotas, mcp.ToolSearch, mcp.ToolWaitFor, mcp.ToolWhoami}
			slices.Sort(want)
			if !slices.Equal(names, want) {
				t.Fatalf("tools = %v", names)
			}

			var who mcp.WhoamiOut
			callTool(t, cs, mcp.ToolWhoami, nil, &who)
			if who.Agent != "bot" || who.Policy != "readonly" || who.SessionExpires == "" ||
				who.AccountID == "" || who.AccountID != e.readAgentFile(t, "bot").AccountID {
				t.Errorf("whoami = %+v", who)
			}

			// Config's operations need the account in their path: it
			// defaults to the agent's.
			var resources mcp.CallOut
			callTool(t, cs, mcp.ToolCall, map[string]any{"service": "rms", "operation": "ListAllResources"}, &resources)
			if resources.Status != 200 {
				t.Errorf("ListAllResources without path_params = %+v", resources)
			}

			var found mcp.SearchOut
			callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "list vpcs", "service": "vpc"}, &found)
			if len(found.Operations) == 0 || found.Operations[0].Operation != "ListVpcs" {
				t.Errorf("search list vpcs = %+v", found.Operations)
			}

			// Pages: each says how many match and where the next starts.
			const page = 2
			var first, second mcp.SearchOut
			callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "list", "service": "vpc", "limit": page}, &first)
			if len(first.Operations) != page || !first.HasMore || first.NextOffset != page || first.Total <= page {
				t.Fatalf("first page = %d operations, total %d, has_more %v, next %d", len(first.Operations), first.Total, first.HasMore, first.NextOffset)
			}
			callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "list", "service": "vpc", "limit": page, "offset": first.NextOffset}, &second)
			if second.Total != first.Total || len(second.Operations) == 0 || second.Operations[0].Operation == first.Operations[0].Operation {
				t.Errorf("second page = %+v", second)
			}
			// No operation matches every word: those that match some,
			// with a hint that says so.
			var partial mcp.SearchOut
			callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "list nosuchthing", "service": "vpc"}, &partial)
			if len(partial.Operations) == 0 || partial.Hint == "" {
				t.Errorf("a partial match = %+v", partial)
			}
			if found.Hint != "" {
				t.Errorf("a full match has a hint: %q", found.Hint)
			}

			// The schema bounds limit, and the client is told.
			if res := callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "list", "limit": 51}, nil); !res.IsError {
				t.Error("a limit over the maximum was accepted")
			}
		})
	}

	cs := e.mcpClient(t, "bot", "")
	// A readonly agent reads its activity and its quotas.
	for _, tool := range []string{mcp.ToolActivity, mcp.ToolQuotas} {
		if res := callTool(t, cs, tool, nil, nil); res.IsError {
			t.Errorf("%s as readonly = %+v", tool, res.Content)
		}
	}
	var out mcp.CallOut
	if res := callTool(t, cs, mcp.ToolCall, map[string]any{"service": "vpc", "operation": "ListVpcs"}, &out); res.IsError || out.Status != 200 {
		t.Fatalf("ListVpcs = %+v %+v", res, out)
	}

	// A write needs a reason; this agent may not write; the reason is
	// recorded with any secret in it hidden.
	create := map[string]any{"service": "vpc", "operation": "CreateVpc", "body": map[string]any{"vpc": map[string]any{"name": "net", "cidr": "10.0.0.0/16"}}}
	if res := callTool(t, cs, mcp.ToolCall, create, nil); !res.IsError {
		t.Error("a write without a reason was sent")
	}
	if len(e.agentEvents(t, "CreateVpc")) != 0 {
		t.Error("a write without a reason reached WeiStack")
	}
	// A key-like run, built here so that no secret-like string is in the
	// source for secret scanners to flag (#168).
	secret := strings.Repeat("Canary0", 7)
	create["reason"] = "the team needs a network; password=hunter2 and key " + secret
	out = mcp.CallOut{}
	if res := callTool(t, cs, mcp.ToolCall, create, &out); !res.IsError || out.Status != 403 {
		t.Fatalf("CreateVpc as readonly = %+v %+v", res, out)
	}

	// The refusal's encoded message explains it.
	encoded := findString(out.Body, "encoded_authorization_message")
	var why mcp.ExplainOut
	if res := callTool(t, cs, mcp.ToolExplain, map[string]any{"encoded_message": encoded}, &why); res.IsError || encoded == "" {
		t.Errorf("explain_denial of %q = %+v", encoded, res.Content)
	} else if text, _ := json.Marshal(why.Explanation); !strings.Contains(string(text), "vpc:vpcs:create") || !strings.Contains(string(text), "implicit deny") {
		t.Errorf("explanation = %s", text)
	}

	// Each operation found says whether the agent may call it.
	var found mcp.SearchOut
	callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "vpcs", "service": "vpc", "limit": 50}, &found)
	allowed := map[string]string{}
	for _, op := range found.Operations {
		allowed[op.Operation] = op.Allowed
	}
	if allowed["ListVpcs"] != "allowed" || allowed["CreateVpc"] != "denied" {
		t.Errorf("allowed = %v", allowed)
	}
	var described mcp.OperationsOut
	callTool(t, cs, mcp.ToolDescribe, map[string]any{"operation": "DeleteVpc", "service": "vpc"}, &described)
	if len(described.Operations) == 0 || described.Operations[0].Allowed != "denied" {
		t.Errorf("describe DeleteVpc = %+v", described.Operations)
	}
	// Describe has the request body's fields; search leaves them out.
	var withBody mcp.OperationsOut
	callTool(t, cs, mcp.ToolDescribe, map[string]any{"operation": "CreateVpc", "service": "vpc"}, &withBody)
	if len(withBody.Operations) != 1 || !slices.Contains(withBody.Operations[0].Body, reqbody.Field{Name: "vpc", Type: "object", Required: reqbody.RequiredYes}) ||
		!slices.Contains(withBody.Operations[0].Body, reqbody.Field{Name: "vpc.name", Type: "string", Required: reqbody.RequiredNo}) {
		t.Errorf("describe CreateVpc = %+v", withBody.Operations)
	}
	if len(described.Operations) > 0 && described.Operations[0].Body != nil {
		t.Errorf("DeleteVpc takes no body, described with %+v", described.Operations[0].Body)
	}
	var searched mcp.SearchOut
	callTool(t, cs, mcp.ToolSearch, map[string]any{"query": "create vpc", "service": "vpc"}, &searched)
	for _, op := range searched.Operations {
		if op.Body != nil {
			t.Errorf("search returns the body of %s", op.Operation)
		}
	}

	evs := e.agentEvents(t, "CreateVpc")
	if len(evs) != 1 {
		t.Fatalf("CreateVpc events with agent context = %d", len(evs))
	}
	a := evs[0].Agent
	if a.MCPCall == "" || a.Client != "test-client/1.2" ||
		!strings.HasPrefix(a.Reason, "the team needs a network") ||
		strings.Contains(a.Reason, "hunter2") || strings.Contains(a.Reason, secret) {
		t.Errorf("agent context = %+v", a)
	}
	if evs[0].Actor.AgencyName != "weistack-agent-bot" || evs[0].Decision.Outcome != audit.OutcomeDenied {
		t.Errorf("event = %+v %+v", evs[0].Actor, evs[0].Decision)
	}
	if list := e.agentEvents(t, "ListVpcs"); len(list) == 0 || list[0].Agent.Reason != "" {
		t.Errorf("ListVpcs events = %+v", list)
	}
}

func TestMCPCallPaths(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t)
	e.mustRun(t, "create", "ops", "-policy", "operator")
	cs := e.mcpClient(t, "ops", "")

	var out mcp.CallOut
	create := map[string]any{"service": "vpc", "operation": "CreateVpc", "reason": "a network for tests",
		"body": map[string]any{"vpc": map[string]any{"name": "net", "cidr": "10.0.0.0/16"}}}
	if res := callTool(t, cs, mcp.ToolCall, create, &out); res.IsError || out.Status != 200 {
		t.Fatalf("CreateVpc = %+v", out)
	}
	id, _ := out.Body.(map[string]any)["vpc"].(map[string]any)["id"].(string)
	if id == "" {
		t.Fatalf("CreateVpc body = %+v", out.Body)
	}
	show := map[string]any{"service": "vpc", "operation": "ShowVpc", "path_params": map[string]any{"vpc_id": id}}
	out = mcp.CallOut{}
	if res := callTool(t, cs, mcp.ToolCall, show, &out); res.IsError || out.Status != 200 {
		t.Fatalf("ShowVpc = %+v", out)
	}
	// A parameter cannot leave its segment.
	show["path_params"] = map[string]any{"vpc_id": "../../v1/" + id}
	out = mcp.CallOut{}
	callTool(t, cs, mcp.ToolCall, show, &out)
	if out.Status == 200 {
		t.Error("a path parameter with ../ reached another path")
	}
	// An operator agent cannot touch IAM.
	out = mcp.CallOut{}
	callTool(t, cs, mcp.ToolCall, map[string]any{"service": "iam", "operation": "ListUsersV5"}, &out)
	if out.Status != 403 {
		t.Errorf("an operator agent listing users = %d", out.Status)
	}
}

func TestMCPMoreTools(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t)
	e.mustRun(t, "create", "ops", "-policy", "operator")
	cs := e.mcpClient(t, "ops", "")

	var ids []string
	for _, name := range []string{"one", "two"} {
		var out mcp.CallOut
		create := map[string]any{"service": "vpc", "operation": "CreateVpc", "reason": "a network for tests",
			"body": map[string]any{"vpc": map[string]any{"name": name, "cidr": "10.0.0.0/16"}}}
		if res := callTool(t, cs, mcp.ToolCall, create, &out); res.IsError || out.Status != 200 {
			t.Fatalf("CreateVpc = %+v", out)
		}
		id, _ := out.Body.(map[string]any)["vpc"].(map[string]any)["id"].(string)
		ids = append(ids, id)
	}

	// A query takes numbers, not only strings.
	var list mcp.CallOut
	if res := callTool(t, cs, mcp.ToolCall, map[string]any{"service": "vpc", "operation": "ListVpcs", "query": map[string]any{"limit": 1}}, &list); res.IsError {
		t.Fatalf("ListVpcs limit 1 = %+v", list)
	}
	if vpcs, _ := list.Body.(map[string]any)["vpcs"].([]any); len(vpcs) != 1 {
		t.Errorf("ListVpcs limit 1 = %d VPCs", len(vpcs))
	}
	if res := callTool(t, cs, mcp.ToolCall, map[string]any{"service": "vpc", "operation": "ListVpcs", "query": map[string]any{"limit": map[string]any{}}}, nil); !res.IsError {
		t.Error("an object in query was accepted")
	}

	// wait_for: a field that has a value; one that never gets there; a
	// resource that is gone; and never an operation that writes.
	show := func(id string) map[string]any {
		return map[string]any{"service": "vpc", "operation": "ShowVpc", "path_params": map[string]any{"vpc_id": id}, "interval_seconds": 1}
	}
	var waited mcp.WaitOut
	args := show(ids[0])
	args["field"] = "vpc.id"
	if res := callTool(t, cs, mcp.ToolWaitFor, args, &waited); res.IsError || !waited.Done || waited.Value != ids[0] || waited.Calls != 1 {
		t.Errorf("wait for vpc.id = %+v", waited)
	}
	args["field"], args["values"], args["timeout_seconds"] = "vpc.name", []string{"never"}, 1
	waited = mcp.WaitOut{}
	if callTool(t, cs, mcp.ToolWaitFor, args, &waited); waited.Done || !waited.TimedOut || waited.Value != "one" {
		t.Errorf("wait for a name it never gets = %+v", waited)
	}
	args["fail_values"] = []string{"one"}
	waited = mcp.WaitOut{}
	if callTool(t, cs, mcp.ToolWaitFor, args, &waited); !waited.Failed || waited.Done {
		t.Errorf("wait with a fail value = %+v", waited)
	}
	var deleted mcp.CallOut
	del := map[string]any{"service": "vpc", "operation": "DeleteVpc", "path_params": map[string]any{"vpc_id": ids[1]}, "reason": "done with it"}
	if res := callTool(t, cs, mcp.ToolCall, del, &deleted); res.IsError {
		t.Fatalf("DeleteVpc = %+v", deleted)
	}
	gone := show(ids[1])
	gone["gone"] = true
	waited = mcp.WaitOut{}
	if res := callTool(t, cs, mcp.ToolWaitFor, gone, &waited); res.IsError || !waited.Done || waited.Last.Status != 404 {
		t.Errorf("wait for gone = %+v", waited)
	}
	if res := callTool(t, cs, mcp.ToolWaitFor, map[string]any{"service": "vpc", "operation": "DeleteVpc", "gone": true,
		"path_params": map[string]any{"vpc_id": ids[0]}}, nil); !res.IsError {
		t.Error("wait_for called an operation that writes")
	}

	// my_activity: the agent's own calls, as CTS recorded them.
	var act mcp.ActivityOut
	if res := callTool(t, cs, mcp.ToolActivity, map[string]any{"limit": 50}, &act); res.IsError {
		t.Fatalf("my_activity = %s", res.Content[0].(*sdk.TextContent).Text)
	}
	var creates int
	for _, c := range act.Calls {
		if c.TraceName == "createVpc" && c.Service == "VPC" && !c.ReadOnly {
			creates++
		}
	}
	if creates != 2 {
		t.Errorf("my_activity createVpc calls = %d in %+v", creates, act.Calls)
	}
	act = mcp.ActivityOut{}
	callTool(t, cs, mcp.ToolActivity, map[string]any{"trace_name": "deleteVpc"}, &act)
	if len(act.Calls) != 1 || act.Calls[0].ResourceID != ids[1] {
		t.Errorf("my_activity deleteVpc = %+v", act.Calls)
	}

	// quota_status: each service's quotas, VPC's among them.
	var quotas mcp.QuotasOut
	if res := callTool(t, cs, mcp.ToolQuotas, nil, &quotas); res.IsError {
		t.Fatalf("quota_status = %+v", res)
	}
	var vpc bool
	for _, q := range quotas.Quotas {
		if q.Service == "vpc" && q.Status == 200 {
			vpc = true
		}
	}
	if !vpc || len(quotas.Quotas) < 5 {
		t.Errorf("quota_status = %d services, vpc %v", len(quotas.Quotas), vpc)
	}
}

func TestMCPCommandRefusals(t *testing.T) {
	t.Parallel()

	// Under -iam=accept, any key works: refuse to start.
	accept := startInstance(t, nil)
	dir := t.TempDir()
	write := func(name string, f agentFile) string {
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fake := agentFile{Name: "bot", Endpoint: "http://" + accept.addr, AgencyURN: "iam::0:agency:weistack-agent-bot",
		AgencyName: "weistack-agent-bot", TTLSeconds: 3600, AccessKey: "AK", SecretKey: "SK"}
	run := func(env map[string]string, args ...string) error {
		return Run(context.Background(), Env{Args: append([]string{"mcp"}, args...),
			Getenv: func(k string) string { return env[k] }, Stdout: io.Discard, Stderr: io.Discard})
	}
	err := run(nil, "bot", "-agent-file", write("bot", fake))
	if !errors.Is(err, mcp.ErrAcceptMode) {
		t.Errorf("against accept = %v", err)
	}

	// A suspended agent cannot start a session.
	e := newMCPEnv(t)
	e.mustRun(t, "create", "bot", "-policy", "readonly")
	e.mustRun(t, "suspend", "bot")
	err = run(nil, "bot", "-agents-dir", e.agents)
	var refused *mcp.SessionError
	if !errors.As(err, &refused) {
		t.Errorf("a suspended agent = %v", err)
	}
	e.mustRun(t, "resume", "bot")

	// It never opens the data directory or the TLS directory: both are
	// unreadable here, and it starts.
	locked := t.TempDir()
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // restoring the test's own directory
	started := false
	old := mcpRun
	mcpRun = func(context.Context, *mcp.Server) error { started = true; return nil }
	defer func() { mcpRun = old }()
	env := map[string]string{"WEISTACK_DATA_DIR": filepath.Join(locked, "data"), "WEISTACK_TLS_DIR": filepath.Join(locked, "tls"), "WEISTACK_PERSIST": "1"}
	if err := run(env, "bot", "-agent-file", filepath.Join(e.agents, "bot.json")); err != nil || !started {
		t.Errorf("with the data directory unreadable = %v (started %v)", err, started)
	}

	// Usage.
	if err := run(nil); err == nil {
		t.Error("no name accepted")
	}
	if err := run(nil, "ghost", "-agents-dir", dir); err == nil || !strings.Contains(err.Error(), "no agent file") {
		t.Errorf("no file = %v", err)
	}
}

// TestMCPSignInKeepsTheChangesRequestID: an agent's sign-in is not a
// change, so the Config history of its first change names the request
// that made it (#342).
func TestMCPSignInKeepsTheChangesRequestID(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t)
	e.mustRun(t, "create", "ops", "-policy", "operator")
	account := e.readAgentFile(t, "ops").AccountID
	admin := func(method, path, body string, want int) string {
		t.Helper()
		status, out := e.do(t, e.admin, "", method, path, body)
		if status != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, status, out, want)
		}
		return out
	}

	obsTraceClient{addr: e.inst.addr, creds: e.admin}.mustDo(t, http.MethodPut, "/config-archive", "", nil, http.StatusOK)
	admin(http.MethodPost, "/iam/v3.0/OS-AGENCY/agencies",
		`{"agency": {"name": "rms_tracker_agency", "domain_id": "`+account+`", "trust_domain_name": "op_svc_rms"}}`, http.StatusCreated)
	admin(http.MethodPut, "/rms/v1/resource-manager/domains/"+account+"/tracker-config",
		`{"channel": {"obs": {"bucket_name": "config-archive", "region_id": "ap-southeast-1"}},
		"selector": {"all_supported": true, "resource_types": []}, "agency_name": "rms_tracker_agency"}`, http.StatusOK)
	// Everything so far is captured, so only what follows is pending.
	admin(http.MethodPost, "/_weistack/config/capture", "", http.StatusOK)

	// WeiStack also captures by itself, a little after a change, and a VPC
	// made while it does gets no request ID (#466). So try again: an
	// agent's sign-in that counts as a change fails every try.
	var out, want string
	for try := range 4 {
		if try > 0 {
			time.Sleep(2 * recorder.DefaultDebounceDelay)
		}
		cs := e.mcpClient(t, "ops", "") // signs in
		var made mcp.CallOut
		callTool(t, cs, mcp.ToolCall, map[string]any{
			"service": "vpc", "operation": "CreateVpc", "reason": "first change",
			"body": map[string]any{"vpc": map[string]any{"name": "first-" + strconv.Itoa(try), "cidr": "10.0.0.0/16"}},
		}, &made)
		id := findString(made.Body, "id")
		if made.Status != http.StatusOK || id == "" || made.RequestID == "" {
			t.Fatalf("CreateVpc = %+v", made)
		}
		admin(http.MethodPost, "/_weistack/config/capture", "", http.StatusOK)

		var history struct {
			Items []struct {
				RequestID string `json:"request_id"`
			} `json:"items"`
		}
		out, want = admin(http.MethodGet, "/_weistack/config/history?resource_id="+id, "", http.StatusOK), made.RequestID
		if err := json.Unmarshal([]byte(out), &history); err != nil {
			t.Fatal(err)
		}
		if len(history.Items) > 0 && history.Items[0].RequestID == want {
			return
		}
	}
	t.Errorf("history = %s, want request_id %s", out, want)
}
