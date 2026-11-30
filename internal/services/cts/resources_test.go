package cts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

func TestConfigurationErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "show_configuration_default", http.MethodGet, "/v3/{project}/configuration", "")
	for _, body := range []string{"", "{", `{"is_sync_global_trace":true}`, `{"is_support_read_only":true}`,
		`{"is_sync_global_trace":true,"is_support_read_only":"yes"}`,
		`{"is_sync_global_trace":true,"is_support_read_only":true,"support_read_only_services":[""]}`} {
		status, out := e.call(t, http.MethodPut, "/v3/{project}/configuration", body)
		if status != http.StatusBadRequest || !strings.Contains(string(out), `"CTS.0003"`) {
			t.Errorf("PUT %q = %d %s", body, status, out)
		}
	}
	// Duplicates are dropped; the list is kept whatever the flag.
	e.call(t, http.MethodPut, "/v3/{project}/configuration",
		`{"is_sync_global_trace":true,"is_support_read_only":true,"support_read_only_services":["ECS","EVS","ECS"]}`)
	_, out := e.call(t, http.MethodGet, "/v3/{project}/configuration", "")
	if want := `{"is_sync_global_trace":true,"is_support_read_only":true,"support_read_only_services":["ECS","EVS"]}`; string(out) != want {
		t.Errorf("configuration = %s, want %s", out, want)
	}
}

func TestListOperations(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "list_operations_cts", http.MethodGet, "/v3/{project}/operations?service_type=CTS&resource_type=configuration", "")
	e.expect(t, "list_operations_invalid", http.MethodGet, "/v3/{project}/operations?resource_type=trace", "")

	var all struct {
		Operations []operationView `json:"operations"`
	}
	_, out := e.call(t, http.MethodGet, "/v3/{project}/operations", "")
	if err := json.Unmarshal(out, &all); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range all.Operations {
		if o.ServiceType == "ECS" && o.ResourceType == "ecs" && slices.Contains(o.OperationList, "buildServer") {
			found = true
		}
		if o.ServiceType != strings.ToUpper(o.ServiceType) || len(o.OperationList) == 0 {
			t.Errorf("operation list %+v", o)
		}
	}
	if !found {
		t.Error("the system traces are not listed")
	}
}

func TestListUserResources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "list_user_resources_empty", http.MethodGet, "/v3/{project}/user-resources", "")
	for _, name := range []string{"zed", "alice", "zed"} {
		ev := e.vpcEvent("v")
		ev.Actor.UserName = name
		e.record(t, ev)
	}
	other := e.vpcEvent("v")
	other.Actor.UserName, other.ProjectID = "stranger", "fedcba9876543210fedcba9876543210"
	e.record(t, other)
	e.expect(t, "list_user_resources", http.MethodGet, "/v3/{project}/user-resources", "")
}

func TestListTraceResources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "list_trace_resources", http.MethodGet, "/v3/"+e.acct.ID+"/resources", "")
	if err := e.svc.ReportResources(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}

// lifecycleTask is a server build in the test tenant, following the
// request origin.
func lifecycleTask(e *env, key, origin string) lifecycle.Task {
	return lifecycle.Task{
		Key: key, Kind: "ecs.server.build",
		Origin: lifecycle.Origin{RequestID: origin, AccountID: e.acct.ID, Region: testRegion, ProjectID: testProject},
		Run:    func(context.Context, error) {},
	}
}

type noGrants struct{}

func (noGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{}, nil
}

// denyCall calls r as a principal that holds no permission.
func denyCall(t *testing.T, e *env, r chi.Router, method, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), nil)
	gate := authz.NewGate(authz.GateOptions{
		Principal: identity.Principal{AccountID: e.acct.ID, UserID: "u-nobody", UserName: "nobody"},
		Account:   e.acct.ID, Provider: noGrants{}, Sealer: e.vault, Log: e.svc.log,
	})
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "req-deny", Service: "cts", Region: testRegion})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
	return w.Code, w.Body.Bytes()
}

func assertDenied(t *testing.T, out []byte) {
	t.Helper()
	var body struct {
		Code string `json:"error_code"`
		Msg  string `json:"error_msg"`
		Enc  string `json:"encoded_authorization_message"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "CTS.0013" || body.Msg != "No permission. Please check roles." || body.Enc == "" {
		t.Errorf("denial = %s", out)
	}
}

// The log CTS reads is the one requests are recorded in; a denial is
// recorded as a trace too (the operation is named before authorization).
var _ audit.Reader = (*audit.Log)(nil)
