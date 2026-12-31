package app

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/faults"
)

// checkUpgradeAudit checks the audit log of a stopped instance started on
// a copy (data) of a release's data directory (fixture): a release
// before the log gets a new chain that starts with audit.started, the
// VPC the upgrade test creates has its system event, and weistack audit
// verify passes.
func checkUpgradeAudit(t *testing.T, data, fixture string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(fixture, auditDir)); errors.Is(err, fs.ErrNotExist) {
		first := auditEvents(t, data, audit.Filter{Kinds: []string{audit.KindSystem}, Operation: "audit.started"})
		if len(first) != 1 || first[0].Seq != 1 {
			t.Fatalf("audit.started events = %+v, want one, the first of a new chain", first)
		}
	}
	if evs := auditEvents(t, data, audit.Filter{Operation: "vpc.vpc.create"}); len(evs) == 0 || evs[0].Links.Origin == "" {
		t.Errorf("the VPC created after the upgrade has no system event linked to its request: %+v", evs)
	}
	vars := map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": t.TempDir()}
	if res := runMain(t, vars, "audit", "verify"); res.code != exitOK || !strings.Contains(res.stdout, "audit log intact") {
		t.Fatalf("weistack audit verify after the upgrade: %+v", res)
	}
}

// waitVPCStatus waits until the named VPC of backupProject reports status.
func waitVPCStatus(t *testing.T, inst *instance, name, status string) {
	t.Helper()
	waitProjectVPCStatus(t, inst, backupProject, name, status)
}

// waitProjectVPCStatus waits until the project's named VPC reports status.
func waitProjectVPCStatus(t *testing.T, inst *instance, project, name, status string) {
	t.Helper()
	var body string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		_, body = inst.get(t, "/vpc/v1/"+project+"/vpcs")
		var list struct {
			VPCs []struct{ Name, Status string } `json:"vpcs"`
		}
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			t.Fatal(err)
		}
		for _, v := range list.VPCs {
			if v.Name == name && v.Status == status {
				return
			}
		}
	}
	t.Fatalf("VPC %s never reached %s: %s", name, status, body)
}

// TestPendingTransitionIsAuditedAfterARestart: a transition still pending
// when WeiStack stops has not happened, so it has no event yet. The next
// start runs it and records it then, once, without an origin.
func TestPendingTransitionIsAuditedAfterARestart(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_LIFECYCLE_DELAY"] = "1h"
	inst := startInstance(t, vars)
	createVPC(t, inst, "pending")
	waitVPCStatus(t, inst, "pending", "CREATING")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	activations := func() []audit.Event {
		return auditEvents(t, data, audit.Filter{Operation: "vpc.vpc.create", Kinds: []string{audit.KindSystem}})
	}
	if evs := activations(); len(evs) != 0 {
		t.Fatalf("events of a transition that did not run: %+v", evs)
	}

	inst = startInstance(t, persistVars(data))
	waitVPCStatus(t, inst, "pending", "OK")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	evs := activations()
	if len(evs) != 1 || evs[0].Op.ResourceID == "" || evs[0].Links.Origin != "" || evs[0].Result.Rating != audit.RatingNormal {
		t.Errorf("events after the restart = %+v, want one, normal, with the VPC's ID and no origin", evs)
	}
}

// TestLifecycleTasksAreAudited: a VPC's activation after CreateVpc is a
// system event linked to the request, and one failed by a fault names
// the rule.
func TestLifecycleTasksAreAudited(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	createVPC(t, inst, "activated")
	// Activation is asynchronous even with no delay: let it finish, or
	// the fault added next can catch it.
	waitVPCStatus(t, inst, "activated", "OK")

	status, body := inst.send(t, http.MethodPost, "/_weistack/faults", []byte(`{"type":"lifecycle","transition":"vpc.vpc.create"}`))
	if status != http.StatusCreated {
		t.Fatalf("add fault = %d %s", status, body)
	}
	var added struct {
		Fault faults.Rule `json:"fault"`
	}
	if err := json.Unmarshal([]byte(body), &added); err != nil {
		t.Fatal(err)
	}
	createVPC(t, inst, "faulted")
	waitVPCStatus(t, inst, "faulted", "ERROR")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	requests := auditEvents(t, data, audit.Filter{Operation: "CreateVpc"})
	system := auditEvents(t, data, audit.Filter{Operation: "vpc.vpc.create", Kinds: []string{audit.KindSystem}})
	if len(requests) != 2 || len(system) != 2 {
		t.Fatalf("CreateVpc events %d, vpc.vpc.create events %d; want 2 and 2", len(requests), len(system))
	}
	// Oldest first: the second request met the fault.
	slices.SortFunc(requests, func(a, b audit.Event) int { return cmp.Compare(a.Seq, b.Seq) })
	byOrigin := map[string]audit.Event{}
	for _, ev := range system {
		byOrigin[ev.Links.Origin] = ev
	}
	for i, req := range requests {
		ev, ok := byOrigin[req.Links.RequestID]
		if !ok {
			t.Fatalf("no system event follows request %s: %+v", req.Links.RequestID, system)
		}
		if ev.Op.Service != "VPC" || ev.Op.TraceName != "createVpc" || ev.Op.ResourceType != "vpc" || !ev.Op.Derived ||
			ev.Op.ResourceID != req.Op.ResourceID && req.Op.ResourceID != "" ||
			ev.Links.TraceID != req.Links.TraceID || ev.ProjectID != backupProject || ev.Actor != (audit.Actor{}) {
			t.Errorf("system event = %+v\nfor request %+v", ev, req)
		}
		faulted := ev.Decision.By == audit.ByFault
		if want := i == 1; faulted != want {
			t.Errorf("request %d: decision %+v", i, ev.Decision)
		}
		if faulted && (ev.Decision.Detail != added.Fault.ID || ev.Result.Rating != audit.RatingIncident) {
			t.Errorf("faulted event: decision %+v, rating %q; want rule %s", ev.Decision, ev.Result.Rating, added.Fault.ID)
		}
	}
}
