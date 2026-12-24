package app

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

// notHeld are the mutexes a reporter may take, and why that is safe.
var notHeld = map[string]string{
	"vpc.ports.mu": "held only to read one field, never while a call runs",
}

// An approval may ask what a call takes along while the call's service
// holds its lock, in the check a handler makes. So nothing that reads the
// inventory may take a service's lock: it would wait for itself.
func TestListersAndReportersTakeNoLock(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["*:*:*"]}`)
	e.populate(t)

	var reporters []inventory.Reporter
	visited := map[string]bool{}
	found := map[string]sync.Locker{}
	visit := func(v any) {
		name := strings.TrimPrefix(reflect.TypeOf(v).String(), "*")
		name, _, _ = strings.Cut(name, ".")
		visited[name] = true
		mutexes(name, reflect.ValueOf(v).Elem(), found)
		if r, ok := v.(inventory.Reporter); ok {
			reporters = append(reporters, r)
		}
	}
	for _, svc := range e.services {
		visit(svc)
	}
	for _, reps := range e.hosted {
		for _, rep := range reps {
			visit(rep)
		}
	}
	for _, name := range []string{"csms", "cts", "ecs", "eip", "elb", "evs", "iam", "ims", "kms", "kps", "nat", "obs", "rds", "smn", "vpc"} {
		if !visited[name] {
			t.Errorf("%s was not visited: its locks are not checked", name)
		}
		if found[name+".mu"] == nil {
			t.Errorf("%s: no mutex %q was found", name, "mu")
		}
	}
	for name := range notHeld {
		if found[name] == nil {
			t.Errorf("notHeld names %s, which does not exist", name)
		}
	}

	before, err := inventory.New(inventory.Options{Reporters: reporters}).Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range before.Resources {
		seen[r.Type.String()] = true
	}
	for _, typ := range []inventory.Type{
		inventory.VPCs, inventory.EIPPublicIPs, inventory.EVSVolumes, inventory.ECSServers, inventory.OBSBuckets, inventory.NATSNATRules,
		inventory.KPSKeypairs, inventory.CSMSSecrets, inventory.SMNTopics, inventory.CTSTrackers, inventory.IAMUsers,
	} {
		if !seen[typ.String()] {
			t.Errorf("no %s was reported: its reporter was not tried", typ)
		}
	}

	for name, mu := range found {
		if notHeld[name] == "" {
			mu.Lock()
			defer mu.Unlock()
		}
	}
	for _, rep := range reporters {
		ctx, cancel := context.WithTimeout(t.Context(), lockLimit)
		done := make(chan error, 1)
		go func() {
			_, err := inventory.New(inventory.Options{Reporters: []inventory.Reporter{rep}}).Collect(ctx)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%T: %v", rep, err)
			}
		case <-ctx.Done():
			t.Errorf("%T waits for a service's lock", rep)
		}
		cancel()
	}
}

// lockLimit is how long a read of the inventory may take here.
var lockLimit = 5 * time.Second

// mutexes finds the mutexes of a service, and of the structs of its own
// package in it, by name.
func mutexes(name string, v reflect.Value, found map[string]sync.Locker) {
	pkg := v.Type().PkgPath()
	for i := range v.NumField() {
		f, field := v.Field(i), v.Type().Field(i)
		at := name + "." + field.Name
		if f.Kind() == reflect.Pointer && !f.IsNil() {
			f = f.Elem()
		}
		if f.Kind() != reflect.Struct || !f.CanAddr() {
			continue
		}
		p := unsafe.Pointer(f.UnsafeAddr()) //nolint:gosec // the field is not exported
		switch {
		case f.Type() == reflect.TypeFor[sync.Mutex]():
			found[at] = (*sync.Mutex)(p)
		case f.Type() == reflect.TypeFor[sync.RWMutex]():
			found[at] = (*sync.RWMutex)(p)
		case f.Type().PkgPath() == pkg && strings.Count(at, ".") < 3 && f.Type().Name() != "Service":
			mutexes(at, f, found)
		}
	}
}

// populate makes a few resources, whose reports have something to look up.
func (e approvalEnv) populate(t *testing.T) {
	t.Helper()
	const p = approvalProject
	vpc, subnet := e.network(t)
	e.snatRule(t, vpc, subnet)
	e.server(t, vpc, subnet)
	e.mustOBS(t, http.MethodPut, "/orders", "")
	e.must(t, http.StatusOK, http.MethodPost, "/kms/v3/"+p+"/keypairs", `{"keypair":{"name":"web"}}`)
	e.must(t, http.StatusOK, http.MethodPost, "/kms/v1/"+p+"/secrets", `{"name":"db","secret_string":"x"}`)
	e.must(t, http.StatusCreated, http.MethodPost, "/smn/v2/"+p+"/notifications/topics", `{"name":"alerts","display_name":"d"}`)
	e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+p+"/trackers", "")
}
