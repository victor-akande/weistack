package app

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// notHeld are the mutexes a reporter may take, and why that is safe.
var notHeld = map[string]string{
	"vpc.ports.mu": "held only to read one field, never while a call runs",
}

// An approval may ask what a call takes along while the call's service
// holds its lock, in the check a handler makes. So nothing that reads the
// inventory, or lists what goes along, may take a service's lock: it would
// wait for itself.
func TestListersAndReportersTakeNoLock(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["*:*:*"]}`)
	e.populate(t)

	reporters, found := e.locks(t)
	for _, name := range []string{"csms", "cts", "ecs", "eip", "elb", "evs", "iam", "ims", "kms", "kps", "nat", "obs", "rds", "smn", "vpc"} {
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

	defer lockAll(found)()
	for _, rep := range reporters {
		if err := noLock(func() error {
			_, err := inventory.New(inventory.Options{Reporters: []inventory.Reporter{rep}}).Collect(t.Context())
			return err
		}); err != nil {
			t.Errorf("%T: %v", rep, err)
		}
	}
	for name, entry := range e.entries(t) {
		if err := noLock(func() error { _, _, err := entry.of(entry.name); return err }); err != nil {
			t.Errorf("the entry of %s: %v", name, err)
		}
	}
}

// Each lister of the app is asked again, as it was in a case of its row,
// while every service holds its lock.
func TestListersTakeNoLock(t *testing.T) {
	t.Parallel()
	for action := range newApprovalEnv(t, "").listers {
		tried := false
		for _, cases := range alongGroups {
			for name, c := range cases {
				if c.checked != action {
					continue
				}
				tried = true
				e := newApprovalEnv(t, "")
				method, path, body, _ := c.prepare(t, e)
				e.finish(t)
				if err := e.listsWithoutLock(t, action, method, path, body); err != nil {
					t.Errorf("%s, %s: %v", action, name, err)
				}
			}
		}
		if !tried {
			t.Errorf("%s has a lister and no case", action)
		}
	}
	// A lister that does take one is seen.
	var e approvalEnv
	e = newApprovalEnvWith(t, "", envOptions{plant: map[string]approval.Lister{
		"rds:instance:deleteInstance": func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
			_, found := e.locks(t)
			found["rds.mu"].Lock()
			defer found["rds.mu"].Unlock()
			return nil, nil
		},
	}})
	if err := e.listsWithoutLock(t, "rds:instance:deleteInstance", http.MethodDelete, rdsPath+"/instances/none", ""); err == nil {
		t.Error("a lister that takes RDS's lock is not noticed")
	}
}

// listsWithoutLock has the lister of action asked by a call, and then
// again with every lock taken.
func (e approvalEnv) listsWithoutLock(t *testing.T, action, method, path, body string) error {
	t.Helper()
	e.rules.use(t, `{"id":"r","actions":["`+action+`"]}`)
	_, _ = e.call(method, path, body)
	e.asked.mu.Lock()
	again := e.asked.last[action]
	e.asked.mu.Unlock()
	if again == nil {
		t.Fatalf("the lister of %s was not asked", action)
	}
	_, found := e.locks(t)
	defer lockAll(found)()
	return noLock(func() error { _, err := again(); return err })
}

// locks finds the mutexes of every service, and its reporters.
func (e approvalEnv) locks(t *testing.T) (reporters []inventory.Reporter, found map[string]sync.Locker) {
	t.Helper()
	found = map[string]sync.Locker{}
	visit := func(v any) {
		mutexes(serviceName(v), reflect.ValueOf(v).Elem(), found)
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
	return reporters, found
}

// lockAll takes them all, and returns what gives them back.
func lockAll(found map[string]sync.Locker) (unlock func()) {
	var held []sync.Locker
	for name, mu := range found {
		if notHeld[name] == "" {
			mu.Lock()
			held = append(held, mu)
		}
	}
	return func() {
		for _, mu := range held {
			mu.Unlock()
		}
	}
}

// noLock runs f, which must not wait for a lock.
func noLock(f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(lockLimit):
		return errors.New("it waits for a service's lock")
	}
}

// lockLimit is how long a read of the inventory may take here.
const lockLimit = 3 * time.Second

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
