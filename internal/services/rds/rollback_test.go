package rds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

type cancelStore struct {
	store.Store
	mu   sync.Mutex
	hook func(op string, scope store.Scope)
}

func (c *cancelStore) arm(fn func(op string, scope store.Scope)) {
	c.mu.Lock()
	c.hook = fn
	c.mu.Unlock()
}

func (c *cancelStore) fire(op string, scope store.Scope) {
	c.mu.Lock()
	fn := c.hook
	c.mu.Unlock()
	if fn != nil {
		fn(op, scope)
	}
}

func (c *cancelStore) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	c.fire("create", scope)
	return c.Store.Create(ctx, scope, id, data)
}

func (c *cancelStore) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.fire("cas", scope)
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func TestCreateInstanceCancelRollsBack(t *testing.T) {
	t.Parallel()

	steps := []struct {
		name string
		kind string
	}{
		{"during_instance_create", kindInstance},
		{"during_job_create", kindJob},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			t.Parallel()
			cs := &cancelStore{Store: store.NewMemory()}
			e := newEnvWith(t, options{store: cs})
			bg := t.Context()

			reqCtx, cancelReq := context.WithCancel(bg)
			defer cancelReq()
			cancelled := false
			cs.arm(func(op string, scope store.Scope) {
				if op == "create" && scope.Kind == step.kind {
					cancelled = true
					cs.arm(nil)
					cancelReq()
				}
			})

			req := httptest.NewRequest(http.MethodPost, "/v3/"+testProject+"/instances", strings.NewReader(e.body())).WithContext(reqCtx)
			req.Host = testHost
			w := httptest.NewRecorder()
			e.handler.ServeHTTP(w, req)

			if !cancelled {
				t.Fatalf("cancellation point %s was never hit", step.name)
			}
			if w.Code == http.StatusOK || w.Code == http.StatusAccepted {
				t.Fatalf("cancelled create returned %d: %s", w.Code, w.Body.String())
			}
			if insts, err := e.svc.instances(testTenant).List(bg, nil); err != nil || len(insts) != 0 {
				t.Errorf("instances left behind: %d (err=%v)", len(insts), err)
			}
			if jobs, err := e.svc.jobs(testTenant).List(bg, nil); err != nil || len(jobs) != 0 {
				t.Errorf("jobs left behind: %d (err=%v)", len(jobs), err)
			}
			if free := e.subnetFree(t); free != 251 {
				t.Errorf("subnet free IPs = %d, want 251", free)
			}
			if err := e.network.DeleteSubnet(bg, testTenant.vpc(), e.net.vpc, e.net.subnet); err != nil {
				t.Errorf("DeleteSubnet after cancelled create: %v", err)
			}
			if e.engine.Pending() != 0 {
				t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
			}
		})
	}
}

func TestCreateBackupCancelRollsBack(t *testing.T) {
	t.Parallel()

	steps := []struct {
		name string
		op   string
		kind string
	}{
		{"during_job_create", "create", kindJob},
		{"during_instance_update", "cas", kindInstance},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			t.Parallel()
			cs := &cancelStore{Store: store.NewMemory()}
			e := newEnvWith(t, options{store: cs})
			bg := t.Context()

			instID := e.active(t)
			jobsBefore, err := e.svc.jobs(testTenant).List(bg, nil)
			if err != nil {
				t.Fatalf("list jobs: %v", err)
			}

			reqCtx, cancelReq := context.WithCancel(bg)
			defer cancelReq()
			cancelled := false
			cs.arm(func(op string, scope store.Scope) {
				if op == step.op && scope.Kind == step.kind {
					cancelled = true
					cs.arm(nil)
					cancelReq()
				}
			})

			if _, err := e.svc.CreateBackup(reqCtx, testTenant, CreateBackupOption{
				InstanceID: instID, Name: "bk-cancel",
			}); err == nil {
				t.Fatal("expected cancelled CreateBackup to fail")
			}
			if !cancelled {
				t.Fatalf("cancellation point %s was never hit", step.name)
			}
			if backups, err := e.svc.backups(testTenant).List(bg, nil); err != nil || len(backups) != 0 {
				t.Errorf("backups left behind: %d (err=%v)", len(backups), err)
			}
			if jobsAfter, err := e.svc.jobs(testTenant).List(bg, nil); err != nil || len(jobsAfter) != len(jobsBefore) {
				t.Errorf("jobs count = %d, want %d (err=%v)", len(jobsAfter), len(jobsBefore), err)
			}
			if e.engine.Pending() != 0 {
				t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
			}
		})
	}
}
