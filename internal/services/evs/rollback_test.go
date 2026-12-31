package evs

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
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

func newRollbackEVSEnv(t *testing.T) (*testEnv, *cancelStore) {
	t.Helper()
	cs := &cancelStore{Store: store.NewMemory()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(time.Date(2026, 11, 10, 9, 30, 0, 0, time.UTC))
	engine := lifecycle.New(lifecycle.Options{Delay: 2 * time.Second, Clock: clock, Logger: log})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = cs.Close() })

	gen := ids.NewSeeded(81)
	svc, err := New(Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("evs.New: %v", err)
	}
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: "0123456789abcdef0123456789abcdef", Logger: log, Store: cs, Engine: engine, IDs: gen,
		Services: []server.Service{svc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return &testEnv{handler: srv.Handler(), svc: svc, engine: engine, store: cs}, cs
}

func TestCreateForServerCancelRollsBack(t *testing.T) {
	t.Parallel()
	e, cs := newRollbackEVSEnv(t)
	bg := t.Context()
	tenant := Tenant{Region: "ap-southeast-1", ProjectID: "0123456789abcdef0123456789abcdef"}

	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	hits := 0
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindVolume {
			hits++
			if hits == 2 {
				cs.arm(nil)
				cancelReq()
			}
		}
	})

	err := e.svc.CreateForServer(reqCtx, tenant, ServerDisks{
		ServerID:         "srv-1",
		ServerName:       "srv-1",
		AvailabilityZone: "ap-southeast-1a",
		Created:          "2026-11-10T09:30:00Z",
		Root:             NewDisk{Type: "GPSSD", SizeGB: 40, DeleteOnTermination: true},
		Data:             []NewDisk{{Type: "SAS", SizeGB: 20}},
	})
	if err == nil {
		t.Fatal("expected cancelled CreateForServer to fail")
	}
	vols, err := e.svc.volumes(tenant).List(bg, nil)
	if err != nil || len(vols) != 0 {
		t.Fatalf("volumes left behind: %d (err=%v)", len(vols), err)
	}
}

func TestResizeVolumeCancelRollsBackJob(t *testing.T) {
	t.Parallel()
	e, cs := newRollbackEVSEnv(t)
	bg := t.Context()
	tenant := Tenant{Region: "ap-southeast-1", ProjectID: "0123456789abcdef0123456789abcdef"}

	vol := volume{
		ID:                  "vol-1",
		Name:                "data",
		Status:              statusAvailable,
		SizeGB:              20,
		VolumeType:          "GPSSD",
		AvailabilityZone:    "ap-southeast-1a",
		EnterpriseProjectID: "0",
	}
	if err := e.svc.volumes(tenant).Create(bg, vol.ID, vol); err != nil {
		t.Fatalf("create volume: %v", err)
	}

	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	cs.arm(func(op string, scope store.Scope) {
		if op == "cas" && scope.Kind == kindVolume {
			cs.arm(nil)
			cancelReq()
		}
	})

	if _, err := e.svc.resizeVolume(reqCtx, tenant, vol.ID, 40); err == nil {
		t.Fatal("expected cancelled resizeVolume to fail")
	}
	jobs, err := e.svc.jobs(tenant).List(bg, nil)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("jobs left behind: %d (err=%v)", len(jobs), err)
	}
	if e.engine.Pending() != 0 {
		t.Fatalf("engine.Pending() = %d, want 0", e.engine.Pending())
	}
}

func TestCreateVolumeCancelRollsBackVolumesAndJob(t *testing.T) {
	t.Parallel()
	e, cs := newRollbackEVSEnv(t)
	bg := t.Context()
	project := "0123456789abcdef0123456789abcdef"
	tenant := Tenant{Region: "ap-southeast-1", ProjectID: project}

	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	hits := 0
	cancelled := false
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindVolume {
			hits++
			if hits == 2 {
				cancelled = true
				cs.arm(nil)
				cancelReq()
			}
		}
	})

	body := `{"volume":{"availability_zone":"ap-southeast-1a","count":2,"name":"batch","size":20,"volume_type":"GPSSD"}}`
	req := httptest.NewRequest(http.MethodPost, "/v2.1/"+project+"/cloudvolumes", strings.NewReader(body)).WithContext(reqCtx)
	req.Host = "evs.ap-southeast-1.myhuaweicloud.com"
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)

	if !cancelled {
		t.Fatal("cancellation point during batch create volume was never hit")
	}

	if w.Code == http.StatusAccepted || w.Code == http.StatusOK {
		t.Fatalf("cancelled create volume returned %d: %s", w.Code, w.Body.String())
	}
	if vols, err := e.svc.volumes(tenant).List(bg, nil); err != nil || len(vols) != 0 {
		t.Errorf("volumes left behind: %d (err=%v)", len(vols), err)
	}
	if jobs, err := e.svc.jobs(tenant).List(bg, nil); err != nil || len(jobs) != 0 {
		t.Errorf("jobs left behind: %d (err=%v)", len(jobs), err)
	}
	if e.engine.Pending() != 0 {
		t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
	}
}
