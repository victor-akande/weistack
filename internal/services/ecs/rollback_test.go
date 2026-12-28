package ecs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/evs"
	"github.com/victor-akande/weistack/internal/services/ims"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// cancelStore wraps a Store and invokes a hook right before each write,
// letting tests cancel the request context or inject a rollback error.
type cancelStore struct {
	store.Store
	mu     sync.Mutex
	hook   func(op string, scope store.Scope)
	delErr func(scope store.Scope) error
}

func (c *cancelStore) arm(fn func(op string, scope store.Scope)) {
	c.mu.Lock()
	c.hook = fn
	c.mu.Unlock()
}

func (c *cancelStore) failDeletes(fn func(scope store.Scope) error) {
	c.mu.Lock()
	c.delErr = fn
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

func (c *cancelStore) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	c.fire("put", scope)
	return c.Store.Put(ctx, scope, id, data)
}

func (c *cancelStore) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.fire("cas", scope)
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func (c *cancelStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	c.fire("delete", scope)
	c.mu.Lock()
	fn := c.delErr
	c.mu.Unlock()
	if fn != nil {
		if err := fn(scope); err != nil {
			return err
		}
	}
	return c.Store.Delete(ctx, scope, id)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// auditSink captures audit events for rollback tests.
type auditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *auditSink) Failed() bool { return false }

func (a *auditSink) Record(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	a.events = append(a.events, e)
	a.mu.Unlock()
	return nil
}

func (a *auditSink) snapshot() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Event(nil), a.events...)
}

func (a *auditSink) clear() {
	a.mu.Lock()
	a.events = nil
	a.mu.Unlock()
}

func newRollbackEnv(t *testing.T, base store.Store) (*env, *cancelStore, *auditSink, *syncBuffer) {
	t.Helper()
	cs := &cancelStore{Store: base}
	sink := &auditSink{}
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	clock := lifecycle.NewFakeClock(testEpoch)
	engine := lifecycle.New(lifecycle.Options{Delay: testDelay, Clock: clock, Logger: log, Audit: sink})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = cs.Close()
	})

	gen := ids.NewSeeded(13)
	network, err := vpc.New(vpc.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("vpc.New: %v", err)
	}
	eips, err := eip.New(eip.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Ports: network, Now: clock.Now})
	if err != nil {
		t.Fatalf("eip.New: %v", err)
	}
	network.Extend(eips)
	images, err := ims.New(ims.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Now: clock.Now, DefaultProjectID: testProject})
	if err != nil {
		t.Fatalf("ims.New: %v", err)
	}
	volumes, err := evs.New(evs.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Images: images, Now: clock.Now})
	if err != nil {
		t.Fatalf("evs.New: %v", err)
	}
	svc, err := New(Deps{
		Store: cs, Engine: engine, IDs: gen, Logger: log, Vault: testVault, Now: clock.Now,
		Network: network, EIPs: eips, Images: images, Volumes: volumes,
	})
	if err != nil {
		t.Fatalf("ecs.New: %v", err)
	}
	volumes.SetServers(svc)
	images.SetServers(svc)
	network.SetPorts(svc)
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: cs, Engine: engine, IDs: gen,
		Audit:    sink,
		Services: []server.Service{network, svc, volumes},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return &env{svc: svc, network: network, eips: eips, images: images, volumes: volumes, store: cs, engine: engine, clock: clock, handler: srv.Handler()}, cs, sink, logs
}

func TestCreateServersCancelRollsBackCleanly(t *testing.T) {
	t.Parallel()

	backends := []struct {
		name string
		open func(t *testing.T) store.Store
	}{
		{"memory", func(*testing.T) store.Store { return store.NewMemory() }},
		{"bbolt", func(t *testing.T) store.Store {
			st, err := store.OpenBolt(filepath.Join(t.TempDir(), "weistack.db"))
			if err != nil {
				t.Fatalf("OpenBolt: %v", err)
			}
			return st
		}},
	}

	steps := []struct {
		name  string
		op    string
		kind  string
		onHit int
	}{
		{"during_ip_alloc", "cas", "vpc.subnet", 2},
		{"during_server_create", "create", "ecs.server", 2},
		{"during_volume_create", "create", "evs.volume", 2},
		{"during_eip_attach", "create", "eip.publicip", 2},
		{"during_job_create", "create", "ecs.job", 1},
	}

	for _, backend := range backends {
		for _, step := range steps {
			t.Run(backend.name+"/"+step.name, func(t *testing.T) {
				t.Parallel()
				e, cs, sink, _ := newRollbackEnv(t, backend.open(t))
				n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
				sink.clear()

				reqCtx, cancelReq := context.WithCancel(t.Context())
				defer cancelReq()

				hits := 0
				cancelled := false
				cs.arm(func(op string, scope store.Scope) {
					if op == step.op && scope.Kind == step.kind {
						hits++
						if hits == step.onHit {
							cancelled = true
							cs.arm(nil)
							cancelReq()
						}
					}
				})

				body := n.serverBody(
					"name", `"cancel-srv"`,
					"count", `2`,
					"data_volumes", `[{"volumetype": "SAS", "size": 20}]`,
					"publicip", `{"eip": {"iptype": "5_bgp", "bandwidth": {"size": 5, "sharetype": "PER"}}}`,
				)
				req := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(serversPath, "{project}", testProject), strings.NewReader(body)).WithContext(reqCtx)
				req.Host = testHost
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				e.handler.ServeHTTP(w, req)

				if !cancelled {
					t.Fatalf("cancellation point %s (%s #%d) was never reached", step.name, step.kind, step.onHit)
				}
				if w.Code == http.StatusOK {
					t.Fatalf("cancelled create returned 200 OK: %s", w.Body.String())
				}

				// Nothing left in ECS, EVS, EIP, VPC ports, or jobs.
				bg := t.Context()
				if srvs, err := e.svc.ListServers(bg, testTenant, ListServersFilter{}); err != nil || len(srvs) != 0 {
					t.Errorf("servers left behind: %d (err=%v)", len(srvs), err)
				}
				if disks, err := e.volumes.DisksByServer(bg, testTenant.evs()); err != nil || len(disks) != 0 {
					t.Errorf("disks left behind: %v (err=%v)", disks, err)
				}
				dump, err := e.store.Dump(bg)
				if err != nil {
					t.Fatalf("Dump: %v", err)
				}
				for _, kind := range []string{"ecs.server", "ecs.job", "evs.volume", "eip.publicip", "eip.bandwidth", "eip.address"} {
					for scopeKey, recs := range dump {
						if strings.HasSuffix(scopeKey, "/"+kind) && len(recs) > 0 {
							t.Errorf("store still holds %d %s record(s) in %s", len(recs), kind, scopeKey)
						}
					}
				}
				if ports, err := e.svc.Ports(bg, testTenant.vpc()); err != nil || len(ports) != 0 {
					t.Errorf("ports left behind: %d (err=%v)", len(ports), err)
				}
				if free := e.subnetFree(t, n.subnetID); free != 251 {
					t.Errorf("subnet free IPs = %d, want 251", free)
				}
				if err := e.network.DeleteSubnet(bg, testTenant.vpc(), n.vpcID, n.subnetID); err != nil {
					t.Errorf("DeleteSubnet after cancelled create: %v", err)
				}

				// Lifecycle engine must have nothing queued, and settling must emit no system events.
				if pending := e.engine.Pending(); pending != 0 {
					t.Errorf("lifecycle engine has %d pending task(s), want 0", pending)
				}
				e.settle(t)

				events := sink.snapshot()
				var apiEvents, sysEvents []audit.Event
				for _, ev := range events {
					switch ev.Kind {
					case audit.KindAPI:
						apiEvents = append(apiEvents, ev)
					case audit.KindSystem:
						sysEvents = append(sysEvents, ev)
					}
				}
				if len(sysEvents) != 0 {
					t.Errorf("undone create emitted %d system audit event(s): %+v", len(sysEvents), sysEvents)
				}
				if len(apiEvents) != 1 {
					t.Fatalf("got %d API audit events, want 1", len(apiEvents))
				}
				ev := apiEvents[0]
				if ev.Result.Status == http.StatusOK || ev.Result.Rating == audit.RatingNormal || !ev.Result.Aborted {
					t.Errorf("audit event = %+v, want aborted non-200 failure", ev.Result)
				}
				if ev.Op.ResourceID != "" || ev.Links.JobID != "" {
					t.Errorf("undone create recorded resource_id=%q job_id=%q", ev.Op.ResourceID, ev.Links.JobID)
				}
			})
		}
	}
}

func TestCreateServersCancelExistingEIPUnbinds(t *testing.T) {
	t.Parallel()
	e, cs, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")

	status, out := e.callVPC(t, http.MethodPost, "/v1/{project}/publicips",
		`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"existing","size":5,"share_type":"PER"}}`)
	if status != http.StatusOK {
		t.Fatalf("create existing EIP: %d %s", status, out)
	}
	existingID := decodeInto[struct {
		PublicIP struct {
			ID string `json:"id"`
		} `json:"publicip"`
	}](t, out).PublicIP.ID
	e.settle(t)

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindJob {
			cs.arm(nil)
			cancelReq()
		}
	})

	body := n.serverBody("name", `"existing-eip"`, "publicip", `{"id":"`+existingID+`"}`)
	req := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(serversPath, "{project}", testProject), strings.NewReader(body)).WithContext(reqCtx)
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)

	if w.Code == http.StatusOK {
		t.Fatalf("cancelled create returned 200 OK: %s", w.Body.String())
	}
	status, out = e.callVPC(t, http.MethodGet, "/v1/{project}/publicips/"+existingID, "")
	if status != http.StatusOK {
		t.Fatalf("existing EIP missing after rollback: %d %s", status, out)
	}
	got := decodeInto[struct {
		PublicIP struct {
			Status string `json:"status"`
			PortID string `json:"port_id"`
		} `json:"publicip"`
	}](t, out).PublicIP
	if got.Status != "DOWN" || got.PortID != "" {
		t.Fatalf("existing EIP after rollback = %+v, want DOWN unbound", got)
	}
	if err := e.network.DeleteSubnet(t.Context(), testTenant.vpc(), n.vpcID, n.subnetID); err != nil {
		t.Fatalf("DeleteSubnet: %v", err)
	}
}

func TestCreateServersRollbackErrorsAreLogged(t *testing.T) {
	t.Parallel()
	e, cs, _, logs := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindJob {
			cs.arm(nil)
			cs.failDeletes(func(s store.Scope) error {
				if s.Kind == kindServer || s.Kind == "evs.volume" {
					return errors.New("injected rollback delete failure")
				}
				return nil
			})
			cancelReq()
		}
	})

	_, _, err := e.svc.CreateServers(reqCtx, testTenant, CreateServerOption{
		Name:       "log-check",
		ImageRef:   ubuntuImage,
		FlavorRef:  "s6.large.2",
		VPCID:      n.vpcID,
		NICs:       []CreateNIC{{SubnetID: n.subnetID}},
		RootVolume: &CreateVolume{VolumeType: "GPSSD"},
	})
	if err == nil {
		t.Fatal("expected cancelled CreateServers to fail")
	}
	got := logs.String()
	if !strings.Contains(got, "rolling back server volumes failed") || !strings.Contains(got, "rolling back server record failed") {
		t.Fatalf("expected rollback errors to be logged, got:\n%s", got)
	}
}

func TestAttachAndDetachVolumeCancelRollsBackPendingState(t *testing.T) {
	t.Parallel()
	e, cs, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	bg := t.Context()

	_, ids := e.mustCreate(t, n.serverBody("name", `"attacher"`))
	e.settle(t)
	srvID := ids[0]

	// Create a standalone available volume via EVS HTTP API.
	status, out := e.callHost(t, "evs."+testRegion+".myhuaweicloud.com", http.MethodPost, "/v2.1/{project}/cloudvolumes",
		`{"volume":{"availability_zone":"ap-southeast-1a","name":"extra","size":10,"volume_type":"GPSSD"}}`)
	if status != http.StatusAccepted {
		t.Fatalf("create volume: %d %s", status, out)
	}
	volID := decodeInto[struct {
		VolumeIDs []string `json:"volume_ids"`
	}](t, out).VolumeIDs[0]
	e.settle(t)

	// Cancel attachVolume right before newVolumeJob writes ecs.job.
	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindJob {
			cs.arm(nil)
			cancelReq()
		}
	})
	if _, err := e.svc.attachVolume(reqCtx, testTenant, srvID, volID, "", false); err == nil {
		t.Fatal("expected cancelled attachVolume to fail")
	}
	// Volume must be back to available so a subsequent attach succeeds.
	if _, err := e.svc.attachVolume(bg, testTenant, srvID, volID, "", false); err != nil {
		t.Fatalf("attachVolume after cancelled attach failed (volume wedged): %v", err)
	}
	e.settle(t)

	// Cancel detachVolume right before newVolumeJob writes ecs.job.
	reqCtx2, cancelReq2 := context.WithCancel(bg)
	defer cancelReq2()
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindJob {
			cs.arm(nil)
			cancelReq2()
		}
	})
	if _, err := e.svc.detachVolume(reqCtx2, testTenant, srvID, volID); err == nil {
		t.Fatal("expected cancelled detachVolume to fail")
	}
	// Volume must be back to in-use so a subsequent detach succeeds.
	if _, err := e.svc.detachVolume(bg, testTenant, srvID, volID); err != nil {
		t.Fatalf("detachVolume after cancelled detach failed (volume wedged): %v", err)
	}
	e.settle(t)
}

// delete_on_termination is about the server that the EIP was made with, and
// not about the next one it is bound to.
func TestReboundEIPOutlivesTheNextServer(t *testing.T) {
	e, cs, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	e.mustServer(t, n, "publicip", `{"eip": {"iptype": "5_bgp", "bandwidth": {"size": 5, "sharetype": "PER"}}, "delete_on_termination": true}`)
	e.settle(t)
	_, out := e.callVPC(t, http.MethodGet, "/v1/{project}/publicips", "")
	ips := decodeInto[struct {
		PublicIPs []struct {
			ID string `json:"id"`
		} `json:"publicips"`
	}](t, out).PublicIPs
	if len(ips) != 1 {
		t.Fatalf("%s", out)
	}
	path := "/v1/{project}/publicips/" + ips[0].ID
	if code, out := e.callVPC(t, http.MethodPut, path, `{"publicip":{"port_id":""}}`); code != http.StatusOK {
		t.Fatalf("unbind: %d %s", code, out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindJob {
			cs.arm(nil)
			cancel()
		}
	})
	if w := e.send(ctx, serversPath, n.serverBody("name", `"x"`, "publicip", `{"id":"`+ips[0].ID+`"}`)); w.Code < 400 {
		t.Fatalf("the create was not cut: %d %s", w.Code, w.Body)
	}
	if code, out := e.callVPC(t, http.MethodGet, path, ""); code != http.StatusOK {
		t.Errorf("a rolled back create took the EIP along: %d %s", code, out)
	}
}
