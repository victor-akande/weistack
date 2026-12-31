package nat

import (
	"context"
	"encoding/json"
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
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/vpc"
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

func (c *cancelStore) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	c.fire("put", scope)
	return c.Store.Put(ctx, scope, id, data)
}

type rollbackNATEnv struct {
	svc     *Service
	vpcSvc  *vpc.Service
	eipSvc  *eip.Service
	cs      *cancelStore
	engine  *lifecycle.Engine
	clock   *lifecycle.FakeClock
	handler http.Handler
}

func newRollbackNATEnv(t *testing.T) *rollbackNATEnv {
	t.Helper()
	cs := &cancelStore{Store: store.NewMemory()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(gwTestEpoch)
	engine := lifecycle.New(lifecycle.Options{Delay: gwTestDelay, Clock: clock, Logger: log})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = cs.Close() })

	gen := ids.NewSeeded(41)
	vpcSvc, err := vpc.New(vpc.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("vpc.New: %v", err)
	}
	eipSvc, err := eip.New(eip.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Ports: vpcSvc, Now: clock.Now})
	if err != nil {
		t.Fatalf("eip.New: %v", err)
	}
	vpcSvc.Extend(eipSvc)
	svc, err := New(Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, VPC: vpcSvc, EIPs: eipSvc, Now: clock.Now})
	if err != nil {
		t.Fatalf("nat.New: %v", err)
	}
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: gwTestProject, Logger: log, Store: cs, Engine: engine, IDs: gen,
		Services: []server.Service{vpcSvc, svc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return &rollbackNATEnv{svc: svc, vpcSvc: vpcSvc, eipSvc: eipSvc, cs: cs, engine: engine, clock: clock, handler: srv.Handler()}
}

func (e *rollbackNATEnv) settle(t *testing.T) {
	t.Helper()
	e.clock.Advance(gwTestDelay)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.engine.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}
}

func (e *rollbackNATEnv) createVPCSubnet(t *testing.T, cidr, gwIP string) (vpc.VPC, vpc.Subnet) {
	t.Helper()
	bg := t.Context()
	v, err := e.vpcSvc.CreateVPC(bg, gwTestTenant, vpc.CreateVPCOption{CIDR: &cidr})
	if err != nil {
		t.Fatalf("CreateVPC: %v", err)
	}
	sn, err := e.vpcSvc.CreateSubnet(bg, gwTestTenant, vpc.CreateSubnetOption{
		Name: "sn", CIDR: cidr, GatewayIP: gwIP, VPCID: v.ID,
	})
	if err != nil {
		t.Fatalf("CreateSubnet: %v", err)
	}
	e.settle(t)
	return v, sn
}

func (e *rollbackNATEnv) createEIP(t *testing.T, name string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/"+gwTestProject+"/publicips",
		strings.NewReader(`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"`+name+`","size":5,"share_type":"PER"}}`))
	req.Host = "vpc." + gwTestRegion + ".myhuaweicloud.com"
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create EIP: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		PublicIP struct {
			ID string `json:"id"`
		} `json:"publicip"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode EIP: %v", err)
	}
	e.settle(t)
	return out.PublicIP.ID
}

func (e *rollbackNATEnv) eipStatus(t *testing.T, id string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/"+gwTestProject+"/publicips/"+id, nil)
	req.Host = "vpc." + gwTestRegion + ".myhuaweicloud.com"
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("show EIP %s: %d %s", id, w.Code, w.Body.String())
	}
	var out struct {
		PublicIP struct {
			Status string `json:"status"`
		} `json:"publicip"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode EIP: %v", err)
	}
	return out.PublicIP.Status
}

func TestPublicNATCreateCancelRollsBack(t *testing.T) {
	t.Parallel()

	t.Run("gateway_ip_released", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		bg := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.1.0/24", "192.168.1.1")

		reqCtx, cancelReq := context.WithCancel(bg)
		defer cancelReq()
		cancelled := false
		e.cs.arm(func(op string, scope store.Scope) {
			if op == "create" && scope.Kind == kindGateway {
				cancelled = true
				e.cs.arm(nil)
				cancelReq()
			}
		})

		if _, err := e.svc.createGateway(reqCtx, gwTestTenant, createGatewayInput{
			Name: "gw-cancel", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		}); err == nil {
			t.Fatal("expected cancelled createGateway to fail")
		}
		if !cancelled {
			t.Fatal("cancellation point not hit")
		}
		if e.engine.Pending() != 0 {
			t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
		}
		if err := e.vpcSvc.DeleteSubnet(bg, gwTestTenant, v.ID, sn.ID); err != nil {
			t.Fatalf("DeleteSubnet after cancelled createGateway: %v", err)
		}
	})

	t.Run("snat_eip_released", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		bg := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.2.0/24", "192.168.2.1")
		gw, err := e.svc.createGateway(bg, gwTestTenant, createGatewayInput{
			Name: "gw-snat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatalf("createGateway: %v", err)
		}
		e.settle(t)
		eipID := e.createEIP(t, "snat-bw")

		reqCtx, cancelReq := context.WithCancel(bg)
		defer cancelReq()
		cancelled := false
		e.cs.arm(func(op string, scope store.Scope) {
			if op == "create" && scope.Kind == kindSnat {
				cancelled = true
				e.cs.arm(nil)
				cancelReq()
			}
		})

		netID := sn.ID
		if _, _, err := e.svc.createSnatRule(reqCtx, gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eipID,
		}); err == nil {
			t.Fatal("expected cancelled createSnatRule to fail")
		}
		if !cancelled {
			t.Fatal("cancellation point not hit")
		}
		if st := e.eipStatus(t, eipID); st != "DOWN" {
			t.Fatalf("EIP status after cancelled SNAT create = %q, want DOWN", st)
		}
		if e.engine.Pending() != 0 {
			t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
		}
	})

	t.Run("batch_dnat_rules_and_eips_rolled_back", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		bg := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.3.0/24", "192.168.3.1")
		gw, err := e.svc.createGateway(bg, gwTestTenant, createGatewayInput{
			Name: "gw-dnat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatalf("createGateway: %v", err)
		}
		e.settle(t)
		eip1 := e.createEIP(t, "dnat-bw-1")
		eip2 := e.createEIP(t, "dnat-bw-2")

		reqCtx, cancelReq := context.WithCancel(bg)
		defer cancelReq()
		hits := 0
		cancelled := false
		e.cs.arm(func(op string, scope store.Scope) {
			if op == "create" && scope.Kind == kindDnat {
				hits++
				if hits == 2 {
					cancelled = true
					e.cs.arm(nil)
					cancelReq()
				}
			}
		})

		p80, p8080, p443, p8443 := 80, 8080, 443, 8443
		ip1, ip2 := "192.168.3.10", "192.168.3.11"
		if _, _, err := e.svc.batchCreateDnatRules(reqCtx, gwTestTenant, []createDnatRuleOption{
			{NatGatewayID: gw.ID, FloatingIPID: eip1, PrivateIP: &ip1, Protocol: "tcp", InternalServicePort: &p8080, ExternalServicePort: &p80},
			{NatGatewayID: gw.ID, FloatingIPID: eip2, PrivateIP: &ip2, Protocol: "tcp", InternalServicePort: &p8443, ExternalServicePort: &p443},
		}); err == nil {
			t.Fatal("expected cancelled batchCreateDnatRules to fail")
		}
		if !cancelled {
			t.Fatal("cancellation point not hit")
		}
		if rules, err := e.svc.dnatRules(gwTestTenant).List(bg, nil); err != nil || len(rules) != 0 {
			t.Errorf("DNAT rules left behind: %d (err=%v)", len(rules), err)
		}
		for _, id := range []string{eip1, eip2} {
			if st := e.eipStatus(t, id); st != "DOWN" {
				t.Errorf("EIP %s status = %q, want DOWN", id, st)
			}
		}
		if e.engine.Pending() != 0 {
			t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
		}
	})
}

func TestPrivateNATCreateCancelRollsBack(t *testing.T) {
	t.Parallel()
	e := newRollbackNATEnv(t)
	bg := t.Context()

	v1, sn1 := e.createVPCSubnet(t, "10.10.1.0/24", "10.10.1.1")
	v2, sn2 := e.createVPCSubnet(t, "10.20.1.0/24", "10.20.1.1")

	// 1. Cancel createPrivateGateway -> IP released and subnet deletable.
	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	cancelled := false
	e.cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindPrivateGateway {
			cancelled = true
			e.cs.arm(nil)
			cancelReq()
		}
	})
	if _, err := e.svc.createPrivateGateway(reqCtx, gwTestTenant, createPrivateGatewayInput{
		Name: "pgw-cancel", DownlinkVPCs: []downlinkVPCInput{{VirsubnetID: sn1.ID}},
	}); err == nil {
		t.Fatal("expected cancelled createPrivateGateway to fail")
	}
	if !cancelled {
		t.Fatal("createPrivateGateway cancel point not hit")
	}
	if got, err := e.vpcSvc.GetSubnet(bg, gwTestTenant, sn1.ID); err != nil || got.AvailableIPAddressCount != 251 {
		t.Fatalf("sn1 free IPs = %d (err=%v), want 251", got.AvailableIPAddressCount, err)
	}

	// Create real private gateway & transit subnet for transit IP and private SNAT tests.
	pgw, err := e.svc.createPrivateGateway(bg, gwTestTenant, createPrivateGatewayInput{
		Name: "pgw-ok", DownlinkVPCs: []downlinkVPCInput{{VirsubnetID: sn1.ID}},
	})
	if err != nil {
		t.Fatalf("createPrivateGateway: %v", err)
	}
	if _, _, err := e.svc.createTransitSubnet(bg, gwTestTenant, createTransitSubnetInput{
		Name: "ts", VirsubnetID: sn2.ID, VirsubnetProjectID: gwTestProject,
	}); err != nil {
		t.Fatalf("createTransitSubnet: %v", err)
	}

	// 2. Cancel createTransitIP -> IP released from transit subnet.
	reqCtx2, cancelReq2 := context.WithCancel(bg)
	defer cancelReq2()
	cancelled = false
	e.cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindTransitIP {
			cancelled = true
			e.cs.arm(nil)
			cancelReq2()
		}
	})
	if _, err := e.svc.createTransitIP(reqCtx2, gwTestTenant, createTransitIPInput{VirsubnetID: sn2.ID}); err == nil {
		t.Fatal("expected cancelled createTransitIP to fail")
	}
	if !cancelled {
		t.Fatal("createTransitIP cancel point not hit")
	}
	if got, err := e.vpcSvc.GetSubnet(bg, gwTestTenant, sn2.ID); err != nil || got.AvailableIPAddressCount != 251 {
		t.Fatalf("sn2 free IPs = %d (err=%v), want 251", got.AvailableIPAddressCount, err)
	}

	// 3. Cancel createPrivateSnat -> transit IP unlinked (GatewayID == "").
	ti, err := e.svc.createTransitIP(bg, gwTestTenant, createTransitIPInput{VirsubnetID: sn2.ID})
	if err != nil {
		t.Fatalf("createTransitIP: %v", err)
	}
	reqCtx3, cancelReq3 := context.WithCancel(bg)
	defer cancelReq3()
	cancelled = false
	e.cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindPrivateSnat {
			cancelled = true
			e.cs.arm(nil)
			cancelReq3()
		}
	})
	if _, err := e.svc.createPrivateSnat(reqCtx3, gwTestTenant, createPrivateSnatInput{
		GatewayID: pgw.ID, VirsubnetID: sn1.ID, TransitIPIDs: []string{ti.ID},
	}); err == nil {
		t.Fatal("expected cancelled createPrivateSnat to fail")
	}
	if !cancelled {
		t.Fatal("createPrivateSnat cancel point not hit")
	}
	gotTI, err := e.svc.transitIPs(gwTestTenant).Get(bg, ti.ID)
	if err != nil {
		t.Fatalf("get transit IP: %v", err)
	}
	if gotTI.GatewayID != "" {
		t.Fatalf("transit IP still linked to gateway %q after rollback", gotTI.GatewayID)
	}
	_ = v1
	_ = v2
}
