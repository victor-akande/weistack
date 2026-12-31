package elb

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
	"github.com/victor-akande/weistack/internal/core/vault"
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

func (c *cancelStore) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.fire("cas", scope)
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func newRollbackLBEnv(t *testing.T) (*lbEnv, *cancelStore) {
	t.Helper()
	cs := &cancelStore{Store: store.NewMemory()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(lbTestEpoch)
	engine := lifecycle.New(lifecycle.Options{Delay: 0, Clock: clock, Logger: log})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = cs.Close() })

	gen := ids.NewSeeded(29)
	vlt, err := vault.New(make([]byte, vault.KeyLen))
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	vpcSvc, err := vpc.New(vpc.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("vpc.New: %v", err)
	}
	eipSvc, err := eip.New(eip.Deps{Store: cs, Engine: engine, IDs: gen, Logger: log, Ports: vpcSvc, Now: clock.Now})
	if err != nil {
		t.Fatalf("eip.New: %v", err)
	}
	vpcSvc.Extend(eipSvc)
	svc, err := New(Deps{
		Store: cs, IDs: gen, Logger: log, Vault: vlt, VPC: vpcSvc, EIPs: eipSvc, Servers: lbStubServers{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("elb.New: %v", err)
	}
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: lbTestProject, Logger: log, Store: cs, Engine: engine, IDs: gen,
		Services: []server.Service{vpcSvc, svc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	e := &lbEnv{svc: svc, vpcSvc: vpcSvc, eipSvc: eipSvc, store: cs, engine: engine, clock: clock, handler: srv.Handler()}
	for _, f := range seededFlavors(lbTestRegion, lbTestProject) {
		switch f.Name {
		case "L4_flavor.elb.s2.small":
			e.l4SmallID = f.ID
		case "L7_flavor.elb.s1.small":
			e.l7SmallID = f.ID
		}
	}
	v1, sn1 := e.seedVPCSubnet(t, lbTestTenant, "vpc-1", "192.168.0.0/16", "sub-1", "192.168.0.0/24", "192.168.0.1")
	e.vpcID = v1.ID
	e.subnetID = sn1.ID
	e.neutronSubnetID = sn1.NeutronSubnetID
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	if err := e.engine.WaitIdle(waitCtx); err != nil {
		t.Fatalf("WaitIdle seed: %v", err)
	}
	return e, cs
}

func TestCreateLoadBalancerCancelRollsBackVIPAndEIP(t *testing.T) {
	t.Parallel()

	t.Run("new_publicip", func(t *testing.T) {
		t.Parallel()
		e, cs := newRollbackLBEnv(t)
		bg := t.Context()

		reqCtx, cancelReq := context.WithCancel(bg)
		defer cancelReq()
		cancelled := false
		cs.arm(func(op string, scope store.Scope) {
			if op == "create" && scope.Kind == kindLoadBalancer {
				cancelled = true
				cs.arm(nil)
				cancelReq()
			}
		})

		bwName, bwShare, bwCharge := "lb-bw", "PER", eip.ChargeModeBandwidth
		bwSize := 5
		_, err := e.svc.createLoadBalancer(reqCtx, lbTestTenant, createLoadBalancerInput{
			Name:                 "lb-cancel-new-eip",
			VIPSubnetCIDRID:      e.neutronSubnetID,
			AvailabilityZoneList: []string{"ap-southeast-1a"},
			L4FlavorID:           e.l4SmallID,
			L7FlavorID:           e.l7SmallID,
			PublicIP: &createLoadBalancerPublicIPInput{
				NetworkType: "5_bgp",
				Bandwidth: &createLoadBalancerBandwidthInput{
					Name:       &bwName,
					Size:       &bwSize,
					ShareType:  &bwShare,
					ChargeMode: &bwCharge,
				},
			},
		})
		if err == nil {
			t.Fatal("expected cancelled createLoadBalancer to fail")
		}
		if !cancelled {
			t.Fatal("cancellation point was never reached")
		}

		// No LB, no EIP, no bandwidth, no address claim, and subnet can be deleted.
		dump, err := cs.Dump(bg)
		if err != nil {
			t.Fatalf("Dump: %v", err)
		}
		for _, kind := range []string{kindLoadBalancer, "eip.publicip", "eip.bandwidth", "eip.address"} {
			for k, recs := range dump {
				if strings.HasSuffix(k, "/"+kind) && len(recs) > 0 {
					t.Errorf("leaked %d %s record(s) in %s", len(recs), kind, k)
				}
			}
		}
		if err := e.vpcSvc.DeleteSubnet(bg, lbTestTenant, e.vpcID, e.subnetID); err != nil {
			t.Fatalf("DeleteSubnet after cancelled LB create: %v", err)
		}
	})

	t.Run("existing_publicip", func(t *testing.T) {
		t.Parallel()
		e, cs := newRollbackLBEnv(t)
		bg := t.Context()

		// Create an existing EIP via VPC host.
		req := httptest.NewRequest(http.MethodPost, "/v1/"+lbTestProject+"/publicips",
			strings.NewReader(`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"existing","size":5,"share_type":"PER"}}`))
		req.Host = "vpc." + lbTestRegion + ".myhuaweicloud.com"
		w := httptest.NewRecorder()
		e.handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("create EIP: %d %s", w.Code, w.Body.String())
		}
		eipID := lbDecodeInto[struct {
			PublicIP struct {
				ID string `json:"id"`
			} `json:"publicip"`
		}](t, w.Body.Bytes()).PublicIP.ID
		waitCtx, waitCancel := context.WithTimeout(bg, 5*time.Second)
		defer waitCancel()
		_ = e.engine.WaitIdle(waitCtx)

		reqCtx, cancelReq := context.WithCancel(bg)
		defer cancelReq()
		cancelled := false
		cs.arm(func(op string, scope store.Scope) {
			if op == "create" && scope.Kind == kindLoadBalancer {
				cancelled = true
				cs.arm(nil)
				cancelReq()
			}
		})

		_, err := e.svc.createLoadBalancer(reqCtx, lbTestTenant, createLoadBalancerInput{
			Name:                 "lb-cancel-bind-eip",
			VIPSubnetCIDRID:      e.neutronSubnetID,
			AvailabilityZoneList: []string{"ap-southeast-1a"},
			L4FlavorID:           e.l4SmallID,
			L7FlavorID:           e.l7SmallID,
			PublicIPIDs:          []string{eipID},
		})
		if err == nil {
			t.Fatal("expected cancelled createLoadBalancer to fail")
		}
		if !cancelled {
			t.Fatal("cancellation point was never reached")
		}

		// Existing EIP must be unbound (DOWN) and subnet deletable.
		getReq := httptest.NewRequest(http.MethodGet, "/v1/"+lbTestProject+"/publicips/"+eipID, nil)
		getReq.Host = "vpc." + lbTestRegion + ".myhuaweicloud.com"
		gw := httptest.NewRecorder()
		e.handler.ServeHTTP(gw, getReq)
		if gw.Code != http.StatusOK {
			t.Fatalf("existing EIP lost: %d %s", gw.Code, gw.Body.String())
		}
		got := lbDecodeInto[struct {
			PublicIP struct {
				Status string `json:"status"`
				PortID string `json:"port_id"`
			} `json:"publicip"`
		}](t, gw.Body.Bytes()).PublicIP
		if got.Status != "DOWN" || got.PortID != "" {
			t.Fatalf("existing EIP after rollback = %+v, want DOWN unbound", got)
		}
		if err := e.vpcSvc.DeleteSubnet(bg, lbTestTenant, e.vpcID, e.subnetID); err != nil {
			t.Fatalf("DeleteSubnet: %v", err)
		}
	})
}

func TestPoolHealthMonitorAndL7PolicyCancelRollBack(t *testing.T) {
	t.Parallel()
	e, cs := newRollbackLBEnv(t)
	bg := t.Context()

	lb, err := e.svc.createLoadBalancer(bg, lbTestTenant, createLoadBalancerInput{
		Name:                 "lb-base",
		VIPSubnetCIDRID:      e.neutronSubnetID,
		AvailabilityZoneList: []string{"ap-southeast-1a"},
		L4FlavorID:           e.l4SmallID,
		L7FlavorID:           e.l7SmallID,
	})
	if err != nil {
		t.Fatalf("createLoadBalancer: %v", err)
	}
	port := 80
	lsn, err := e.svc.createListener(bg, lbTestTenant, createListenerInput{
		LoadBalancerID:  lb.ID,
		Name:            "http",
		Protocol:        "HTTP",
		ProtocolPort:    &port,
		PortRangesValid: true,
	})
	if err != nil {
		t.Fatalf("createListener: %v", err)
	}

	// 1. Cancel createPool during listeners.Update -> pool record rolled back.
	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	cancelled := false
	cs.arm(func(op string, scope store.Scope) {
		if op == "cas" && scope.Kind == kindListener {
			cancelled = true
			cs.arm(nil)
			cancelReq()
		}
	})
	if _, err := e.svc.createPool(reqCtx, lbTestTenant, createPoolInput{
		Name:        "pool-cancel",
		Protocol:    "HTTP",
		LBAlgorithm: "ROUND_ROBIN",
		ListenerID:  lsn.ID,
	}); err == nil {
		t.Fatal("expected cancelled createPool to fail")
	}
	if !cancelled {
		t.Fatal("createPool cancel point not hit")
	}
	if pools, err := e.svc.pools(lbTestTenant).List(bg, nil); err != nil || len(pools) != 0 {
		t.Fatalf("pools left behind: %d (err=%v)", len(pools), err)
	}

	// Create a real pool for health monitor and L7 policy tests.
	pd, err := e.svc.createPool(bg, lbTestTenant, createPoolInput{
		Name:        "pool-ok",
		Protocol:    "HTTP",
		LBAlgorithm: "ROUND_ROBIN",
		ListenerID:  lsn.ID,
	})
	if err != nil {
		t.Fatalf("createPool: %v", err)
	}

	// 2. Cancel createHealthMonitor during pools.Update -> HM record rolled back.
	reqCtx2, cancelReq2 := context.WithCancel(bg)
	defer cancelReq2()
	cancelled = false
	cs.arm(func(op string, scope store.Scope) {
		if op == "cas" && scope.Kind == kindPool {
			cancelled = true
			cs.arm(nil)
			cancelReq2()
		}
	})
	if _, err := e.svc.createHealthMonitor(reqCtx2, lbTestTenant, createHealthMonitorInput{
		PoolID:     pd.Pool.ID,
		Type:       "HTTP",
		Delay:      5,
		Timeout:    3,
		MaxRetries: 3,
	}); err == nil {
		t.Fatal("expected cancelled createHealthMonitor to fail")
	}
	if !cancelled {
		t.Fatal("createHealthMonitor cancel point not hit")
	}
	if hms, err := e.svc.healthMonitors(lbTestTenant).List(bg, nil); err != nil || len(hms) != 0 {
		t.Fatalf("health monitors left behind: %d (err=%v)", len(hms), err)
	}

	// 3. Cancel l7CreatePolicy during 2nd rule create -> policy and rule 0 rolled back.
	reqCtx3, cancelReq3 := context.WithCancel(bg)
	defer cancelReq3()
	hits := 0
	cancelled = false
	cs.arm(func(op string, scope store.Scope) {
		if op == "create" && scope.Kind == kindL7Rule {
			hits++
			if hits == 2 {
				cancelled = true
				cs.arm(nil)
				cancelReq3()
			}
		}
	})
	if _, err := e.svc.l7CreatePolicy(reqCtx3, lbTestTenant, l7CreatePolicyInput{
		ListenerID:     lsn.ID,
		Action:         l7ActionRedirectToPool,
		RedirectPoolID: pd.Pool.ID,
		Rules: []l7CreateRuleInput{
			{Type: "PATH", CompareType: "EQUAL_TO", Value: "/a"},
			{Type: "HOST_NAME", CompareType: "EQUAL_TO", Value: "example.com"},
		},
	}); err == nil {
		t.Fatal("expected cancelled l7CreatePolicy to fail")
	}
	if !cancelled {
		t.Fatal("l7CreatePolicy cancel point not hit")
	}
	if pols, err := e.svc.l7Policies(lbTestTenant).List(bg, nil); err != nil || len(pols) != 0 {
		t.Errorf("l7 policies left behind: %d (err=%v)", len(pols), err)
	}
	if rules, err := e.svc.l7Rules(lbTestTenant).List(bg, nil); err != nil || len(rules) != 0 {
		t.Errorf("l7 rules left behind: %d (err=%v)", len(rules), err)
	}
}
