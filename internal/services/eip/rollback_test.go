package eip

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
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

func (c *cancelStore) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	c.fire("cas", scope)
	return c.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func (c *cancelStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	c.fire("delete", scope)
	return c.Store.Delete(ctx, scope, id)
}

func newRollbackEIPService(t *testing.T) (*Service, *cancelStore, *lifecycle.Engine) {
	t.Helper()
	cs := &cancelStore{Store: store.NewMemory()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(pipTestEpoch)
	engine := lifecycle.New(lifecycle.Options{Delay: pipTestDelay, Clock: clock, Logger: log})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = cs.Close() })

	ports := &pipPortStub{ports: map[string]vpc.Port{
		pipPortID1: {ID: pipPortID1, IP: "192.168.1.10"},
	}}
	svc, err := New(Deps{
		Store:  cs,
		Engine: engine,
		IDs:    ids.NewSeeded(71),
		Logger: log,
		Ports:  ports,
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatalf("eip.New: %v", err)
	}
	return svc, cs, engine
}

func assertNoEIPOrAddressLeaks(t *testing.T, st store.Store, wantBWCount int) {
	t.Helper()
	dump, err := st.Dump(t.Context())
	if err != nil {
		t.Fatalf("Dump: %v", err)
	}
	for scopeKey, recs := range dump {
		switch {
		case strings.HasSuffix(scopeKey, "/"+kindPublicIP) && len(recs) > 0:
			t.Errorf("leaked %d %s record(s)", len(recs), kindPublicIP)
		case strings.HasSuffix(scopeKey, "/"+kindAddress) && len(recs) > 0:
			t.Errorf("leaked %d %s record(s)", len(recs), kindAddress)
		case strings.HasSuffix(scopeKey, "/"+kindBandwidth) && len(recs) != wantBWCount:
			t.Errorf("bandwidth count = %d, want %d", len(recs), wantBWCount)
		}
	}
}

func TestCreatePublicIPCancelRollsBack(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		shareType string
		op        string
		kind      string
	}{
		{"per_before_bw", ShareTypePer, "create", kindBandwidth},
		{"per_before_pip", ShareTypePer, "create", kindPublicIP},
		{"whole_before_bw", ShareTypeWhole, "cas", kindBandwidth},
		{"whole_before_pip", ShareTypeWhole, "create", kindPublicIP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc, cs, engine := newRollbackEIPService(t)
			bg := t.Context()

			wantBW := 0
			var sharedBWID string
			if tc.shareType == ShareTypeWhole {
				bw, err := svc.CreateSharedBandwidth(bg, pipTestTenant, createSharedBandwidthOption{Name: "shared", Size: 10})
				if err != nil {
					t.Fatalf("CreateSharedBandwidth: %v", err)
				}
				sharedBWID = bw.ID
				wantBW = 1
			}

			reqCtx, cancelReq := context.WithCancel(bg)
			defer cancelReq()
			cancelled := false
			cs.arm(func(op string, scope store.Scope) {
				if op == tc.op && scope.Kind == tc.kind {
					cancelled = true
					cs.arm(nil)
					cancelReq()
				}
			})

			bwName := "per-bw"
			bwSize := 5
			req := createPublicIPRequest{
				PublicIP: &createPublicIPOption{Type: "5_bgp"},
				Bandwidth: &createPublicIPBandwidthOption{
					ShareType: tc.shareType,
				},
			}
			if tc.shareType == ShareTypePer {
				req.Bandwidth.Name = &bwName
				req.Bandwidth.Size = &bwSize
			} else {
				req.Bandwidth.ID = &sharedBWID
			}

			if _, err := svc.createPublicIP(reqCtx, pipTestTenant, req); err == nil {
				t.Fatal("expected cancelled createPublicIP to fail")
			}
			if !cancelled {
				t.Fatalf("cancellation point (%s %s) was not hit", tc.op, tc.kind)
			}

			assertNoEIPOrAddressLeaks(t, cs, wantBW)
			if engine.Pending() != 0 {
				t.Errorf("engine.Pending() = %d, want 0", engine.Pending())
			}
			if sharedBWID != "" {
				bw, err := svc.bandwidths(pipTestTenant).Get(bg, sharedBWID)
				if err != nil {
					t.Fatalf("get shared bandwidth: %v", err)
				}
				if len(bw.PublicIPIDs) != 0 {
					t.Errorf("shared bandwidth still lists PublicIPIDs = %v", bw.PublicIPIDs)
				}
			}
		})
	}
}

func TestAttachToServerAndCreateForELBCancelRollsBack(t *testing.T) {
	t.Parallel()

	for _, shareType := range []string{ShareTypePer, ShareTypeWhole} {
		t.Run("ecs_"+shareType, func(t *testing.T) {
			t.Parallel()
			svc, cs, engine := newRollbackEIPService(t)
			bg := t.Context()

			wantBW := 0
			ip := ServerIP{Type: "5_bgp", ShareType: shareType, Size: 5}
			if shareType == ShareTypeWhole {
				bw, err := svc.CreateSharedBandwidth(bg, pipTestTenant, createSharedBandwidthOption{Name: "shared", Size: 10})
				if err != nil {
					t.Fatalf("CreateSharedBandwidth: %v", err)
				}
				ip.BandwidthID = bw.ID
				wantBW = 1
			}

			reqCtx, cancelReq := context.WithCancel(bg)
			defer cancelReq()
			cs.arm(func(op string, scope store.Scope) {
				if op == "create" && scope.Kind == kindPublicIP {
					cs.arm(nil)
					cancelReq()
				}
			})

			if _, err := svc.AttachToServer(reqCtx, pipTestTenant, pipPortID1, "srv-1", ip); err == nil {
				t.Fatal("expected cancelled AttachToServer to fail")
			}
			assertNoEIPOrAddressLeaks(t, cs, wantBW)
			if engine.Pending() != 0 {
				t.Errorf("engine.Pending() = %d, want 0", engine.Pending())
			}
			if ip.BandwidthID != "" {
				bw, err := svc.bandwidths(pipTestTenant).Get(bg, ip.BandwidthID)
				if err != nil {
					t.Fatalf("get shared bandwidth: %v", err)
				}
				if len(bw.PublicIPIDs) != 0 {
					t.Errorf("shared bandwidth still lists PublicIPIDs = %v", bw.PublicIPIDs)
				}
			}
		})

		t.Run("elb_"+shareType, func(t *testing.T) {
			t.Parallel()
			svc, cs, _ := newRollbackEIPService(t)
			bg := t.Context()

			wantBW := 0
			ip := ServerIP{Type: "5_bgp", ShareType: shareType, Size: 5}
			if shareType == ShareTypeWhole {
				bw, err := svc.CreateSharedBandwidth(bg, pipTestTenant, createSharedBandwidthOption{Name: "shared", Size: 10})
				if err != nil {
					t.Fatalf("CreateSharedBandwidth: %v", err)
				}
				ip.BandwidthID = bw.ID
				wantBW = 1
			}

			reqCtx, cancelReq := context.WithCancel(bg)
			defer cancelReq()
			cs.arm(func(op string, scope store.Scope) {
				if op == "create" && scope.Kind == kindPublicIP {
					cs.arm(nil)
					cancelReq()
				}
			})

			if _, _, err := svc.CreateForELB(reqCtx, pipTestTenant, "lb-1", pipPortID1, "192.168.1.10", ip); err == nil {
				t.Fatal("expected cancelled CreateForELB to fail")
			}
			assertNoEIPOrAddressLeaks(t, cs, wantBW)
			if ip.BandwidthID != "" {
				bw, err := svc.bandwidths(pipTestTenant).Get(bg, ip.BandwidthID)
				if err != nil {
					t.Fatalf("get shared bandwidth: %v", err)
				}
				if len(bw.PublicIPIDs) != 0 {
					t.Errorf("shared bandwidth still lists PublicIPIDs = %v", bw.PublicIPIDs)
				}
			}
		})
	}
}

func TestDeletePublicIPCancelStillCleansUpAddressAndBandwidth(t *testing.T) {
	t.Parallel()
	svc, cs, engine := newRollbackEIPService(t)
	bg := t.Context()

	bwName := "del-bw"
	bwSize := 5
	pip, err := svc.createPublicIP(bg, pipTestTenant, createPublicIPRequest{
		PublicIP:  &createPublicIPOption{Type: "5_bgp"},
		Bandwidth: &createPublicIPBandwidthOption{Name: &bwName, Size: &bwSize, ShareType: ShareTypePer},
	})
	if err != nil {
		t.Fatalf("createPublicIP: %v", err)
	}
	// Make it DOWN so deletePublicIP accepts it.
	engine.Cancel(pip.ID)
	pip.Status = StatusDown
	if err := svc.publicips(pipTestTenant).Put(bg, pip.ID, pip); err != nil {
		t.Fatalf("Put: %v", err)
	}

	reqCtx, cancelReq := context.WithCancel(bg)
	defer cancelReq()
	cs.arm(func(op string, scope store.Scope) {
		if op == "delete" && scope.Kind == kindAddress {
			cs.arm(nil)
			cancelReq()
		}
	})

	if err := svc.deletePublicIP(reqCtx, pipTestTenant, pip.ID); err != nil {
		t.Fatalf("deletePublicIP: %v", err)
	}
	assertNoEIPOrAddressLeaks(t, cs, 0)
}
