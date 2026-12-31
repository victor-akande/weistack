package elb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/eip"
)

type failingELBStore struct {
	store.Store
	mu       sync.Mutex
	failOp   string
	failKind string
	failErr  error
}

func (f *failingELBStore) setFail(op, kind string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOp, f.failKind, f.failErr = op, kind, err
}

func (f *failingELBStore) shouldFail(op string, scope store.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil && f.failOp == op && f.failKind == scope.Kind {
		return f.failErr
	}
	return nil
}

func (f *failingELBStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if err := f.shouldFail("get", scope); err != nil {
		return store.Record{}, err
	}
	return f.Store.Get(ctx, scope, id)
}

func (f *failingELBStore) List(ctx context.Context, scope store.Scope) ([]store.Record, error) {
	if err := f.shouldFail("list", scope); err != nil {
		return nil, err
	}
	return f.Store.List(ctx, scope)
}

func (f *failingELBStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	if err := f.shouldFail("delete", scope); err != nil {
		return err
	}
	return f.Store.Delete(ctx, scope, id)
}

func (f *failingELBStore) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	if err := f.shouldFail("put", scope); err != nil {
		return store.Record{}, err
	}
	return f.Store.Put(ctx, scope, id, data)
}

func (f *failingELBStore) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	if err := f.shouldFail("create", scope); err != nil {
		return store.Record{}, err
	}
	return f.Store.Create(ctx, scope, id, data)
}

func seedCascadeFixture(t *testing.T, svc *Service) (lbID, lsn1ID, lsn2ID, poolID, memID, hmID, pol1ID, pol2ID, rule1ID, rule2ID string) {
	t.Helper()
	ctx := t.Context()
	now := lbTestEpoch

	lbID = "lb-1"
	lsn1ID, lsn2ID = "lsn-1", "lsn-2"
	poolID, memID, hmID = "pool-1", "mem-1", "hm-1"
	pol1ID, pol2ID = "pol-1", "pol-2"
	rule1ID, rule2ID = "rule-1", "rule-2"

	if err := svc.loadBalancers(lbTestTenant).Create(ctx, lbID, loadBalancer{ID: lbID, Name: "front", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.listeners(lbTestTenant).Create(ctx, lsn1ID, listener{ID: lsn1ID, LoadBalancerID: lbID, Name: "http-80", Protocol: "HTTP", ProtocolPort: 80, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.listeners(lbTestTenant).Create(ctx, lsn2ID, listener{ID: lsn2ID, LoadBalancerID: lbID, Name: "https-443", Protocol: "HTTPS", ProtocolPort: 443, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.pools(lbTestTenant).Create(ctx, poolID, pool{ID: poolID, LoadBalancerID: lbID, HealthMonitorID: hmID, Name: "web", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.members(lbTestTenant).Create(ctx, memID, member{ID: memID, PoolID: poolID, Name: "m1", Address: "192.168.0.10", ProtocolPort: 80, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.healthMonitors(lbTestTenant).Create(ctx, hmID, healthMonitor{ID: hmID, PoolID: poolID, Name: "hc", Type: "HTTP", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// pol1 is on lsn1 and redirects to lsn2.
	if err := svc.l7Policies(lbTestTenant).Create(ctx, pol1ID, l7Policy{
		ID: pol1ID, ListenerID: lsn1ID, RedirectListenerID: lsn2ID, Action: l7ActionRedirectToListener, Name: "to-https", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// pol2 is directly on lsn2.
	if err := svc.l7Policies(lbTestTenant).Create(ctx, pol2ID, l7Policy{
		ID: pol2ID, ListenerID: lsn2ID, RedirectPoolID: poolID, Action: l7ActionRedirectToPool, Name: "api", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.l7Rules(lbTestTenant).Create(ctx, rule1ID, l7Rule{
		ID: rule1ID, PolicyID: pol1ID, Type: l7RuleTypePath, CompareType: l7CompareStartsWith, Value: "/redirect", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.l7Rules(lbTestTenant).Create(ctx, rule2ID, l7Rule{
		ID: rule2ID, PolicyID: pol2ID, Type: l7RuleTypePath, CompareType: l7CompareStartsWith, Value: "/api", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return lbID, lsn1ID, lsn2ID, poolID, memID, hmID, pol1ID, pol2ID, rule1ID, rule2ID
}

func isNothing(got []approval.Target, of string) bool {
	return len(got) == 1 && got[0].Of == of && got[0].Action == "" && got[0].URN == ""
}

func TestApprovalListersAtGate(t *testing.T) {
	t.Parallel()
	e := newLBEnv(t)
	lbID, lsn1ID, lsn2ID, poolID, memID, hmID, pol1ID, pol2ID, rule1ID, rule2ID := seedCascadeFixture(t, e.svc)
	w := approval.Where{AccountID: "acct-1", Region: lbTestRegion, ProjectID: lbTestProject}
	listers := e.svc.ApprovalListers()

	t.Run("create load balancer", func(t *testing.T) {
		list := listers[actionCreateLB]
		target := approval.Target{Action: actionCreateLB, URN: loadBalancerURN(w.Region, w.AccountID, "*")}

		got, err := list(t.Context(), w, approval.Request{Body: []byte(`{"loadbalancer":{"publicip_ids":["eip-1"]}}`)}, target)
		if err != nil {
			t.Fatal(err)
		}
		wantEIP := approval.Target{
			Action: actionAttachEIP,
			URN:    eip.PublicIPURN(w.Region, w.AccountID, "eip-1"),
			Of:     target.URN,
			Effect: approval.EffectAttached,
		}
		if len(got) != 1 || got[0].Action != wantEIP.Action || got[0].URN != wantEIP.URN || got[0].Of != wantEIP.Of || got[0].Effect != wantEIP.Effect {
			t.Fatalf("publicip_ids: got %+v, want [%+v]", got, wantEIP)
		}

		for _, body := range []string{
			`{"loadbalancer":{"publicip":{"network_type":"5_bgp","bandwidth":{"id":"bw-1","share_type":"WHOLE"}}}}`,
			`{"loadbalancer":{"publicip":{"network_type":"5_bgp","bandwidth":{"id":"bw-1"}}}}`,
			`{"loadbalancer":{"publicip":{"network_type":"5_bgp","bandwidth":{"id":"bw-1","share_type":""}}}}`,
		} {
			got, err = list(t.Context(), w, approval.Request{Body: []byte(body)}, target)
			if err != nil {
				t.Fatal(err)
			}
			wantBW := approval.Target{
				Action: actionInsertBandwidth,
				URN:    eip.BandwidthURN(w.Region, w.AccountID, "bw-1"),
				Of:     target.URN,
				Effect: approval.EffectUses,
			}
			if len(got) != 1 || got[0].Action != wantBW.Action || got[0].URN != wantBW.URN || got[0].Of != wantBW.Of || got[0].Effect != wantBW.Effect {
				t.Fatalf("shared bw (%s): got %+v, want [%+v]", body, got, wantBW)
			}
		}

		for _, body := range []string{
			`{"loadbalancer":{"name":"plain"}}`,
			`{"loadbalancer":{"publicip":{"network_type":"5_bgp","bandwidth":{"share_type":"PER","size":5}}}}`,
			`{}`,
		} {
			got, err = list(t.Context(), w, approval.Request{Body: []byte(body)}, target)
			if err != nil || !isNothing(got, target.URN) {
				t.Fatalf("no attach (%s): got %+v, err %v", body, got, err)
			}
		}

		got, err = list(t.Context(), w, approval.Request{Body: []byte(`{bad`)}, target)
		if err != nil || len(got) != 2 || got[0].URN != "" || got[1].URN != "" {
			t.Fatalf("malformed body: got %+v, err %v", got, err)
		}
	})

	t.Run("delete load balancer", func(t *testing.T) {
		list := listers[actionDeleteLB]
		urn := loadBalancerURN(w.Region, w.AccountID, lbID)
		target := approval.Target{Action: actionDeleteLB, URN: urn}

		for _, path := range []string{
			"/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID,
			"/v3/" + lbTestProject + "/elb/loadbalancers/lb%2D1",
		} {
			got, err := list(t.Context(), w, approval.Request{Path: path}, target)
			if err != nil || !isNothing(got, urn) {
				t.Fatalf("ordinary %s: got %+v, err %v", path, got, err)
			}
		}

		for _, path := range []string{
			"/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb",
			"/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force%2Delb",
		} {
			got, err := list(t.Context(), w, approval.Request{Path: path}, target)
			if err != nil {
				t.Fatal(err)
			}
			wantURNs := []string{
				ListenerURN(w.Region, w.AccountID, lsn1ID),
				ListenerURN(w.Region, w.AccountID, lsn2ID),
				L7PolicyURN(w.Region, w.AccountID, pol1ID),
				L7PolicyURN(w.Region, w.AccountID, pol2ID),
				L7RuleURN(w.Region, w.AccountID, pol1ID, rule1ID),
				L7RuleURN(w.Region, w.AccountID, pol2ID, rule2ID),
				PoolURN(w.Region, w.AccountID, poolID),
				MemberURN(w.Region, w.AccountID, poolID, memID),
				HealthMonitorURN(w.Region, w.AccountID, hmID),
			}
			var gotURNs []string
			for _, x := range got {
				gotURNs = append(gotURNs, x.URN)
				if x.Of != urn || x.Effect != approval.EffectDeleted {
					t.Errorf("unexpected target fields: %+v", x)
				}
				if x.Action == actionDeleteL7Rule && x.ID == rule2ID {
					if x.Name != "PATH STARTS_WITH /api" || !x.Created.Equal(lbTestEpoch) {
						t.Errorf("rule2 entry = %+v, want Name PATH STARTS_WITH /api and Created %v", x, lbTestEpoch)
					}
				}
			}
			slices.Sort(gotURNs)
			slices.Sort(wantURNs)
			if !slices.Equal(gotURNs, wantURNs) {
				t.Fatalf("force %s: got %v, want %v", path, gotURNs, wantURNs)
			}
		}
	})

	t.Run("delete listener", func(t *testing.T) {
		list := listers[actionDeleteListener]
		urn := ListenerURN(w.Region, w.AccountID, lsn2ID)
		target := approval.Target{Action: actionDeleteListener, URN: urn}

		got, err := list(t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/listeners/" + lsn2ID}, target)
		if err != nil || !isNothing(got, urn) {
			t.Fatalf("ordinary listener delete: got %+v, err %v", got, err)
		}

		// lsn2 has pol2 directly and pol1 redirecting to it.
		got, err = list(t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/listeners/" + lsn2ID + "/force"}, target)
		if err != nil {
			t.Fatal(err)
		}
		wantURNs := []string{
			L7PolicyURN(w.Region, w.AccountID, pol1ID),
			L7PolicyURN(w.Region, w.AccountID, pol2ID),
			L7RuleURN(w.Region, w.AccountID, pol1ID, rule1ID),
			L7RuleURN(w.Region, w.AccountID, pol2ID, rule2ID),
		}
		var gotURNs []string
		for _, x := range got {
			gotURNs = append(gotURNs, x.URN)
		}
		slices.Sort(gotURNs)
		slices.Sort(wantURNs)
		if !slices.Equal(gotURNs, wantURNs) {
			t.Fatalf("force listener delete: got %v, want %v", gotURNs, wantURNs)
		}
	})

	t.Run("delete pool", func(t *testing.T) {
		list := listers[actionDeletePool]
		urn := PoolURN(w.Region, w.AccountID, poolID)
		target := approval.Target{Action: actionDeletePool, URN: urn}

		got, err := list(t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID}, target)
		if err != nil || !isNothing(got, urn) {
			t.Fatalf("ordinary pool delete: got %+v, err %v", got, err)
		}

		got, err = list(t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID + "/delete-cascade"}, target)
		if err != nil {
			t.Fatal(err)
		}
		wantURNs := []string{
			MemberURN(w.Region, w.AccountID, poolID, memID),
			HealthMonitorURN(w.Region, w.AccountID, hmID),
		}
		var gotURNs []string
		for _, x := range got {
			gotURNs = append(gotURNs, x.URN)
		}
		slices.Sort(gotURNs)
		slices.Sort(wantURNs)
		if !slices.Equal(gotURNs, wantURNs) {
			t.Fatalf("cascade pool delete: got %v, want %v", gotURNs, wantURNs)
		}

		missingURN := PoolURN(w.Region, w.AccountID, "no-such-pool")
		got, err = list(t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/no-such-pool/delete-cascade"}, approval.Target{Action: actionDeletePool, URN: missingURN})
		if err != nil || !isNothing(got, missingURN) {
			t.Fatalf("missing pool cascade: got %+v, err %v", got, err)
		}
	})

	t.Run("delete and update l7policy", func(t *testing.T) {
		polURN := L7PolicyURN(w.Region, w.AccountID, pol2ID)
		delTarget := approval.Target{Action: actionDeleteL7Policy, URN: polURN}
		got, err := listers[actionDeleteL7Policy](t.Context(), w, approval.Request{}, delTarget)
		if err != nil || len(got) != 1 || got[0].URN != L7RuleURN(w.Region, w.AccountID, pol2ID, rule2ID) || got[0].Name != "PATH STARTS_WITH /api" || got[0].ID != rule2ID {
			t.Fatalf("delete l7policy: got %+v, err %v", got, err)
		}

		updList := listers[actionUpdateL7Policy]
		updTarget := approval.Target{Action: actionUpdateL7Policy, URN: polURN}
		got, err = updList(t.Context(), w, approval.Request{Body: []byte(`{"l7policy":{"rules":[{"type":"PATH","compare_type":"STARTS_WITH","value":"/v2"}]}}`)}, updTarget)
		if err != nil || len(got) != 1 || got[0].URN != L7RuleURN(w.Region, w.AccountID, pol2ID, rule2ID) {
			t.Fatalf("update l7policy with rules: got %+v, err %v", got, err)
		}

		// Parent listener target checked alongside the policy takes nothing along.
		lsnTarget := approval.Target{Action: actionUpdateL7Policy, URN: ListenerURN(w.Region, w.AccountID, lsn2ID)}
		got, err = updList(t.Context(), w, approval.Request{Body: []byte(`{"l7policy":{"rules":[]}}`)}, lsnTarget)
		if err != nil || !isNothing(got, lsnTarget.URN) {
			t.Fatalf("update l7policy parent listener target: got %+v, err %v", got, err)
		}

		for _, body := range []string{`{"l7policy":{"name":"renamed"}}`, `{"l7policy":{"rules":null}}`, `{}`} {
			got, err = updList(t.Context(), w, approval.Request{Body: []byte(body)}, updTarget)
			if err != nil || !isNothing(got, polURN) {
				t.Fatalf("update l7policy without rules (%s): got %+v, err %v", body, got, err)
			}
		}

		got, err = updList(t.Context(), w, approval.Request{Body: []byte(`{bad`)}, updTarget)
		if err != nil || len(got) != 1 || got[0].Action != actionDeleteL7Rule || got[0].URN != "" {
			t.Fatalf("update l7policy bad body: got %+v, err %v", got, err)
		}
	})
}

func TestApprovalListersPropagateStoreErrors(t *testing.T) {
	t.Parallel()
	e := newLBEnv(t)
	fs := &failingELBStore{Store: e.store}
	e.svc.store = fs
	lbID, _, lsn2ID, poolID, _, _, _, pol2ID, _, _ := seedCascadeFixture(t, e.svc)
	w := approval.Where{AccountID: "acct-1", Region: lbTestRegion, ProjectID: lbTestProject}
	listers := e.svc.ApprovalListers()
	boom := errors.New("store boom")

	cases := []struct {
		name   string
		action string
		req    approval.Request
		target approval.Target
		op     string
		kind   string
	}{
		{"lb listeners list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindListener},
		{"lb policies list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindL7Policy},
		{"lb rules list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindL7Rule},
		{"lb pools list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindPool},
		{"lb members list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindMember},
		{"lb monitors list", actionDeleteLB, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)}, "list", kindHealthMonitor},
		{"listener policies list", actionDeleteListener, approval.Request{Path: "/v3/" + lbTestProject + "/elb/listeners/" + lsn2ID + "/force"}, approval.Target{Action: actionDeleteListener, URN: ListenerURN(w.Region, w.AccountID, lsn2ID)}, "list", kindL7Policy},
		{"listener rules list", actionDeleteListener, approval.Request{Path: "/v3/" + lbTestProject + "/elb/listeners/" + lsn2ID + "/force"}, approval.Target{Action: actionDeleteListener, URN: ListenerURN(w.Region, w.AccountID, lsn2ID)}, "list", kindL7Rule},
		{"pool get", actionDeletePool, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID + "/delete-cascade"}, approval.Target{Action: actionDeletePool, URN: PoolURN(w.Region, w.AccountID, poolID)}, "get", kindPool},
		{"pool members list", actionDeletePool, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID + "/delete-cascade"}, approval.Target{Action: actionDeletePool, URN: PoolURN(w.Region, w.AccountID, poolID)}, "list", kindMember},
		{"pool monitors list", actionDeletePool, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID + "/delete-cascade"}, approval.Target{Action: actionDeletePool, URN: PoolURN(w.Region, w.AccountID, poolID)}, "list", kindHealthMonitor},
		{"l7policy delete rules list", actionDeleteL7Policy, approval.Request{}, approval.Target{Action: actionDeleteL7Policy, URN: L7PolicyURN(w.Region, w.AccountID, pol2ID)}, "list", kindL7Rule},
		{"l7policy update rules list", actionUpdateL7Policy, approval.Request{Body: []byte(`{"l7policy":{"rules":[]}}`)}, approval.Target{Action: actionUpdateL7Policy, URN: L7PolicyURN(w.Region, w.AccountID, pol2ID)}, "list", kindL7Rule},
	}

	for _, tc := range cases {
		fs.setFail(tc.op, tc.kind, boom)
		got, err := listers[tc.action](t.Context(), w, tc.req, tc.target)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Errorf("%s: got (%+v, %v), want error %v", tc.name, got, err, boom)
		}
	}
}

func confirmContext(t *testing.T, ruleAction string) context.Context {
	t.Helper()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + ruleAction + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	noopRecord := func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil }
	call := approval.NewCall(approval.CallOptions{
		Store:     approval.NewStore(time.Now, approval.DefaultLimits, noopRecord),
		Rules:     rules,
		Principal: identity.Principal{AccountID: "acct-1", UserID: "u-1"},
		Request:   approval.Request{Identity: approval.Identity{AccountID: "acct-1", UserID: "u-1", RootKey: "k-1"}},
		Describe:  func(_ context.Context, ts []approval.Target) ([]approval.Target, error) { return ts, nil },
	})
	return approval.With(t.Context(), call)
}

func isApprovalNeeded(err error) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Code == approval.CodeNeeded
}

func TestConfirmUnderLockBeforeWrites(t *testing.T) {
	t.Parallel()

	t.Run("createLoadBalancer existing EIP leaves no VIP or EIP hold", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		req := httptest.NewRequest(http.MethodPost, "/v1/"+lbTestProject+"/publicips",
			strings.NewReader(`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"bw","size":5,"share_type":"PER"}}`))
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
		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_ = e.engine.WaitIdle(waitCtx)

		ctx := confirmContext(t, actionAttachEIP)
		_, err := e.svc.createLoadBalancer(ctx, lbTestTenant, createLoadBalancerInput{
			Name:                 "lb-refused",
			VIPSubnetCIDRID:      e.neutronSubnetID,
			AvailabilityZoneList: []string{"ap-southeast-1a"},
			L7FlavorID:           e.l7SmallID,
			PublicIPIDs:          []string{eipID},
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("createLoadBalancer: got %v, want %s", err, approval.CodeNeeded)
		}
		if lbs, err := e.svc.loadBalancers(lbTestTenant).List(t.Context(), nil); err != nil || len(lbs) != 0 {
			t.Fatalf("load balancers leaked: %d, %v", len(lbs), err)
		}
		if err := e.vpcSvc.DeleteSubnet(t.Context(), lbTestTenant, e.vpcID, e.subnetID); err != nil {
			t.Fatalf("VIP was allocated despite refusal: %v", err)
		}
		getReq := httptest.NewRequest(http.MethodGet, "/v1/"+lbTestProject+"/publicips/"+eipID, nil)
		getReq.Host = "vpc." + lbTestRegion + ".myhuaweicloud.com"
		gw := httptest.NewRecorder()
		e.handler.ServeHTTP(gw, getReq)
		got := lbDecodeInto[struct {
			PublicIP struct {
				Status string `json:"status"`
				PortID string `json:"port_id"`
			} `json:"publicip"`
		}](t, gw.Body.Bytes()).PublicIP
		if got.Status != "DOWN" || got.PortID != "" {
			t.Fatalf("EIP was bound despite refusal: %+v", got)
		}
	})

	t.Run("createLoadBalancer shared bandwidth leaves no VIP or EIP", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		req := httptest.NewRequest(http.MethodPost, "/v2.0/"+lbTestProject+"/bandwidths",
			strings.NewReader(`{"bandwidth":{"name":"shared","size":5}}`))
		req.Host = "vpc." + lbTestRegion + ".myhuaweicloud.com"
		w := httptest.NewRecorder()
		e.handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("create bandwidth: %d %s", w.Code, w.Body.String())
		}
		bwID := lbDecodeInto[struct {
			Bandwidth struct {
				ID string `json:"id"`
			} `json:"bandwidth"`
		}](t, w.Body.Bytes()).Bandwidth.ID

		shareType := eip.ShareTypeWhole
		ctx := confirmContext(t, actionInsertBandwidth)
		_, err := e.svc.createLoadBalancer(ctx, lbTestTenant, createLoadBalancerInput{
			Name:                 "lb-shared-refused",
			VIPSubnetCIDRID:      e.neutronSubnetID,
			AvailabilityZoneList: []string{"ap-southeast-1a"},
			L7FlavorID:           e.l7SmallID,
			PublicIP: &createLoadBalancerPublicIPInput{
				NetworkType: "5_bgp",
				Bandwidth:   &createLoadBalancerBandwidthInput{ID: &bwID, ShareType: &shareType},
			},
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("createLoadBalancer: got %v, want %s", err, approval.CodeNeeded)
		}
		if err := e.vpcSvc.DeleteSubnet(t.Context(), lbTestTenant, e.vpcID, e.subnetID); err != nil {
			t.Fatalf("VIP was allocated despite refusal: %v", err)
		}
	})

	t.Run("deleteLoadBalancerForce leaves everything on refusal", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		lbID, _, _, _, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		err := e.svc.deleteLoadBalancerForce(confirmContext(t, actionDeleteMember), lbTestTenant, lbID)
		if !isApprovalNeeded(err) {
			t.Fatalf("deleteLoadBalancerForce: got %v, want %s", err, approval.CodeNeeded)
		}
		set, err := e.svc.loadBalancerCascade(t.Context(), lbTestTenant, lbID)
		if err != nil || len(set.listeners) != 2 || len(set.policies) != 2 || len(set.rules) != 2 || len(set.pools) != 1 || len(set.members) != 1 || len(set.monitors) != 1 {
			t.Fatalf("cascade modified on refusal: %+v, %v", set, err)
		}
		if _, err := e.svc.loadBalancers(lbTestTenant).Get(t.Context(), lbID); err != nil {
			t.Fatalf("load balancer gone on refusal: %v", err)
		}
	})

	t.Run("deleteListenerForce leaves policies and rules on refusal", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		_, _, lsn2ID, _, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		err := e.svc.deleteListenerForce(confirmContext(t, actionDeleteL7Rule), lbTestTenant, lsn2ID)
		if !isApprovalNeeded(err) {
			t.Fatalf("deleteListenerForce: got %v, want %s", err, approval.CodeNeeded)
		}
		set, err := e.svc.listenerCascadeOf(t.Context(), lbTestTenant, lsn2ID)
		if err != nil || len(set.policies) != 2 || len(set.rules) != 2 {
			t.Fatalf("listener cascade modified on refusal: %+v, %v", set, err)
		}
		if _, err := e.svc.listeners(lbTestTenant).Get(t.Context(), lsn2ID); err != nil {
			t.Fatalf("listener gone on refusal: %v", err)
		}
	})

	t.Run("deletePoolCascade leaves members and monitor on refusal", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		_, _, _, poolID, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		err := e.svc.deletePoolCascade(confirmContext(t, actionDeleteMonitor), lbTestTenant, poolID)
		if !isApprovalNeeded(err) {
			t.Fatalf("deletePoolCascade: got %v, want %s", err, approval.CodeNeeded)
		}
		_, ok, set, err := e.svc.poolCascadeOf(t.Context(), lbTestTenant, poolID)
		if err != nil || !ok || len(set.members) != 1 || len(set.monitors) != 1 {
			t.Fatalf("pool cascade modified on refusal: ok=%v set=%+v err=%v", ok, set, err)
		}
	})

	t.Run("l7DeletePolicy leaves policy and rule on refusal", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		_, _, _, _, _, _, _, pol2ID, _, _ := seedCascadeFixture(t, e.svc)
		err := e.svc.l7DeletePolicy(confirmContext(t, actionDeleteL7Rule), lbTestTenant, pol2ID)
		if !isApprovalNeeded(err) {
			t.Fatalf("l7DeletePolicy: got %v, want %s", err, approval.CodeNeeded)
		}
		rules, err := e.svc.l7PolicyRules(t.Context(), lbTestTenant, pol2ID)
		if err != nil || len(rules) != 1 {
			t.Fatalf("rules modified on refusal: %+v, %v", rules, err)
		}
		if _, err := e.svc.l7Policies(lbTestTenant).Get(t.Context(), pol2ID); err != nil {
			t.Fatalf("policy gone on refusal: %v", err)
		}
	})

	t.Run("l7UpdatePolicy is all or nothing on refusal", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		_, _, _, _, _, _, _, pol2ID, _, rule2ID := seedCascadeFixture(t, e.svc)
		newName := "changed-name"
		newRules := []l7CreateRuleInput{{Type: l7RuleTypePath, CompareType: l7CompareStartsWith, Value: "/new"}}
		_, err := e.svc.l7UpdatePolicy(confirmContext(t, actionDeleteL7Rule), lbTestTenant, pol2ID, l7UpdatePolicyInput{
			Name:  &newName,
			Rules: l7Optional[[]l7CreateRuleInput]{Set: true, Value: &newRules},
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("l7UpdatePolicy: got %v, want %s", err, approval.CodeNeeded)
		}
		pol, err := e.svc.l7Policies(lbTestTenant).Get(t.Context(), pol2ID)
		if err != nil || pol.Name != "api" {
			t.Fatalf("policy name changed on refusal: %+v, %v", pol, err)
		}
		rules, err := e.svc.l7PolicyRules(t.Context(), lbTestTenant, pol2ID)
		if err != nil || len(rules) != 1 || rules[0].ID != rule2ID {
			t.Fatalf("rules changed on refusal: %+v, %v", rules, err)
		}
	})
}

func TestCascadeRaceWithConcurrentAdd(t *testing.T) {
	t.Parallel()
	e := newLBEnv(t)
	lbID, _, lsn2ID, poolID, _, _, _, pol2ID, _, _ := seedCascadeFixture(t, e.svc)
	w := approval.Where{AccountID: "acct-1", Region: lbTestRegion, ProjectID: lbTestProject}
	listers := e.svc.ApprovalListers()

	// Run concurrent listers, member additions, rule additions, and refused cascades.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = listers[actionDeleteLB](t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/loadbalancers/" + lbID + "/force-elb"}, approval.Target{Action: actionDeleteLB, URN: loadBalancerURN(w.Region, w.AccountID, lbID)})
				_, _ = listers[actionDeleteListener](t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/listeners/" + lsn2ID + "/force"}, approval.Target{Action: actionDeleteListener, URN: ListenerURN(w.Region, w.AccountID, lsn2ID)})
				_, _ = listers[actionDeletePool](t.Context(), w, approval.Request{Path: "/v3/" + lbTestProject + "/elb/pools/" + poolID + "/delete-cascade"}, approval.Target{Action: actionDeletePool, URN: PoolURN(w.Region, w.AccountID, poolID)})
				_, _ = listers[actionDeleteL7Policy](t.Context(), w, approval.Request{}, approval.Target{Action: actionDeleteL7Policy, URN: L7PolicyURN(w.Region, w.AccountID, pol2ID)})
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 10 {
			port := 8000 + i
			_, _ = e.svc.createMember(t.Context(), lbTestTenant, poolID, createMemberInput{
				Name:         "race-m",
				Address:      "192.168.0.20",
				ProtocolPort: &port,
			})
			_ = e.svc.deletePoolCascade(confirmContext(t, actionDeleteMember), lbTestTenant, poolID)
		}
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			_ = e.svc.deleteLoadBalancerForce(confirmContext(t, actionDeleteL7Rule), lbTestTenant, lbID)
			_ = e.svc.l7DeletePolicy(confirmContext(t, actionDeleteL7Rule), lbTestTenant, pol2ID)
		}
	}()

	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()

	// Everything refused must still exist.
	if _, err := e.svc.loadBalancers(lbTestTenant).Get(t.Context(), lbID); err != nil {
		t.Fatalf("load balancer disappeared: %v", err)
	}
	if _, err := e.svc.pools(lbTestTenant).Get(t.Context(), poolID); err != nil {
		t.Fatalf("pool disappeared: %v", err)
	}
	if _, err := e.svc.l7Policies(lbTestTenant).Get(t.Context(), pol2ID); err != nil {
		t.Fatalf("policy disappeared: %v", err)
	}
}

func TestCascadeErrorDoesNotClaimDeleted(t *testing.T) {
	t.Parallel()
	boom := errors.New("mid-cascade store error")

	t.Run("deleteLoadBalancerForce fails on member delete error", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		fs := &failingELBStore{Store: e.store}
		e.svc.store = fs
		lbID, _, _, _, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		fs.setFail("delete", kindMember, boom)
		err := e.svc.deleteLoadBalancerForce(t.Context(), lbTestTenant, lbID)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v, want %v", err, boom)
		}
		if _, err := e.svc.loadBalancers(lbTestTenant).Get(t.Context(), lbID); err != nil {
			t.Fatalf("load balancer deleted despite mid-cascade error: %v", err)
		}
	})

	t.Run("deleteListenerForce fails on rule delete error", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		fs := &failingELBStore{Store: e.store}
		e.svc.store = fs
		_, _, lsn2ID, _, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		fs.setFail("delete", kindL7Rule, boom)
		err := e.svc.deleteListenerForce(t.Context(), lbTestTenant, lsn2ID)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v, want %v", err, boom)
		}
		if _, err := e.svc.listeners(lbTestTenant).Get(t.Context(), lsn2ID); err != nil {
			t.Fatalf("listener deleted despite mid-cascade error: %v", err)
		}
	})

	t.Run("deletePoolCascade fails on monitor delete error", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		fs := &failingELBStore{Store: e.store}
		e.svc.store = fs
		_, _, _, poolID, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		fs.setFail("delete", kindHealthMonitor, boom)
		err := e.svc.deletePoolCascade(t.Context(), lbTestTenant, poolID)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v, want %v", err, boom)
		}
		if _, err := e.svc.pools(lbTestTenant).Get(t.Context(), poolID); err != nil {
			t.Fatalf("pool deleted despite mid-cascade error: %v", err)
		}
	})

	t.Run("l7DeletePolicy fails on rule delete error", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		fs := &failingELBStore{Store: e.store}
		e.svc.store = fs
		_, _, _, _, _, _, _, pol2ID, _, _ := seedCascadeFixture(t, e.svc)
		fs.setFail("delete", kindL7Rule, boom)
		err := e.svc.l7DeletePolicy(t.Context(), lbTestTenant, pol2ID)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v, want %v", err, boom)
		}
		if _, err := e.svc.l7Policies(lbTestTenant).Get(t.Context(), pol2ID); err != nil {
			t.Fatalf("policy deleted despite mid-cascade error: %v", err)
		}
	})

	t.Run("l7UpdatePolicy fails on rule delete error", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		fs := &failingELBStore{Store: e.store}
		e.svc.store = fs
		_, _, _, _, _, _, _, pol2ID, _, _ := seedCascadeFixture(t, e.svc)
		fs.setFail("delete", kindL7Rule, boom)
		newRules := []l7CreateRuleInput{{Type: l7RuleTypePath, CompareType: l7CompareStartsWith, Value: "/v2"}}
		_, err := e.svc.l7UpdatePolicy(t.Context(), lbTestTenant, pol2ID, l7UpdatePolicyInput{
			Rules: l7Optional[[]l7CreateRuleInput]{Set: true, Value: &newRules},
		})
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v, want %v", err, boom)
		}
	})

	t.Run("deleteLoadBalancerForce fails when client cancels mid-cascade", func(t *testing.T) {
		t.Parallel()
		e := newLBEnv(t)
		reqCtx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()
		cs := &cancelDeleteStore{Store: e.store, onDelete: func(scope store.Scope) {
			if scope.Kind == kindPool {
				cancelReq()
			}
		}}
		e.svc.store = cs
		lbID, _, _, _, _, _, _, _, _, _ := seedCascadeFixture(t, e.svc)
		err := e.svc.deleteLoadBalancerForce(reqCtx, lbTestTenant, lbID)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
		if _, err := e.svc.loadBalancers(lbTestTenant).Get(t.Context(), lbID); err != nil {
			t.Fatalf("load balancer deleted after cancellation: %v", err)
		}
	})
}

type cancelDeleteStore struct {
	store.Store
	onDelete func(store.Scope)
}

func (c *cancelDeleteStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	if c.onDelete != nil {
		c.onDelete(scope)
	}
	return c.Store.Delete(ctx, scope, id)
}

func TestL7RuleNameSaysEverything(t *testing.T) {
	t.Parallel()
	for want, r := range map[string]l7Rule{
		"PATH STARTS_WITH /api":     {Type: "PATH", CompareType: "STARTS_WITH", Value: "/api"},
		"HEADER EQUAL_TO X-Env=dev": {Type: "HEADER", CompareType: "EQUAL_TO", Key: "X-Env", Value: "dev"},
		"HOST_NAME EQUAL_TO dev.example.com, test.example.com": {
			Type: "HOST_NAME", CompareType: "EQUAL_TO",
			Conditions: []ruleCondition{{Value: "dev.example.com"}, {Value: "test.example.com"}},
		},
		"HEADER EQUAL_TO X-Env=dev, X-Env=test": {
			Type: "HEADER", CompareType: "EQUAL_TO",
			Conditions: []ruleCondition{{Key: "X-Env", Value: "dev"}, {Key: "X-Env", Value: "test"}},
		},
		// One value that looks like two.
		`HEADER EQUAL_TO X-Env="dev,X-Env=test"`: {Type: "HEADER", CompareType: "EQUAL_TO", Key: "X-Env", Value: "dev,X-Env=test"},
	} {
		if got := l7RuleName(r); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// TestCascadesTakeTheMonitorThePoolNames: also one whose own record names no
// pool.
func TestCascadesTakeTheMonitorThePoolNames(t *testing.T) {
	t.Parallel()
	e := newLBEnv(t)
	lbID, _, _, poolID, _, hmID, _, _, _, _ := seedCascadeFixture(t, e.svc)
	if err := e.svc.healthMonitors(lbTestTenant).Put(t.Context(), hmID, healthMonitor{ID: hmID, Name: "hc", Type: "HTTP"}); err != nil {
		t.Fatal(err)
	}
	lb, err := e.svc.loadBalancerCascade(t.Context(), lbTestTenant, lbID)
	if err != nil || len(lb.monitors) != 1 || lb.monitors[0].ID != hmID {
		t.Errorf("load balancer: monitors %+v, err %v", lb.monitors, err)
	}
	_, _, pl, err := e.svc.poolCascadeOf(t.Context(), lbTestTenant, poolID)
	if err != nil || len(pl.monitors) != 1 || pl.monitors[0].ID != hmID {
		t.Errorf("pool: monitors %+v, err %v", pl.monitors, err)
	}
}
