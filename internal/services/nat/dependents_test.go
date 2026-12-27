package nat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/eip"
)

type failingNATStore struct {
	store.Store
	mu       sync.Mutex
	failOp   string
	failKind string
	failErr  error
}

func (f *failingNATStore) setFail(op, kind string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOp, f.failKind, f.failErr = op, kind, err
}

func (f *failingNATStore) shouldFail(op string, scope store.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil && f.failOp == op && f.failKind == scope.Kind {
		return f.failErr
	}
	return nil
}

func (f *failingNATStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if err := f.shouldFail("get", scope); err != nil {
		return store.Record{}, err
	}
	return f.Store.Get(ctx, scope, id)
}

func (f *failingNATStore) List(ctx context.Context, scope store.Scope) ([]store.Record, error) {
	if err := f.shouldFail("list", scope); err != nil {
		return nil, err
	}
	return f.Store.List(ctx, scope)
}

func isNothing(got []approval.Target, of string) bool {
	return len(got) == 1 && got[0].Of == of && got[0].Action == "" && got[0].URN == ""
}

func isUnreadAttach(got []approval.Target, of string) bool {
	return len(got) == 1 && got[0].Of == of && got[0].Action == actionAttachEIP && got[0].URN == "" && got[0].Hash == ""
}

func (e *rollbackNATEnv) createEIPAt(t *testing.T, name, addr string) (id, gotAddr string) {
	t.Helper()
	ipPart := ""
	if addr != "" {
		ipPart = `,"ip_address":"` + addr + `"`
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/"+gwTestProject+"/publicips",
		strings.NewReader(`{"publicip":{"type":"5_bgp"`+ipPart+`},"bandwidth":{"name":"`+name+`","size":5,"share_type":"PER"}}`))
	req.Host = "vpc." + gwTestRegion + ".myhuaweicloud.com"
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create EIP: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		PublicIP struct {
			ID      string `json:"id"`
			Address string `json:"public_ip_address"`
		} `json:"publicip"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode EIP: %v", err)
	}
	e.settle(t)
	return out.PublicIP.ID, out.PublicIP.Address
}

func (e *rollbackNATEnv) deleteEIP(t *testing.T, id string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/v1/"+gwTestProject+"/publicips/"+id, nil)
	req.Host = "vpc." + gwTestRegion + ".myhuaweicloud.com"
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete EIP %s: %d %s", id, w.Code, w.Body.String())
	}
}

func TestApprovalListersAtGate(t *testing.T) {
	t.Parallel()
	e := newRollbackNATEnv(t)
	ctx := t.Context()
	v, sn := e.createVPCSubnet(t, "192.168.10.0/24", "192.168.10.1")
	gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
		Name: "gw-gate", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)

	eip1, addr1 := e.createEIPAt(t, "bw-1", "192.0.2.10")
	eip2, addr2 := e.createEIPAt(t, "bw-2", "192.0.2.11")
	eip3, addr3 := e.createEIPAt(t, "bw-3", "192.0.2.12")
	_ = addr3

	netID := sn.ID
	snat, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
		NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)

	privIP := "192.168.10.20"
	p80, p8080 := 80, 8080
	dnat, _, err := e.svc.createDnatRule(ctx, gwTestTenant, createDnatRuleOption{
		NatGatewayID: gw.ID, PrivateIP: &privIP, Protocol: "tcp",
		InternalServicePort: &p80, ExternalServicePort: &p8080, FloatingIPID: eip2,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)

	w := approval.Where{AccountID: "acct-1", Region: gwTestRegion, ProjectID: gwTestProject}
	listers := e.svc.ApprovalListers()
	gwURN := authz.BuildURN(natServiceOptions, w.Region, w.AccountID, "gateway", gw.ID)

	t.Run("create snat rule", func(t *testing.T) {
		list := listers[actionCreateSnatRule]
		of := snatRuleURN(w.Region, w.AccountID, "*")
		target := approval.Target{Action: actionCreateSnatRule, URN: of}

		// Parent gateway target takes nothing along.
		got, err := list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"floating_ip_id":"` + eip3 + `"}}`)}, approval.Target{Action: actionCreateSnatRule, URN: gwURN})
		if err != nil || !isNothing(got, gwURN) {
			t.Fatalf("gateway target: got %+v, err %v", got, err)
		}

		// Multiple existing EIPs.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"floating_ip_id":"` + eip2 + `,` + eip3 + `"}}`)}, target)
		if err != nil || len(got) != 2 {
			t.Fatalf("two EIPs: got %+v, err %v", got, err)
		}
		if got[0].ID != eip2 || got[0].Name != addr2 || got[0].Action != actionAttachEIP || got[0].Effect != approval.EffectAttached || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, eip2) || got[0].Of != of {
			t.Errorf("entry 0 = %+v", got[0])
		}
		if got[1].ID != eip3 || got[1].URN != eip.PublicIPURN(w.Region, w.AccountID, eip3) {
			t.Errorf("entry 1 = %+v", got[1])
		}

		// Missing EIP UUID yields its URN (so pinTargets reports ErrMissing).
		missingID := "11111111-1111-4111-8111-111111111111"
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"floating_ip_id":"` + missingID + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, missingID) || got[0].ID != "" {
			t.Fatalf("missing EIP: got %+v, err %v", got, err)
		}

		// global_eip_id, empty or invalid floating_ip_id -> Nothing.
		for _, body := range []string{
			`{"snat_rule":{"global_eip_id":"geip-1","floating_ip_id":"` + eip3 + `"}}`,
			`{"snat_rule":{"floating_ip_id":""}}`,
			`{"snat_rule":{"floating_ip_id":"not-a-uuid"}}`,
			`{}`,
		} {
			got, err = list(ctx, w, approval.Request{Body: []byte(body)}, target)
			if err != nil || !isNothing(got, of) {
				t.Fatalf("no attach (%s): got %+v, err %v", body, got, err)
			}
		}

		// Malformed body -> unread marker.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{bad`)}, target)
		if err != nil || !isUnreadAttach(got, of) {
			t.Fatalf("bad body: got %+v, err %v", got, err)
		}
	})

	t.Run("update snat rule", func(t *testing.T) {
		list := listers[actionUpdateSnatRule]
		of := snatRuleURN(w.Region, w.AccountID, snat.ID)
		target := approval.Target{Action: actionUpdateSnatRule, URN: of}

		// Parent gateway target takes nothing along.
		got, err := list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"public_ip_address":"` + addr2 + `"}}`)}, approval.Target{Action: actionUpdateSnatRule, URN: gwURN})
		if err != nil || !isNothing(got, gwURN) {
			t.Fatalf("gateway target: got %+v, err %v", got, err)
		}

		// Keep eip1 (already held by snat) and add eip2 by address -> only eip2 listed.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr1 + `,` + addr2 + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].ID != eip2 || got[0].Name != addr2 || got[0].Action != actionAttachEIP || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, eip2) {
			t.Fatalf("add eip2: got %+v, err %v", got, err)
		}

		// Keep only already-held EIP -> "takes no other EIP" with hash, no attach action.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr1 + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].Action != "" || got[0].Name != "takes no other EIP" || got[0].Hash == "" || got[0].URN != of {
			t.Fatalf("same EIP: got %+v, err %v", got, err)
		}

		// Description-only update -> "takes no other EIP".
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","description":"renamed"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].Action != "" || got[0].Name != "takes no other EIP" || got[0].Hash == "" {
			t.Fatalf("description only: got %+v, err %v", got, err)
		}

		// Unknown address, partial unknown address, duplicate address, EIP ID passed as address, empty address, bad body -> unread.
		for _, body := range []string{
			`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"203.0.113.99"}}`,
			`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr2 + `,203.0.113.99"}}`,
			`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr2 + `,` + addr2 + `"}}`,
			`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + eip2 + `"}}`,
			`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":""}}`,
			`{bad`,
		} {
			got, err = list(ctx, w, approval.Request{Body: []byte(body)}, target)
			if err != nil || !isUnreadAttach(got, of) {
				t.Fatalf("unpinned (%s): got %+v, err %v", body, got, err)
			}
		}

		// global_eip_id -> Nothing.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","global_eip_id":"geip-1"}}`)}, target)
		if err != nil || !isNothing(got, of) {
			t.Fatalf("global_eip_id: got %+v, err %v", got, err)
		}

		// Missing SNAT rule -> nil, nil.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"description":"d"}}`)}, approval.Target{Action: actionUpdateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, "no-such-rule")})
		if err != nil || got != nil {
			t.Fatalf("missing snat rule: got %+v, err %v", got, err)
		}
	})

	t.Run("create dnat rule single and batch", func(t *testing.T) {
		list := listers[actionCreateDnatRule]
		of := dnatRuleURN(w.Region, w.AccountID, "*")
		target := approval.Target{Action: actionCreateDnatRule, URN: of}

		// Parent gateway target takes nothing along.
		got, err := list(ctx, w, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules", Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip3 + `"}}`)}, approval.Target{Action: actionCreateDnatRule, URN: gwURN})
		if err != nil || !isNothing(got, gwURN) {
			t.Fatalf("gateway target: got %+v, err %v", got, err)
		}

		// Single create.
		got, err = list(ctx, w, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules", Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip3 + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].ID != eip3 || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, eip3) {
			t.Fatalf("single create: got %+v, err %v", got, err)
		}

		// Passing an address in floating_ip_id does not resolve to the EIP's ID.
		got, err = list(ctx, w, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules", Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + addr2 + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].ID != "" || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, addr2) {
			t.Fatalf("address in floating_ip_id: got %+v, err %v", got, err)
		}

		// Batch create deduplicates repeated EIPs and lists all unique EIPs.
		batchBody := `{"dnat_rules":[{"floating_ip_id":"` + eip1 + `"},{"floating_ip_id":"` + eip3 + `"},{"floating_ip_id":"` + eip1 + `"}]}`
		got, err = list(ctx, w, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules/batch", Body: []byte(batchBody)}, target)
		if err != nil || len(got) != 2 {
			t.Fatalf("batch create: got %+v, err %v", got, err)
		}
		gotIDs := []string{got[0].ID, got[1].ID}
		if !slices.Equal(gotIDs, []string{eip1, eip3}) {
			t.Errorf("batch EIP IDs = %v, want [%s %s]", gotIDs, eip1, eip3)
		}

		// Batch with global_eip_id -> Nothing.
		got, err = list(ctx, w, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules/batch", Body: []byte(`{"dnat_rules":[{"floating_ip_id":"` + eip1 + `"},{"global_eip_id":"geip-1"}]}`)}, target)
		if err != nil || !isNothing(got, of) {
			t.Fatalf("batch global_eip_id: got %+v, err %v", got, err)
		}

		// Malformed bodies -> unread.
		for _, path := range []string{"/v2/" + gwTestProject + "/dnat_rules", "/v2/" + gwTestProject + "/dnat_rules/batch"} {
			got, err = list(ctx, w, approval.Request{Path: path, Body: []byte(`{bad`)}, target)
			if err != nil || !isUnreadAttach(got, of) {
				t.Fatalf("bad body (%s): got %+v, err %v", path, got, err)
			}
		}
	})

	t.Run("update dnat rule", func(t *testing.T) {
		list := listers[actionUpdateDnatRule]
		of := dnatRuleURN(w.Region, w.AccountID, dnat.ID)
		target := approval.Target{Action: actionUpdateDnatRule, URN: of}

		// Parent gateway target takes nothing along.
		got, err := list(ctx, w, approval.Request{Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip3 + `"}}`)}, approval.Target{Action: actionUpdateDnatRule, URN: gwURN})
		if err != nil || !isNothing(got, gwURN) {
			t.Fatalf("gateway target: got %+v, err %v", got, err)
		}

		// Change EIP -> lists eip3.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"dnat_rule":{"nat_gateway_id":"` + gw.ID + `","floating_ip_id":"` + eip3 + `"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].ID != eip3 || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, eip3) {
			t.Fatalf("change EIP: got %+v, err %v", got, err)
		}

		// Keep same EIP or description-only -> "takes no other EIP".
		for _, body := range []string{
			`{"dnat_rule":{"nat_gateway_id":"` + gw.ID + `","floating_ip_id":"` + eip2 + `"}}`,
			`{"dnat_rule":{"nat_gateway_id":"` + gw.ID + `","description":"d"}}`,
		} {
			got, err = list(ctx, w, approval.Request{Body: []byte(body)}, target)
			if err != nil || len(got) != 1 || got[0].Action != "" || got[0].Name != "takes no other EIP" || got[0].Hash == "" {
				t.Fatalf("no new EIP (%s): got %+v, err %v", body, got, err)
			}
		}

		// global_eip_id -> Nothing.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"dnat_rule":{"nat_gateway_id":"` + gw.ID + `","global_eip_id":"geip-1"}}`)}, target)
		if err != nil || !isNothing(got, of) {
			t.Fatalf("global_eip_id: got %+v, err %v", got, err)
		}

		// Missing DNAT rule -> nil, nil.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"dnat_rule":{"description":"d"}}`)}, approval.Target{Action: actionUpdateDnatRule, URN: dnatRuleURN(w.Region, w.AccountID, "no-such-rule")})
		if err != nil || got != nil {
			t.Fatalf("missing dnat rule: got %+v, err %v", got, err)
		}

		// Malformed body -> unread.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{bad`)}, target)
		if err != nil || !isUnreadAttach(got, of) {
			t.Fatalf("bad body: got %+v, err %v", got, err)
		}
	})
}

func TestApprovalListersPropagateStoreErrors(t *testing.T) {
	t.Parallel()
	e := newRollbackNATEnv(t)
	fs := &failingNATStore{Store: e.cs.Store}
	e.cs.Store = fs

	ctx := t.Context()
	v, sn := e.createVPCSubnet(t, "192.168.11.0/24", "192.168.11.1")
	gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
		Name: "gw-err", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	eip1, _ := e.createEIPAt(t, "bw-e1", "198.51.100.10")
	eip2, addr2 := e.createEIPAt(t, "bw-e2", "198.51.100.11")
	netID := sn.ID
	snat, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
		NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
	})
	if err != nil {
		t.Fatal(err)
	}
	privIP := "192.168.11.20"
	p80, p8080 := 80, 8080
	dnat, _, err := e.svc.createDnatRule(ctx, gwTestTenant, createDnatRuleOption{
		NatGatewayID: gw.ID, PrivateIP: &privIP, Protocol: "tcp",
		InternalServicePort: &p80, ExternalServicePort: &p8080, FloatingIPID: eip1,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)

	w := approval.Where{AccountID: "acct-1", Region: gwTestRegion, ProjectID: gwTestProject}
	listers := e.svc.ApprovalListers()
	boom := errors.New("store boom")

	for _, tc := range []struct {
		name   string
		action string
		req    approval.Request
		target approval.Target
		op     string
		kind   string
	}{
		{"create snat eip get", actionCreateSnatRule, approval.Request{Body: []byte(`{"snat_rule":{"floating_ip_id":"` + eip2 + `"}}`)}, approval.Target{Action: actionCreateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, "*")}, "get", "eip.publicip"},
		{"update snat get", actionUpdateSnatRule, approval.Request{Body: []byte(`{"snat_rule":{"public_ip_address":"` + addr2 + `"}}`)}, approval.Target{Action: actionUpdateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, snat.ID)}, "get", kindSnat},
		{"update snat eip list", actionUpdateSnatRule, approval.Request{Body: []byte(`{"snat_rule":{"public_ip_address":"` + addr2 + `"}}`)}, approval.Target{Action: actionUpdateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, snat.ID)}, "list", "eip.publicip"},
		{"update snat eip get", actionUpdateSnatRule, approval.Request{Body: []byte(`{"snat_rule":{"public_ip_address":"` + addr2 + `"}}`)}, approval.Target{Action: actionUpdateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, snat.ID)}, "get", "eip.publicip"},
		{"create dnat eip get", actionCreateDnatRule, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules", Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip2 + `"}}`)}, approval.Target{Action: actionCreateDnatRule, URN: dnatRuleURN(w.Region, w.AccountID, "*")}, "get", "eip.publicip"},
		{"batch create dnat eip get", actionCreateDnatRule, approval.Request{Path: "/v2/" + gwTestProject + "/dnat_rules/batch", Body: []byte(`{"dnat_rules":[{"floating_ip_id":"` + eip2 + `"}]}`)}, approval.Target{Action: actionCreateDnatRule, URN: dnatRuleURN(w.Region, w.AccountID, "*")}, "get", "eip.publicip"},
		{"update dnat get", actionUpdateDnatRule, approval.Request{Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip2 + `"}}`)}, approval.Target{Action: actionUpdateDnatRule, URN: dnatRuleURN(w.Region, w.AccountID, dnat.ID)}, "get", kindDnat},
		{"update dnat eip get", actionUpdateDnatRule, approval.Request{Body: []byte(`{"dnat_rule":{"floating_ip_id":"` + eip2 + `"}}`)}, approval.Target{Action: actionUpdateDnatRule, URN: dnatRuleURN(w.Region, w.AccountID, dnat.ID)}, "get", "eip.publicip"},
	} {
		fs.setFail(tc.op, tc.kind, boom)
		got, err := listers[tc.action](ctx, w, tc.req, tc.target)
		fs.setFail("", "", nil)
		if !errors.Is(err, boom) || got != nil {
			t.Errorf("%s: got (%+v, %v), want (nil, %v)", tc.name, got, err, boom)
		}
	}
}
