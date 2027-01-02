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
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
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

		// Another EIP in its place: the old one is let go.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr2 + `"}}`)}, target)
		if err != nil || len(got) != 2 || got[0].ID != eip2 || got[1].URN != of || got[1].Action != "" || got[1].Effect != approval.EffectReleased || got[1].Name != addr1 || got[1].Hash == "" {
			t.Fatalf("replace eip1: got %+v, err %v", got, err)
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
		if err != nil || len(got) != 2 || got[0].ID != eip3 || got[0].URN != eip.PublicIPURN(w.Region, w.AccountID, eip3) {
			t.Fatalf("change EIP: got %+v, err %v", got, err)
		}
		if x := got[1]; x.URN != of || x.Of != of || x.Action != "" || x.Effect != approval.EffectReleased || x.Name != addr2 || x.Hash == "" {
			t.Fatalf("change EIP: the one let go = %+v, want %s", x, addr2)
		}

		// An EIP that does not exist: nothing may vouch for the request.
		got, err = list(ctx, w, approval.Request{Body: []byte(`{"dnat_rule":{"nat_gateway_id":"` + gw.ID + `","floating_ip_id":"gone"}}`)}, target)
		if err != nil || len(got) != 1 || got[0].ID != "" || got[0].Hash != "" {
			t.Fatalf("unknown EIP: got %+v, err %v", got, err)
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

func confirmContext(t *testing.T, ruleAction string) context.Context {
	t.Helper()
	return confirmContextOn(t, ruleAction, "*")
}

func confirmContextOn(t *testing.T, ruleAction, resource string) context.Context {
	t.Helper()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + ruleAction + `"],"resources":["` + resource + `"]}]}`))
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

func TestConfirmNATUnderLockBeforeWrites(t *testing.T) {
	t.Parallel()

	t.Run("createSnatRule refused holds no EIP and creates no rule", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.20.0/24", "192.168.20.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-csnat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, _ := e.createEIPAt(t, "csnat-bw", "192.0.2.20")
		netID := sn.ID

		_, _, err = e.svc.createSnatRule(confirmContext(t, actionAttachEIP), gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("createSnatRule = %v, want 0901", err)
		}
		if st := e.eipStatus(t, eip1); st != "DOWN" {
			t.Fatalf("EIP status after refused createSnatRule = %q, want DOWN", st)
		}
		if rules, err := e.svc.snatRules(gwTestTenant).List(ctx, nil); err != nil || len(rules) != 0 {
			t.Fatalf("SNAT rules left behind: %d (err %v)", len(rules), err)
		}
		if e.engine.Pending() != 0 {
			t.Errorf("engine.Pending() = %d, want 0", e.engine.Pending())
		}
	})

	t.Run("updateSnatRule refused holds no new EIP and leaves description unchanged", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.21.0/24", "192.168.21.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-usnat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, addr1 := e.createEIPAt(t, "usnat-bw1", "192.0.2.21")
		eip2, addr2 := e.createEIPAt(t, "usnat-bw2", "192.0.2.22")
		netID := sn.ID
		origDesc := "original"
		rule, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1, Description: &origDesc,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		// Refused on new EIP address.
		both := addr1 + "," + addr2
		_, _, err = e.svc.updateSnatRule(confirmContext(t, actionAttachEIP), gwTestTenant, rule.ID, updateSnatRuleOption{
			NatGatewayID: gw.ID, PublicIPAddress: &both,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("updateSnatRule(new EIP) = %v, want 0901", err)
		}
		if st := e.eipStatus(t, eip2); st != "DOWN" {
			t.Fatalf("eip2 status = %q, want DOWN", st)
		}

		// Refused on description-only update when rule matches nat:snatRules:update.
		newDesc := "changed"
		_, _, err = e.svc.updateSnatRule(confirmContext(t, actionUpdateSnatRule), gwTestTenant, rule.ID, updateSnatRuleOption{
			NatGatewayID: gw.ID, Description: &newDesc,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("updateSnatRule(desc) = %v, want 0901", err)
		}
		got, err := e.svc.snatRules(gwTestTenant).Get(ctx, rule.ID)
		if err != nil || got.Description != origDesc || !slices.Equal(got.FloatingIPIDs, []string{eip1}) {
			t.Fatalf("rule mutated on refusal: %+v (err %v)", got, err)
		}
	})

	t.Run("createDnatRule refused holds no EIP and creates no rule", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.22.0/24", "192.168.22.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-cdnat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, _ := e.createEIPAt(t, "cdnat-bw", "192.0.2.23")
		privIP := "192.168.22.10"
		p80, p8080 := 80, 8080

		_, _, err = e.svc.createDnatRule(confirmContext(t, actionAttachEIP), gwTestTenant, createDnatRuleOption{
			NatGatewayID: gw.ID, PrivateIP: &privIP, Protocol: "tcp",
			InternalServicePort: &p80, ExternalServicePort: &p8080, FloatingIPID: eip1,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("createDnatRule = %v, want 0901", err)
		}
		if st := e.eipStatus(t, eip1); st != "DOWN" {
			t.Fatalf("EIP status = %q, want DOWN", st)
		}
		if rules, err := e.svc.dnatRules(gwTestTenant).List(ctx, nil); err != nil || len(rules) != 0 {
			t.Fatalf("DNAT rules left behind: %d (err %v)", len(rules), err)
		}
	})

	t.Run("batchCreateDnatRules across gateways refused holds no EIP", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v1, sn1 := e.createVPCSubnet(t, "192.168.23.0/24", "192.168.23.1")
		v2, sn2 := e.createVPCSubnet(t, "192.168.24.0/24", "192.168.24.1")
		gw1, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-b1", RouterID: v1.ID, InternalNetworkID: sn1.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		gw2, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-b2", RouterID: v2.ID, InternalNetworkID: sn2.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, _ := e.createEIPAt(t, "bd-bw1", "192.0.2.24")
		eip2, _ := e.createEIPAt(t, "bd-bw2", "192.0.2.25")
		eip3, _ := e.createEIPAt(t, "bd-bw3", "192.0.2.26")
		ip1, ip2, ip3 := "192.168.23.10", "192.168.23.11", "192.168.24.10"
		p80, p81, p82, p8080, p8081, p8082 := 80, 81, 82, 8080, 8081, 8082

		// Also with a rule on only one of them, whichever it is.
		for _, resource := range []string{
			"*", eip.PublicIPURN(gwTestRegion, "*", eip1), eip.PublicIPURN(gwTestRegion, "*", eip2), eip.PublicIPURN(gwTestRegion, "*", eip3),
		} {
			_, _, err = e.svc.batchCreateDnatRules(confirmContextOn(t, actionAttachEIP, resource), gwTestTenant, []createDnatRuleOption{
				{NatGatewayID: gw1.ID, PrivateIP: &ip1, Protocol: "tcp", InternalServicePort: &p80, ExternalServicePort: &p8080, FloatingIPID: eip1},
				{NatGatewayID: gw1.ID, PrivateIP: &ip2, Protocol: "tcp", InternalServicePort: &p81, ExternalServicePort: &p8081, FloatingIPID: eip2},
				{NatGatewayID: gw2.ID, PrivateIP: &ip3, Protocol: "tcp", InternalServicePort: &p82, ExternalServicePort: &p8082, FloatingIPID: eip3},
			})
			if !isApprovalNeeded(err) {
				t.Fatalf("batchCreateDnatRules with a rule on %s = %v, want 0901", resource, err)
			}
		}
		for _, id := range []string{eip1, eip2, eip3} {
			if st := e.eipStatus(t, id); st != "DOWN" {
				t.Errorf("EIP %s status = %q, want DOWN", id, st)
			}
		}
		if rules, err := e.svc.dnatRules(gwTestTenant).List(ctx, nil); err != nil || len(rules) != 0 {
			t.Fatalf("DNAT rules left behind: %d (err %v)", len(rules), err)
		}
	})

	t.Run("updateDnatRule refused holds no new EIP and leaves rule unchanged", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.25.0/24", "192.168.25.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-udnat", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, _ := e.createEIPAt(t, "ud-bw1", "192.0.2.27")
		eip2, _ := e.createEIPAt(t, "ud-bw2", "192.0.2.28")
		privIP := "192.168.25.10"
		p80, p8080 := 80, 8080
		origDesc := "orig-dnat"
		rule, _, err := e.svc.createDnatRule(ctx, gwTestTenant, createDnatRuleOption{
			NatGatewayID: gw.ID, PrivateIP: &privIP, Protocol: "tcp",
			InternalServicePort: &p80, ExternalServicePort: &p8080, FloatingIPID: eip1, Description: &origDesc,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		// Refused on EIP change.
		_, _, err = e.svc.updateDnatRule(confirmContext(t, actionAttachEIP), gwTestTenant, rule.ID, updateDnatRuleOption{
			NatGatewayID: gw.ID, FloatingIPID: &eip2,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("updateDnatRule(new EIP) = %v, want 0901", err)
		}
		if st := e.eipStatus(t, eip2); st != "DOWN" {
			t.Fatalf("eip2 status = %q, want DOWN", st)
		}

		// Refused on description-only update under nat:dnatRules:update rule.
		newDesc := "changed"
		_, _, err = e.svc.updateDnatRule(confirmContext(t, actionUpdateDnatRule), gwTestTenant, rule.ID, updateDnatRuleOption{
			NatGatewayID: gw.ID, Description: &newDesc,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("updateDnatRule(desc) = %v, want 0901", err)
		}
		got, err := e.svc.dnatRules(gwTestTenant).Get(ctx, rule.ID)
		if err != nil || got.Description != origDesc || got.FloatingIPID != eip1 {
			t.Fatalf("rule mutated on refusal: %+v (err %v)", got, err)
		}
	})

	t.Run("conflict checks run before Confirm", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.26.0/24", "192.168.26.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-order", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, addr1 := e.createEIPAt(t, "ord-bw1", "192.0.2.29")
		eip2, _ := e.createEIPAt(t, "ord-bw2", "192.0.2.30")
		privIP := "192.168.26.10"
		p0 := 0
		if _, _, err := e.svc.createDnatRule(ctx, gwTestTenant, createDnatRuleOption{
			NatGatewayID: gw.ID, PrivateIP: &privIP, Protocol: "any",
			InternalServicePort: &p0, ExternalServicePort: &p0, FloatingIPID: eip1,
		}); err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		netID := sn.ID
		// SNAT rule with same EIP as DNAT-any rule fails with NAT.0409 before Confirm.
		_, _, err = e.svc.createSnatRule(confirmContext(t, actionAttachEIP), gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
		})
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != "NAT.0409" {
			t.Fatalf("createSnatRule conflict = %v, want NAT.0409 before Confirm", err)
		}
		// The same for an update that names it.
		rule, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip2})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		_, _, err = e.svc.updateSnatRule(confirmContext(t, actionUpdateSnatRule), gwTestTenant, rule.ID, updateSnatRuleOption{NatGatewayID: gw.ID, PublicIPAddress: &addr1})
		if !errors.As(err, &ae) || ae.Code != "NAT.0409" {
			t.Fatalf("updateSnatRule conflict = %v, want NAT.0409 before Confirm", err)
		}
	})
}

func TestNATUpdateAddressSwapAndRaces(t *testing.T) {
	t.Parallel()

	t.Run("address given to another EIP between gate and Confirm triggers new 0901", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.27.0/24", "192.168.27.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-swap", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, addr1 := e.createEIPAt(t, "swap-bw1", "203.0.113.10")
		eip2, addr2 := e.createEIPAt(t, "swap-bw2", "203.0.113.11")
		netID := sn.ID
		rule, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		w := approval.Where{AccountID: "", Region: gwTestRegion, ProjectID: gwTestProject}
		ruleURN := snatRuleURN(w.Region, w.AccountID, rule.ID)
		both := addr1 + "," + addr2
		staleEntry, ok, err := e.svc.attachEntryByID(ctx, w, eip2, ruleURN)
		if err != nil || !ok {
			t.Fatalf("attachEntryByID: %v, %v", ok, err)
		}

		rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + actionAttachEIP + `"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		noopRecord := func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil }
		st := approval.NewStore(time.Now, approval.DefaultLimits, noopRecord)
		newCall := func() *approval.Call {
			return approval.NewCall(approval.CallOptions{
				Store:     st,
				Rules:     rules,
				Principal: identity.Principal{AccountID: "acct-1", UserID: "u-1"},
				Request:   approval.Request{Identity: approval.Identity{AccountID: "acct-1", UserID: "u-1", RootKey: "k-1"}},
				Describe:  func(_ context.Context, ts []approval.Target) ([]approval.Target, error) { return ts, nil },
				Dependents: func(_ context.Context, _ approval.Request, _ approval.Target) ([]approval.Target, error) {
					return []approval.Target{staleEntry}, nil
				},
			})
		}

		// Approve for eip2 at addr2.
		call1 := newCall()
		id1, err := call1.Allow(ctx, approval.Check{Action: actions.MustLookup(actionUpdateSnatRule), URNs: []string{ruleURN}})
		if !isApprovalNeeded(err) || id1 == "" {
			t.Fatalf("first Allow = (%q, %v), want 0901", id1, err)
		}
		ap, _ := st.Get(id1)
		if _, err := st.Decide(ctx, id1, approval.SetHash(ap.Targets), true, approval.Administrator, approval.Asker{}); err != nil {
			t.Fatal(err)
		}

		// Retry passes gate with stale eip2; before handler runs, eip2 is replaced by eip3 at addr2.
		call2 := newCall()
		if _, err := call2.Allow(ctx, approval.Check{Action: actions.MustLookup(actionUpdateSnatRule), URNs: []string{ruleURN}}); err != nil {
			t.Fatalf("approved Allow = %v", err)
		}
		e.deleteEIP(t, eip2)
		eip3, addr3 := e.createEIPAt(t, "swap-bw3", addr2)
		if addr3 != addr2 || eip3 == eip2 {
			t.Fatalf("recreated EIP = (%s, %s), want new ID at %s", eip3, addr3, addr2)
		}

		_, _, err = e.svc.updateSnatRule(approval.With(ctx, call2), gwTestTenant, rule.ID, updateSnatRuleOption{
			NatGatewayID: gw.ID, PublicIPAddress: &both,
		})
		if !isApprovalNeeded(err) {
			t.Fatalf("updateSnatRule after address swap = %v, want new 0901", err)
		}
		if st := e.eipStatus(t, eip3); st != "DOWN" {
			t.Fatalf("eip3 status = %q, want DOWN (must not be held)", st)
		}
	})

	t.Run("update cancel on Put rolls back newly held EIP", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.28.0/24", "192.168.28.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-ucancel", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, _ := e.createEIPAt(t, "uc-bw1", "203.0.113.20")
		eip2, addr2 := e.createEIPAt(t, "uc-bw2", "203.0.113.21")
		netID := sn.ID
		rule, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		reqCtx, cancelReq := context.WithCancel(ctx)
		defer cancelReq()
		e.cs.arm(func(op string, scope store.Scope) {
			if op == "put" && scope.Kind == kindSnat {
				e.cs.arm(nil)
				cancelReq()
			}
		})
		if _, _, err := e.svc.updateSnatRule(reqCtx, gwTestTenant, rule.ID, updateSnatRuleOption{
			NatGatewayID: gw.ID, PublicIPAddress: &addr2,
		}); err == nil {
			t.Fatal("expected cancelled updateSnatRule to fail")
		}
		if st := e.eipStatus(t, eip2); st != "DOWN" {
			t.Fatalf("eip2 status after cancelled update = %q, want DOWN", st)
		}
		if st := e.eipStatus(t, eip1); st != "ACTIVE" {
			t.Fatalf("eip1 status after cancelled update = %q, want ACTIVE", st)
		}
	})

	t.Run("concurrent listers and rule updates", func(t *testing.T) {
		t.Parallel()
		e := newRollbackNATEnv(t)
		ctx := t.Context()
		v, sn := e.createVPCSubnet(t, "192.168.29.0/24", "192.168.29.1")
		gw, err := e.svc.createGateway(ctx, gwTestTenant, createGatewayInput{
			Name: "gw-race", RouterID: v.ID, InternalNetworkID: sn.ID, Spec: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)
		eip1, addr1 := e.createEIPAt(t, "r-bw1", "203.0.113.30")
		eip2, addr2 := e.createEIPAt(t, "r-bw2", "203.0.113.31")
		netID := sn.ID
		rule, _, err := e.svc.createSnatRule(ctx, gwTestTenant, createSnatRuleOption{
			NatGatewayID: gw.ID, NetworkID: &netID, FloatingIPID: eip1,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		w := approval.Where{AccountID: "acct-1", Region: gwTestRegion, ProjectID: gwTestProject}
		listers := e.svc.ApprovalListers()
		snatTarget := approval.Target{Action: actionUpdateSnatRule, URN: snatRuleURN(w.Region, w.AccountID, rule.ID)}

		var wg sync.WaitGroup
		for range 8 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = listers[actionUpdateSnatRule](ctx, w, approval.Request{
					Body: []byte(`{"snat_rule":{"nat_gateway_id":"` + gw.ID + `","public_ip_address":"` + addr1 + `,` + addr2 + `"}}`),
				}, snatTarget)
			}()
			go func() {
				defer wg.Done()
				a := addr1 + "," + addr2
				_, _, _ = e.svc.updateSnatRule(ctx, gwTestTenant, rule.ID, updateSnatRuleOption{
					NatGatewayID: gw.ID, PublicIPAddress: &a,
				})
				_, _, _ = e.svc.updateSnatRule(ctx, gwTestTenant, rule.ID, updateSnatRuleOption{
					NatGatewayID: gw.ID, PublicIPAddress: &addr1,
				})
			}()
		}
		wg.Wait()
		_ = eip2
	})
}

// TestChangeOfPinsWhatIsHeld: the hash tells apart what the rule holds now
// and after the update, whatever the names show.
func TestChangeOfPinsWhatIsHeld(t *testing.T) {
	t.Parallel()
	e := newRollbackNATEnv(t)
	w := approval.Where{Region: gwTestRegion, ProjectID: gwTestTenant.ProjectID}
	seen := map[string]string{}
	for name, c := range map[string]struct{ now, after []string }{
		"same":        {[]string{"a"}, []string{"a"}},
		"held more":   {[]string{"a", "b"}, []string{"a"}},
		"keeps other": {[]string{"a", "b"}, []string{"b"}},
		"keeps both":  {[]string{"a", "b"}, []string{"a", "b"}},
	} {
		got := e.svc.changeOf(t.Context(), w, "urn", "rule", c.now, c.after, false)
		if len(got) != 1 || got[0].Hash == "" {
			t.Fatalf("%s: got %+v", name, got)
		}
		if other, ok := seen[got[0].Hash]; ok {
			t.Errorf("%s and %s have the same hash", name, other)
		}
		seen[got[0].Hash] = name
	}
}
