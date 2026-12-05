package nat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// Tag condition keys on NAT's routes (#178).

const (
	tagAuthAccount = "acct"
	tagAuthProject = "0123456789abcdef0123456789abcdef"
	tagAuthRegion  = "ap-southeast-1"
	tagAuthHost    = "nat." + tagAuthRegion + ".myhuaweicloud.com"
)

var tagAuthTenant = Tenant{Region: tagAuthRegion, ProjectID: tagAuthProject}

type tagAuthEIPs struct {
	mu    sync.Mutex
	addrs map[string]string
}

func (e *tagAuthEIPs) HoldForNAT(_ context.Context, _ vpc.Tenant, eipID, _ string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if addr, ok := e.addrs[eipID]; ok {
		return addr, nil
	}
	return "1.2.3.4", nil
}

func (e *tagAuthEIPs) ReleaseFromNAT(_ context.Context, _ vpc.Tenant, _, _ string) error {
	return nil
}

func (e *tagAuthEIPs) PublicIPByAddress(_ context.Context, _ vpc.Tenant, address string) (string, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, addr := range e.addrs {
		if addr == address {
			return id, true, nil
		}
	}
	return "", false, nil
}

func (e *tagAuthEIPs) PublicIPAddress(_ context.Context, _ vpc.Tenant, eipID string) (string, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	addr, ok := e.addrs[eipID]
	return addr, ok, nil
}

type staticTagGrants struct {
	doc string
}

func (g staticTagGrants) Grants(_ context.Context, _ identity.Principal, _ authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policy.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{Sources: []policy.Source{{Policy: p}}}, nil
}

type tagAuthRig struct {
	svc     *Service
	vpcSvc  *vpc.Service
	store   store.Store
	engine  *lifecycle.Engine
	clock   *lifecycle.FakeClock
	natR    chi.Router
	vpcR    chi.Router
	lookups map[authz.TagSource]authz.TagLookup
}

func newTagAuthRig(t *testing.T, st store.Store) *tagAuthRig {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	engine := lifecycle.New(lifecycle.Options{Delay: 2 * time.Second, Clock: clock, Logger: log, Faults: faults.New(clock.Now)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = st.Close()
	})

	gen := ids.NewSeeded(77)
	vpcSvc, err := vpc.New(vpc.Deps{Store: st, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		t.Fatalf("vpc.New: %v", err)
	}
	eips := &tagAuthEIPs{addrs: map[string]string{
		"11111111-1111-4111-8111-111111111101": "203.0.113.10",
		"11111111-1111-4111-8111-111111111102": "203.0.113.11",
		"11111111-1111-4111-8111-111111111103": "203.0.113.12",
	}}
	svc, err := New(Deps{
		Store:  st,
		Engine: engine,
		IDs:    gen,
		Logger: log,
		VPC:    vpcSvc,
		EIPs:   eips,
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatalf("nat.New: %v", err)
	}
	vpcSvc.Extend(svc.VPCExtension())

	natR := chi.NewRouter()
	svc.Routes(natR)
	vpcR := chi.NewRouter()
	vpcSvc.Routes(vpcR)

	lookups := make(map[authz.TagSource]authz.TagLookup)
	for k, v := range vpcSvc.TagLookups() {
		lookups[k] = v
	}
	for k, v := range svc.TagLookups() {
		if _, dup := lookups[k]; dup {
			t.Fatalf("duplicate tag source %v between vpc and nat", k)
		}
		lookups[k] = v
	}
	return &tagAuthRig{
		svc:     svc,
		vpcSvc:  vpcSvc,
		store:   st,
		engine:  engine,
		clock:   clock,
		natR:    natR,
		vpcR:    vpcR,
		lookups: lookups,
	}
}

func (g *tagAuthRig) settle(t *testing.T) {
	t.Helper()
	g.clock.Advance(3 * time.Second)
	if err := g.engine.WaitIdle(t.Context()); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}
}

func (g *tagAuthRig) do(t *testing.T, router chi.Router, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: tagAuthAccount, UserID: "u1", UserName: "tester"},
		Account:      tagAuthAccount,
		Provider:     staticTagGrants{doc: doc},
		ResourceTags: g.lookups,
		ProjectOf:    func(string, string) string { return tagAuthProject },
	})
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Host = tagAuthHost
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	info := &reqctx.Info{RequestID: "req-1", Service: "nat", Region: tagAuthRegion}
	ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String(), gate
}

func (g *tagAuthRig) doNAT(t *testing.T, doc, method, path, body string) (int, string, *authz.Gate) {
	t.Helper()
	return g.do(t, g.natR, doc, method, path, body)
}

func natV2(p string) string  { return "/v2/" + tagAuthProject + p }
func natV20(p string) string { return "/v2.0/" + tagAuthProject + p }
func natV3(p string) string  { return "/v3/" + tagAuthProject + p }

func natAllowIf(action, op, key string, values ...string) string {
	vs, _ := json.Marshal(values)
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],
		"Condition":{%q:{%q:%s}}}]}`, action, op, key, vs)
}

const natAllowAll = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["nat:*:*"]}]}`

func (g *tagAuthRig) mustVPCAndSubnet(t *testing.T, name, vpcCidr, subCidr, gwIP string, tags ...string) (vpc.VPC, vpc.Subnet) {
	t.Helper()
	v, err := g.vpcSvc.CreateVPC(t.Context(), tagAuthTenant, vpc.CreateVPCOption{Name: &name, CIDR: &vpcCidr})
	if err != nil {
		t.Fatalf("CreateVPC: %v", err)
	}
	opt := vpc.CreateSubnetOption{Name: name + "-sub", CIDR: subCidr, GatewayIP: gwIP, VPCID: v.ID}
	if len(tags) > 0 {
		opt.Tags = &tags
	}
	sn, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, opt)
	if err != nil {
		t.Fatalf("CreateSubnet: %v", err)
	}
	g.settle(t)
	return v, sn
}

func (g *tagAuthRig) mustPublicGW(t *testing.T, name, vpcID, subID string, tags ...string) gateway {
	t.Helper()
	gw, err := g.svc.createGateway(t.Context(), tagAuthTenant, createGatewayInput{
		Name: name, RouterID: vpcID, InternalNetworkID: subID, Spec: "1", Tags: tags,
	})
	if err != nil {
		t.Fatalf("createGateway: %v", err)
	}
	g.settle(t)
	return gw
}

func (g *tagAuthRig) mustPrivateGW(t *testing.T, name, subID string, tags ...tag) privateGateway {
	t.Helper()
	gw, err := g.svc.createPrivateGateway(t.Context(), tagAuthTenant, createPrivateGatewayInput{
		Name: name, DownlinkVPCs: []downlinkVPCInput{{VirsubnetID: subID}}, Tags: tags,
	})
	if err != nil {
		t.Fatalf("createPrivateGateway: %v", err)
	}
	return gw
}

func (g *tagAuthRig) mustTransitSubnet(t *testing.T, name, subID string, tags ...tag) transitSubnet {
	t.Helper()
	ts, _, err := g.svc.createTransitSubnet(t.Context(), tagAuthTenant, createTransitSubnetInput{
		Name: name, VirsubnetID: subID, VirsubnetProjectID: tagAuthProject, Tags: tags,
	})
	if err != nil {
		t.Fatalf("createTransitSubnet: %v", err)
	}
	return ts
}

func (g *tagAuthRig) mustTransitIP(t *testing.T, subID string, tags ...tag) transitIP {
	t.Helper()
	ti, err := g.svc.createTransitIP(t.Context(), tagAuthTenant, createTransitIPInput{
		VirsubnetID: subID, Tags: tags,
	})
	if err != nil {
		t.Fatalf("createTransitIP: %v", err)
	}
	return ti
}

// TestTagConditionsAllNATActions exercises every NAT action in actions.TagKeysOf
// once with a matching tag (allowed) and once without (403).
func TestTagConditionsAllNATActions(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())

	v1, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1", "team*x")
	v2, s2 := g.mustVPCAndSubnet(t, "v2", "10.21.0.0/16", "10.21.1.0/24", "10.21.1.1", "team*y")
	_, s1b := func() (vpc.VPC, vpc.Subnet) {
		sn, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, vpc.CreateSubnetOption{
			Name: "s1b", CIDR: "10.0.2.0/24", GatewayIP: "10.0.2.1", VPCID: v1.ID,
		})
		if err != nil {
			t.Fatalf("CreateSubnet s1b: %v", err)
		}
		g.settle(t)
		return v1, sn
	}()
	_, s2b := func() (vpc.VPC, vpc.Subnet) {
		sn, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, vpc.CreateSubnetOption{
			Name: "s2b", CIDR: "10.21.2.0/24", GatewayIP: "10.21.2.1", VPCID: v2.ID,
		})
		if err != nil {
			t.Fatalf("CreateSubnet s2b: %v", err)
		}
		g.settle(t)
		return v2, sn
	}()

	// Public gateways (team=x vs team=y) + rules on them.
	gwX := g.mustPublicGW(t, "gw-x", v1.ID, s1.ID, "team*x")
	gwY := g.mustPublicGW(t, "gw-y", v2.ID, s2.ID, "team*y")
	gwDelX := g.mustPublicGW(t, "gw-del-x", v1.ID, s1b.ID, "team*x")
	gwDelY := g.mustPublicGW(t, "gw-del-y", v2.ID, s2b.ID, "team*y")

	snatX, _, err := g.svc.createSnatRule(t.Context(), tagAuthTenant, createSnatRuleOption{
		NatGatewayID: gwX.ID, NetworkID: &s1.ID, FloatingIPID: "11111111-1111-4111-8111-111111111101",
	})
	if err != nil {
		t.Fatalf("createSnatRule x: %v", err)
	}
	snatY, _, err := g.svc.createSnatRule(t.Context(), tagAuthTenant, createSnatRuleOption{
		NatGatewayID: gwY.ID, NetworkID: &s2.ID, FloatingIPID: "11111111-1111-4111-8111-111111111102",
	})
	if err != nil {
		t.Fatalf("createSnatRule y: %v", err)
	}
	g.settle(t)

	p80 := 80
	p8080 := 8080
	ip1 := "10.0.1.10"
	ip2 := "10.21.1.10"
	dnatX, _, err := g.svc.createDnatRule(t.Context(), tagAuthTenant, createDnatRuleOption{
		NatGatewayID: gwX.ID, PrivateIP: &ip1, InternalServicePort: &p80, ExternalServicePort: &p8080,
		Protocol: "tcp", FloatingIPID: "11111111-1111-4111-8111-111111111101",
	})
	if err != nil {
		t.Fatalf("createDnatRule x: %v", err)
	}
	dnatY, _, err := g.svc.createDnatRule(t.Context(), tagAuthTenant, createDnatRuleOption{
		NatGatewayID: gwY.ID, PrivateIP: &ip2, InternalServicePort: &p80, ExternalServicePort: &p8080,
		Protocol: "tcp", FloatingIPID: "11111111-1111-4111-8111-111111111102",
	})
	if err != nil {
		t.Fatalf("createDnatRule y: %v", err)
	}
	g.settle(t)

	// Private NAT: gateways, transit subnets, transit IPs, private SNAT & DNAT.
	v3, s3 := g.mustVPCAndSubnet(t, "v3", "10.2.0.0/16", "10.2.1.0/24", "10.2.1.1", "team*x")
	v4, s4 := g.mustVPCAndSubnet(t, "v4", "10.3.0.0/16", "10.3.1.0/24", "10.3.1.1", "team*y")
	_, s3b := func() (vpc.VPC, vpc.Subnet) {
		sn, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, vpc.CreateSubnetOption{
			Name: "s3b", CIDR: "10.2.2.0/24", GatewayIP: "10.2.2.1", VPCID: v3.ID,
		})
		if err != nil {
			t.Fatalf("CreateSubnet s3b: %v", err)
		}
		g.settle(t)
		return v3, sn
	}()
	_, s4b := func() (vpc.VPC, vpc.Subnet) {
		sn, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, vpc.CreateSubnetOption{
			Name: "s4b", CIDR: "10.3.2.0/24", GatewayIP: "10.3.2.1", VPCID: v4.ID,
		})
		if err != nil {
			t.Fatalf("CreateSubnet s4b: %v", err)
		}
		g.settle(t)
		return v4, sn
	}()

	pgwX := g.mustPrivateGW(t, "pgw-x", s3.ID, tag{"team", "x"})
	pgwY := g.mustPrivateGW(t, "pgw-y", s4.ID, tag{"team", "y"})
	pgwDelX := g.mustPrivateGW(t, "pgw-del-x", s3b.ID, tag{"team", "x"})
	pgwDelY := g.mustPrivateGW(t, "pgw-del-y", s4b.ID, tag{"team", "y"})

	vT1, sT1 := g.mustVPCAndSubnet(t, "vt1", "10.4.0.0/16", "10.4.1.0/24", "10.4.1.1", "team*x")
	vT2, sT2 := g.mustVPCAndSubnet(t, "vt2", "10.5.0.0/16", "10.5.1.0/24", "10.5.1.1", "team*y")
	_, sT3 := g.mustVPCAndSubnet(t, "vt3", "10.6.0.0/16", "10.6.1.0/24", "10.6.1.1")
	_, sT4 := g.mustVPCAndSubnet(t, "vt4", "10.7.0.0/16", "10.7.1.0/24", "10.7.1.1")
	_ = vT1
	_ = vT2

	tsX := g.mustTransitSubnet(t, "ts-x", sT1.ID, tag{"team", "x"})
	tsY := g.mustTransitSubnet(t, "ts-y", sT2.ID, tag{"team", "y"})
	tsDelX := g.mustTransitSubnet(t, "ts-del-x", sT3.ID, tag{"team", "x"})
	tsDelY := g.mustTransitSubnet(t, "ts-del-y", sT4.ID, tag{"team", "y"})

	tipX := g.mustTransitIP(t, tsX.SubnetID, tag{"team", "x"})
	tipY := g.mustTransitIP(t, tsY.SubnetID, tag{"team", "y"})
	tipX2 := g.mustTransitIP(t, tsX.SubnetID, tag{"team", "x"})
	tipX3 := g.mustTransitIP(t, tsX.SubnetID, tag{"team", "x"})
	tipY2 := g.mustTransitIP(t, tsY.SubnetID, tag{"team", "y"})
	tipDelX := g.mustTransitIP(t, tsX.SubnetID, tag{"team", "x"})
	tipDelY := g.mustTransitIP(t, tsY.SubnetID, tag{"team", "y"})

	pSnatX, err := g.svc.createPrivateSnat(t.Context(), tagAuthTenant, createPrivateSnatInput{
		GatewayID: pgwX.ID, CIDR: "10.2.1.0/24", TransitIPIDs: []string{tipX.ID},
	})
	if err != nil {
		t.Fatalf("createPrivateSnat x: %v", err)
	}
	pSnatY, err := g.svc.createPrivateSnat(t.Context(), tagAuthTenant, createPrivateSnatInput{
		GatewayID: pgwY.ID, CIDR: "10.3.1.0/24", TransitIPIDs: []string{tipY.ID},
	})
	if err != nil {
		t.Fatalf("createPrivateSnat y: %v", err)
	}

	pDnatX, err := g.svc.createPrivateDnat(t.Context(), tagAuthTenant, createPrivateDnatInput{
		GatewayID: pgwX.ID, TransitIPID: tipX2.ID, PrivateIPAddress: "10.2.1.20",
	})
	if err != nil {
		t.Fatalf("createPrivateDnat x: %v", err)
	}
	pDnatY, err := g.svc.createPrivateDnat(t.Context(), tagAuthTenant, createPrivateDnatInput{
		GatewayID: pgwY.ID, TransitIPID: tipY2.ID, PrivateIPAddress: "10.3.1.20",
	})
	if err != nil {
		t.Fatalf("createPrivateDnat y: %v", err)
	}

	covered := map[string]bool{}
	type tc struct {
		action     string
		op, key    string
		val        string
		method     string
		goodPath   string
		badPath    string
		goodBody   string
		badBody    string
		wantStatus int
	}

	_, s5 := g.mustVPCAndSubnet(t, "v5", "10.8.0.0/16", "10.8.1.0/24", "10.8.1.1")
	_, s6 := g.mustVPCAndSubnet(t, "v6", "10.9.0.0/16", "10.9.1.0/24", "10.9.1.1")
	_, s7 := g.mustVPCAndSubnet(t, "v7", "10.10.0.0/16", "10.10.21.0/24", "10.10.21.1")

	cases := []tc{
		// Public NAT Gateways
		{"nat:natGateways:create", "StringEquals", "g:RequestTag/team", "x", http.MethodPost,
			natV2("/nat_gateways"), natV2("/nat_gateways"),
			fmt.Sprintf(`{"nat_gateway":{"name":"gw-c","router_id":%q,"internal_network_id":%q,"spec":"1","tags":["team*x"]}}`, s5.VPCID, s5.ID),
			fmt.Sprintf(`{"nat_gateway":{"name":"gw-c","router_id":%q,"internal_network_id":%q,"spec":"1","tags":["team*y"]}}`, s5.VPCID, s5.ID),
			http.StatusCreated},
		{"nat:natGateways:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV2("/nat_gateways/" + gwX.ID), natV2("/nat_gateways/" + gwY.ID), "", "", http.StatusOK},
		{"nat:natGateways:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV2("/nat_gateways/" + gwX.ID), natV2("/nat_gateways/" + gwY.ID), `{"nat_gateway":{"description":"u"}}`, `{"nat_gateway":{"description":"u"}}`, http.StatusOK},
		{"nat:natGateways:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV2("/nat_gateways/" + gwDelX.ID), natV2("/nat_gateways/" + gwDelY.ID), "", "", http.StatusNoContent},
		{"nat:natGateways:createTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/nat_gateways/" + gwX.ID + "/tags"), natV3("/nat_gateways/" + gwY.ID + "/tags"), `{"tag":{"key":"env","value":"dev"}}`, `{"tag":{"key":"env","value":"dev"}}`, http.StatusNoContent},
		{"nat:natGateways:deleteTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/nat_gateways/" + gwX.ID + "/tags/env"), natV3("/nat_gateways/" + gwY.ID + "/tags/env"), "", "", http.StatusNoContent},
		{"nat:natGateways:listTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/nat_gateways/" + gwX.ID + "/tags"), natV3("/nat_gateways/" + gwY.ID + "/tags"), "", "", http.StatusOK},

		// Public SNAT Rules
		{"nat:snatRules:create", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV2("/snat_rules"), natV2("/snat_rules"),
			fmt.Sprintf(`{"snat_rule":{"nat_gateway_id":%q,"network_id":%q,"floating_ip_id":"11111111-1111-4111-8111-111111111103"}}`, gwX.ID, s1b.ID),
			fmt.Sprintf(`{"snat_rule":{"nat_gateway_id":%q,"network_id":%q,"floating_ip_id":"11111111-1111-4111-8111-111111111103"}}`, gwY.ID, s2b.ID),
			http.StatusCreated},
		{"nat:snatRules:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV2("/snat_rules/" + snatX.ID), natV2("/snat_rules/" + snatY.ID), "", "", http.StatusOK},
		{"nat:snatRules:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV2("/snat_rules/" + snatX.ID), natV2("/snat_rules/" + snatY.ID),
			fmt.Sprintf(`{"snat_rule":{"nat_gateway_id":%q,"description":"u"}}`, gwX.ID),
			fmt.Sprintf(`{"snat_rule":{"nat_gateway_id":%q,"description":"u"}}`, gwY.ID),
			http.StatusOK},
		{"nat:snatRules:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV2("/nat_gateways/" + gwX.ID + "/snat_rules/" + snatX.ID), natV2("/nat_gateways/" + gwY.ID + "/snat_rules/" + snatY.ID), "", "", http.StatusNoContent},

		// Public DNAT Rules
		{"nat:dnatRules:create", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV2("/dnat_rules"), natV2("/dnat_rules"),
			fmt.Sprintf(`{"dnat_rule":{"nat_gateway_id":%q,"private_ip":"10.0.1.11","internal_service_port":81,"external_service_port":8081,"protocol":"tcp","floating_ip_id":"11111111-1111-4111-8111-111111111101"}}`, gwX.ID),
			fmt.Sprintf(`{"dnat_rule":{"nat_gateway_id":%q,"private_ip":"10.21.1.11","internal_service_port":81,"external_service_port":8081,"protocol":"tcp","floating_ip_id":"11111111-1111-4111-8111-111111111102"}}`, gwY.ID),
			http.StatusCreated},
		{"nat:dnatRules:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV2("/dnat_rules/" + dnatX.ID), natV2("/dnat_rules/" + dnatY.ID), "", "", http.StatusOK},
		{"nat:dnatRules:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV2("/dnat_rules/" + dnatX.ID), natV2("/dnat_rules/" + dnatY.ID),
			fmt.Sprintf(`{"dnat_rule":{"nat_gateway_id":%q,"description":"u"}}`, gwX.ID),
			fmt.Sprintf(`{"dnat_rule":{"nat_gateway_id":%q,"description":"u"}}`, gwY.ID),
			http.StatusOK},
		{"nat:dnatRules:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV2("/nat_gateways/" + gwX.ID + "/dnat_rules/" + dnatX.ID), natV2("/nat_gateways/" + gwY.ID + "/dnat_rules/" + dnatY.ID), "", "", http.StatusNoContent},

		// Private NAT Gateways
		{"nat:privateNatGateways:create", "StringEquals", "g:RequestTag/team", "x", http.MethodPost,
			natV3("/private-nat/gateways"), natV3("/private-nat/gateways"),
			fmt.Sprintf(`{"gateway":{"name":"pgw-c","downlink_vpcs":[{"virsubnet_id":%q}],"tags":[{"key":"team","value":"x"}]}}`, s6.ID),
			fmt.Sprintf(`{"gateway":{"name":"pgw-c","downlink_vpcs":[{"virsubnet_id":%q}],"tags":[{"key":"team","value":"y"}]}}`, s6.ID),
			http.StatusCreated},
		{"nat:privateNatGateways:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat/gateways/" + pgwX.ID), natV3("/private-nat/gateways/" + pgwY.ID), "", "", http.StatusOK},
		{"nat:privateNatGateways:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV3("/private-nat/gateways/" + pgwX.ID), natV3("/private-nat/gateways/" + pgwY.ID), `{"gateway":{"description":"u"}}`, `{"gateway":{"description":"u"}}`, http.StatusOK},
		{"nat:privateNatGateways:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat/gateways/" + pgwDelX.ID), natV3("/private-nat/gateways/" + pgwDelY.ID), "", "", http.StatusNoContent},
		{"nat:privateNatGateways:createTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/private-nat-gateways/" + pgwX.ID + "/tags"), natV3("/private-nat-gateways/" + pgwY.ID + "/tags"), `{"tag":{"key":"env","value":"dev"}}`, `{"tag":{"key":"env","value":"dev"}}`, http.StatusNoContent},
		{"nat:privateNatGateways:deleteTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat-gateways/" + pgwX.ID + "/tags/env"), natV3("/private-nat-gateways/" + pgwY.ID + "/tags/env"), "", "", http.StatusNoContent},
		{"nat:privateNatGateways:listTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat-gateways/" + pgwX.ID + "/tags"), natV3("/private-nat-gateways/" + pgwY.ID + "/tags"), "", "", http.StatusOK},

		// Transit Subnets
		{"nat:transitSubnets:create", "StringEquals", "g:RequestTag/team", "x", http.MethodPost,
			natV3("/private-nat/transit-subnets"), natV3("/private-nat/transit-subnets"),
			fmt.Sprintf(`{"transit_subnet":{"name":"ts-c","virsubnet_id":%q,"virsubnet_project_id":%q,"tags":[{"key":"team","value":"x"}]}}`, s7.ID, tagAuthProject),
			fmt.Sprintf(`{"transit_subnet":{"name":"ts-c","virsubnet_id":%q,"virsubnet_project_id":%q,"tags":[{"key":"team","value":"y"}]}}`, s7.ID, tagAuthProject),
			http.StatusCreated},
		{"nat:transitSubnets:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat/transit-subnets/" + tsX.ID), natV3("/private-nat/transit-subnets/" + tsY.ID), "", "", http.StatusOK},
		{"nat:transitSubnets:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV3("/private-nat/transit-subnets/" + tsX.ID), natV3("/private-nat/transit-subnets/" + tsY.ID), `{"transit_subnet":{"description":"u"}}`, `{"transit_subnet":{"description":"u"}}`, http.StatusOK},
		{"nat:transitSubnets:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat/transit-subnets/" + tsDelX.ID), natV3("/private-nat/transit-subnets/" + tsDelY.ID), "", "", http.StatusNoContent},
		{"nat:transitSubnets:createTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/transit-subnets/" + tsX.ID + "/tags"), natV3("/transit-subnets/" + tsY.ID + "/tags"), `{"tag":{"key":"env","value":"dev"}}`, `{"tag":{"key":"env","value":"dev"}}`, http.StatusNoContent},
		{"nat:transitSubnets:deleteTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/transit-subnets/" + tsX.ID + "/tags/env"), natV3("/transit-subnets/" + tsY.ID + "/tags/env"), "", "", http.StatusNoContent},
		{"nat:transitSubnets:listTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/transit-subnets/" + tsX.ID + "/tags"), natV3("/transit-subnets/" + tsY.ID + "/tags"), "", "", http.StatusOK},

		// Transit IPs (create checks cross-service VPC subnet tag + RequestTag!)
		{"nat:privateNatTransitIps:create", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/private-nat/transit-ips"), natV3("/private-nat/transit-ips"),
			fmt.Sprintf(`{"transit_ip":{"virsubnet_id":%q,"tags":[{"key":"env","value":"dev"}]}}`, tsX.SubnetID),
			fmt.Sprintf(`{"transit_ip":{"virsubnet_id":%q,"tags":[{"key":"env","value":"dev"}]}}`, tsY.SubnetID),
			http.StatusCreated},
		{"nat:privateNatTransitIps:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat/transit-ips/" + tipX.ID), natV3("/private-nat/transit-ips/" + tipY.ID), "", "", http.StatusOK},
		{"nat:privateNatTransitIps:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat/transit-ips/" + tipDelX.ID), natV3("/private-nat/transit-ips/" + tipDelY.ID), "", "", http.StatusNoContent},
		{"nat:privateNatTransitIps:createTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/transit-ips/" + tipX.ID + "/tags"), natV3("/transit-ips/" + tipY.ID + "/tags"), `{"tag":{"key":"env","value":"dev"}}`, `{"tag":{"key":"env","value":"dev"}}`, http.StatusNoContent},
		{"nat:privateNatTransitIps:deleteTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/transit-ips/" + tipX.ID + "/tags/env"), natV3("/transit-ips/" + tipY.ID + "/tags/env"), "", "", http.StatusNoContent},
		{"nat:privateNatTransitIps:listTags", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/transit-ips/" + tipX.ID + "/tags"), natV3("/transit-ips/" + tipY.ID + "/tags"), "", "", http.StatusOK},

		// Private SNAT Rules
		{"nat:privateNatSnatRules:create", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/private-nat/snat-rules"), natV3("/private-nat/snat-rules"),
			fmt.Sprintf(`{"snat_rule":{"gateway_id":%q,"cidr":"10.2.3.0/24","transit_ip_ids":[%q]}}`, pgwX.ID, tipX.ID),
			fmt.Sprintf(`{"snat_rule":{"gateway_id":%q,"cidr":"10.3.3.0/24","transit_ip_ids":[%q]}}`, pgwY.ID, tipY.ID),
			http.StatusCreated},
		{"nat:privateNatSnatRules:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat/snat-rules/" + pSnatX.Rule.ID), natV3("/private-nat/snat-rules/" + pSnatY.Rule.ID), "", "", http.StatusOK},
		{"nat:privateNatSnatRules:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV3("/private-nat/snat-rules/" + pSnatX.Rule.ID), natV3("/private-nat/snat-rules/" + pSnatY.Rule.ID),
			`{"snat_rule":{"description":"u"}}`, `{"snat_rule":{"description":"u"}}`, http.StatusOK},
		{"nat:privateNatSnatRules:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat/snat-rules/" + pSnatX.Rule.ID), natV3("/private-nat/snat-rules/" + pSnatY.Rule.ID), "", "", http.StatusNoContent},

		// Private DNAT Rules
		{"nat:privateNatDnatRules:create", "StringEquals", "g:ResourceTag/team", "x", http.MethodPost,
			natV3("/private-nat/dnat-rules"), natV3("/private-nat/dnat-rules"),
			fmt.Sprintf(`{"dnat_rule":{"gateway_id":%q,"transit_ip_id":%q,"private_ip_address":"10.2.1.21"}}`, pgwX.ID, tipX3.ID),
			fmt.Sprintf(`{"dnat_rule":{"gateway_id":%q,"transit_ip_id":%q,"private_ip_address":"10.3.1.21"}}`, pgwY.ID, tipY2.ID),
			http.StatusCreated},
		{"nat:privateNatDnatRules:get", "StringEquals", "g:ResourceTag/team", "x", http.MethodGet,
			natV3("/private-nat/dnat-rules/" + pDnatX.Rule.ID), natV3("/private-nat/dnat-rules/" + pDnatY.Rule.ID), "", "", http.StatusOK},
		{"nat:privateNatDnatRules:update", "StringEquals", "g:ResourceTag/team", "x", http.MethodPut,
			natV3("/private-nat/dnat-rules/" + pDnatX.Rule.ID), natV3("/private-nat/dnat-rules/" + pDnatY.Rule.ID),
			`{"dnat_rule":{"description":"u"}}`, `{"dnat_rule":{"description":"u"}}`, http.StatusOK},
		{"nat:privateNatDnatRules:delete", "StringEquals", "g:ResourceTag/team", "x", http.MethodDelete,
			natV3("/private-nat/dnat-rules/" + pDnatX.Rule.ID), natV3("/private-nat/dnat-rules/" + pDnatY.Rule.ID), "", "", http.StatusNoContent},
	}

	for _, c := range cases {
		covered[c.action] = true
		doc := natAllowIf(c.action, c.op, c.key, c.val)
		if code, out, _ := g.doNAT(t, doc, c.method, c.goodPath, c.goodBody); code != c.wantStatus {
			t.Errorf("%s matching tag = %d %s, want %d", c.action, code, out, c.wantStatus)
		}
		if code, out, _ := g.doNAT(t, doc, c.method, c.badPath, c.badBody); code != http.StatusForbidden {
			t.Errorf("%s non-matching tag = %d %s, want 403", c.action, code, out)
		}
	}

	if !slices.Equal(sortedKeys(covered), sortedSlice(TagKeysCovered)) {
		t.Errorf("covered actions mismatch: got %v, TagKeysCovered %v", sortedKeys(covered), sortedSlice(TagKeysCovered))
	}
	for _, a := range actions.All() {
		if strings.HasPrefix(a.Name, "nat:") && actions.TagKeysOf(a.Name).Any() && !covered[a.Name] {
			t.Errorf("NAT action %s has tag condition keys but is not covered", a.Name)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedSlice(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// Classic policies never see g:ResourceTag, g:RequestTag, or g:TagKeys.
func TestNATClassicHiding(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	v1, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1")
	gw := g.mustPublicGW(t, "gw", v1.ID, s1.ID, "team*x")

	classicDoc := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["nat:natGateways:get"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`
	if code, _, _ := g.do(t, g.natR, classicDoc, http.MethodGet, natV2("/nat_gateways/"+gw.ID), ""); code != http.StatusForbidden {
		t.Errorf("classic g:ResourceTag = %d, want 403", code)
	}
}

// Denied creates leave no resource in the store, and cross-service VPC subnet tags + RequestTag work.
func TestNATDeniedCreateLeavesNoResourceAndTransitIPCrossService(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	_, subX := g.mustVPCAndSubnet(t, "vx", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1", "team*x")
	ts := g.mustTransitSubnet(t, "ts", subX.ID)

	// Allow transit IP creation only when subnet is team=x AND RequestTag env=dev.
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["nat:privateNatTransitIps:create"],"Resource":["*"],
		"Condition":{"StringEquals":{"g:ResourceTag/team":["x"],"g:RequestTag/env":["dev"]}}}]}`
	badBody := fmt.Sprintf(`{"transit_ip":{"virsubnet_id":%q,"tags":[{"key":"env","value":"prod"}]}}`, ts.SubnetID)
	if code, out, _ := g.doNAT(t, doc, http.MethodPost, natV3("/private-nat/transit-ips"), badBody); code != http.StatusForbidden {
		t.Fatalf("denied transit IP create = %d %s, want 403", code, out)
	}
	all, err := g.svc.transitIPs(tagAuthTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 {
		t.Errorf("denied create left %d transit IPs", len(all))
	}

	goodBody := fmt.Sprintf(`{"transit_ip":{"virsubnet_id":%q,"tags":[{"key":"env","value":"dev"}]}}`, ts.SubnetID)
	if code, out, _ := g.doNAT(t, doc, http.MethodPost, natV3("/private-nat/transit-ips"), goodBody); code != http.StatusCreated {
		t.Fatalf("allowed transit IP create = %d %s, want 201", code, out)
	}
}

// Tag writes on VPC-host /v2.0 routes, overwrites (R3-2), deletes with decoy value (Q7), and missing resources (R3-3).
func TestNATTagWritesOverwriteDeleteDecoyAndVPCExt(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	v1, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1")
	gw := g.mustPublicGW(t, "gw", v1.ID, s1.ID, "team*x", "env*prod")

	// Overwrite env=prod -> env=dev must present BOTH prod and dev, so Allow(env=dev) fails.
	allowDev := natAllowIf("nat:natGateways:createTags", "StringEquals", "g:RequestTag/env", "dev")
	if code, _, _ := g.do(t, g.vpcR, allowDev, http.MethodPost, natV20("/nat_gateways/"+gw.ID+"/tags"), `{"tag":{"key":"env","value":"dev"}}`); code != http.StatusForbidden {
		t.Errorf("overwrite prod->dev under Allow(env=dev) = %d, want 403", code)
	}
	if code, out, _ := g.do(t, g.vpcR, natAllowAll, http.MethodPost, natV20("/nat_gateways/"+gw.ID+"/tags/action"), `{"action":"create","tags":[{"key":"owner","value":"alice"}]}`); code != http.StatusNoContent {
		t.Errorf("vpcext batch create = %d %s", code, out)
	}

	// Batch delete with decoy value "dev" when stored is "prod" presents "prod".
	delAllowDev := natAllowIf("nat:natGateways:deleteTags", "StringEquals", "g:RequestTag/env", "dev")
	if code, _, _ := g.doNAT(t, delAllowDev, http.MethodPost, natV3("/nat_gateways/"+gw.ID+"/tags/action"), `{"action":"delete","tags":[{"key":"env","value":"dev"}]}`); code != http.StatusForbidden {
		t.Errorf("delete with decoy value = %d, want 403", code)
	}
	delAllowProd := natAllowIf("nat:natGateways:deleteTags", "StringEquals", "g:RequestTag/env", "prod")
	if code, out, _ := g.doNAT(t, delAllowProd, http.MethodPost, natV3("/nat_gateways/"+gw.ID+"/tags/action"), `{"action":"delete","tags":[{"key":"env","value":"dev"}]}`); code != http.StatusNoContent {
		t.Errorf("delete matching stored value = %d %s", code, out)
	}

	// Missing gateway: tag-conditioned Allow gets 403, allowAll gets 404.
	missingID := "00000000-0000-4000-8000-000000000000"
	if code, _, _ := g.doNAT(t, natAllowIf("nat:natGateways:createTags", "StringEquals", "g:ResourceTag/team", "x"),
		http.MethodPost, natV3("/nat_gateways/"+missingID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); code != http.StatusForbidden {
		t.Errorf("missing gw tag write under tag Allow = %d, want 403", code)
	}
	if code, _, _ := g.doNAT(t, natAllowAll, http.MethodPost, natV3("/nat_gateways/"+missingID+"/tags"), `{"tag":{"key":"k","value":"v"}}`); code != http.StatusNotFound {
		t.Errorf("missing gw tag write under allowAll = %d, want 404", code)
	}
}

type errStore struct{ store.Store }

func (errStore) Get(context.Context, store.Scope, string) (store.Record, error) {
	return store.Record{}, errors.New("boom")
}

// Lookup error refuses the request (500) and lookup leaves Checked() unchanged.
func TestNATLookupErrorRefusesAndPure(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	v1, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1")
	gw := g.mustPublicGW(t, "gw", v1.ID, s1.ID, "team*x")

	// Pure lookup leaves Checked() unchanged.
	gate := authz.NewGate(authz.GateOptions{
		Principal:    identity.Principal{AccountID: tagAuthAccount, UserID: "u1"},
		Account:      tagAuthAccount,
		Provider:     staticTagGrants{doc: natAllowIf("nat:natGateways:get", "StringEquals", "g:ResourceTag/team", "x")},
		ResourceTags: g.lookups,
		ProjectOf:    func(string, string) string { return tagAuthProject },
	})
	tags, found, err := g.svc.TagLookups()[tagSourceGateway](t.Context(), authz.URN{
		Service: "nat", Region: tagAuthRegion, Account: tagAuthAccount, Type: "gateway", Path: gw.ID, ProjectID: tagAuthProject,
	})
	if err != nil || !found || len(tags) != 1 || tags[0].Key != "team" || tags[0].Value != "x" {
		t.Fatalf("TagLookup = %v %v %v", tags, found, err)
	}
	if len(gate.Checked()) != 0 {
		t.Errorf("TagLookup mutated Checked(): %v", gate.Checked())
	}

	// Store error in lookup refuses with 500.
	gErr := newTagAuthRig(t, errStore{store.NewMemory()})
	if code, _, _ := gErr.doNAT(t, natAllowIf("nat:natGateways:get", "StringEquals", "g:ResourceTag/team", "x"),
		http.MethodGet, natV2("/nat_gateways/"+gw.ID), ""); code != http.StatusInternalServerError {
		t.Errorf("lookup error = %d, want 500", code)
	}
}

// R5-8: When no presented resource is of a listed taggable type (missing or
// unpresented optional parents), g:ResourceTag is absent rather than out of
// play, so any g:ResourceTag-conditioned Allow refuses.
func TestNATPrivateRuleMissingParentRefusesResourceTagAllow(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	missingID := "00000000-0000-4000-8000-000000000000"

	cases := []struct {
		name   string
		action string
		path   string
		body   string
	}{
		{"snat empty body", "nat:privateNatSnatRules:create", natV3("/private-nat/snat-rules"), `{}`},
		{"snat missing parent", "nat:privateNatSnatRules:create", natV3("/private-nat/snat-rules"),
			fmt.Sprintf(`{"snat_rule":{"gateway_id":%q,"cidr":"10.2.3.0/24"}}`, missingID)},
		{"dnat empty body", "nat:privateNatDnatRules:create", natV3("/private-nat/dnat-rules"), `{}`},
		{"dnat missing parent", "nat:privateNatDnatRules:create", natV3("/private-nat/dnat-rules"),
			fmt.Sprintf(`{"dnat_rule":{"gateway_id":%q,"private_ip_address":"10.2.1.21"}}`, missingID)},
	}
	for _, tc := range cases {
		doc := natAllowIf(tc.action, "StringEquals", "g:ResourceTag/team", "x")
		if code, out, _ := g.doNAT(t, doc, http.MethodPost, tc.path, tc.body); code != http.StatusForbidden {
			t.Errorf("%s (StringEquals) = %d %s, want 403", tc.name, code, out)
		}
	}
}

// R5-1: A subnet sitting in a non-canonical path project (different from
// ProjectOf) still resolves its tags via the path project and meets a
// g:ResourceTag Deny.
func TestNATNonCanonicalProjectSubnetMeetsResourceTagDeny(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	otherProject := "fedcba9876543210fedcba9876543210"
	otherTenant := Tenant{Region: tagAuthRegion, ProjectID: otherProject}

	vName := "v-other"
	vCIDR := "10.20.0.0/16"
	v, err := g.vpcSvc.CreateVPC(t.Context(), otherTenant, vpc.CreateVPCOption{Name: &vName, CIDR: &vCIDR})
	if err != nil {
		t.Fatalf("CreateVPC: %v", err)
	}
	subTags := []string{"team*x"}
	sn, err := g.vpcSvc.CreateSubnet(t.Context(), otherTenant, vpc.CreateSubnetOption{
		Name: "s-other", CIDR: "10.20.1.0/24", GatewayIP: "10.20.1.1", VPCID: v.ID, Tags: &subTags,
	})
	if err != nil {
		t.Fatalf("CreateSubnet: %v", err)
	}
	g.settle(t)

	if _, _, err := g.svc.createTransitSubnet(t.Context(), otherTenant, createTransitSubnetInput{
		Name: "ts-other", VirsubnetID: sn.ID, VirsubnetProjectID: otherProject,
	}); err != nil {
		t.Fatalf("createTransitSubnet: %v", err)
	}

	denyDoc := `{"Version":"5.0","Statement":[
		{"Effect":"Allow","Action":["nat:*:*"],"Resource":["*"]},
		{"Effect":"Deny","Action":["nat:privateNatTransitIps:create"],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}
	]}`
	body := fmt.Sprintf(`{"transit_ip":{"virsubnet_id":%q}}`, sn.ID)
	if code, out, _ := g.do(t, g.natR, denyDoc, http.MethodPost, "/v3/"+otherProject+"/private-nat/transit-ips", body); code != http.StatusForbidden {
		t.Errorf("transit IP create in non-canonical project under g:ResourceTag Deny = %d %s, want 403", code, out)
	}
}

// g:RequestTag Allow coverage for single and batch tag write routes.
func TestNATTagWriteRequestTagAllow(t *testing.T) {
	t.Parallel()
	g := newTagAuthRig(t, store.NewMemory())
	v1, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1")
	gw := g.mustPublicGW(t, "gw", v1.ID, s1.ID)
	pgw := g.mustPrivateGW(t, "pgw", s1.ID)
	_, s2 := g.mustVPCAndSubnet(t, "v2", "10.21.0.0/16", "10.21.1.0/24", "10.21.1.1")
	ts := g.mustTransitSubnet(t, "ts", s2.ID)
	tip := g.mustTransitIP(t, ts.SubnetID)

	singleBody := `{"tag":{"key":"k1","value":"v1"}}`
	batchBody := `{"action":"create","tags":[{"key":"k2","value":"v2"}]}`

	for _, tc := range []struct {
		name   string
		action string
		method string
		path   string
		body   string
		key    string
		val    string
		want   int
	}{
		{"public gw single create", "nat:natGateways:createTags", http.MethodPost, natV3("/nat_gateways/" + gw.ID + "/tags"), singleBody, "k1", "v1", http.StatusNoContent},
		{"public gw single delete", "nat:natGateways:deleteTags", http.MethodDelete, natV3("/nat_gateways/" + gw.ID + "/tags/k1"), "", "k1", "v1", http.StatusNoContent},
		{"private gw single create", "nat:privateNatGateways:createTags", http.MethodPost, natV3("/private-nat-gateways/" + pgw.ID + "/tags"), singleBody, "k1", "v1", http.StatusNoContent},
		{"private gw batch create", "nat:privateNatGateways:createTags", http.MethodPost, natV3("/private-nat-gateways/" + pgw.ID + "/tags/action"), batchBody, "k2", "v2", http.StatusNoContent},
		{"transit subnet single create", "nat:transitSubnets:createTags", http.MethodPost, natV3("/transit-subnets/" + ts.ID + "/tags"), singleBody, "k1", "v1", http.StatusNoContent},
		{"transit ip single create", "nat:privateNatTransitIps:createTags", http.MethodPost, natV3("/transit-ips/" + tip.ID + "/tags"), singleBody, "k1", "v1", http.StatusNoContent},
	} {
		doc := natAllowIf(tc.action, "StringEquals", "g:RequestTag/"+tc.key, tc.val)
		if code, out, _ := g.doNAT(t, doc, tc.method, tc.path, tc.body); code != tc.want {
			t.Errorf("%s = %d %s, want %d", tc.name, code, out, tc.want)
		}
	}
}
