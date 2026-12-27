package vpc

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
)

type failingVPCStore struct {
	store.Store
	mu       sync.Mutex
	failOp   string
	failKind string
	failID   string
	failErr  error
}

func (f *failingVPCStore) setFail(op, kind, id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOp, f.failKind, f.failID, f.failErr = op, kind, id, err
}

func (f *failingVPCStore) shouldFail(op string, scope store.Scope, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil && f.failOp == op && f.failKind == scope.Kind && (f.failID == "" || f.failID == id) {
		return f.failErr
	}
	return nil
}

func (f *failingVPCStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	if err := f.shouldFail("get", scope, id); err != nil {
		return store.Record{}, err
	}
	return f.Store.Get(ctx, scope, id)
}

func (f *failingVPCStore) List(ctx context.Context, scope store.Scope) ([]store.Record, error) {
	if err := f.shouldFail("list", scope, ""); err != nil {
		return nil, err
	}
	return f.Store.List(ctx, scope)
}

func (f *failingVPCStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	if err := f.shouldFail("delete", scope, id); err != nil {
		return err
	}
	return f.Store.Delete(ctx, scope, id)
}

func isNothing(got []approval.Target, of string) bool {
	return len(got) == 1 && got[0].Of == of && got[0].Action == "" && got[0].URN == ""
}

func TestApprovalListerDeleteSecurityGroupAtGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := approval.Where{AccountID: "acct-1", Region: testRegion, ProjectID: testProject}
	list := e.svc.ApprovalListers()[actionDeleteSecGroup]

	web := e.mustCreateSecGroup(t, "web")
	db := e.mustCreateSecGroup(t, "database")

	tcp, udp := "tcp", "udp"
	p22, p5432, p53 := "22", "5432", "53"
	anyV4, docNet, deny := "0.0.0.0/0", "192.0.2.0/24", "deny"

	sshRule, err := e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
		SecurityGroupID: web.ID,
		Direction:       "ingress",
		Protocol:        &tcp,
		Multiport:       &p22,
		RemoteIPPrefix:  &anyV4,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	denyRule, err := e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
		SecurityGroupID: web.ID,
		Direction:       "ingress",
		Protocol:        &udp,
		Multiport:       &p53,
		RemoteIPPrefix:  &docNet,
		Action:          &deny,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	dbRule, err := e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
		SecurityGroupID: db.ID,
		Direction:       "ingress",
		Protocol:        &tcp,
		Multiport:       &p5432,
		RemoteGroupID:   &web.ID,
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	webURN := securityGroupURN(w.Region, w.AccountID, web.ID)
	target := approval.Target{Action: actionDeleteSecGroup, URN: webURN}
	got, err := list(ctx, w, approval.Request{Path: "/v3/" + testProject + "/vpc/security-groups/" + web.ID}, target)
	if err != nil {
		t.Fatal(err)
	}
	// 4 default rules + sshRule + denyRule + dbRule = 7 rules.
	if len(got) != 7 {
		t.Fatalf("got %d entries, want 7: %+v", len(got), got)
	}

	byID := make(map[string]approval.Target, len(got))
	for _, x := range got {
		if x.Action != actionDeleteSecGroupRule || x.Of != webURN || x.Effect != approval.EffectDeleted {
			t.Errorf("unexpected target fields: %+v", x)
		}
		if x.URN != SecurityGroupRuleURN(w.Region, w.AccountID, x.ID) {
			t.Errorf("URN = %q, want %q", x.URN, SecurityGroupRuleURN(w.Region, w.AccountID, x.ID))
		}
		byID[x.ID] = x
	}

	if x := byID[sshRule.ID]; x.Name != "in tcp 22 from 0.0.0.0/0, of group web" || !x.Created.Equal(time.Time(sshRule.CreatedAt)) {
		t.Errorf("sshRule entry = %+v", x)
	}
	if x := byID[denyRule.ID]; x.Name != "in deny udp 53 from 192.0.2.0/24, of group web" {
		t.Errorf("denyRule entry = %+v", x)
	}
	if x := byID[dbRule.ID]; x.Name != "in tcp 5432 from group web, of group database" {
		t.Errorf("dbRule entry = %+v", x)
	}
	var egressNames []string
	for _, r := range web.SecurityGroupRules {
		if r.Direction == "egress" {
			egressNames = append(egressNames, byID[r.ID].Name)
		}
	}
	slices.Sort(egressNames)
	if !slices.Equal(egressNames, []string{"out any to 0.0.0.0/0, of group web", "out any to ::/0, of group web"}) {
		t.Errorf("egress rule names = %v", egressNames)
	}

	// Empty group (all rules deleted) -> approval.Nothing.
	empty := e.mustCreateSecGroup(t, "empty")
	for _, r := range empty.SecurityGroupRules {
		if err := e.svc.DeleteSecurityGroupRule(ctx, testTenant, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	emptyURN := securityGroupURN(w.Region, w.AccountID, empty.ID)
	got, err = list(ctx, w, approval.Request{}, approval.Target{Action: actionDeleteSecGroup, URN: emptyURN})
	if err != nil || !isNothing(got, emptyURN) {
		t.Fatalf("empty group: got %+v, err %v", got, err)
	}

	// Missing group -> nil, nil (so server.gone reports missing).
	missingURN := securityGroupURN(w.Region, w.AccountID, "no-such-group")
	got, err = list(ctx, w, approval.Request{}, approval.Target{Action: actionDeleteSecGroup, URN: missingURN})
	if err != nil || got != nil {
		t.Fatalf("missing group: got %+v, err %v", got, err)
	}

	// Wildcard URN -> unread marker.
	wildURN := securityGroupURN(w.Region, w.AccountID, "*")
	got, err = list(ctx, w, approval.Request{}, approval.Target{Action: actionDeleteSecGroup, URN: wildURN})
	if err != nil || len(got) != 1 || got[0].Action != actionDeleteSecGroupRule || got[0].URN != "" || got[0].Of != wildURN {
		t.Fatalf("wildcard group: got %+v, err %v", got, err)
	}
}

func TestApprovalListerDeleteSecurityGroupPropagatesStoreErrors(t *testing.T) {
	t.Parallel()
	fs := &failingVPCStore{Store: store.NewMemory()}
	e := newEnvWithStore(t, fs)
	ctx := t.Context()
	w := approval.Where{AccountID: "acct-1", Region: testRegion, ProjectID: testProject}
	list := e.svc.ApprovalListers()[actionDeleteSecGroup]

	web := e.mustCreateSecGroup(t, "web")
	db := e.mustCreateSecGroup(t, "database")
	tcp, p5432 := "tcp", "5432"
	if _, err := e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
		SecurityGroupID: db.ID,
		Direction:       "ingress",
		Protocol:        &tcp,
		Multiport:       &p5432,
		RemoteGroupID:   &web.ID,
	}, false); err != nil {
		t.Fatal(err)
	}

	target := approval.Target{Action: actionDeleteSecGroup, URN: securityGroupURN(w.Region, w.AccountID, web.ID)}
	boom := errors.New("store boom")

	for _, tc := range []struct {
		name, op, kind, id string
	}{
		{"target group get", "get", kindSecGroup, web.ID},
		{"rules list", "list", kindSecGroupRule, ""},
		{"referencing group name get", "get", kindSecGroup, db.ID},
	} {
		fs.setFail(tc.op, tc.kind, tc.id, boom)
		got, err := list(ctx, w, approval.Request{}, target)
		fs.setFail("", "", "", nil)
		if !errors.Is(err, boom) || got != nil {
			t.Errorf("%s: got (%+v, %v), want (nil, %v)", tc.name, got, err, boom)
		}
	}
}
