package vpc

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/identity"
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
	if x := byID[dbRule.ID]; x.Name != "in tcp 5432 from group web, of another group, database ("+db.ID+")" {
		t.Errorf("dbRule entry = %+v", x)
	}
	var egressNames []string
	for _, r := range web.SecurityGroupRules {
		if r.Direction == "egress" {
			egressNames = append(egressNames, byID[r.ID].Name)
		}
	}
	slices.Sort(egressNames)
	if !slices.Equal(egressNames, []string{"out any to 0.0.0.0/0, priority 100, of group web", "out any to ::/0, priority 100, of group web"}) {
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
	} {
		fs.setFail(tc.op, tc.kind, tc.id, boom)
		got, err := list(ctx, w, approval.Request{}, target)
		fs.setFail("", "", "", nil)
		if !errors.Is(err, boom) || got != nil {
			t.Errorf("%s: got (%+v, %v), want (nil, %v)", tc.name, got, err, boom)
		}
	}

	// Another group's name is only for display: without it, its ID is shown,
	// and the group can still be deleted.
	fs.setFail("get", kindSecGroup, db.ID, boom)
	defer fs.setFail("", "", "", nil)
	got, err := list(ctx, w, approval.Request{}, target)
	if err != nil || !slices.ContainsFunc(got, func(x approval.Target) bool {
		return x.Name == "in tcp 5432 from group web, of another group, "+db.ID
	}) {
		t.Errorf("without the other group's name: got %+v, err %v", got, err)
	}
	if err := e.svc.DeleteSecurityGroup(ctx, testTenant, web.ID); err != nil {
		t.Errorf("delete without the other group's name: %v", err)
	}
}

// TestSecurityGroupRuleNames: rules that differ look different, also when
// two groups have one name.
func TestSecurityGroupRuleNames(t *testing.T) {
	t.Parallel()
	s := func(v string) *string { return &v }
	c := secGroupCascade{groupID: "g1", labels: map[string]string{"g1": "web", "g2": "web (g2)"}}
	rule := func(change func(*SecurityGroupRule)) SecurityGroupRule {
		r := SecurityGroupRule{SecurityGroupID: "g1", Direction: "ingress", Ethertype: "IPv4", Action: "allow", Priority: 1, Enabled: true, Protocol: s("tcp"), Multiport: s("22")}
		change(&r)
		return r
	}
	for want, r := range map[string]SecurityGroupRule{
		"in tcp 22 from 0.0.0.0/0, of group web":                        rule(func(*SecurityGroupRule) {}),
		"in tcp 22 from 0.0.0.0/0, priority 50, disabled, of group web": rule(func(r *SecurityGroupRule) { r.Priority, r.Enabled = 50, false }),
		"in tcp 22 from ::/0, of group web":                             rule(func(r *SecurityGroupRule) { r.Ethertype = "IPv6" }),
		"in tcp 22 from group web, of group web":                        rule(func(r *SecurityGroupRule) { r.RemoteGroupID = s("g1") }),
		"in ipv6 tcp 22 from group web, of group web":                   rule(func(r *SecurityGroupRule) { r.RemoteGroupID, r.Ethertype = s("g1"), "IPv6" }),
		"in tcp 22 from group web (g2), of group web":                   rule(func(r *SecurityGroupRule) { r.RemoteGroupID = s("g2") }),
		"in tcp 22 from group web, of another group, web (g2)":          rule(func(r *SecurityGroupRule) { r.SecurityGroupID, r.RemoteGroupID = "g2", s("g1") }),
		"out deny any to address group a1, of group web": rule(func(r *SecurityGroupRule) {
			r.Direction, r.Action, r.Protocol, r.Multiport, r.RemoteAddressGroupID = "egress", "deny", nil, nil, s("a1")
		}),
	} {
		if got := c.ruleName(r); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func confirmContext(t *testing.T, ruleAction string) (context.Context, *approval.Store, *approval.Call) {
	t.Helper()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + ruleAction + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	noopRecord := func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil }
	st := approval.NewStore(time.Now, approval.DefaultLimits, noopRecord)
	call := approval.NewCall(approval.CallOptions{
		Store:     st,
		Rules:     rules,
		Principal: identity.Principal{AccountID: "acct-1", UserID: "u-1"},
		Request:   approval.Request{Identity: approval.Identity{AccountID: "acct-1", UserID: "u-1", RootKey: "k-1"}},
		Describe:  func(_ context.Context, ts []approval.Target) ([]approval.Target, error) { return ts, nil },
	})
	return approval.With(t.Context(), call), st, call
}

func isApprovalNeeded(err error) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Code == approval.CodeNeeded
}

func TestConfirmDeleteSecurityGroupUnderLockBeforeWrites(t *testing.T) {
	t.Parallel()

	t.Run("refused delete leaves group and all rules intact", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		ctx := t.Context()
		web := e.mustCreateSecGroup(t, "web")
		db := e.mustCreateSecGroup(t, "database")
		tcp, p5432 := "tcp", "5432"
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

		cctx, _, _ := confirmContext(t, actionDeleteSecGroupRule)
		err = e.svc.DeleteSecurityGroup(cctx, testTenant, web.ID)
		if !isApprovalNeeded(err) {
			t.Fatalf("DeleteSecurityGroup = %v, want 0901", err)
		}
		if _, err := e.svc.GetSecurityGroup(ctx, testTenant, web.ID); err != nil {
			t.Fatalf("security group deleted despite refusal: %v", err)
		}
		if _, err := e.svc.GetSecurityGroupRule(ctx, testTenant, dbRule.ID); err != nil {
			t.Fatalf("referencing rule deleted despite refusal: %v", err)
		}
		rules, err := e.svc.ListSecurityGroupRules(ctx, testTenant, ListSecurityGroupRulesFilter{SecurityGroupIDs: []string{web.ID}})
		if err != nil || len(rules) != 4 {
			t.Fatalf("web rules after refusal = %d (err %v), want 4", len(rules), err)
		}
	})

	t.Run("default group conflict happens before Confirm", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		groups, err := e.svc.ListSecurityGroups(t.Context(), testTenant, ListSecurityGroupsFilter{Names: []string{defaultSecGroupName}})
		if err != nil || len(groups) != 1 {
			t.Fatalf("default group lookup: %v, %v", groups, err)
		}
		cctx, _, _ := confirmContext(t, actionDeleteSecGroupRule)
		err = e.svc.DeleteSecurityGroup(cctx, testTenant, groups[0].ID)
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != "VPC.9902" {
			t.Fatalf("DeleteSecurityGroup(default) = %v, want VPC.9902 before Confirm", err)
		}
	})

	t.Run("mid-delete store error returns error", func(t *testing.T) {
		t.Parallel()
		fs := &failingVPCStore{Store: store.NewMemory()}
		e := newEnvWithStore(t, fs)
		ctx := t.Context()
		web := e.mustCreateSecGroup(t, "web-err")

		boom := errors.New("delete boom")
		fs.setFail("delete", kindSecGroup, web.ID, boom)
		err := e.svc.DeleteSecurityGroup(ctx, testTenant, web.ID)
		fs.setFail("", "", "", nil)
		if !errors.Is(err, boom) {
			t.Fatalf("DeleteSecurityGroup with failing group delete = %v, want %v", err, boom)
		}
		if _, err := e.svc.GetSecurityGroup(ctx, testTenant, web.ID); err != nil {
			t.Fatalf("group should still exist after failed delete: %v", err)
		}
	})
}

func TestDeleteSecurityGroupConfirmRace(t *testing.T) {
	t.Parallel()

	t.Run("rule added after approval triggers new 0901 under lock", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		ctx := t.Context()
		web := e.mustCreateSecGroup(t, "web")
		db := e.mustCreateSecGroup(t, "database")

		w := approval.Where{AccountID: "", Region: testRegion, ProjectID: testProject}
		webURN := securityGroupURN(w.Region, w.AccountID, web.ID)
		initial, err := e.svc.secGroupCascadeOf(ctx, testTenant, web.ID)
		if err != nil {
			t.Fatal(err)
		}

		rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + actionDeleteSecGroupRule + `"]}]}`))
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
				Dependents: func(_ context.Context, _ approval.Request, target approval.Target) ([]approval.Target, error) {
					return initial.entries(w, target.URN), nil
				},
			})
		}

		// Gate sees the initial 4 rules and creates a pending approval.
		call1 := newCall()
		id1, err := call1.Allow(ctx, approval.Check{Action: actions.MustLookup(actionDeleteSecGroup), URNs: []string{webURN}})
		if !isApprovalNeeded(err) || id1 == "" {
			t.Fatalf("first Allow = (%q, %v), want 0901", id1, err)
		}
		ap, ok := st.Get(id1)
		if !ok {
			t.Fatalf("approval %s not found", id1)
		}
		if _, err := st.Decide(ctx, id1, approval.SetHash(ap.Targets), true, approval.Administrator, approval.Asker{}); err != nil {
			t.Fatal(err)
		}

		// Retry passes gate using the stale initial set, then a rule is added before handler runs.
		call2 := newCall()
		if _, err := call2.Allow(ctx, approval.Check{Action: actions.MustLookup(actionDeleteSecGroup), URNs: []string{webURN}}); err != nil {
			t.Fatalf("approved Allow = %v", err)
		}

		tcp, p5432 := "tcp", "5432"
		lateRule, err := e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
			SecurityGroupID: db.ID,
			Direction:       "ingress",
			Protocol:        &tcp,
			Multiport:       &p5432,
			RemoteGroupID:   &web.ID,
		}, false)
		if err != nil {
			t.Fatal(err)
		}

		err = e.svc.DeleteSecurityGroup(approval.With(ctx, call2), testTenant, web.ID)
		if !isApprovalNeeded(err) {
			t.Fatalf("DeleteSecurityGroup with late rule = %v, want new 0901", err)
		}
		if _, err := e.svc.GetSecurityGroup(ctx, testTenant, web.ID); err != nil {
			t.Fatalf("web group deleted despite late rule: %v", err)
		}
		if _, err := e.svc.GetSecurityGroupRule(ctx, testTenant, lateRule.ID); err != nil {
			t.Fatalf("late rule deleted despite refusal: %v", err)
		}
	})

	t.Run("concurrent rule adds, lister reads and delete", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		ctx := t.Context()
		web := e.mustCreateSecGroup(t, "web-race")
		db := e.mustCreateSecGroup(t, "db-race")
		w := approval.Where{AccountID: "acct-1", Region: testRegion, ProjectID: testProject}
		list := e.svc.ApprovalListers()[actionDeleteSecGroup]
		target := approval.Target{Action: actionDeleteSecGroup, URN: securityGroupURN(w.Region, w.AccountID, web.ID)}

		var wg sync.WaitGroup
		tcp := "tcp"
		for i := range 8 {
			port := string(rune('0'+i)) + "000"
			if i == 0 {
				port = "9000"
			}
			wg.Add(1)
			go func(p string) {
				defer wg.Done()
				_, _ = e.svc.CreateSecurityGroupRule(ctx, testTenant, CreateSecurityGroupRuleOption{
					SecurityGroupID: db.ID,
					Direction:       "ingress",
					Protocol:        &tcp,
					Multiport:       &p,
					RemoteGroupID:   &web.ID,
				}, false)
			}(port)
		}
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = list(ctx, w, approval.Request{}, target)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = e.svc.DeleteSecurityGroup(ctx, testTenant, web.ID)
		}()
		wg.Wait()
	})
}
