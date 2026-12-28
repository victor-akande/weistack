package ecs

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// A delete stores what it may destroy when it is accepted, and destroys
// that and no more, also when it is resumed. A record of an older release
// has no such set, and its delete does what its two fields say.
func TestDeleteDestroysOnlyTheListedSet(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		record func(*Server)
		gone   bool
	}{
		"as accepted":             {func(*Server) {}, true},
		"of an older release":     {func(srv *Server) { srv.PinnedDelete = nil }, true},
		"with nothing in the set": {func(srv *Server) { srv.PinnedDelete = &PinnedDelete{} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
			id := e.mustServer(t, n, "publicip", `{"eip": {"iptype": "5_bgp", "bandwidth": {"size": 5, "sharetype": "PER"}}}`)
			disks, err := e.volumes.DisksOf(t.Context(), testTenant.evs(), id)
			if err != nil || len(disks) != 1 {
				t.Fatalf("%+v, %v", disks, err)
			}
			if code, out := e.call(t, http.MethodPost, serversPath+"/delete", `{"servers":[{"id":"`+id+`"}],"delete_publicip":true,"delete_volume":true}`); code != http.StatusOK {
				t.Fatalf("delete: %d %s", code, out)
			}
			srv, err := e.svc.servers(testTenant).Update(t.Context(), id, func(srv *Server) error {
				if p := srv.PinnedDelete; p == nil || len(p.Volumes) != 1 || len(p.EIPs) != 1 || len(p.Bandwidths) != 1 || p.Snapshots == nil {
					t.Errorf("stored: %+v", p)
				}
				tt.record(srv)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := json.Marshal(srv); err != nil || bytes.Contains(raw, []byte("pinned_delete")) != (srv.PinnedDelete != nil) {
				t.Errorf("the record %s, %v", raw, err)
			}
			e.engine.CancelAll()
			if err := e.svc.Resume(t.Context()); err != nil {
				t.Fatal(err)
			}
			e.settle(t)

			if _, err := e.svc.servers(testTenant).Get(t.Context(), id); err == nil {
				t.Error("the server is still there")
			}
			if _, left := e.getEVSVolumeStatus(t, disks[0].VolumeID); left == tt.gone {
				t.Errorf("the disk is left: %v", left)
			}
			if c, err := e.eips.CountPublicIPs(t.Context(), testTenant.vpc()); err != nil || (c == 0) != tt.gone {
				t.Errorf("%d EIPs are left, %v", c, err)
			}
		})
	}
}

// A disk that is being detached is not the server's any more.
func TestDeleteLeavesADiskThatIsBeingDetached(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.mustServer(t, e.mustNetwork(t, testTenant, "192.168.1.0/24"))
	disk := e.seedVolume(t, "", "ap-southeast-1a", 20, false)
	if _, err := e.svc.attachVolume(t.Context(), testTenant, id, disk, "", false); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if _, err := e.svc.detachVolume(t.Context(), testTenant, id, disk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.deleteServers(t.Context(), testTenant, []string{id}, false, true); err != nil {
		t.Fatal(err)
	}
	if srv, err := e.svc.GetServer(t.Context(), testTenant, id); err != nil || slices.Contains(srv.PinnedDelete.Volumes, disk) {
		t.Errorf("%+v, %v", srv.PinnedDelete, err)
	}
	e.settle(t)
	if status, ok := e.getEVSVolumeStatus(t, disk); !ok || status != "available" {
		t.Errorf("the disk is %q, %v", status, ok)
	}
}

// A delete that failed leaves no set behind.
func TestFailedDeleteForgetsItsSet(t *testing.T) {
	t.Parallel()
	e := newEnvOpts(t, store.NewMemory(), "", Quota{}, failKind(taskServerDelete))
	id := e.mustServer(t, e.mustNetwork(t, testTenant, "192.168.1.0/24"))
	if _, err := e.svc.DeleteServers(t.Context(), testTenant, []string{id}); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if srv, err := e.svc.GetServer(t.Context(), testTenant, id); err != nil || srv.Status != StatusError || srv.PinnedDelete != nil {
		t.Errorf("%+v, %v", srv, err)
	}
}

// A create that is refused for a quota makes nothing, with or without rules.
func TestCreateOverQuotaMakesNothing(t *testing.T) {
	t.Parallel()
	const allowed = 1
	e := newEnvFull(t, store.NewMemory(), "", Quota{Servers: allowed})
	keys := &lazyKeys{}
	e.svc.keys = keys
	opt := e.optionWithoutGroups(t)
	opt.RootVolume.Metadata = &VolumeMetadata{Encrypted: "1"}
	opt.DataVolumes = append(opt.DataVolumes, CreateVolume{VolumeType: "SSD", Size: ptr(minDataGB), Metadata: opt.RootVolume.Metadata})
	over := allowed + 1
	opt.Count = &over
	if _, _, err := e.svc.CreateServers(t.Context(), testTenant, opt); !isAPIError(err) {
		t.Fatalf("%v, want a refusal", err)
	}
	groups, err := e.network.DefaultSecurityGroups(t.Context(), testTenant.vpc())
	if err != nil || len(groups) != 0 || keys.made {
		t.Errorf("refused, and it made the groups %+v and a key: %v (%v)", groups, keys.made, err)
	}
	opt.Count = nil
	_, ids, err := e.svc.CreateServers(t.Context(), testTenant, opt)
	if err != nil {
		t.Fatal(err)
	}
	disks, err := e.volumes.DisksOf(t.Context(), testTenant.evs(), ids[0])
	if err != nil || len(disks) != 2 {
		t.Fatalf("%+v %v", disks, err)
	}
	for _, d := range disks {
		if d.KMSKeyID != "evs-default-key" {
			t.Errorf("the disk's key is %q", d.KMSKeyID)
		}
	}
}

// optionWithoutGroups is a create in a project that has no security group.
func (e *env) optionWithoutGroups(t *testing.T) CreateServerOption {
	t.Helper()
	v, err := e.network.CreateVPC(t.Context(), testTenant.vpc(), vpc.CreateVPCOption{CIDR: ptr("192.168.0.0/16")})
	if err != nil {
		t.Fatal(err)
	}
	sn, err := e.network.CreateSubnet(t.Context(), testTenant.vpc(), vpc.CreateSubnetOption{Name: "s", CIDR: "192.168.1.0/24", GatewayIP: "192.168.1.1", VPCID: v.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	var req createServersRequest
	if err := json.Unmarshal([]byte(network{vpcID: v.ID, subnetID: sn.ID}.serverBody()), &req); err != nil {
		t.Fatal(err)
	}
	return *req.Server
}

// listStore calls onList, once, after the security groups were listed.
type listStore struct {
	store.Store
	onList func()
}

func (s *listStore) List(ctx context.Context, sc store.Scope) ([]store.Record, error) {
	recs, err := s.Store.List(ctx, sc)
	if f := s.onList; f != nil && sc.Kind == "vpc.secgroup" {
		s.onList = nil
		f()
	}
	return recs, err
}

// A person approved that the call makes the default group. One that another
// call makes in the meantime needs a new answer.
func TestCreateConfirmsAGroupThatItDidNotMake(t *testing.T) {
	t.Parallel()
	st := &listStore{Store: store.NewMemory()}
	e := newEnvWith(t, st, "")
	opt := e.optionWithoutGroups(t)
	body, err := json.Marshal(createServersRequest{Server: &opt})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + actionCreateServers + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	approvals := approval.NewStore(e.clock.Now, approval.DefaultLimits, func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil })
	w := approval.Where{Region: testRegion, ProjectID: testProject}
	// create sends the call through the gate and, if that lets it, on to the
	// handler. It returns the approval that it asks for, if any.
	create := func(meanwhile func()) (*approval.Approval, error) {
		t.Helper()
		call := approval.NewCall(approval.CallOptions{
			Store: approvals, Rules: rules,
			Request:  approval.Request{Identity: approval.Identity{RootKey: "k"}, Body: body},
			Describe: func(_ context.Context, ts []approval.Target) ([]approval.Target, error) { return ts, nil },
			Dependents: func(ctx context.Context, r approval.Request, x approval.Target) ([]approval.Target, error) {
				return e.svc.listServerCreate(ctx, w, r, x)
			},
		})
		_, err := call.Allow(t.Context(), approval.Check{Action: actions.MustLookup(actionCreateServers)})
		if err == nil {
			st.onList = meanwhile
			_, _, err = e.svc.CreateServers(approval.With(t.Context(), call), testTenant, opt)
		}
		if err == nil {
			return nil, nil
		}
		for _, a := range approvals.List() {
			if a.State == approval.Pending {
				return &a, err
			}
		}
		return nil, err
	}
	approve := func(a *approval.Approval, err error) {
		t.Helper()
		if a == nil || err == nil || !strings.Contains(err.Error(), approval.CodeNeeded) {
			t.Fatalf("%+v %v, want %s", a, err, approval.CodeNeeded)
		}
		if n, err := e.svc.servers(testTenant).List(t.Context(), nil); err != nil || len(n) != 0 {
			t.Fatalf("held back, and there are servers: %+v %v", n, err)
		}
		if _, err := approvals.Decide(t.Context(), a.ID, approval.SetHash(a.Targets), true, approval.HowAdministrator, approval.Asker{}); err != nil {
			t.Fatal(err)
		}
	}

	approve(create(nil))
	var theirs []vpc.SecurityGroup
	a, err := create(func() {
		var err error
		if theirs, err = e.network.ListSecurityGroups(t.Context(), testTenant.vpc(), vpc.ListSecurityGroupsFilter{}); err != nil {
			t.Fatal(err)
		}
	})
	approve(a, err)
	if len(theirs) != 1 || !slices.ContainsFunc(a.Targets, func(x approval.Target) bool { return x.ID == theirs[0].ID }) {
		t.Errorf("the group %+v is not shown: %+v", theirs, a.Targets)
	}
	if _, err := create(nil); err != nil {
		t.Errorf("approved: %v", err)
	}
}
