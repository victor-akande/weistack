package ecs

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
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
