package evs

import (
	"slices"
	"testing"
)

// A server's delete deletes the disks and snapshots it was accepted with,
// and no other: a disk that is not in the set, or that has a snapshot
// which is not, is detached.
func TestDeleteDestroysOnlyTheListedSet(t *testing.T) {
	t.Parallel()
	const server = "server-1"
	tenant := Tenant{Region: "ap-southeast-1", ProjectID: project}
	for name, tt := range map[string]struct {
		only func(system, data, snap string) *Pinned
		left func(system, data string) []string
	}{
		"from before there was a set": {
			func(_, _, _ string) *Pinned { return nil }, func(_, _ string) []string { return nil },
		},
		"an empty set": {
			func(_, _, _ string) *Pinned { return &Pinned{} }, func(system, data string) []string { return []string{system, data} },
		},
		"all of it": {
			func(system, data, snap string) *Pinned {
				return &Pinned{Volumes: []string{system, data}, Snapshots: []string{snap}}
			}, func(_, _ string) []string { return nil },
		},
		"without the data disk": {
			func(system, _, snap string) *Pinned {
				return &Pinned{Volumes: []string{system}, Snapshots: []string{snap}}
			}, func(_, data string) []string { return []string{data} },
		},
		"without the snapshot": {
			func(system, data, _ string) *Pinned { return &Pinned{Volumes: []string{system, data}} },
			func(system, _ string) []string { return []string{system} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			e := newTestEnv(t, nil, nil)
			if err := e.svc.CreateForServer(ctx, tenant, ServerDisks{
				ServerID: server, AvailabilityZone: "ap-southeast-1a",
				Root: NewDisk{Type: "SSD", SizeGB: 40}, Data: []NewDisk{{Type: "SSD", SizeGB: 10}},
			}); err != nil {
				t.Fatal(err)
			}
			disks, err := e.svc.DisksOf(ctx, tenant, server)
			if err != nil || len(disks) != 2 {
				t.Fatalf("%+v, %v", disks, err)
			}
			system, data := disks[0].VolumeID, disks[1].VolumeID
			if err := e.svc.snapshots(tenant).Create(ctx, "snap", snapshot{ID: "snap", VolumeID: system}); err != nil {
				t.Fatal(err)
			}

			if err := e.svc.ServerDeleted(ctx, tenant, server, true, tt.only(system, data, "snap")); err != nil {
				t.Fatal(err)
			}
			vols, err := e.svc.volumes(tenant).List(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, v := range vols {
				got = append(got, v.ID)
				if v.Status != statusAvailable || len(v.Attachments) != 0 {
					t.Errorf("%s is %s, on %v", v.ID, v.Status, v.Attachments)
				}
			}
			want := tt.left(system, data)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("the disks %v are left, want %v", got, want)
			}
			snaps, err := e.svc.snapshots(tenant).List(ctx, nil)
			if err != nil || (len(snaps) == 1) != slices.Contains(want, system) {
				t.Errorf("the snapshots %v are left, %v", snaps, err)
			}
		})
	}
}

// A disk that a server outside the call has too is not one that goes.
func TestSetOfServerLeavesSharedDisks(t *testing.T) {
	t.Parallel()
	ctx, tenant := t.Context(), Tenant{Region: "ap-southeast-1", ProjectID: project}
	e := newTestEnv(t, nil, nil)
	if err := e.svc.volumes(tenant).Create(ctx, "disk", volume{ID: "disk", Attachments: []attachment{{ServerID: "a"}, {ServerID: "b"}}}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		with []string
		want int
	}{{[]string{"a"}, 0}, {[]string{"a", "b"}, 1}} {
		if g, err := e.svc.SetOfServer(ctx, tenant, "a", tt.with, true); err != nil || len(g.gone) != tt.want {
			t.Errorf("deleting %v: %+v, %v; want %d disks", tt.with, g, err, tt.want)
		}
	}
}
