package eip

import (
	"testing"
)

// A server's delete releases the EIPs it was accepted with, and no other.
// An EIP that has come to have a bandwidth of its own is only unbound, as
// that would go too.
func TestPortsRemovedReleasesOnlyTheListedSet(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		only func(pip publicIP) *Pinned
		gone bool
	}{
		"from before there was a set": {func(publicIP) *Pinned { return nil }, true},
		"all of it":                   {func(p publicIP) *Pinned { return &Pinned{EIPs: []string{p.ID}, Bandwidths: []string{p.BandwidthID}} }, true},
		"an empty set":                {func(publicIP) *Pinned { return &Pinned{} }, false},
		"another EIP":                 {func(p publicIP) *Pinned { return &Pinned{Bandwidths: []string{p.BandwidthID}} }, false},
		"another bandwidth":           {func(p publicIP) *Pinned { return &Pinned{EIPs: []string{p.ID}} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			e := newPIPEnv(t)
			if _, err := e.svc.AttachToServer(ctx, pipTestTenant, pipPortID1, "s1", ServerIP{Type: "5_bgp", ShareType: ShareTypePer, Size: 5}); err != nil {
				t.Fatal(err)
			}
			e.settle(t)
			pips, err := e.svc.publicips(pipTestTenant).List(ctx, nil)
			if err != nil || len(pips) != 1 {
				t.Fatalf("%+v, %v", pips, err)
			}
			e.svc.PortsRemoved(ctx, pipTestTenant, []string{pipPortID1}, true, tt.only(pips[0]))

			left, err := e.svc.publicips(pipTestTenant).List(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			bws, err := e.svc.bandwidths(pipTestTenant).List(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tt.gone != (len(left) == 0) || tt.gone != (len(bws) == 0) {
				t.Fatalf("left: %+v and %+v", left, bws)
			}
			if !tt.gone && (left[0].PortID != "" || left[0].Status != StatusDown) {
				t.Errorf("it is still bound: %+v", left[0])
			}
		})
	}
}

// An EIP of a load balancer never goes with a server's port.
func TestSetOfPortsLeavesLoadBalancers(t *testing.T) {
	t.Parallel()
	e := newPIPEnv(t)
	for id, lb := range map[string]string{"server's": "", "balancer's": "lb"} {
		if err := e.svc.publicips(pipTestTenant).Create(t.Context(), id, publicIP{ID: id, PortID: "port", ELBLoadBalancerID: lb}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := e.svc.SetOfPorts(t.Context(), pipTestTenant, []string{"port"}, true)
	if err != nil || len(g.gone) != 1 || g.gone[0].ID != "server's" {
		t.Errorf("%+v, %v; want only the server's", g, err)
	}
}
