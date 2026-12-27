package ecs

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/evs"
)

const actionDeleteServers = "ecs:cloudServers:deleteServers"

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{actionDeleteServers: s.listServerDelete}
}

// listServerDelete lists the disks, snapshots, EIPs and bandwidths that go
// with one of the servers.
func (s *Service) listServerDelete(ctx context.Context, w approval.Where, r approval.Request, target approval.Target) ([]approval.Target, error) {
	var req deleteServersRequest
	if err := json.NewDecoder(bytes.NewReader(r.Body)).Decode(&req); err != nil {
		return nil, err
	}
	t := Tenant{Region: w.Region, ProjectID: w.ProjectID}
	u, _ := authz.ParseURN(target.URN)
	srv, err := s.GetServer(ctx, t, u.Path)
	if isAPIError(err) {
		return nil, nil // the handler refuses the call
	}
	if err != nil {
		return nil, err
	}
	set, err := s.setOf(ctx, t, srv, refIDs(req.Servers), req.DeletePublicIP, req.DeleteVolume)
	return approval.Listed(target, set.entries(w, target.URN)), err
}

// deleteSet is what goes with one server.
type deleteSet struct {
	disks evs.ServerSet
	eips  eip.ServerSet
}

// setOf works out what deleting srv, in a call that deletes all of ids,
// destroys now. It takes no lock, as listers must not.
func (s *Service) setOf(ctx context.Context, t Tenant, srv Server, ids []string, publicIP, volume bool) (deleteSet, error) {
	var set deleteSet
	var err error
	if set.disks, err = s.volumes.SetOfServer(ctx, t.evs(), srv.ID, ids, volume); err != nil || s.eips == nil {
		return set, err
	}
	set.eips, err = s.eips.SetOfPorts(ctx, t.vpc(), serverPortIDs(srv), publicIP)
	return set, err
}

func (d deleteSet) entries(w approval.Where, of string) []approval.Target {
	return append(d.disks.Entries(w, of), d.eips.Entries(w, of)...)
}

func (d deleteSet) pinned() *PinnedDelete {
	ips := d.eips.Pinned()
	return &PinnedDelete{Volumes: d.disks.Volumes(), Snapshots: d.disks.Snapshots(), EIPs: ips.EIPs, Bandwidths: ips.Bandwidths}
}

// disks and eips are p for the services that own them; nil stays nil.
func (p *PinnedDelete) disks() *evs.Pinned {
	if p == nil {
		return nil
	}
	return &evs.Pinned{Volumes: p.Volumes, Snapshots: p.Snapshots}
}

func (p *PinnedDelete) eips() *eip.Pinned {
	if p == nil {
		return nil
	}
	return &eip.Pinned{EIPs: p.EIPs, Bandwidths: p.Bandwidths}
}
