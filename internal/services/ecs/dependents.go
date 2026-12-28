package ecs

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/evs"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

const (
	actionCreateServers = "ecs:cloudServers:createServers"
	actionDeleteServers = "ecs:cloudServers:deleteServers"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionCreateServers: s.listServerCreate,
		actionDeleteServers: s.listServerDelete,
	}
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

// reads decodes a body as the handler does.
func reads(body []byte, dst any) bool {
	return json.NewDecoder(bytes.NewReader(body)).Decode(dst) == nil
}

// listServerCreate lists what new servers get that exists already, and is
// not named by its ID in the request: see createEntries.
func (s *Service) listServerCreate(ctx context.Context, w approval.Where, r approval.Request, target approval.Target) ([]approval.Target, error) {
	var req createServersRequest
	if !reads(r.Body, &req) {
		return []approval.Target{{Of: target.URN}}, nil // not what the handler reads
	}
	if req.Server == nil {
		return approval.Nothing(target), nil // the handler refuses the call
	}
	var ip *eip.ServerIP
	if s.eips != nil {
		var err error
		ip, err = serverIP(req.Server.PublicIP)
		if isAPIError(err) {
			return approval.Nothing(target), nil // as above
		}
		if err != nil {
			return nil, err
		}
	}
	t := Tenant{Region: w.Region, ProjectID: w.ProjectID}
	gets, err := s.serverGets(ctx, t, *req.Server, ip)
	if err != nil {
		return nil, err
	}
	found, err := s.createEntries(ctx, w, gets, target.URN)
	return approval.Listed(target, found), err
}

// serverGets is what new servers get that the request does not name by an
// ID.
type serverGets struct {
	keyName string // of the key pair
	ip      *eip.ServerIP
	// defaultGroup is set when they get the default security group. That is
	// groups, or the one that the call makes when there is none.
	defaultGroup bool
	groups       []vpc.SecurityGroup
	newKey       bool // the call makes the evs/default key
}

// serverGets looks up what opt gets now. It takes no lock and makes nothing.
func (s *Service) serverGets(ctx context.Context, t Tenant, opt CreateServerOption, ip *eip.ServerIP) (serverGets, error) {
	g := serverGets{keyName: opt.KeyName, ip: ip, defaultGroup: len(opt.SecurityGroups) == 0}
	var err error
	if g.defaultGroup {
		if g.groups, err = s.network.DefaultSecurityGroups(ctx, t.vpc()); err != nil {
			return g, err
		}
	}
	g.newKey, err = s.makesKey(ctx, t, opt)
	return g, err
}

// createEntries are the key pair, which the request names by its name, the
// EIP or shared bandwidth, the default security group, if the servers get
// that one, and the KMS key that the call makes. All else that a request
// can name has an ID that is never given twice, and is in the body that a
// person sees. It takes no lock.
func (s *Service) createEntries(ctx context.Context, w approval.Where, gets serverGets, of string) ([]approval.Target, error) {
	var out []approval.Target
	if gets.keyName != "" {
		key, ok := approval.Target{}, false
		if s.keypairs != nil {
			var err error
			if key, ok, err = s.keypairs.KeyPairEntry(ctx, w, gets.keyName, of); err != nil {
				return nil, err
			}
		}
		if !ok {
			key = approval.Target{Of: of} // it cannot be approved
		}
		out = append(out, key)
	}
	if gets.ip != nil {
		ips, err := s.eips.ServerIPEntries(ctx, w, *gets.ip, of)
		if err != nil {
			return nil, err
		}
		out = append(out, ips...)
	}
	for _, g := range gets.groups {
		out = append(out, approval.Target{
			URN: vpc.SecurityGroupURN(w.Region, w.AccountID, g.ID), Of: of, Effect: approval.EffectUses, ID: g.ID,
		})
	}
	if gets.defaultGroup && len(gets.groups) == 0 {
		out = append(out, approval.Target{
			Of: of, Effect: approval.EffectCreated, Hash: approval.HashOf("default"), Name: "security group default, the first of the project",
		})
	}
	if gets.newKey {
		out = append(out, approval.Target{
			Of: of, Effect: approval.EffectCreated, Hash: approval.HashOf("evs/default"), Name: "KMS key evs/default, for encrypted disks",
		})
	}
	return out, nil
}

// confirmCreate is called with s.mu held, before the first write. Only
// after the call was confirmed does it make the default security group and
// the default KMS key, where p needs them, and puts them in p.
func (s *Service) confirmCreate(ctx context.Context, t Tenant, p *plan) error {
	gets, err := s.serverGets(ctx, t, p.opt, p.publicIP)
	if err != nil {
		return err
	}
	confirm := func() error {
		entries, err := s.createEntries(ctx, authz.Where(ctx, t.Region, t.ProjectID), gets, "")
		if err != nil {
			return err
		}
		return approval.Confirm(ctx, actionCreateServers, []string{""}, entries)
	}
	if err := confirm(); err != nil {
		return err
	}
	if gets.defaultGroup {
		if len(gets.groups) == 0 {
			var made bool
			if gets.groups, made, err = s.network.EnsureDefaultSecurityGroup(ctx, t.vpc()); err != nil {
				return err
			}
			if !made { // another call did, since: it is not what was confirmed
				if err := confirm(); err != nil {
					return err
				}
			}
		}
		for _, g := range gets.groups {
			p.groups = append(p.groups, g.ID)
		}
	}
	if p.rootKey != keyToMake && !slices.Contains(p.dataKeys, keyToMake) {
		return nil
	}
	made, err := s.checkKey(ctx, t, "")
	if err != nil {
		return err
	}
	if p.rootKey == keyToMake {
		p.rootKey = made
	}
	for i, k := range p.dataKeys {
		if k == keyToMake {
			p.dataKeys[i] = made
		}
	}
	return nil
}
