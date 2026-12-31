package eip

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// The actions that listers know. attachAction is in entries.go.
const (
	actionCreate          = "eip:publicIps:create"
	actionUpdate          = "eip:publicIps:update"
	actionDelete          = "eip:publicIps:delete"
	actionRelease         = "eip:publicIps:disassociateInstance"
	actionInsert          = "eip:bandwidths:insertPublicIps"
	actionDeleteBandwidth = "eip:bandwidths:delete"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionCreate: s.listCreate,
		actionUpdate: s.listUpdate,
		actionDelete: s.listDelete,
		actionInsert: s.listInsert,
	}
}

func tenantOf(w approval.Where) Tenant { return Tenant{Region: w.Region, ProjectID: w.ProjectID} }

// unread stands for a body that is not what the handler reads: it makes
// the call one that cannot be approved.
func unread(of string, actions ...string) []approval.Target {
	out := make([]approval.Target, len(actions))
	for i, a := range actions {
		out[i] = approval.Target{Action: a, Of: of}
	}
	return out
}

// reads decodes a body as the handler does. The handler refuses one that
// it cannot read.
func reads(body []byte, dst any) bool {
	return json.NewDecoder(bytes.NewReader(body)).Decode(dst) == nil
}

// listDelete lists the bandwidth that is only this EIP's.
func (s *Service) listDelete(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	bws, err := s.dedicatedByID(ctx, tenantOf(w), u.Path)
	return approval.Listed(t, bandwidthEntries(w, bws, t.URN)), err
}

// listInsert lists the bandwidths that the EIPs have now, which go when
// the EIPs join a shared one.
func (s *Service) listInsert(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var req addPublicIPsIntoSharedBandwidthRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionDeleteBandwidth), nil
	}
	if req.Bandwidth == nil {
		return approval.Nothing(t), nil
	}
	ids := make([]string, len(req.Bandwidth.PublicIPInfo))
	for i, info := range req.Bandwidth.PublicIPInfo {
		ids[i] = info.PublicIPID
	}
	bws, err := s.dedicatedByID(ctx, tenantOf(w), ids...)
	return approval.Listed(t, bandwidthEntries(w, bws, t.URN)), err
}

// listCreate lists the port that a new EIP is bound to, and the shared
// bandwidth that it joins.
func (s *Service) listCreate(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var req createPublicIPRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, attachAction, actionInsert), nil
	}
	var out []approval.Target
	if req.PublicIP != nil && req.PublicIP.PortID != nil && *req.PublicIP.PortID != "" {
		port, ok, err := s.ports.Port(ctx, tenantOf(w), *req.PublicIP.PortID)
		switch {
		case err != nil:
			return nil, err
		case ok:
			out = portEntries(w, port.ID, port.DeviceID, t.URN)
		default:
			out = unread(t.URN, attachAction) // there is no such port
		}
	}
	return approval.Listed(t, append(out, joinEntries(w, req.Bandwidth, t.URN)...)), nil
}

// portEntries are for an EIP that does not exist yet and goes to a port.
// Its URN is that of any, the hash stands for the port, and the name is
// the server that has it.
func portEntries(w approval.Where, portID, deviceID, of string) []approval.Target {
	if portID == "" {
		return nil
	}
	return []approval.Target{{
		Action: attachAction, URN: PublicIPURN(w.Region, w.AccountID, "*"), Of: of, Effect: approval.EffectAttached,
		Hash: approval.HashOf(portID), ID: portID, Name: "server " + cmp.Or(deviceID, "of port "+portID),
	}}
}

// joinEntries are for an EIP that does not exist yet: the shared bandwidth
// that it joins, if any.
func joinEntries(w approval.Where, bw *createPublicIPBandwidthOption, of string) []approval.Target {
	if bw == nil || bw.ShareType != ShareTypeWhole || bw.ID == nil {
		return nil
	}
	return []approval.Target{{
		Action: actionInsert, URN: BandwidthURN(w.Region, w.AccountID, *bw.ID), Of: of, Effect: approval.EffectUses,
	}}
}

// listUpdate says whether an update binds the EIP or lets go of it, as
// each version of the API reads it.
func (s *Service) listUpdate(ctx context.Context, _ approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	binds, unbinds := false, false
	if rc := chi.RouteContext(ctx); rc != nil && strings.Contains(rc.RoutePattern(), "/eip/publicips/") {
		var req updatePublicIPV3Request
		if !reads(r.Body, &req) {
			return unread(t.URN, attachAction, actionRelease), nil
		}
		if req.PublicIP != nil {
			spec := req.PublicIP.spec()
			binds, unbinds = spec.binds(), spec.unbinds()
		}
	} else {
		var req updatePublicIPRequest
		if !reads(r.Body, &req) {
			return unread(t.URN, attachAction, actionRelease), nil
		}
		if req.PublicIP != nil {
			spec := req.PublicIP.spec()
			binds, unbinds = spec.binds(), spec.unbinds()
		}
	}
	return approval.Listed(t, updateEntries(binds, unbinds, t.URN)), nil
}

// updateEntries has the EIP itself, by what the update does to it.
func updateEntries(binds, unbinds bool, urn string) []approval.Target {
	x := approval.Target{URN: urn, Of: urn}
	switch {
	case binds:
		x.Action, x.Effect = attachAction, approval.EffectAttached
	case unbinds:
		x.Action, x.Effect = actionRelease, approval.EffectReleased
	default:
		return nil
	}
	return []approval.Target{x}
}

// confirmUpdate is called with s.mu held, before the EIP is written. A
// server's create is not an update: it lists the EIP itself.
func confirmUpdate(ctx context.Context, t Tenant, pip publicIP, binds, unbinds bool) error {
	w := authz.Where(ctx, t.Region, t.ProjectID)
	urn := PublicIPURN(w.Region, w.AccountID, pip.ID)
	return approval.Confirm(ctx, actionUpdate, []string{urn}, updateEntries(binds, unbinds, urn))
}

// dedicated returns the bandwidths that are only these EIPs'.
func (s *Service) dedicated(ctx context.Context, t Tenant, pips ...publicIP) ([]bandwidth, error) {
	var out []bandwidth
	for _, p := range pips {
		if p.BandwidthID == "" {
			continue
		}
		bw, err := s.bandwidths(t).Get(ctx, p.BandwidthID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if bw.ShareType == ShareTypePer {
			out = append(out, bw)
		}
	}
	return out, nil
}

// dedicatedByID is for EIPs by their IDs. The handler refuses the call if
// one does not exist.
func (s *Service) dedicatedByID(ctx context.Context, t Tenant, ids ...string) ([]bandwidth, error) {
	pips, err := s.publicips(t).List(ctx, func(p publicIP) bool { return slices.Contains(ids, p.ID) })
	if err != nil {
		return nil, err
	}
	return s.dedicated(ctx, t, pips...)
}

func bandwidthEntries(w approval.Where, bws []bandwidth, of string) []approval.Target {
	out := make([]approval.Target, 0, len(bws))
	for _, bw := range bws {
		out = append(out, approval.Target{
			Action: actionDeleteBandwidth, URN: BandwidthURN(w.Region, w.AccountID, bw.ID), Of: of, Effect: approval.EffectDeleted,
		})
	}
	return out
}

// ServerSet has the EIPs that a server's delete releases. The others are
// only unbound.
type ServerSet struct {
	gone       []publicIP
	bandwidths []bandwidth // only of those
}

// Pinned are the EIPs and bandwidths that a server's delete was accepted
// with. It releases nothing else.
type Pinned struct{ EIPs, Bandwidths []string }

// Pinned returns the IDs of what goes.
func (g ServerSet) Pinned() Pinned {
	p := Pinned{EIPs: []string{}, Bandwidths: []string{}}
	for _, pip := range g.gone {
		p.EIPs = append(p.EIPs, pip.ID)
	}
	for _, bw := range g.bandwidths {
		p.Bandwidths = append(p.Bandwidths, bw.ID)
	}
	return p
}

// allows reports whether p has the EIP and its bandwidths, which were read
// with err. Nil, for a delete that was accepted before there were such
// sets, allows any.
func (p *Pinned) allows(pip publicIP, bws []bandwidth, err error) bool {
	return p == nil || err == nil && slices.Contains(p.EIPs, pip.ID) &&
		!slices.ContainsFunc(bws, func(bw bandwidth) bool { return !slices.Contains(p.Bandwidths, bw.ID) })
}

// Entries are the set for a person who approves the call on the target of.
func (g ServerSet) Entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(g.gone)+len(g.bandwidths))
	for _, p := range g.gone {
		out = append(out, approval.Target{
			Action: actionDelete, URN: PublicIPURN(w.Region, w.AccountID, p.ID), Of: of, Effect: approval.EffectDeleted,
		})
	}
	return append(out, bandwidthEntries(w, g.bandwidths, of)...)
}

// SetOfPorts works out what removing a server's ports does to EIPs now. It
// takes no lock, as listers must not.
func (s *Service) SetOfPorts(ctx context.Context, t vpc.Tenant, portIDs []string, release bool) (ServerSet, error) {
	pips, err := s.publicips(t).List(ctx, func(p publicIP) bool {
		return p.PortID != "" && p.ELBLoadBalancerID == "" && slices.Contains(portIDs, p.PortID) && (release || p.ReleaseWithPort)
	})
	if err != nil {
		return ServerSet{}, err
	}
	bws, err := s.dedicated(ctx, t, pips...)
	return ServerSet{gone: pips, bandwidths: bws}, err
}
