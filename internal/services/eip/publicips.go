package eip

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/pagination"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

func validPublicIPType(region, typ string) bool {
	switch typ {
	case "5_bgp":
		return region != "cn-southwest-2"
	case "5_sbgp":
		switch region {
		case "cn-south-1", "cn-east-3", "cn-east-2", "cn-north-1", "cn-north-4", "cn-southwest-2":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func (s *Service) createPublicIP(ctx context.Context, t Tenant, req createPublicIPRequest) (publicIP, error) {
	if req.PublicIP == nil {
		return publicIP{}, errInvalidPublicIP("publicip is required")
	}
	opt := req.PublicIP
	if !validPublicIPType(t.Region, opt.Type) {
		return publicIP{}, errInvalidPublicIP("publicip type is invalid")
	}
	if opt.IPVersion != nil {
		switch *opt.IPVersion {
		case 4:
		case 6:
			return publicIP{}, apierr.NotImplemented("eip", "IPv6 EIPs")
		default:
			return publicIP{}, errInvalidPublicIP("ip_version is invalid")
		}
	}
	alias := ""
	if opt.Alias != nil {
		if !validName(*opt.Alias) {
			return publicIP{}, errInvalidPublicIP("alias is invalid")
		}
		alias = *opt.Alias
	}

	if req.Bandwidth == nil || (req.Bandwidth.ShareType != ShareTypePer && req.Bandwidth.ShareType != ShareTypeWhole) {
		return publicIP{}, errInvalidPublicIP("Bandwidth share_type is invalid.")
	}
	bwOpt := req.Bandwidth
	chargeMode := ChargeModeBandwidth
	switch bwOpt.ShareType {
	case ShareTypePer:
		if bwOpt.Name == nil || !validName(*bwOpt.Name) {
			return publicIP{}, errInvalidBandwidth("Bandwidth name or share_type is invalid.")
		}
		if bwOpt.Size == nil || *bwOpt.Size < 1 || *bwOpt.Size > 300 {
			return publicIP{}, errInvalidBandwidth("Bandwidth name or share_type is invalid.")
		}
		if bwOpt.ChargeMode != nil {
			if *bwOpt.ChargeMode != ChargeModeBandwidth && *bwOpt.ChargeMode != ChargeModeTraffic {
				return publicIP{}, errInvalidBandwidth("Bandwidth name or share_type is invalid.")
			}
			chargeMode = *bwOpt.ChargeMode
		}
	case ShareTypeWhole:
		if bwOpt.ID == nil || *bwOpt.ID == "" {
			return publicIP{}, errInvalidBandwidth("Bandwidth name or share_type is invalid.")
		}
	}

	epID := defaultEnterpriseProjectID
	if req.EnterpriseProjectID != nil {
		if *req.EnterpriseProjectID == "" || !validEnterpriseProjectID(*req.EnterpriseProjectID) {
			return publicIP{}, errInvalidEnterpriseProjectID()
		}
		epID = *req.EnterpriseProjectID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	portID := ""
	privateIP := ""
	deviceID := ""
	if opt.PortID != nil && *opt.PortID != "" {
		port, ok, err := s.ports.Port(ctx, t, *opt.PortID)
		if err != nil {
			return publicIP{}, err
		}
		if !ok {
			return publicIP{}, errInvalidPort()
		}
		portID = port.ID
		privateIP = port.IP
		deviceID = port.DeviceID
	}

	existing, err := s.publicips(t).List(ctx, nil)
	if err != nil {
		return publicIP{}, err
	}
	if portID != "" {
		for _, p := range existing {
			if p.PortID == portID {
				return publicIP{}, errPortAlreadyBound()
			}
		}
	}

	if bwOpt.ShareType == ShareTypeWhole {
		bw, err := s.bandwidths(t).Get(ctx, *bwOpt.ID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && bw.ShareType != ShareTypeWhole) {
			return publicIP{}, errBandwidthNotFound()
		}
		if err != nil {
			return publicIP{}, err
		}
	}

	if !s.quotas.Allows(quota.VPCPublicIP, len(existing), 1) {
		quota.Refuse(ctx, quota.VPCPublicIP)
		return publicIP{}, errPublicIPQuota()
	}

	w := authz.Where(ctx, t.Region, t.ProjectID)
	goes := append(portEntries(w, portID, deviceID, ""), joinEntries(w, bwOpt, "")...)
	if err := approval.Confirm(ctx, actionCreate, []string{""}, goes); err != nil {
		return publicIP{}, err
	}

	pipID := s.ids.UUID()
	bwID := ""
	if bwOpt.ShareType == ShareTypePer {
		bwID = s.ids.UUID()
	} else {
		bwID = *bwOpt.ID
	}

	requestedIP := ""
	if opt.IPAddress != nil {
		requestedIP = *opt.IPAddress
	}
	addr, err := s.claimAddress(ctx, t, pipID, requestedIP)
	if err != nil {
		return publicIP{}, err
	}

	now := s.nowUTC()
	if bwOpt.ShareType == ShareTypePer {
		bw := bandwidth{
			ID:                  bwID,
			Name:                *bwOpt.Name,
			Size:                *bwOpt.Size,
			ShareType:           ShareTypePer,
			ChargeMode:          chargeMode,
			EnterpriseProjectID: epID,
			PublicIPIDs:         []string{pipID},
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		if err := s.bandwidths(t).Create(ctx, bw.ID, bw); err != nil {
			s.rollbackPublicIPCreate(ctx, t, addr, bwID, pipID, bwOpt.ShareType, false, now)
			return publicIP{}, err
		}
	} else {
		if _, err := s.bandwidths(t).Update(ctx, bwID, func(b *bandwidth) error {
			b.PublicIPIDs = append(b.PublicIPIDs, pipID)
			b.UpdatedAt = now
			return nil
		}); err != nil {
			s.rollbackPublicIPCreate(ctx, t, addr, bwID, pipID, bwOpt.ShareType, false, now)
			return publicIP{}, err
		}
	}

	pip := publicIP{
		ID:                  pipID,
		Alias:               alias,
		Type:                opt.Type,
		Address:             addr,
		Status:              StatusPendingCreate,
		PortID:              portID,
		PrivateIP:           privateIP,
		BandwidthID:         bwID,
		EnterpriseProjectID: epID,
		Tags:                []tag{},
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := s.publicips(t).Create(ctx, pip.ID, pip); err != nil {
		s.rollbackPublicIPCreate(ctx, t, addr, bwID, pipID, bwOpt.ShareType, true, now)
		return publicIP{}, err
	}

	s.schedulePublicIPActivation(ctx, t, pip.ID)
	return pip, nil
}

// rollbackPublicIPCreate undoes an address claim and (when bwWritten) its
// bandwidth creation or shared-bandwidth membership on a detached context.
func (s *Service) rollbackPublicIPCreate(ctx context.Context, t Tenant, addr, bwID, pipID, shareType string, bwWritten bool, now time.Time) {
	rctx, cancel := reqctx.Rollback(ctx)
	defer cancel()

	if err := s.releaseAddress(rctx, t.Region, addr); err != nil {
		s.log.ErrorContext(rctx, "rolling back EIP address failed", "publicip_id", pipID, "address", addr, "error", err)
	}
	if !bwWritten {
		return
	}
	if shareType == ShareTypePer {
		if err := s.bandwidths(t).Delete(rctx, bwID); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.ErrorContext(rctx, "rolling back PER bandwidth failed", "publicip_id", pipID, "bandwidth_id", bwID, "error", err)
		}
		return
	}
	if _, err := s.bandwidths(t).Update(rctx, bwID, func(b *bandwidth) error {
		b.PublicIPIDs = removePublicIPID(b.PublicIPIDs, pipID)
		b.UpdatedAt = now
		return nil
	}); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.ErrorContext(rctx, "rolling back WHOLE bandwidth membership failed", "publicip_id", pipID, "bandwidth_id", bwID, "error", err)
	}
}

func (s *Service) schedulePublicIPActivation(ctx context.Context, t Tenant, id string) {
	s.engine.Schedule(lifecycle.Task{
		Key:    id,
		Kind:   taskPublicIPCreate,
		Origin: lifecycle.OriginFrom(ctx).In(t.Region, t.ProjectID),
		Run: func(ctx context.Context, fault error) {
			// Updates read the EIP and write it back under s.mu; without
			// the lock, they could write PENDING_CREATE back over this
			// change, and the EIP would stay busy for good.
			s.mu.Lock()
			defer s.mu.Unlock()
			failed := fault != nil
			_, err := s.publicips(t).Update(ctx, id, func(p *publicIP) error {
				switch {
				case failed:
					p.Status = "ERROR"
				case p.PortID != "" || p.NATGatewayID != "" || p.ELBLoadBalancerID != "":
					p.Status = StatusActive
				default:
					p.Status = StatusDown
				}
				return nil
			})
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				s.log.ErrorContext(ctx, "publicip activation failed", "publicip_id", id, "error", err)
			}
		},
	})
}

func (s *Service) getPublicIP(ctx context.Context, t Tenant, id string) (publicIP, error) {
	pip, err := s.publicips(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return publicIP{}, errPublicIPNotFound()
	}
	return pip, err
}

type listPublicIPsFilter struct {
	IDs                 []string
	PortIDs             []string
	PublicIPAddresses   []string
	PrivateIPAddresses  []string
	IPVersion           string
	EnterpriseProjectID string
	Page                pagination.Marker
}

func matchFilterSlice(want []string, got string) bool {
	if len(want) == 0 {
		return true
	}
	return slices.Contains(want, got)
}

func (s *Service) listPublicIPs(ctx context.Context, t Tenant, f listPublicIPsFilter) ([]publicIP, error) {
	items, err := s.publicips(t).List(ctx, func(p publicIP) bool {
		if !matchFilterSlice(f.IDs, p.ID) {
			return false
		}
		if !matchFilterSlice(f.PortIDs, p.PortID) {
			return false
		}
		if !matchFilterSlice(f.PublicIPAddresses, p.Address) {
			return false
		}
		if !matchFilterSlice(f.PrivateIPAddresses, p.PrivateIP) {
			return false
		}
		if f.IPVersion != "" && f.IPVersion != "4" {
			return false
		}
		return inEP(f.EnterpriseProjectID, p.EnterpriseProjectID)
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b publicIP) int {
		return strings.Compare(a.ID, b.ID)
	})
	paged, err := pagination.ByMarker(items, func(p publicIP) string { return p.ID }, f.Page)
	if err != nil {
		return nil, errPublicIPNotFound()
	}
	return paged, nil
}

type updatePublicIPSpec struct {
	PortIDPresent bool
	PortID        *string
	IPVersion     *int
	Alias         *string
	// ForServer is set when creating a server binds the EIP.
	ForServer bool
}

// binds reports whether the update binds the EIP to a port: it names one.
func (spec updatePublicIPSpec) binds() bool {
	return spec.PortID != nil && *spec.PortID != ""
}

// unbinds reports whether the update unbinds the EIP: port_id is null or
// "", or the body sets nothing at all ({}), as Terraform sends.
func (spec updatePublicIPSpec) unbinds() bool {
	switch {
	case spec.PortID != nil:
		return *spec.PortID == ""
	case spec.PortIDPresent:
		return true
	default:
		return spec.Alias == nil && spec.IPVersion == nil
	}
}

func (s *Service) updatePublicIP(ctx context.Context, t Tenant, id string, spec updatePublicIPSpec) (publicIP, error) {
	if (spec.PortIDPresent || spec.PortID != nil) && spec.IPVersion != nil {
		return publicIP{}, errInvalidPublicIP("port_id and ip_version cannot be set at the same time")
	}
	if spec.IPVersion != nil && *spec.IPVersion != 4 {
		return publicIP{}, errInvalidPublicIP("ip_version is invalid")
	}
	if spec.Alias != nil && !validName(*spec.Alias) {
		return publicIP{}, errInvalidPublicIP("alias is invalid")
	}

	doBind, doUnbind := spec.binds(), spec.unbinds()
	var bindPortID string
	if doBind {
		bindPortID = *spec.PortID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pip, err := s.publicips(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return publicIP{}, errPublicIPNotFound()
	}
	if err != nil {
		return publicIP{}, err
	}

	if doBind {
		port, ok, err := s.ports.Port(ctx, t, bindPortID)
		if err != nil {
			return publicIP{}, err
		}
		if !ok {
			return publicIP{}, errInvalidPublicIP("Port id is invalid.")
		}
		if pip.Status == StatusPendingCreate {
			return publicIP{}, errPublicIPBusy()
		}
		existing, err := s.publicips(t).List(ctx, nil)
		if err != nil {
			return publicIP{}, err
		}
		for _, other := range existing {
			if other.ID != pip.ID && other.PortID == bindPortID {
				return publicIP{}, errPortAlreadyBound()
			}
		}
		if pip.NATGatewayID != "" || pip.ELBLoadBalancerID != "" || (pip.PortID != "" && pip.PortID != bindPortID) {
			return publicIP{}, errPublicIPAlreadyBound()
		}
		if pip.PortID == "" {
			pip.PortID = port.ID
			pip.PrivateIP = port.IP
			pip.Status = StatusActive
			pip.ReleaseWithPort = false // it was for the server it was made with
		}
	} else if doUnbind {
		if pip.Status == StatusPendingCreate {
			return publicIP{}, errPublicIPBusy()
		}
		if pip.PortID != "" && pip.ELBLoadBalancerID == "" {
			pip.PortID = ""
			pip.PrivateIP = ""
			pip.Status = StatusDown
			pip.ReleaseWithPort = false
		}
	}

	if spec.Alias != nil {
		pip.Alias = *spec.Alias
	}
	if !spec.ForServer {
		if err := confirmUpdate(ctx, t, pip, doBind, doUnbind); err != nil {
			return publicIP{}, err
		}
	}
	pip.UpdatedAt = s.nowUTC()
	if err := s.publicips(t).Put(ctx, pip.ID, pip); err != nil {
		return publicIP{}, err
	}
	return pip, nil
}

func (s *Service) deletePublicIP(ctx context.Context, t Tenant, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	pip, err := s.publicips(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errPublicIPNotFound()
	}
	if err != nil {
		return err
	}
	if pip.PortID != "" || pip.NATGatewayID != "" || pip.ELBLoadBalancerID != "" {
		return errPublicIPBound()
	}
	if pip.Status == StatusPendingCreate {
		return errPublicIPBusy()
	}
	bws, err := s.dedicated(ctx, t, pip)
	if err != nil {
		return err
	}
	w := authz.Where(ctx, t.Region, t.ProjectID)
	urn := PublicIPURN(w.Region, w.AccountID, pip.ID)
	if err := approval.Confirm(ctx, actionDelete, []string{urn}, bandwidthEntries(w, bws, urn)); err != nil {
		return err
	}

	if err := s.publicips(t).Delete(ctx, pip.ID); err != nil {
		return err
	}
	s.engine.Cancel(pip.ID)
	rctx, cancel := reqctx.Rollback(ctx)
	defer cancel()
	if err := s.releaseAddress(rctx, t.Region, pip.Address); err != nil {
		return err
	}
	if pip.BandwidthID != "" {
		bw, err := s.bandwidths(t).Get(rctx, pip.BandwidthID)
		if err == nil {
			switch bw.ShareType {
			case ShareTypePer:
				if err := s.bandwidths(t).Delete(rctx, bw.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
					s.log.ErrorContext(rctx, "deleting PER bandwidth after EIP delete failed", "publicip_id", pip.ID, "bandwidth_id", bw.ID, "error", err)
				}
			case ShareTypeWhole:
				now := s.nowUTC()
				if _, err := s.bandwidths(t).Update(rctx, bw.ID, func(b *bandwidth) error {
					b.PublicIPIDs = removePublicIPID(b.PublicIPIDs, pip.ID)
					b.UpdatedAt = now
					return nil
				}); err != nil && !errors.Is(err, store.ErrNotFound) {
					s.log.ErrorContext(rctx, "removing EIP from WHOLE bandwidth after delete failed", "publicip_id", pip.ID, "bandwidth_id", bw.ID, "error", err)
				}
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}
