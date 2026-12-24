package smn

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Runtime is what SMN delivery needs from the running server, known only
// once its listeners are bound.
type Runtime struct {
	BaseURL string           // e.g. http://127.0.0.1:8780/smn
	Own     []netip.AddrPort // every WeiStack listener: never a destination
	// RootCAs returns the CAs trusted for https endpoints, called at each
	// https delivery; nil means the system's.
	RootCAs func() *x509.CertPool
	Audit   audit.Sink              // system events
	Faults  lifecycle.FaultInjector // optional; consulted per attempt
}

func (s *Service) deliveries(t Tenant) store.Collection[Delivery] {
	return store.Of[Delivery](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindDelivery})
}

func (s *Service) signingKeys(region string) store.Collection[SigningKey] {
	return store.Of[SigningKey](s.store, store.Scope{Region: region, ProjectID: store.Global, Kind: kindSigningKey})
}

// Start resumes stored deliveries and starts the delivery workers.
// stop cancels in-flight attempts and waits for the workers to finish.
func (s *Service) Start(ctx context.Context, rt Runtime) (stop func()) {
	s.rtMu.Lock()
	s.rt = rt
	s.rtMu.Unlock()

	var ifaceAddrs []netip.Addr
	list := s.interfaceAddrs
	if list == nil {
		list = net.InterfaceAddrs
	}
	addrs, err := list()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			ifaceAddrs = append(ifaceAddrs, p.Addr().Unmap())
		}
	}
	s.setOwnAddrs(rt.Own, ifaceAddrs)
	unknown := err != nil && listensOnAll(rt.Own)
	s.guard.setInterfacesUnknown(unknown)
	if unknown {
		// Without this machine's addresses, the guard cannot tell its own
		// address from another machine's: it refuses WeiStack's ports on
		// every address instead (#243).
		s.log.WarnContext(ctx, "smn: listing this machine's addresses failed; deliveries to WeiStack's listen ports on any address are refused",
			"error", err)
	}

	return s.dispatcher().start(ctx, s)
}

func (s *Service) runtime() Runtime {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.rt
}

// enqueue stores pending deliveries and schedules them for delivery.
func (s *Service) enqueue(ctx context.Context, t Tenant, ds ...Delivery) error {
	if len(ds) == 0 {
		return nil
	}

	d := s.dispatcher()
	d.mu.Lock()
	if d.pending+len(ds) > d.maxPendingLimit() {
		d.mu.Unlock()
		return errQueueFull
	}
	d.pending += len(ds)
	d.mu.Unlock()

	origin := lifecycle.OriginFrom(ctx)
	created := make([]Delivery, 0, len(ds))
	for i, item := range ds {
		if item.OriginRequest == "" {
			item.OriginRequest = origin.RequestID
		}
		if item.OriginTrace == "" {
			item.OriginTrace = origin.TraceID
		}
		if item.AccountID == "" {
			item.AccountID = origin.AccountID
		}
		if err := s.deliveries(t).Create(ctx, item.ID, item); err != nil {
			d.mu.Lock()
			d.pending -= len(ds) - i
			for _, doneItem := range created {
				d.scheduleLocked(deliveryKey{region: t.Region, projectID: t.ProjectID, id: doneItem.ID}, time.UnixMilli(doneItem.NextAt), false)
			}
			d.mu.Unlock()
			return err
		}
		created = append(created, item)
	}

	d.mu.Lock()
	for _, item := range created {
		d.scheduleLocked(deliveryKey{region: t.Region, projectID: t.ProjectID, id: item.ID}, time.UnixMilli(item.NextAt), false)
	}
	d.mu.Unlock()
	return nil
}

// listensOnAll reports whether a listener is bound to the unspecified
// address, where the guard needs this machine's addresses.
func listensOnAll(own []netip.AddrPort) bool {
	for _, o := range own {
		if o.Addr().IsUnspecified() {
			return true
		}
	}
	return false
}
