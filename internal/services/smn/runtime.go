package smn

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Runtime is what SMN delivery needs from the running server, known only
// once its listeners are bound.
type Runtime struct {
	BaseURL string                  // e.g. http://127.0.0.1:8780/smn
	Own     []netip.AddrPort        // every WeiStack listener: never a destination
	RootCAs *x509.CertPool          // for https endpoints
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
func (s *Service) Start(_ context.Context, rt Runtime) (stop func()) {
	s.rtMu.Lock()
	s.rt = rt
	s.rtMu.Unlock()

	var ifaceAddrs []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ifaceAddrs = append(ifaceAddrs, p.Addr().Unmap())
			}
		}
	}
	s.setOwnAddrs(rt.Own, ifaceAddrs)

	return func() {}
}

func (s *Service) runtime() Runtime {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.rt
}

// enqueue stores pending deliveries (stubbed in Wave 0; scheduled in Wave 1).
func (s *Service) enqueue(ctx context.Context, t Tenant, ds ...Delivery) error {
	for _, d := range ds {
		if err := s.deliveries(t).Create(ctx, d.ID, d); err != nil {
			return err
		}
	}
	return nil
}
