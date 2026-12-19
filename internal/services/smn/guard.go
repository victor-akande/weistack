package smn

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/hostpattern"
)

type refusedPrefix struct {
	prefix netip.Prefix
	rule   string
}

// alwaysRefused lists address ranges that SMN delivery refuses unconditionally,
// even if -smn-allow matches the host (D6, guide §6.2).
var alwaysRefused = []refusedPrefix{
	// Unspecified IPv4 ("this network", includes 0.0.0.0).
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified address"},
	// Unspecified IPv6 (::).
	{netip.MustParsePrefix("::/128"), "unspecified address"},
	// IPv4 link-local (includes cloud metadata 169.254.169.254).
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local / metadata address"},
	// IPv6 link-local unicast.
	{netip.MustParsePrefix("fe80::/10"), "link-local address"},
	// IPv4 limited broadcast.
	{netip.MustParsePrefix("255.255.255.255/32"), "broadcast address"},
	// IPv4 reserved for future use (Class E).
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved address"},
	// Alibaba Cloud metadata endpoint outside link-local.
	{netip.MustParsePrefix("100.100.100.200/32"), "cloud metadata address"},
	// AWS IPv6 IMDS endpoint outside link-local.
	{netip.MustParsePrefix("fd00:ec2::254/128"), "cloud metadata address"},
	// Azure WireServer endpoint outside link-local.
	{netip.MustParsePrefix("168.63.129.16/32"), "cloud metadata address"},
	// Deprecated IPv4-compatible IPv6 addresses.
	{netip.MustParsePrefix("::/96"), "IPv4-embedded IPv6 address"},
	// NAT64 well-known prefix (RFC 6052).
	{netip.MustParsePrefix("64:ff9b::/96"), "IPv4-embedded IPv6 address"},
	// NAT64 local-use prefix (RFC 8215).
	{netip.MustParsePrefix("64:ff9b:1::/48"), "IPv4-embedded IPv6 address"},
	// 6to4 prefix (RFC 3056).
	{netip.MustParsePrefix("2002::/16"), "IPv4-embedded IPv6 address"},
}

type guard struct {
	mu         sync.RWMutex
	allow      []*hostpattern.Pattern
	own        []netip.AddrPort
	ifaceAddrs []netip.Addr
	// ifaceUnknown is set when this machine's addresses could not be
	// listed: then a listener on the unspecified address is taken to be
	// on every private, shared and link-local address (#243).
	ifaceUnknown bool
}

// sharedSpace is the carrier-grade NAT range (RFC 6598), which
// netip.Addr.IsPrivate leaves out.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// localRange reports whether ip is in a range a machine's own LAN
// address is likely to be: private, shared or link-local.
func localRange(ip netip.Addr) bool {
	return ip.IsPrivate() || sharedSpace.Contains(ip) || ip.IsLinkLocalUnicast()
}

// setInterfacesUnknown records that this machine's addresses could not
// be listed, so the guard fails closed (#243).
func (g *guard) setInterfacesUnknown(unknown bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ifaceUnknown = unknown
}

func newGuard(allow []*hostpattern.Pattern, own []netip.AddrPort, ifaceAddrs []netip.Addr) *guard {
	g := &guard{allow: allow}
	g.setOwn(own, ifaceAddrs)
	return g
}

func (g *guard) setOwn(own []netip.AddrPort, ifaceAddrs []netip.Addr) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.own = append([]netip.AddrPort(nil), own...)
	g.ifaceAddrs = append([]netip.Addr(nil), ifaceAddrs...)
}

func (g *guard) matchesAllow(host string) bool {
	for _, p := range g.allow {
		if p.Match(host) {
			return true
		}
	}
	return false
}

// checkAddr says whether a delivery may connect to ip:port for a host
// that did (allowed) or did not match -smn-allow.
func (g *guard) checkAddr(ip netip.Addr, port uint16, allowed bool) error {
	if !ip.IsValid() {
		return errors.New("invalid address")
	}
	ip = ip.WithZone("").Unmap()

	// Step 1: Always refused, even when allowed by -smn-allow.
	if err := alwaysRefusedAddr(ip); err != nil {
		return err
	}

	// Step 2: WeiStack's own listen ports.
	if g.isOwnPort(ip, port) {
		return errors.New("WeiStack listen port")
	}

	// Step 3: Default allowed (loopback and private ranges).
	if ip.IsLoopback() || ip.IsPrivate() {
		return nil
	}

	// Step 4: Allowed by -smn-allow pattern.
	if allowed {
		return nil
	}

	// Step 5: Otherwise refused.
	return errors.New("public address not in -smn-allow")
}

// alwaysRefusedAddr reports an address that SMN refuses unconditionally,
// even when -smn-allow matches: cloud-metadata, link-local, unspecified,
// broadcast, reserved and multicast ranges. ip must already be unmapped.
// This is the subset of checkAddr that does not depend on -smn-allow, so
// it can gate a subscription (where the allow-list policy is deferred to
// delivery) against a disguised metadata address.
func alwaysRefusedAddr(ip netip.Addr) error {
	// IPv6 loopback (::1) falls inside the deprecated IPv4-compatible
	// prefix ::/96, so skip ::/96 for loopback while still refusing ::
	// (via ::/128) and all other ::/96 addresses (e.g. ::169.254.169.254).
	for _, p := range alwaysRefused {
		if p.prefix.Contains(ip) {
			if ip.IsLoopback() {
				continue
			}
			return errors.New(p.rule)
		}
	}
	if ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return errors.New("multicast address")
	}
	if ip.IsUnspecified() {
		return errors.New("unspecified address")
	}
	if ip.IsLinkLocalUnicast() {
		return errors.New("link-local address")
	}
	return nil
}

func (g *guard) isOwnPort(ip netip.Addr, port uint16) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()

	for _, own := range g.own {
		if !own.IsValid() || port != own.Port() {
			continue
		}
		ownIP := own.Addr().WithZone("").Unmap()
		if ip.IsLoopback() || ip == ownIP {
			return true
		}
		if ownIP.IsUnspecified() {
			if g.ifaceUnknown && localRange(ip) {
				return true
			}
			for _, ia := range g.ifaceAddrs {
				if ia.IsValid() && ip == ia.WithZone("").Unmap() {
					return true
				}
			}
		}
	}
	return false
}

// endpointResolveTimeout bounds the DNS lookup checkEndpoint does, so a
// slow resolver cannot hold up a subscribe request.
const endpointResolveTimeout = 3 * time.Second

// endpointPort returns the port an HTTP(S) URL connects to: its explicit
// port, or 443/80 by scheme.
func endpointPort(u *url.URL) (uint16, error) {
	if rawPort := u.Port(); rawPort != "" {
		p, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil {
			return 0, errors.New("invalid port")
		}
		return uint16(p), nil
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443, nil
	}
	return 80, nil
}

// checkEndpointStatic runs checkAddr for an HTTP(S) URL whose host is an IP
// literal. Host names pass here and are checked at delivery time.
func (g *guard) checkEndpointStatic(u *url.URL) error {
	if u == nil {
		return errors.New("invalid address")
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if err == nil {
		port, perr := endpointPort(u)
		if perr != nil {
			return perr
		}
		return g.checkAddr(ip, port, g.matchesAllow(host))
	}
	// Domain name (not an IP literal); checked at delivery time.
	return nil
}

// checkEndpoint is checkEndpointStatic plus the two steps that close the
// subscribe-time gap (GHSA-qr96): a host that is not a canonical IP
// literal is tested as a non-canonical numeric form (decimal, octal or
// hex, e.g. 2130706433 or 0x7f000001), and otherwise resolved like a
// delivery would, so an endpoint that resolves into a refused range
// (a metadata DNS name) is refused at subscribe rather than only when
// delivery later fails. A name that does not resolve is left for the
// delivery-time guard, so a transient DNS failure does not reject a
// legitimate endpoint.
func (g *guard) checkEndpoint(ctx context.Context, resolver Resolver, u *url.URL) error {
	if u == nil {
		return errors.New("invalid address")
	}
	host := u.Hostname()
	port, err := endpointPort(u)
	if err != nil {
		return err
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		return g.checkAddr(ip, port, g.matchesAllow(host))
	}
	if ip, ok := inetAtonToIP(host); ok {
		return g.checkAddr(ip, port, g.matchesAllow(host))
	}
	if resolver == nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, endpointResolveTimeout)
	defer cancel()
	ips, lookupErr := resolver.LookupNetIP(rctx, "ip", host)
	if lookupErr != nil || len(ips) == 0 {
		return nil // unresolvable now; the delivery guard will check again
	}
	// A resolved name is refused at subscribe only for an always-refused
	// address (a disguised metadata/link-local endpoint). The -smn-allow
	// policy for an otherwise-public host stays a delivery-time decision,
	// so a legitimate public endpoint still subscribes.
	for _, ip := range ips {
		if err := alwaysRefusedAddr(ip.WithZone("").Unmap()); err != nil {
			return err
		}
	}
	return nil
}

// inetAtonToIP parses a non-canonical numeric IPv4 host the way the C
// inet_aton (and many resolvers) would: 1 to 4 dotted parts, each decimal,
// octal (leading 0) or hex (leading 0x). It is used only after
// netip.ParseAddr has already rejected the host, so it never sees a
// canonical dotted-quad; it catches the decimal/octal/hex forms an
// attacker uses to disguise a blocked address (e.g. the metadata IP).
func inetAtonToIP(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 0, 64) // base 0: 0x hex, 0 octal, else decimal
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var n uint64
	switch len(parts) {
	case 1:
		n = vals[0]
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		n = vals[0]<<24 | vals[1]
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		n = vals[0]<<24 | vals[1]<<16 | vals[2]
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return netip.Addr{}, false
		}
		n = vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]
	}
	if n > 0xffffffff {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}
