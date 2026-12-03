package smn

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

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
			for _, ia := range g.ifaceAddrs {
				if ia.IsValid() && ip == ia.WithZone("").Unmap() {
					return true
				}
			}
		}
	}
	return false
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
		var port uint16
		if rawPort := u.Port(); rawPort != "" {
			p, parseErr := strconv.ParseUint(rawPort, 10, 16)
			if parseErr != nil {
				return errors.New("invalid port")
			}
			port = uint16(p)
		} else if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 80
		}
		return g.checkAddr(ip, port, g.matchesAllow(host))
	}
	// Domain name (not an IP literal); checked at delivery time.
	return nil
}
