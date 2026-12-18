// Package netx holds small networking helpers shared across packages.
package netx

import "net"

// HasIPv6Loopback reports whether any loopback interface on this host
// carries the IPv6 loopback address (::1).
func HasIPv6Loopback() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		if hasIPv6LoopbackAddr(addrs) {
			return true
		}
	}
	return false
}

func hasIPv6LoopbackAddr(addrs []net.Addr) bool {
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && ip.To4() == nil && ip.Equal(net.IPv6loopback) {
			return true
		}
	}
	return false
}
