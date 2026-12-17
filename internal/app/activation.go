package app

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
)

const (
	sdListenFDsStart         = 3
	errRequireSocketsMessage = "WeiStack runs as a service and was started without its sockets: start weistack.socket, or run sudo /usr/local/bin/weistack service install again"
)

// inheritedSockets returns the listening sockets systemd passed, by
// FileDescriptorName, and unsets LISTEN_PID, LISTEN_FDS and
// LISTEN_FDNAMES so no child inherits them. It returns (nil, nil) when
// none were passed to this process.
func inheritedSockets(getenv func(string) string, pid int) (map[string][]net.Listener, error) {
	if getenv == nil {
		return nil, nil
	}
	pidStr := getenv("LISTEN_PID")
	if pidStr == "" {
		return nil, nil
	}
	listenPID, err := strconv.Atoi(pidStr)
	if err != nil || listenPID != pid {
		return nil, nil
	}

	fdsStr := getenv("LISTEN_FDS")
	namesStr := getenv("LISTEN_FDNAMES")
	defer func() {
		_ = os.Unsetenv("LISTEN_PID")
		_ = os.Unsetenv("LISTEN_FDS")
		_ = os.Unsetenv("LISTEN_FDNAMES")
	}()

	n, err := strconv.Atoi(fdsStr)
	if err != nil || n <= 0 {
		return nil, fmt.Errorf("invalid LISTEN_FDS %q: must be a positive integer", fdsStr)
	}
	if namesStr == "" {
		return nil, fmt.Errorf("LISTEN_FDNAMES is empty (expected %d names)", n)
	}
	names := strings.Split(namesStr, ":")
	if len(names) != n {
		return nil, fmt.Errorf("LISTEN_FDNAMES has %d names, want %d", len(names), n)
	}
	for i, name := range names {
		if name == "" {
			return nil, fmt.Errorf("LISTEN_FDNAMES entry %d is empty", i)
		}
	}

	out := make(map[string][]net.Listener, 2)
	fd := uintptr(sdListenFDsStart)
	for _, name := range names {
		curFD := fd
		fd++
		f := os.NewFile(curFD, name)
		if f == nil {
			closeListenerMap(out)
			return nil, fmt.Errorf("inherited socket fd %d (%q): invalid file descriptor", curFD, name)
		}
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			closeListenerMap(out)
			return nil, fmt.Errorf("inherited socket fd %d (%q): %w", curFD, name, err)
		}
		if _, ok := ln.(*net.TCPListener); !ok {
			_ = ln.Close()
			closeListenerMap(out)
			return nil, fmt.Errorf("inherited socket fd %d (%q): not a TCP listener (%T)", curFD, name, ln)
		}
		out[name] = append(out[name], ln)
	}
	return out, nil
}

// validateInheritedSockets checks that the inherited sockets match cfg and
// the host's loopback addresses, returning the loopback group with
// 127.0.0.1 first and any lan group.
func validateInheritedSockets(sockets map[string][]net.Listener, cfg config.Config, hasIPv6 bool) (loopback, lan []net.Listener, err error) {
	if len(cfg.ServicePorts) > 0 {
		return nil, nil, fmt.Errorf("-service-ports cannot be used with socket activation")
	}
	for name := range sockets {
		if name != "loopback" && name != "lan" {
			return nil, nil, fmt.Errorf("unexpected inherited socket name %q (want loopback or lan)", name)
		}
	}

	loopbackV4 := netip.MustParseAddr("127.0.0.1")
	loopbackV6 := netip.MustParseAddr("::1")
	var v4, v6 net.Listener
	for _, ln := range sockets["loopback"] {
		tcp, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			return nil, nil, fmt.Errorf("inherited loopback socket has non-TCP address %q", ln.Addr())
		}
		if tcp.Port != cfg.Port {
			return nil, nil, fmt.Errorf("inherited loopback socket listens on %s, want port %d", ln.Addr(), cfg.Port)
		}
		addr, ok := netip.AddrFromSlice(tcp.IP)
		if !ok {
			return nil, nil, fmt.Errorf("inherited loopback socket has invalid address %q", ln.Addr())
		}
		switch addr.Unmap() {
		case loopbackV4:
			if v4 != nil {
				return nil, nil, fmt.Errorf("duplicate inherited loopback socket for 127.0.0.1:%d", cfg.Port)
			}
			v4 = ln
		case loopbackV6:
			if v6 != nil {
				return nil, nil, fmt.Errorf("duplicate inherited loopback socket for [::1]:%d", cfg.Port)
			}
			v6 = ln
		default:
			return nil, nil, fmt.Errorf("inherited loopback socket listens on %s, want 127.0.0.1:%d or [::1]:%d", ln.Addr(), cfg.Port, cfg.Port)
		}
	}
	if v4 == nil {
		return nil, nil, fmt.Errorf("inherited loopback sockets do not include 127.0.0.1:%d", cfg.Port)
	}
	if hasIPv6 && v6 == nil {
		return nil, nil, fmt.Errorf("inherited loopback sockets do not include [::1]:%d; the host now has IPv6 loopback: run sudo /usr/local/bin/weistack service install again", cfg.Port)
	}
	loopback = []net.Listener{v4}
	if v6 != nil {
		loopback = append(loopback, v6)
	}

	lanSockets := sockets["lan"]
	if !cfg.LAN {
		if len(lanSockets) > 0 {
			return nil, nil, fmt.Errorf("inherited lan socket passed, but -lan is not enabled")
		}
		return loopback, nil, nil
	}
	if len(lanSockets) == 0 {
		return nil, nil, fmt.Errorf("missing inherited lan socket for -lan port %d", cfg.LANPort)
	}
	for _, ln := range lanSockets {
		tcp, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			return nil, nil, fmt.Errorf("inherited lan socket has non-TCP address %q", ln.Addr())
		}
		if tcp.Port != cfg.LANPort {
			return nil, nil, fmt.Errorf("inherited lan socket listens on %s, want port %d", ln.Addr(), cfg.LANPort)
		}
	}
	return loopback, lanSockets, nil
}

func closeListenerMap(m map[string][]net.Listener) {
	for _, group := range m {
		for _, ln := range group {
			_ = ln.Close()
		}
	}
}
