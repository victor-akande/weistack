package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/tlsca"
)

// -lan serves other machines on a listener of its own: on every
// interface, over HTTPS with certificates from the local CA, admitting
// only the client addresses -lan-clients allows. The server checks the
// credentials of every request it carries (server.NetworkHandler).

// listenLAN opens the -lan listener.
func listenLAN(ctx context.Context, cfg config.Config, lan, proxy *tlsca.Authority, log *slog.Logger, now func() time.Time) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort("", strconv.Itoa(cfg.LANPort)))
	if err != nil {
		return nil, fmt.Errorf("-lan: listening: %w", err)
	}
	return wrapLAN(ln, cfg, lan, proxy, log, now), nil
}

// wrapLAN layers the -lan client filter and TLS over an already-bound listener.
func wrapLAN(ln net.Listener, cfg config.Config, lan, proxy *tlsca.Authority, log *slog.Logger, now func() time.Time) net.Listener {
	admitted := &clientFilter{Listener: ln, cfg: cfg, log: log, now: now, logged: map[netip.Addr]time.Time{}}
	return tls.NewListener(admitted, lanTLS(lan, proxy))
}

// lanTLS presents a certificate for the name the client asks for, or,
// as clients that address WeiStack by IP send no name, for the address
// the client connected to. The LAN CA signs this machine's names and
// addresses; a client that calls an emulated host name on the -lan port
// directly, as the OBS SDK must (it cannot use an HTTPS proxy), gets a
// certificate from the proxy CA, which already signs those names for
// every request -lan proxies.
func lanTLS(lan, proxy *tlsca.Authority) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if name := hello.ServerName; name != "" {
				if !lan.Permits(name) && proxy.Permits(name) {
					return proxy.Certificate(name)
				}
				return lan.Certificate(name)
			}
			host, _, err := net.SplitHostPort(hello.Conn.LocalAddr().String())
			if err != nil {
				return nil, err
			}
			if a, err := netip.ParseAddr(host); err == nil {
				host = a.Unmap().WithZone("").String()
			}
			return lan.Certificate(host)
		},
	}
}

// clientFilter closes connections from addresses -lan does not admit.
type clientFilter struct {
	net.Listener
	cfg config.Config
	log *slog.Logger
	now func() time.Time

	mu     sync.Mutex
	logged map[netip.Addr]time.Time // when each refused address was last logged
}

func (f *clientFilter) Accept() (net.Conn, error) {
	for {
		c, err := f.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err == nil && f.cfg.LANClientAllowed(ap.Addr()) {
			return c, nil
		}
		_ = c.Close()
		f.refused(ap.Addr(), c.RemoteAddr().String())
	}
}

// refused logs a refused client, once a minute per address, so a scan
// does not flood the log.
func (f *clientFilter) refused(addr netip.Addr, remote string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if last, ok := f.logged[addr]; ok && now.Sub(last) < time.Minute {
		return
	}
	if len(f.logged) > 4096 {
		clear(f.logged)
	}
	f.logged[addr] = now
	f.log.Warn("-lan refused a client outside -lan-clients", "remote", remote,
		"fix", "add its address range to -lan-clients (WEISTACK_LAN_CLIENTS)")
}

// lanURLs are the addresses other machines can use: one per interface
// address that is neither loopback nor link-local.
func lanURLs(port int) []string {
	addrs, _ := lanAddrs()
	var out []string
	for _, ip := range addrs {
		out = append(out, "https://"+net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	return out
}

// lanAddrs are this machine's interface addresses that are neither
// loopback nor link-local. Listing them fails where netlink sockets are
// refused, as a systemd unit without AF_NETLINK does.
func lanAddrs() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ip.String())
	}
	return out, nil
}

// lanNames are the names a new LAN CA may sign for: -lan-names, or this
// machine's host name (and, for a bare name, its .local name for mDNS)
// and its interface addresses.
func lanNames(cfg config.Config) []string {
	if len(cfg.LANNames) > 0 {
		return cfg.LANNames
	}
	var out []string
	if h, err := os.Hostname(); err == nil {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if hostLabels.MatchString(h) {
			out = append(out, h)
			if !strings.Contains(h, ".") {
				out = append(out, h+".local")
			}
		}
	}
	addrs, _ := lanAddrs()
	return append(out, addrs...)
}

// hostLabels matches a host name a certificate can carry.
var hostLabels = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// loadLANCA loads -lan's CA, creating it on first use for lanNames. A
// proxy CA created before v0.7 that other machines already trust keeps
// serving -lan until it is rotated, so that upgrading breaks no client.
func loadLANCA(cfg config.Config, log *slog.Logger, proxy *tlsca.Authority) (*tlsca.Authority, error) {
	dir := tlsDir(cfg)
	if dir != "" && !tlsca.Exists(dir, true) && proxy.Broad(cfg.ProxyDomains...) {
		log.Warn("-lan keeps using the local CA created before v0.7, which other machines may already trust",
			"fix", "run weistack ca rotate, restart WeiStack, then trust the new CAs (weistack ca, and weistack ca -lan on other machines) in place of the old one")
		return proxy, nil
	}
	addrs, addrErr := lanAddrs()
	if addrErr != nil && len(cfg.LANNames) == 0 {
		log.Warn("-lan cannot list this machine's addresses, so a new LAN CA signs only for its host name and loopback",
			"error", addrErr, "fix", "set -lan-names, or allow netlink sockets (systemd: add AF_NETLINK to RestrictAddressFamilies)")
	}
	ca, err := tlsca.LoadLAN(dir, lanNames(cfg))
	if err != nil {
		if cfg.TLSDir != "" {
			return nil, dataError(err)
		}
		log.Warn("using an in-memory LAN CA", "error", err)
		if ca, err = tlsca.LoadLAN("", lanNames(cfg)); err != nil {
			return nil, err
		}
	}
	for _, name := range append(addrs, cfg.LANNames...) {
		if !strings.Contains(name, "/") && !ca.Permits(name) {
			log.Warn("-lan's CA cannot sign for a name this machine is reached by, so other machines will refuse it there",
				"name", name, "ca_names", strings.Join(ca.Names(), ","),
				"fix", "run weistack ca rotate lan (with -lan-names to choose the names), restart WeiStack, and trust the new LAN CA on other machines")
		}
	}
	return ca, nil
}
