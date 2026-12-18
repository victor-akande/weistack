package server

import (
	"net"
	"net/netip"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
)

const (
	// IsolationOpen is the server_view reported when -iam=accept.
	IsolationOpen = "Open"
	// IsolationChecked is the server_view reported when -iam=enforce.
	IsolationChecked = "Checked"
	// IsolationVerdict is the fixed verdict in /_weistack/health in v0.7:
	// the server never claims separation on its own.
	IsolationVerdict = "unverified: run weistack doctor"
)

// IsolationView is the server's self-reported isolation view, computed once at
// start-up. Only `weistack doctor`, run as the user in question, can verify
// separation.
type IsolationView struct {
	ServerView    string
	SeparatedUser bool
}

// IsolationViewForIAM returns the server_view name for an IAM mode.
func IsolationViewForIAM(iam string) string {
	if iam == config.IAMEnforce {
		return IsolationChecked
	}
	return IsolationOpen
}

// isLoopbackRemote reports whether an HTTP request's RemoteAddr is a loopback
// IP address (127.0.0.0/8, ::1, or an IPv4-mapped loopback address).
func isLoopbackRemote(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}
