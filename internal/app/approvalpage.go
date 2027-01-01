package app

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

type approvalPage struct {
	server    *http.Server
	listeners []net.Listener
}

// pagePort is how the approval page gets its port.
type pagePort struct {
	inherited bool           // systemd passed the sockets
	sockets   []net.Listener // the ones for the page, when it did
	required  bool           // launchd's service, which cannot inherit any
	missing   func() string  // what to do when systemd passed none for the page
}

// openApprovalPage opens the page where a passkey approves, on both loopback
// addresses and never on another one, whatever -host and -lan say. It
// returns nil when there can be no approvals, or there is no port for the
// page: the server runs without it, and in passkey mode approves nothing.
// launchd's service then does not start, and launchd tries again.
func openApprovalPage(ctx context.Context, cfg config.Config, srv *server.Server, from pagePort, log *slog.Logger) (*approvalPage, error) {
	if cfg.IAM != config.IAMEnforce || cfg.Approvals == config.ApprovalsDeny {
		for _, l := range from.sockets {
			_ = l.Close()
		}
		return nil, nil
	}
	level := slog.LevelInfo
	if srv.PasskeysApprove() {
		level = slog.LevelError
	}
	listeners := from.sockets
	switch {
	case len(listeners) > 0:
	case from.inherited: // only a socket of the service's own keeps the port from others
		log.Log(ctx, level, "the approval page is not open, so no passkey can approve", "fix", from.missing())
		return nil, nil
	default:
		cfg.Host = config.DefaultHost
		var err error
		listeners, err = listen(ctx, cfg, cfg.ApprovalsPort, true, log)
		if err != nil && from.required && level == slog.LevelError {
			return nil, fmt.Errorf("the approval page: %w", err)
		}
		if err != nil {
			log.Log(ctx, level, "the approval page is not open, so no passkey can approve: stop what uses the port, or give another one with -approvals-port", "error", err)
			return nil, nil
		}
	}
	port := listeners[0].Addr().(*net.TCPAddr).Port
	hs := newHTTPServer(srv.OpenApprovalPage(port, func(claim string) (string, error) { return tlsca.Prove(tlsDir(cfg), claim) }), log)
	hs.ReadTimeout, hs.WriteTimeout = 30*time.Second, 30*time.Second
	// Any page at a name beside this one can have the browser send cookies
	// here, up to 180 of 4 KB. They must not make the page fail.
	hs.MaxHeaderBytes = http.DefaultMaxHeaderBytes
	return &approvalPage{server: hs, listeners: listeners}, nil
}

// noPageSocket is what to do when the service got no socket for the page:
// it was installed before there was one, or something else had the port.
func noPageSocket(isService bool, src isolationSource) string {
	if isService {
		if m, err := src.readMarker(service.MarkerPath); err == nil && m.Binary != "" {
			if m.HasApprovalsSocket() {
				return "free the port, which something else uses, and run sudo " + reinstall(m)
			}
			return "run sudo " + reinstall(m)
		}
	}
	return "give the service a socket named approvals for -approvals-port, on 127.0.0.1 and [::1]"
}

// reinstall is the command that installs the service again as it is.
func reinstall(m service.Marker) string {
	words := []string{m.Binary, "service", "install"}
	if len(m.ServerFlags) > 0 {
		words = append(words, "--")
	}
	for _, f := range m.ServerFlags {
		if strings.ContainsFunc(f, func(r rune) bool {
			return !strings.ContainsRune("-_=.,:/@+", r) && (r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r))
		}) {
			f = "'" + f + "'" // service.CheckWord lets no quote through
		}
		words = append(words, f)
	}
	return strings.Join(words, " ")
}
