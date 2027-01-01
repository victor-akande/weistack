package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/server"
)

// Isolation levels in a report. Separated and Isolated are fields of their
// own: the server never says either.
const (
	LevelOpen    = server.IsolationOpen
	LevelChecked = server.IsolationChecked
	LevelUnknown = "unknown"
)

// Check status values. R1 forbids any status other than pass or fail.
const (
	StatusPass = "pass"
	StatusFail = "fail"
)

// Fixed report wording required by §3.
const (
	Scope            = "direct access and the listed privilege routes"
	ClosingParagraph = "doctor checks direct routes. It cannot rule out a kernel exploit, a root\n" +
		"compromise or a misconfigured backup. See docs/isolation.md."
	WindowsNote       = "separated and isolated need a separate Windows account; planned after v1.0"
	UnreachableDetail = "server not reachable"
)

const (
	healthPath         = "/_weistack/health"
	maxHealthBodyBytes = 1 << 20 // 1 MiB
)

// Health holds the isolation fields returned by GET /_weistack/health.
type Health struct {
	ServerView    string
	SeparatedUser bool
	Verdict       string
	PID           int
	// Approvals is nil without approval rules.
	Approvals *ApprovalsHealth
}

type healthEnvelope struct {
	Status    string `json:"status"`
	Isolation *struct {
		ServerView    string `json:"server_view"`
		SeparatedUser bool   `json:"separated_user"`
		Verdict       string `json:"verdict"`
		PID           int    `json:"pid"`
	} `json:"isolation"`
	Approvals *ApprovalsHealth `json:"approvals"`
}

// DefaultURL returns the loopback base URL for the server: the port from the
// service marker when present and valid, otherwise config.DefaultPort.
func DefaultURL(sys System) string {
	port := config.DefaultPort
	if sys != nil {
		if m, err := sys.ReadMarker(); err == nil && m.Port > 0 && m.Port <= 65535 {
			port = m.Port
		}
	}
	return "http://" + net.JoinHostPort(config.DefaultHost, strconv.Itoa(port))
}

// HealthURL validates rawURL and returns the full /_weistack/health endpoint URL.
// Only http or https URLs targeting a loopback host (127.0.0.0/8, ::1, or
// localhost) with no userinfo are accepted.
func HealthURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("server URL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid server URL")
	}
	if u.User != nil {
		return "", errors.New("invalid server URL: userinfo is not allowed")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid server URL %q: scheme must be http or https", rawURL)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("invalid server URL %q: host is required", rawURL)
	}
	if !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("invalid server URL %q: host must be loopback (127.0.0.0/8, ::1, or localhost)", rawURL)
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, healthPath) {
		p += healthPath
	}
	u.Path = p
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	return addr.IsLoopback()
}

func defaultHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	dialer := &net.Dialer{Timeout: CommandTimeout}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			if !ip.IsLoopback() {
				return nil, fmt.Errorf("refusing non-loopback address %s for %s", ip, host)
			}
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no loopback address found for %s", host)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   CommandTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// FetchHealth calls GET <baseURL>/_weistack/health and returns the parsed
// isolation metadata. Any network error, non-200 status, malformed body, or
// unrecognized server_view returns an error so callers fail closed to LevelUnknown.
func FetchHealth(ctx context.Context, client *http.Client, baseURL string) (Health, error) {
	endpoint, err := HealthURL(baseURL)
	if err != nil {
		return Health{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Health{}, fmt.Errorf("building health request: %w", err)
	}
	if client == nil {
		client = defaultHTTPClient()
	}

	resp, err := client.Do(req)
	if err != nil {
		return Health{}, fmt.Errorf("fetching %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthBodyBytes))
	if err != nil {
		return Health{}, fmt.Errorf("reading %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return Health{}, fmt.Errorf("%s returned %s", endpoint, resp.Status)
	}

	var env healthEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return Health{}, fmt.Errorf("decoding %s: %w", endpoint, err)
	}
	if env.Isolation == nil {
		return Health{}, fmt.Errorf("%s response missing isolation field", endpoint)
	}
	switch env.Isolation.ServerView {
	case LevelOpen, LevelChecked:
	default:
		return Health{}, fmt.Errorf("%s returned unrecognized server_view %q", endpoint, env.Isolation.ServerView)
	}
	return Health{
		ServerView:    env.Isolation.ServerView,
		SeparatedUser: env.Isolation.SeparatedUser,
		Verdict:       env.Isolation.Verdict,
		PID:           env.Isolation.PID,
		Approvals:     env.Approvals,
	}, nil
}
