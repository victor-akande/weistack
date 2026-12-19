package smn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
)

type guardAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *guardAuditSink) Failed() bool { return false }

func (s *guardAuditSink) Record(_ context.Context, ev audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

func (s *guardAuditSink) last() (audit.Event, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		return audit.Event{}, false
	}
	return s.events[len(s.events)-1], true
}

func mustCompilePattern(t *testing.T, raw string) *hostpattern.Pattern {
	t.Helper()
	p, err := hostpattern.Compile(raw)
	if err != nil {
		t.Fatalf("hostpattern.Compile(%q): %v", raw, err)
	}
	return p
}

func assertNoIPLeak(t *testing.T, err error, raw string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if raw != "" && strings.Contains(msg, raw) {
		t.Errorf("refusal error %q leaked %q", msg, raw)
	}
	if ip, parseErr := netip.ParseAddr(raw); parseErr == nil {
		unmapped := ip.WithZone("").Unmap().String()
		if strings.Contains(msg, unmapped) {
			t.Errorf("refusal error %q leaked unmapped IP %q", msg, unmapped)
		}
	}
}

func TestGuardCheckAddr(t *testing.T) {
	t.Parallel()

	t.Run("invalid_addr", func(t *testing.T) {
		t.Parallel()
		g := newGuard(nil, nil, nil)
		for _, allowed := range []bool{false, true} {
			if err := g.checkAddr(netip.Addr{}, 80, allowed); err == nil {
				t.Errorf("checkAddr(invalid, 80, allowed=%v) = nil, want error", allowed)
			}
		}
	})

	t.Run("always_refused", func(t *testing.T) {
		t.Parallel()
		g := newGuard(nil, nil, nil)
		cases := []struct {
			name string
			addr string
		}{
			{"unspecified_v4_zero", "0.0.0.0"},
			{"unspecified_v4_net", "0.1.2.3"},
			{"unspecified_v6", "::"},
			{"link_local_metadata_v4", "169.254.169.254"},
			{"v4_mapped_metadata", "::ffff:169.254.169.254"},
			{"link_local_v6", "fe80::1"},
			{"link_local_v6_zone", "fe80::1%eth0"},
			{"multicast_v4", "224.0.0.1"},
			{"multicast_v6", "ff02::1"},
			{"multicast_v6_zone", "ff02::1%eth0"},
			{"broadcast_v4", "255.255.255.255"},
			{"reserved_class_e_v4", "240.0.0.1"},
			{"alibaba_metadata", "100.100.100.200"},
			{"aws_imds_v6", "fd00:ec2::254"},
			{"aws_imds_v6_zone", "fd00:ec2::254%eth0"},
			{"azure_wireserver", "168.63.129.16"},
			{"deprecated_v4_compat_metadata", "::169.254.169.254"},
			{"deprecated_v4_compat_loopback", "::127.0.0.1"},
			{"nat64_well_known", "64:ff9b::a9fe:a9fe"},
			{"nat64_local_use", "64:ff9b:1::a9fe:a9fe"},
			{"6to4", "2002:a9fe:a9fe::1"},
		}
		for _, tc := range cases {
			ip := netip.MustParseAddr(tc.addr)
			for _, allowed := range []bool{false, true} {
				err := g.checkAddr(ip, 80, allowed)
				if err == nil {
					t.Errorf("%s (%s, allowed=%v): got nil, want refusal", tc.name, tc.addr, allowed)
					continue
				}
				assertNoIPLeak(t, err, tc.addr)
			}
		}
	})

	t.Run("default_allowed_loopback_and_private", func(t *testing.T) {
		t.Parallel()
		g := newGuard(nil, nil, nil)
		addrs := []string{
			"127.0.0.1",
			"::1",
			"::ffff:127.0.0.1",
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.1",
			"fc00::1",
			"fd12:3456::1",
		}
		for _, raw := range addrs {
			ip := netip.MustParseAddr(raw)
			if err := g.checkAddr(ip, 8080, false); err != nil {
				t.Errorf("checkAddr(%s, 8080, false) = %v, want nil", raw, err)
			}
		}
	})

	t.Run("public_doc_ranges", func(t *testing.T) {
		t.Parallel()
		g := newGuard(nil, nil, nil)
		addrs := []string{
			"192.0.2.1",
			"198.51.100.1",
			"203.0.113.1",
			"2001:db8::1",
		}
		for _, raw := range addrs {
			ip := netip.MustParseAddr(raw)
			err := g.checkAddr(ip, 443, false)
			if err == nil {
				t.Errorf("checkAddr(%s, 443, false) = nil, want refusal", raw)
			} else {
				assertNoIPLeak(t, err, raw)
			}
			if err := g.checkAddr(ip, 443, true); err != nil {
				t.Errorf("checkAddr(%s, 443, true) = %v, want nil", raw, err)
			}
		}
	})

	t.Run("own_listen_ports", func(t *testing.T) {
		t.Parallel()
		own := []netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.1:8780"),
			netip.MustParseAddrPort("10.0.0.5:8781"),
			netip.MustParseAddrPort("0.0.0.0:8782"),
			netip.MustParseAddrPort("[::]:8783"),
		}
		ifaces := []netip.Addr{
			netip.MustParseAddr("10.0.0.5"),
			netip.MustParseAddr("fd12:3456::5"),
		}
		g := newGuard(nil, own, ifaces)

		cases := []struct {
			name    string
			addr    string
			port    uint16
			allowed bool
			wantErr bool
		}{
			{"loopback_v4_own_port", "127.0.0.1", 8780, false, true},
			{"loopback_v4_own_port_even_allowed", "127.0.0.1", 8780, true, true},
			{"loopback_v6_own_port", "::1", 8780, false, true},
			{"loopback_v4mapped_own_port", "::ffff:127.0.0.1", 8780, false, true},
			{"exact_own_ip", "10.0.0.5", 8781, false, true},
			{"exact_own_ip_even_allowed", "10.0.0.5", 8781, true, true},
			{"unspecified_v4_matches_iface_v4", "10.0.0.5", 8782, false, true},
			{"unspecified_v4_matches_loopback", "127.0.0.1", 8782, false, true},
			{"unspecified_v6_matches_iface_v6", "fd12:3456::5", 8783, false, true},
			{"unspecified_v6_matches_iface_v4", "10.0.0.5", 8783, false, true},
			{"unspecified_v6_matches_loopback_v6", "::1", 8783, false, true},
			{"different_host_same_port_loopback_own", "10.0.0.99", 8780, false, false},
			{"different_host_same_port_exact_own", "10.0.0.99", 8781, false, false},
			{"different_host_same_port_unspecified_own", "10.0.0.99", 8782, false, false},
			{"different_port_loopback", "127.0.0.1", 9000, false, false},
			{"different_port_own_ip", "10.0.0.5", 9000, false, false},
		}

		for _, tc := range cases {
			ip := netip.MustParseAddr(tc.addr)
			err := g.checkAddr(ip, tc.port, tc.allowed)
			if tc.wantErr {
				if err == nil {
					t.Errorf("%s (%s:%d, allowed=%v): got nil, want error", tc.name, tc.addr, tc.port, tc.allowed)
					continue
				}
				assertNoIPLeak(t, err, tc.addr)
			} else if err != nil {
				t.Errorf("%s (%s:%d, allowed=%v): got %v, want nil", tc.name, tc.addr, tc.port, tc.allowed, err)
			}
		}
	})
}

func TestGuardCheckEndpointStatic(t *testing.T) {
	t.Parallel()

	allow := []*hostpattern.Pattern{
		mustCompilePattern(t, "203.0.113.10"),
		// Even if an operator puts metadata IP in -smn-allow, it must stay refused.
		mustCompilePattern(t, "169.254.169.254"),
	}
	own := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:80"),
		netip.MustParseAddrPort("127.0.0.1:443"),
		netip.MustParseAddrPort("127.0.0.1:8780"),
	}
	g := newGuard(allow, own, nil)

	if err := g.checkEndpointStatic(nil); err == nil {
		t.Error("checkEndpointStatic(nil) = nil, want error")
	}

	cases := []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{"domain_http_passes_static", "http://hooks.example.com/smn", false},
		{"domain_https_passes_static", "https://hooks.example.com:8443/smn", false},
		{"loopback_other_port_allowed", "http://127.0.0.1:9000/hook", false},
		{"loopback_v6_other_port_allowed", "http://[::1]:9000/hook", false},
		{"private_default_http_allowed", "http://10.0.0.2/hook", false},
		{"private_default_https_allowed", "https://[fd12:3456::1]/hook", false},
		{"own_default_http_port_refused", "http://127.0.0.1/hook", true},
		{"own_default_https_port_refused", "https://[::1]/hook", true},
		{"own_explicit_port_refused", "http://127.0.0.1:8780/hook", true},
		{"allowed_public_v4_literal", "http://203.0.113.10/hook", false},
		{"allowed_public_v4_literal_explicit_port", "https://203.0.113.10:8443/hook", false},
		{"unallowed_public_v4_literal", "http://192.0.2.1/hook", true},
		{"unallowed_public_v6_literal", "https://[2001:db8::1]/hook", true},
		{"metadata_still_refused_despite_allow", "http://169.254.169.254/latest/meta-data", true},
		{"v4_mapped_metadata_refused", "http://[::ffff:169.254.169.254]/latest", true},
		{"deprecated_v4_compat_refused", "http://[::169.254.169.254]/latest", true},
		{"link_local_v6_refused", "http://[fe80::1]/hook", true},
		{"invalid_port_refused", "http://127.0.0.1:99999/hook", true},
	}

	for _, tc := range cases {
		u, err := url.Parse(tc.rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.rawURL, err)
		}
		got := g.checkEndpointStatic(u)
		if tc.wantErr {
			if got == nil {
				t.Errorf("%s (%s): got nil, want error", tc.name, tc.rawURL)
				continue
			}
			if strings.Contains(got.Error(), tc.rawURL) {
				t.Errorf("%s: error %q leaked URL %q", tc.name, got.Error(), tc.rawURL)
			}
			assertNoIPLeak(t, got, u.Hostname())
		} else if got != nil {
			t.Errorf("%s (%s): got %v, want nil", tc.name, tc.rawURL, got)
		}
	}
}

func TestInetAtonToIP(t *testing.T) {
	t.Parallel()
	meta := "169.254.169.254"
	for _, tc := range []struct {
		host string
		want string // "" means not a numeric IP
	}{
		{"2852039166", meta},          // decimal, the metadata IP
		{"0xa9fea9fe", meta},          // hex, one part
		{"0251.0376.0251.0376", meta}, // dotted octal
		{"0xA9.0xFE.0xA9.0xFE", meta}, // dotted hex
		{"2130706433", "127.0.0.1"},   // decimal loopback
		{"0177.0.0.1", "127.0.0.1"},   // octal first part
		{"example.com", ""},           // a name, not numeric
		{"169.254.169.254.nip.io", ""},
		{"1.2.3.4.5", ""},    // too many parts
		{"999999999999", ""}, // past 32 bits
		{"256.1.1.1", ""},    // part past a byte
		{"", ""},             // empty
		{"08", ""},           // invalid octal
	} {
		got, ok := inetAtonToIP(tc.host)
		if tc.want == "" {
			if ok {
				t.Errorf("inetAtonToIP(%q) = %v, want not ok", tc.host, got)
			}
			continue
		}
		if !ok || got.String() != tc.want {
			t.Errorf("inetAtonToIP(%q) = %v ok %v, want %s", tc.host, got, ok, tc.want)
		}
	}
}

// TestGuardCheckEndpoint is the GHSA-qr96 fix: at subscribe time the guard
// now refuses a disguised metadata endpoint — a non-canonical numeric IP
// form (decimal/octal/hex) or a DNS name that resolves into an
// always-refused range — instead of only failing later at delivery. A
// legitimate public domain still subscribes (the -smn-allow policy stays
// a delivery-time decision), and an unresolvable name is left for delivery.
func TestGuardCheckEndpoint(t *testing.T) {
	t.Parallel()
	g := newGuard([]*hostpattern.Pattern{mustCompilePattern(t, "203.0.113.10")},
		[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8780")}, nil)
	res := &fakeResolver{fn: func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "metadata.nip.io":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "hooks.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		default:
			return nil, errors.New("no such host")
		}
	}}
	for _, tc := range []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{"decimal_metadata_refused", "http://2852039166/latest", true},
		{"hex_metadata_refused", "http://0xa9fea9fe/latest", true},
		{"octal_metadata_refused", "http://0251.0376.0251.0376/latest", true},
		{"decimal_loopback_allowed", "http://2130706433:9000/hook", false}, // 127.0.0.1, non-own port
		{"dns_metadata_refused", "http://metadata.nip.io/latest", true},
		{"dns_public_allowed", "http://hooks.example.com/hook", false},
		{"dns_unresolvable_allowed", "http://nope.example/hook", false},
		{"canonical_metadata_refused", "http://169.254.169.254/latest", true},
	} {
		u, err := url.Parse(tc.rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.rawURL, err)
		}
		got := g.checkEndpoint(context.Background(), res, u)
		switch {
		case tc.wantErr && got == nil:
			t.Errorf("%s (%s): got nil, want error", tc.name, tc.rawURL)
		case tc.wantErr && got != nil:
			assertNoIPLeak(t, got, u.Hostname())
		case !tc.wantErr && got != nil:
			t.Errorf("%s (%s): got %v, want nil", tc.name, tc.rawURL, got)
		}
	}
}

func FuzzCheckAddr(f *testing.F) {
	for _, raw := range []string{
		"0.0.0.0",
		"0.1.2.3",
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"100.100.100.200",
		"168.63.129.16",
		"192.0.2.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"fe80::1",
		"ff02::1",
		"fc00::1",
		"fd00:ec2::254",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::a9fe:a9fe",
		"2002:a9fe:a9fe::1",
		"2001:db8::1",
	} {
		ip := netip.MustParseAddr(raw)
		f.Add(ip.AsSlice(), uint16(80), false)
		f.Add(ip.AsSlice(), uint16(8780), true)
	}
	f.Add([]byte{}, uint16(0), true)
	f.Add([]byte{1, 2, 3}, uint16(443), false)

	g := newGuard(
		nil,
		[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8780")},
		[]netip.Addr{netip.MustParseAddr("10.0.0.5")},
	)

	f.Fuzz(func(t *testing.T, rawIP []byte, port uint16, allowed bool) {
		ip, ok := netip.AddrFromSlice(rawIP)
		err := g.checkAddr(ip, port, allowed)
		if !ok {
			if err == nil {
				t.Fatalf("invalid IP %x was allowed", rawIP)
			}
			return
		}
		norm := ip.WithZone("").Unmap()
		mustRefuse := norm.IsMulticast() || norm.IsLinkLocalMulticast() ||
			norm.IsUnspecified() || norm.IsLinkLocalUnicast()
		if !mustRefuse {
			for _, p := range alwaysRefused {
				if p.prefix.Contains(norm) && !norm.IsLoopback() {
					mustRefuse = true
					break
				}
			}
		}
		if mustRefuse && err == nil {
			t.Fatalf("always-refused IP %s (raw %x, port %d, allowed=%v) was allowed", norm, rawIP, port, allowed)
		}
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, ip.String()) || strings.Contains(msg, norm.String()) {
				t.Fatalf("refusal error %q leaked IP %s", msg, norm)
			}
		}
	})
}

func TestGuardAddSubscriptionStaticHTTP(t *testing.T) {
	t.Parallel()

	type errResp struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
		Message   string `json:"message"`
	}

	assertRefused := func(t *testing.T, e *env, sink *guardAuditSink, topicURN, endpoint string) {
		t.Helper()
		status, out := e.call(t, http.MethodPost,
			"/v2/{project}/notifications/topics/"+topicURN+"/subscriptions",
			`{"protocol":"http","endpoint":"`+endpoint+`"}`,
		)
		if status != http.StatusForbidden {
			t.Fatalf("subscribe %s: status = %d, want 403; body = %s", endpoint, status, out)
		}
		var er errResp
		if err := json.Unmarshal(out, &er); err != nil {
			t.Fatalf("unmarshal error body %s: %v", out, err)
		}
		if er.Code != "SMN.0069" {
			t.Errorf("subscribe %s: code = %q, want SMN.0069", endpoint, er.Code)
		}
		ev, ok := sink.last()
		if !ok {
			t.Fatalf("subscribe %s: no audit event recorded", endpoint)
		}
		if ev.Decision.Outcome != audit.OutcomeRefused {
			t.Errorf("subscribe %s: audit outcome = %q, want %q", endpoint, ev.Decision.Outcome, audit.OutcomeRefused)
		}
		if ev.Decision.By != audit.ByEndpointGuard {
			t.Errorf("subscribe %s: audit by = %q, want %q", endpoint, ev.Decision.By, audit.ByEndpointGuard)
		}
		if !strings.HasPrefix(ev.Decision.Detail, "smn endpoint: ") {
			t.Errorf("subscribe %s: audit detail = %q, want prefix %q", endpoint, ev.Decision.Detail, "smn endpoint: ")
		}
		if strings.Contains(ev.Decision.Detail, endpoint) {
			t.Errorf("subscribe %s: audit detail %q leaked endpoint URL", endpoint, ev.Decision.Detail)
		}
	}

	t.Run("without_allow_list", func(t *testing.T) {
		t.Parallel()
		sink := &guardAuditSink{}
		e := newEnvWith(t, envOptions{audit: sink})
		e.svc.setOwnAddrs([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8780")}, nil)

		status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"guard-no-allow"}`)
		if status != http.StatusCreated {
			t.Fatalf("create topic: status = %d, body = %s", status, raw)
		}
		created := decodeInto[createTopicResponse](t, raw)

		assertRefused(t, e, sink, created.TopicURN, "http://169.254.169.254/latest")
		assertRefused(t, e, sink, created.TopicURN, "http://203.0.113.1/hook")
		assertRefused(t, e, sink, created.TopicURN, "http://127.0.0.1:8780/hook")
	})

	t.Run("with_allow_list", func(t *testing.T) {
		t.Parallel()
		sink := &guardAuditSink{}
		e := newEnvWith(t, envOptions{
			audit: sink,
			allow: []*hostpattern.Pattern{
				mustCompilePattern(t, "203.0.113.1"),
				mustCompilePattern(t, "169.254.169.254"),
			},
		})

		status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"guard-with-allow"}`)
		if status != http.StatusCreated {
			t.Fatalf("create topic: status = %d, body = %s", status, raw)
		}
		created := decodeInto[createTopicResponse](t, raw)

		// Public IPv4 literal in -smn-allow succeeds.
		status, out := e.call(t, http.MethodPost,
			"/v2/{project}/notifications/topics/"+created.TopicURN+"/subscriptions",
			`{"protocol":"http","endpoint":"http://203.0.113.1/hook"}`,
		)
		if status != http.StatusCreated {
			t.Fatalf("subscribe allowed public IP: status = %d, want 201; body = %s", status, out)
		}

		// Metadata IP is STILL refused even when listed in -smn-allow.
		assertRefused(t, e, sink, created.TopicURN, "http://169.254.169.254/latest")
	})
}

// #243: when this machine's addresses cannot be listed, a listener on
// every interface is taken to be on every private, shared and link-local
// address, so the guard fails closed; with them listed, it is as before.
func TestGuardFailsClosedWithoutInterfaces(t *testing.T) {
	t.Parallel()
	own := []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:8781"), netip.MustParseAddrPort("127.0.0.1:8780")}
	start := func(t *testing.T, list func() ([]net.Addr, error)) *env {
		e := newEnvWith(t, envOptions{})
		e.svc.interfaceAddrs = list
		stop := e.svc.Start(context.Background(), Runtime{BaseURL: "http://127.0.0.1:8780/smn", Own: own})
		t.Cleanup(stop)
		return e
	}
	failing := func() ([]net.Addr, error) { return nil, errors.New("netlink refused") }
	e := start(t, failing)
	// Public ones too (C-045-2): this machine's own address may be one.
	for _, addr := range []string{"10.1.2.3", "192.168.0.7", "172.20.0.1", "100.64.1.1", "fd00::5", "203.0.113.9", "2001:db8::9"} {
		if err := e.svc.guard.checkAddr(netip.MustParseAddr(addr), 8781, true); err == nil {
			t.Errorf("listing failed: %s:8781 was let through", addr)
		}
		if err := e.svc.guard.checkAddr(netip.MustParseAddr(addr), 9000, true); err != nil {
			t.Errorf("listing failed: %s:9000, not WeiStack's port, refused: %v", addr, err)
		}
	}

	listed := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.1.2.3"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	// A later start that lists them clears the unknown state.
	e = newEnvWith(t, envOptions{})
	e.svc.interfaceAddrs = failing
	e.svc.Start(context.Background(), Runtime{BaseURL: "http://127.0.0.1:8780/smn", Own: own})()
	e.svc.interfaceAddrs = listed
	t.Cleanup(e.svc.Start(context.Background(), Runtime{BaseURL: "http://127.0.0.1:8780/smn", Own: own}))
	if err := e.svc.guard.checkAddr(netip.MustParseAddr("10.1.2.3"), 8781, true); err == nil {
		t.Error("listed: this machine's own address was let through")
	}
	if err := e.svc.guard.checkAddr(netip.MustParseAddr("10.1.2.4"), 8781, true); err != nil {
		t.Errorf("listed: another machine on the same port refused: %v", err)
	}
}
