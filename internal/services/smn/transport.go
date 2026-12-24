package smn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var errHostGuardRefused = errors.New("endpoint refused by host guard")

func parseEndpointTarget(raw string) (host string, port uint16, target string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", 0, "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, "", errors.New("missing host")
	}
	if rawPort := u.Port(); rawPort != "" {
		p, parseErr := strconv.ParseUint(rawPort, 10, 16)
		if parseErr != nil || p == 0 {
			return "", 0, "", errors.New("invalid port")
		}
		port = uint16(p)
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	target = scheme + "://" + net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
	return host, port, target, nil
}

func (s *Service) deliverHTTP(ctx context.Context, rt Runtime, endpoint string, headers http.Header, body []byte) (int, error) {
	host, port, target, err := parseEndpointTarget(endpoint)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", errHostGuardRefused, err)
	}

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	timer := s.clock.NewTimerAt(s.clock.Now().Add(deliveryTimeout))
	defer timer.Stop()

	timedOut := make(chan struct{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-timer.C():
			close(timedOut)
			cancel()
		case <-done:
		case <-ctx.Done():
		}
	}()

	var ips []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = s.resolver.LookupNetIP(reqCtx, "ip", host)
		if err != nil {
			select {
			case <-timedOut:
				return 0, context.DeadlineExceeded
			default:
				return 0, err
			}
		}
	}

	allowed := s.guard.matchesAllow(host)
	var checkedIP netip.Addr
	var found bool
	var lastGuardErr error
	for _, ip := range ips {
		guardErr := s.guard.checkAddr(ip, port, allowed)
		if guardErr == nil {
			checkedIP = ip.WithZone("").Unmap()
			found = true
			break
		}
		lastGuardErr = guardErr
	}
	if !found {
		if lastGuardErr == nil {
			lastGuardErr = errors.New("no valid IP addresses")
		}
		return 0, fmt.Errorf("%w: %w", errHostGuardRefused, lastGuardErr)
	}

	dialAddr := netip.AddrPortFrom(checkedIP, port).String()
	dialFn := s.dial
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}

	var roots *x509.CertPool
	if rt.RootCAs != nil && strings.HasPrefix(target, "https://") {
		roots = rt.RootCAs()
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			return dialFn(dialCtx, network, dialAddr)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   deliveryTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		select {
		case <-timedOut:
			return 0, context.DeadlineExceeded
		default:
			return 0, err
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseReadBytes))
	return resp.StatusCode, nil
}
