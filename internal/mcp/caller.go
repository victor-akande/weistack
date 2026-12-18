// Package mcp is `weistack mcp` (#159): a Model Context Protocol server
// over stdio that lets an AI agent's client act as one agent made with
// `weistack agent create`, and as nothing more.
//
// It is a thin client. It holds the agent file's bootstrap key and the
// session it starts with it, and never opens WeiStack's data directory:
// every tool call is an HTTP request to WeiStack, signed with the
// session's temporary keys, so authorization, quotas, faults, the breaker
// and the audit log treat it as any other client.
package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// renewBefore is how long before a session expires a new one is started.
const renewBefore = 5 * time.Minute

// maxResponse bounds a response read from WeiStack.
const maxResponse = 8 << 20

// An agent over WeiStack's -agent-rate gets 429 (OBS: 503 SlowDown) with
// Retry-After, and its request is not run (#202). The caller waits as long and sends it again,
// up to throttleRetries times, so that a tool making several requests
// slows down instead of returning some of them refused. A longer wait
// than maxThrottleWait is returned to the agent as it is.
const (
	throttleRetries = 3
	maxThrottleWait = 10 * time.Second
)

// session is an agent session's temporary keys. They live only in memory.
type session struct {
	accessKey, secretKey, token string
	expires                     time.Time
}

// Caller sends an agent's requests to WeiStack, signed with a session it
// starts and renews with the agent file's bootstrap key.
type Caller struct {
	file agents.File
	base string
	http *http.Client
	now  func() time.Time
	wait func(context.Context, time.Duration) bool

	mu   sync.Mutex
	sess session
}

// NewCaller returns a Caller for the agent file f, calling base (its
// endpoint, or its LAN endpoint, whose certificate f.CA signs).
func NewCaller(f agents.File, base string) (*Caller, error) {
	if f.AgencyURN == "" || f.AccessKey == "" || f.SecretKey == "" || f.TTLSeconds <= 0 {
		return nil, errors.New("the agent file is incomplete: make it again with weistack agent create")
	}
	client := &http.Client{
		Timeout: 60 * time.Second,
		// A redirect would send the signed request somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if strings.HasPrefix(base, "https://") {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(f.CA)) {
			return nil, errors.New("the agent file holds no CA for its https endpoint")
		}
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			Proxy:           nil, // never through a proxy from the environment
		}
	} else {
		client.Transport = &http.Transport{Proxy: nil}
	}
	return &Caller{file: f, base: strings.TrimSuffix(base, "/"), http: client, now: time.Now, wait: sleep}, nil
}

// Expires returns when the current session expires, zero before the first.
func (c *Caller) Expires() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess.expires
}

// current returns a session with at least renewBefore left, starting a
// new one when needed.
func (c *Caller) current(ctx context.Context) (session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess.accessKey != "" && c.now().Add(renewBefore).Before(c.sess.expires) {
		return c.sess, nil
	}
	s, err := c.assume(ctx)
	if err != nil {
		return session{}, err
	}
	c.sess = s
	return s, nil
}

// assume starts a session of the agent's agency with the bootstrap key.
func (c *Caller) assume(ctx context.Context) (session, error) {
	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return session{}, err
	}
	body, err := json.Marshal(map[string]any{
		"agency_urn":          c.file.AgencyURN,
		"agency_session_name": c.file.Name + "-" + hex.EncodeToString(suffix),
		"duration_seconds":    c.file.TTLSeconds,
	})
	if err != nil {
		return session{}, err
	}
	status, got, err := c.send(ctx, session{accessKey: c.file.AccessKey, secretKey: c.file.SecretKey},
		http.MethodPost, "/sts/v5/agencies/assume", "", body, nil)
	if err != nil {
		return session{}, err
	}
	if status != http.StatusOK {
		return session{}, &SessionError{Agency: c.file.AgencyName, Status: status, Body: string(bytes.TrimSpace(got))}
	}
	var res struct {
		Credentials struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
			SecurityToken   string `json:"security_token"`
			Expiration      string `json:"expiration"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(got, &res); err != nil {
		return session{}, fmt.Errorf("starting a session: %w", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, res.Credentials.Expiration)
	if err != nil {
		return session{}, fmt.Errorf("starting a session: its expiration %q: %w", res.Credentials.Expiration, err)
	}
	return session{
		accessKey: res.Credentials.AccessKeyID, secretKey: res.Credentials.SecretAccessKey,
		token: res.Credentials.SecurityToken, expires: expires,
	}, nil
}

// SessionError is WeiStack's refusal to start the agent's session: the
// agent is suspended or revoked, or its file is stale.
type SessionError struct {
	Agency string
	Status int
	Body   string
}

func (e *SessionError) Error() string {
	return fmt.Sprintf("WeiStack refused to start a session of %s (%d): %s; is the agent suspended or revoked (weistack agent list)?", e.Agency, e.Status, e.Body)
}

// Do sends a request as the agent's session: path has the /{service}
// prefix, rawQuery is encoded. It returns the status and at most
// maxResponse bytes of the body.
func (c *Caller) Do(ctx context.Context, method, path, rawQuery string, body []byte, header http.Header) (int, http.Header, []byte, error) {
	s, err := c.current(ctx)
	if err != nil {
		return 0, nil, nil, err
	}
	return c.sendFull(ctx, s, method, path, rawQuery, body, header)
}

func (c *Caller) send(ctx context.Context, s session, method, path, rawQuery string, body []byte, header http.Header) (int, []byte, error) {
	status, _, got, err := c.sendFull(ctx, s, method, path, rawQuery, body, header)
	return status, got, err
}

// sendFull sends the request, again after each Retry-After while WeiStack
// throttles the agent.
func (c *Caller) sendFull(ctx context.Context, s session, method, path, rawQuery string, body []byte, header http.Header) (int, http.Header, []byte, error) {
	for try := 0; ; try++ {
		status, h, got, err := c.sendOnce(ctx, s, method, path, rawQuery, body, header)
		if err != nil || status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable || try == throttleRetries {
			return status, h, got, err
		}
		wait, ok := retryAfter(h)
		if !ok || !c.wait(ctx, wait) {
			return status, h, got, nil
		}
	}
}

// retryAfter is a response's Retry-After, in seconds, when it is one to
// wait for.
func retryAfter(h http.Header) (time.Duration, bool) {
	n, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || n < 0 {
		return 0, false
	}
	d := time.Duration(n) * time.Second
	return d, d <= maxThrottleWait
}

// sleep waits d, or until ctx ends, and reports whether it waited d.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// sendOnce signs and sends the request once.
func (c *Caller) sendOnce(ctx context.Context, s session, method, path, rawQuery string, body []byte, header http.Header) (int, http.Header, []byte, error) {
	u := c.base + path
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.token != "" {
		req.Header.Set("X-Security-Token", s.token)
	}
	sigcheck.SignSDKHMAC(req, s.accessKey, s.secretKey, req.URL.EscapedPath(), body, c.now())
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("WeiStack at %s did not answer: %w", c.base, err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return 0, nil, nil, err
	}
	return res.StatusCode, res.Header, got, nil
}

// Operations fetches WeiStack's operation catalogue, which needs no
// credentials.
func (c *Caller) Operations(ctx context.Context) (Catalogue, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/_weistack/operations", http.NoBody)
	if err != nil {
		return Catalogue{}, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return Catalogue{}, fmt.Errorf("WeiStack at %s did not answer: %w", c.base, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Catalogue{}, fmt.Errorf("WeiStack at %s has no operation catalogue (%s): it is older than this weistack", c.base, res.Status)
	}
	var cat Catalogue
	if err := json.NewDecoder(io.LimitReader(res.Body, maxResponse)).Decode(&cat); err != nil {
		return Catalogue{}, fmt.Errorf("reading the operation catalogue: %w", err)
	}
	return cat, nil
}

// isolationServerView fetches GET /_weistack/health and returns the server's
// reported isolation server_view ("Open" or "Checked"). If health is
// unreachable, returns a non-OK status, omits isolation, or reports an
// unexpected value, it returns "".
func (c *Caller) isolationServerView(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/_weistack/health", http.NoBody)
	if err != nil {
		return ""
	}
	res, err := c.http.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ""
	}
	var h struct {
		Isolation *struct {
			ServerView string `json:"server_view"`
		} `json:"isolation"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxResponse)).Decode(&h); err != nil {
		return ""
	}
	if h.Isolation == nil {
		return ""
	}
	switch h.Isolation.ServerView {
	case "Open", "Checked":
		return h.Isolation.ServerView
	default:
		return ""
	}
}

// Permissions asks WeiStack what the agent's policies say of actions
// (POST /_weistack/permissions): allowed, denied, depends or unknown.
func (c *Caller) Permissions(ctx context.Context, actions []string) (map[string]string, error) {
	body, err := json.Marshal(map[string]any{"actions": actions, "project_id": c.file.ProjectID})
	if err != nil {
		return nil, err
	}
	status, _, got, err := c.Do(ctx, http.MethodPost, "/_weistack/permissions", "", body, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("WeiStack answered %d to the permissions query: %s", status, bytes.TrimSpace(got))
	}
	var res struct {
		Permissions []struct {
			Action     string `json:"action"`
			Permission string `json:"permission"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(got, &res); err != nil {
		return nil, fmt.Errorf("reading permissions: %w", err)
	}
	out := make(map[string]string, len(res.Permissions))
	for _, p := range res.Permissions {
		out[p.Action] = p.Permission
	}
	return out, nil
}
