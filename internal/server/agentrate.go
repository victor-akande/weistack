package server

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
)

// Each AI agent's requests go through a token bucket (#202): rate
// requests per second, with a burst of twice that. One bucket serves all
// of an agent's sessions, so an agent cannot raise its rate by assuming
// its agency again. People, CI and other callers are not limited.

// agentBucketIdle is how long a bucket is kept unused. After that it is
// full again anyway, so dropping it loses nothing.
const agentBucketIdle = time.Minute

type agentBucket struct {
	tokens float64
	last   time.Time
}

// agentLimiter holds a bucket per agent, keyed by account and agency.
type agentLimiter struct {
	rate  float64
	burst float64

	mu      sync.Mutex
	buckets map[string]*agentBucket
	swept   time.Time
}

// newAgentLimiter returns a limiter of rate requests per second, or nil
// (no limit) when rate is 0.
func newAgentLimiter(rate int) *agentLimiter {
	if rate <= 0 {
		return nil
	}
	return &agentLimiter{rate: float64(rate), burst: 2 * float64(rate), buckets: map[string]*agentBucket{}}
}

// take takes a token from key's bucket at now. When none is left it
// reports how long until one is.
func (l *agentLimiter) take(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) >= agentBucketIdle {
		for k, b := range l.buckets {
			if now.Sub(b.last) >= agentBucketIdle {
				delete(l.buckets, k)
			}
		}
		l.swept = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &agentBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed.Seconds()*l.rate)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// throttleAgent answers r with API Gateway's throttling error when r is
// an AI agent's and the agent is over its rate. It reports whether it
// answered.
func (s *Server) throttleAgent(m *mounted, w http.ResponseWriter, r *http.Request) bool {
	if s.agentRate == nil {
		return false
	}
	p := auth.FromContext(r.Context()).Principal
	if !strings.HasPrefix(p.AgencyName, agents.Prefix) {
		return false
	}
	ok, wait := s.agentRate.take(p.AccountID+"/"+p.AgencyName, s.now())
	if ok {
		return false
	}
	refusedBy(r, audit.ByRate, "over -agent-rate")
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	style, e := apierr.StyleFlatRequestID, errThrottled
	if m.svc.Name() == "obs" {
		style, e = apierr.StyleXML, errSlowDown
	}
	apierr.Write(w, r, style, e.WithHint("WeiStack limits each AI agent to -agent-rate requests per second; wait for Retry-After seconds"))
	return true
}
