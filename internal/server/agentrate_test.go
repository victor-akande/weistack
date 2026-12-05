package server

import (
	"strconv"
	"testing"
	"time"
)

// testRate is the limiter's rate in these tests.
const testRate = 4

// A bucket starts full (twice the rate), refills at the rate, never
// beyond the burst, and says how long until the next token.
func TestAgentLimiterRefills(t *testing.T) {
	t.Parallel()
	l := newAgentLimiter(testRate)
	now := time.Unix(0, 0)
	for i := range 2 * testRate {
		if ok, _ := l.take("a", now); !ok {
			t.Fatalf("take %d of the burst refused", i+1)
		}
	}
	ok, wait := l.take("a", now)
	if ok || wait != time.Second/testRate {
		t.Fatalf("over the burst = %v, wait %v; want refused, wait %v", ok, wait, time.Second/testRate)
	}
	if ok, _ := l.take("a", now.Add(time.Second/testRate)); !ok {
		t.Error("one token's time later: refused")
	}
	if ok, _ := l.take("b", now); !ok {
		t.Error("another key shares the bucket")
	}
	// A long idle refills to the burst only.
	later := now.Add(time.Hour)
	for i := range 2 * testRate {
		if ok, _ := l.take("a", later); !ok {
			t.Fatalf("take %d after an idle hour refused", i+1)
		}
	}
	if ok, _ := l.take("a", later); ok {
		t.Error("the bucket refilled beyond its burst")
	}
}

// Buckets idle for agentBucketIdle are dropped, so the map stays bounded.
func TestAgentLimiterDropsIdleBuckets(t *testing.T) {
	t.Parallel()
	l := newAgentLimiter(testRate)
	now := time.Unix(0, 0)
	for i := range 10 {
		l.take(strconv.Itoa(i), now)
	}
	l.take("fresh", now.Add(agentBucketIdle))
	if n := len(l.buckets); n != 1 {
		t.Errorf("buckets after the idle time = %d, want 1", n)
	}
}

func TestAgentLimiterZeroIsOff(t *testing.T) {
	t.Parallel()
	if l := newAgentLimiter(0); l != nil {
		t.Error("-agent-rate 0 made a limiter")
	}
}

// The limiter adds well under 50 µs per request (#202).
func BenchmarkAgentLimiter(b *testing.B) {
	l := newAgentLimiter(1 << 30)
	keys := make([]string, 100)
	for i := range keys {
		keys[i] = "account/weistack-agent-" + strconv.Itoa(i)
	}
	now := time.Unix(0, 0)
	b.ResetTimer()
	for i := range b.N {
		l.take(keys[i%len(keys)], now)
	}
}
