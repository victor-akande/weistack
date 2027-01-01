package passkey

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var start = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)

func clock() time.Time { return start }

func TestChallengeCountsOnce(t *testing.T) {
	c := NewChallenges[string](clock, ChallengeLife)
	b := c.New("a", "delete db-1")
	var won atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if what, ok := c.Take(b); ok {
				won.Add(1)
				if what != "delete db-1" {
					t.Errorf("for %q", what)
				}
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("used %d times", won.Load())
	}
	if _, ok := c.Take(make([]byte, challengeSize)); ok {
		t.Fatal("took one that was never given out")
	}
}

func TestChallengeLife(t *testing.T) {
	now := start
	c := NewChallenges[int](func() time.Time { return now }, ChallengeLife)
	for name, step := range map[string]struct {
		by time.Duration
		ok bool
	}{
		"in time": {ChallengeLife - 1, true}, "over": {ChallengeLife, false}, "clock set back": {-time.Second, false},
	} {
		now = start
		b := c.New("a", 1)
		now = start.Add(step.by)
		if _, ok := c.Take(b); ok != step.ok {
			t.Errorf("%s: %v", name, ok)
		}
	}
	now = start
	b := c.New("a", 1)
	c.Clear()
	if _, ok := c.Take(b); ok {
		t.Error("after Clear")
	}
}

func TestManyChallengesPushOutTheirOwn(t *testing.T) {
	c := NewChallenges[string](clock, ChallengeLife)
	person := c.New("the person's", "x")
	first := c.New("flood", "x")
	for range maxInGroup {
		c.New("flood", "x")
	}
	if len(c.live) != maxInGroup+1 {
		t.Fatalf("%d live", len(c.live))
	}
	if _, ok := c.Take(first); ok {
		t.Error("the flood's oldest is still there")
	}
	for i := range 10 {
		for range maxInGroup {
			c.New(fmt.Sprint("flood ", i), "x")
		}
	}
	if len(c.live) != maxChallenges {
		t.Fatalf("%d live, want %d", len(c.live), maxChallenges)
	}
	if _, ok := c.Take(person); !ok {
		t.Error("the flood pushed out the person's challenge")
	}
}
