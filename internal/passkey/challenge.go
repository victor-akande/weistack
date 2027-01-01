package passkey

import (
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"slices"
	"sync"
	"time"
)

const challengeSize = 32

// Limits of the challenges kept. ChallengeLife is how long one counts that
// approves something.
const (
	ChallengeLife = 2 * time.Minute
	maxChallenges = 64
	maxInGroup    = 16
)

// Challenges gives out challenges, each for one use, and keeps with each
// what it was given out for: only that can be approved with it. It is safe
// for concurrent use.
type Challenges[T any] struct {
	now  func() time.Time
	life time.Duration

	mu   sync.Mutex
	live []challenge[T] // the oldest first
}

type challenge[T any] struct {
	hash  [sha256.Size]byte
	group string
	made  time.Time
	what  T
}

// NewChallenges returns an empty set, of challenges that count for life.
func NewChallenges[T any](now func() time.Time, life time.Duration) *Challenges[T] {
	return &Challenges[T]{now: now, life: life}
}

// New returns a new challenge for what. When there are too many, one is
// dropped: the oldest of the group, or of the group that has the most, so
// that many for one approval cannot push out another's.
func (c *Challenges[T]) New(group string, what T) []byte {
	b := make([]byte, challengeSize)
	_, _ = rand.Read(b) // never fails
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	n := map[string]int{}
	for _, l := range c.live {
		n[l.group]++
	}
	switch {
	case n[group] >= maxInGroup:
		c.dropOldest(group)
	case len(c.live) >= maxChallenges:
		most := c.live[0].group // the oldest wins a tie
		for _, l := range c.live {
			if n[l.group] > n[most] {
				most = l.group
			}
		}
		c.dropOldest(most)
	}
	c.live = append(c.live, challenge[T]{hash: sha256.Sum256(b), group: group, made: c.now(), what: what})
	return b
}

func (c *Challenges[T]) dropOldest(group string) {
	i := slices.IndexFunc(c.live, func(l challenge[T]) bool { return l.group == group })
	c.live = slices.Delete(c.live, i, i+1)
}

// Take returns what the challenge was given out for, and ends it. Call it
// before any other check, so that an answer that fails has used it up.
func (c *Challenges[T]) Take(b []byte) (what T, ok bool) {
	h := sha256.Sum256(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	for i, l := range c.live {
		if l.hash == h {
			c.live = slices.Delete(c.live, i, i+1)
			return l.what, true
		}
	}
	return what, false
}

// Clear ends every challenge.
func (c *Challenges[T]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.live = nil
}

// prune drops the challenges that are over, by the wall clock or by the
// time awake, or whose time is still to come.
func (c *Challenges[T]) prune() {
	now := c.now()
	kept := c.live[:0]
	for _, l := range c.live {
		age, wall := now.Sub(l.made), now.Round(0).Sub(l.made.Round(0))
		if age < c.life && wall < c.life && wall >= 0 {
			kept = append(kept, l)
		}
	}
	clear(c.live[len(kept):])
	c.live = kept
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func bitLen(b []byte) int { return new(big.Int).SetBytes(b).BitLen() }
