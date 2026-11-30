package audit

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelect(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	opts.segmentLimit = 2 << 10 // the events span several segments
	l := open(t, opts)
	ctx := context.Background()
	const n = 40
	for i := range n {
		e := apiEvent(i)
		e.Time = c.Now()
		if err := l.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
		c.Add(time.Minute)
	}
	if err := l.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	segs, err := listSegments(opts.Dir)
	if err != nil || len(segs) < 3 {
		t.Fatalf("%d segments, %v: the test needs several", len(segs), err)
	}

	even := func(e *Event) bool { return strings.ContainsAny(e.Op.ResourceID[len(e.Op.ResourceID)-1:], "02468") }
	evs, more, err := l.Select(ctx, Filter{Kinds: []string{KindAPI}, Limit: 5}, even)
	if err != nil || !more || len(evs) != 5 {
		t.Fatalf("Select = %d events, more %v, %v", len(evs), more, err)
	}
	for i, e := range evs {
		if !even(&e) || (i > 0 && e.Seq >= evs[i-1].Seq) {
			t.Errorf("event %d: %s seq %d", i, e.Op.ResourceID, e.Seq)
		}
	}

	// Since stops at old segments and still finds every recent event.
	since := c.Now().Add(-10 * time.Minute)
	evs, more, err = l.Select(ctx, Filter{Kinds: []string{KindAPI}, Since: since, Limit: MaxQueryLimit}, nil)
	if err != nil || more || len(evs) != 10 {
		t.Errorf("since the last 10 minutes = %d events, more %v, %v", len(evs), more, err)
	}

	// A directory with no log is empty, not an error.
	evs, more, err = DirReader(filepath.Join(t.TempDir(), "none")).Select(ctx, Filter{}, nil)
	if err != nil || more || len(evs) != 0 {
		t.Errorf("no log = %v, %v, %v", evs, more, err)
	}
	// DirReader reads the same log.
	evs, _, err = DirReader(opts.Dir).Select(ctx, Filter{Kinds: []string{KindAPI}, Limit: 1}, nil)
	if err != nil || len(evs) != 1 || evs[0].Op.ResourceID != "vpc-39" {
		t.Errorf("DirReader = %v, %v", evs, err)
	}
}
