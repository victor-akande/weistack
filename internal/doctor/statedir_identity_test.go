package doctor

import (
	"context"
	"path"
	"strings"
	"testing"
)

// swappingSystem reports a new inode for StateDir from the second Lstat on,
// as if the directory were replaced while the probes ran.
type swappingSystem struct {
	*fakeSystem
	calls int
}

func (s *swappingSystem) Lstat(p string) (FileStat, error) {
	st, err := s.fakeSystem.Lstat(p)
	if err == nil && path.Clean(p) == path.Clean(s.marker.StateDir) {
		s.calls++
		if s.calls > 1 {
			st.Ino += 1000
		}
	}
	return st, err
}

func TestStateDirSwappedDuringChecks(t *testing.T) {
	t.Parallel()
	srv := newHealthTestServer(t, LevelChecked, true, 4321)

	rep := Run(context.Background(), Options{System: withPassingRoutes(isolatedLinuxFake(false)), HTTPClient: srv.Client(), URL: srv.URL})
	if !rep.Separated {
		t.Fatalf("baseline must be separated: %+v", rep.Checks)
	}

	sys := &swappingSystem{fakeSystem: withPassingRoutes(isolatedLinuxFake(false))}
	rep = Run(context.Background(), Options{System: sys, HTTPClient: srv.Client(), URL: srv.URL})
	if rep.Separated {
		t.Fatal("separated must be false when StateDir is replaced during the check")
	}
	failed := 0
	for _, c := range rep.Checks {
		if stateDirChecks[c.ID] {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "replaced during the check") {
				t.Fatalf("%s = %+v, want fail naming the swap", c.ID, c)
			}
			failed++
		}
	}
	if failed < 5 {
		t.Fatalf("only %d state-dir checks failed", failed)
	}
}
