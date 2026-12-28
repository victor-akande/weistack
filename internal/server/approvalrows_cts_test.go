package server

import (
	"slices"
	"testing"
)

var ctsAlong = map[string]alongCase{}

// The service lists what goes with these calls, so a person can approve
// them, and a rule on making a bucket holds those that make one.
func TestCTSRowsAreListed(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"cts:tracker:create", "cts:tracker:update", "cts:tracker:delete",
		"cts:notification:create", "cts:notification:update", "cts:notification:delete"} {
		if why := WhyNotApprovable(action); why != "" {
			t.Errorf("%s: %q, want it approvable", action, why)
		}
	}
	for _, action := range []string{"cts:tracker:create", "cts:tracker:update"} {
		if !slices.ContainsFunc(AlsoHolds(), func(k Taken) bool {
			return k.Action == action && !k.Always && slices.Equal(k.Also, []string{"obs:bucket:createBucket"})
		}) {
			t.Errorf("AlsoHolds has no %s that can make a bucket: %+v", action, AlsoHolds())
		}
	}
}
