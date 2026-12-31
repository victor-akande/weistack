package server

import (
	"slices"
	"testing"
)

var smnAlong = map[string]alongCase{}

func TestSMNRowsAreListed(t *testing.T) {
	t.Parallel()
	if why := WhyNotApprovable("smn:topic:publish"); why != "" {
		t.Errorf("smn:topic:publish WhyNotApprovable = %q, want empty", why)
	}
	if why := WhyNotApprovable("smn:topic:delete"); why != "" {
		t.Errorf("smn:topic:delete WhyNotApprovable = %q, want empty", why)
	}
	if !slices.ContainsFunc(AlsoHolds(), func(k Taken) bool {
		return k.Action == "smn:topic:delete" && k.Always && slices.Equal(k.Also, []string{"smn:topic:deleteSubscription"})
	}) {
		t.Errorf("AlsoHolds missing smn:topic:delete -> smn:topic:deleteSubscription: %+v", AlsoHolds())
	}
}
