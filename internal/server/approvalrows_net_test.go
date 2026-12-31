package server

import (
	"slices"
	"testing"
)

var netAlong = map[string]alongCase{}

func TestNetRowsAreListed(t *testing.T) {
	t.Parallel()
	for _, action := range []string{
		"vpc:securityGroups:delete",
		"nat:snatRules:create", "nat:snatRules:update",
		"nat:dnatRules:create", "nat:dnatRules:update",
	} {
		if why := WhyNotApprovable(action); why != "" {
			t.Errorf("%s WhyNotApprovable = %q, want empty", action, why)
		}
	}
	for _, want := range []Taken{
		{Action: "vpc:securityGroups:delete", Also: []string{"vpc:securityGroupRules:delete"}, Always: true},
		{Action: "nat:snatRules:create", Also: []string{"eip:publicIps:associateInstance"}, Always: true},
		{Action: "nat:snatRules:update", Also: []string{"eip:publicIps:associateInstance"}, Always: false},
		{Action: "nat:dnatRules:create", Also: []string{"eip:publicIps:associateInstance"}, Always: true},
		{Action: "nat:dnatRules:update", Also: []string{"eip:publicIps:associateInstance"}, Always: false},
	} {
		if !slices.ContainsFunc(AlsoHolds(), func(k Taken) bool {
			return k.Action == want.Action && k.Always == want.Always && slices.Equal(k.Also, want.Also)
		}) {
			t.Errorf("AlsoHolds missing %+v: %+v", want, AlsoHolds())
		}
	}
}
