package nat

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"nat:natGateways:create",
	"nat:natGateways:get",
	"nat:natGateways:update",
	"nat:natGateways:delete",
	"nat:natGateways:createTags",
	"nat:natGateways:deleteTags",
	"nat:natGateways:listTags",
	"nat:snatRules:create",
	"nat:snatRules:get",
	"nat:snatRules:update",
	"nat:snatRules:delete",
	"nat:dnatRules:create",
	"nat:dnatRules:get",
	"nat:dnatRules:update",
	"nat:dnatRules:delete",
	"nat:privateNatGateways:create",
	"nat:privateNatGateways:get",
	"nat:privateNatGateways:update",
	"nat:privateNatGateways:delete",
	"nat:privateNatGateways:createTags",
	"nat:privateNatGateways:deleteTags",
	"nat:privateNatGateways:listTags",
	"nat:transitSubnets:create",
	"nat:transitSubnets:get",
	"nat:transitSubnets:update",
	"nat:transitSubnets:delete",
	"nat:transitSubnets:createTags",
	"nat:transitSubnets:deleteTags",
	"nat:transitSubnets:listTags",
	"nat:privateNatTransitIps:create",
	"nat:privateNatTransitIps:get",
	"nat:privateNatTransitIps:delete",
	"nat:privateNatTransitIps:createTags",
	"nat:privateNatTransitIps:deleteTags",
	"nat:privateNatTransitIps:listTags",
	"nat:privateNatSnatRules:create",
	"nat:privateNatSnatRules:get",
	"nat:privateNatSnatRules:update",
	"nat:privateNatSnatRules:delete",
	"nat:privateNatDnatRules:create",
	"nat:privateNatDnatRules:get",
	"nat:privateNatDnatRules:update",
	"nat:privateNatDnatRules:delete",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
