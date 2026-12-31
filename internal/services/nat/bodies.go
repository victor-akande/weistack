package nat

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchCreateDeleteNatGatewayTag":     reqbody.Of[batchNatGatewayTagsRequest](),
	"BatchCreateDeletePrivateNatTags":    reqbody.Of[batchNatGatewayTagsRequest](),
	"BatchCreateDeleteTransitIpTags":     reqbody.Of[batchNatGatewayTagsRequest](),
	"BatchCreateDeleteTransitSubnetTags": reqbody.Of[batchNatGatewayTagsRequest](),
	"BatchCreateNatGatewayDnatRules":     reqbody.Of[batchCreateDnatRulesRequest](),
	"CreateNatGateway":                   reqbody.Of[createNatGatewayRequest](),
	"CreateNatGatewayDnatRule":           reqbody.Of[createDnatRuleRequest](),
	"CreateNatGatewaySnatRule":           reqbody.Of[createSnatRuleRequest](),
	"CreateNatGatewayTag":                reqbody.Of[createNatGatewayTagRequest](),
	"CreatePrivateDnat":                  reqbody.Of[createPrivateDnatRequest](),
	"CreatePrivateNat":                   reqbody.Of[createPrivateNatRequest](),
	"CreatePrivateNatTag":                reqbody.Of[createNatGatewayTagRequest](),
	"CreatePrivateSnat":                  reqbody.Of[createPrivateSnatRequest](),
	"CreateTransitIp":                    reqbody.Of[createTransitIPRequest](),
	"CreateTransitIpTag":                 reqbody.Of[createNatGatewayTagRequest](),
	"CreateTransitSubnet":                reqbody.Of[createTransitSubnetRequest](),
	"CreateTransitSubnetTag":             reqbody.Of[createNatGatewayTagRequest](),
	"ListNatGatewayByTag":                reqbody.Of[listNatGatewaysByTagRequest](),
	"ListPrivateNatsByTags":              reqbody.Of[listNatGatewaysByTagRequest](),
	"ListTransitIpsByTags":               reqbody.Of[listNatGatewaysByTagRequest](),
	"ListTransitSubnetsByTags":           reqbody.Of[listNatGatewaysByTagRequest](),
	"UpdateNatGateway":                   reqbody.Of[updateNatGatewayRequest](),
	"UpdateNatGatewayDnatRule":           reqbody.Of[updateDnatRuleRequest](),
	"UpdateNatGatewaySnatRule":           reqbody.Of[updateSnatRuleRequest](),
	"UpdatePrivateDnat":                  reqbody.Of[updatePrivateDnatRequest](),
	"UpdatePrivateNat":                   reqbody.Of[updatePrivateNatRequest](),
	"UpdatePrivateSnat":                  reqbody.Of[updatePrivateSnatRequest](),
	"UpdateTransitSubnet":                reqbody.Of[updateTransitSubnetRequest](),
}
