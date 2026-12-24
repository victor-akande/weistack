package vpc

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchCreateSecurityGroupTags": reqbody.Of[batchTagsRequest](),
	"BatchCreateSubnetTags":        reqbody.Of[batchTagsRequest](),
	"BatchCreateVpcTags":           reqbody.Of[batchTagsRequest](),
	"CreateSecurityGroup":          reqbody.Of[createSecurityGroupRequest](),
	"CreateSecurityGroupRule":      reqbody.Of[createSecurityGroupRuleRequest](),
	"CreateSecurityGroupRuleV1":    reqbody.Of[v1CreateRuleRequest](),
	"CreateSecurityGroupTag":       reqbody.Of[createTagRequest](),
	"CreateSecurityGroupV1":        reqbody.Of[v1CreateGroupRequest](),
	"CreateSubnet":                 reqbody.Of[createSubnetRequest](),
	"CreateSubnetTag":              reqbody.Of[createTagRequest](),
	"CreateVpc":                    reqbody.Of[createVPCRequest](),
	"CreateVpcResourceTag":         reqbody.Of[createTagRequest](),
	"ListSecurityGroupsByTags":     reqbody.Of[listByTagsRequest](),
	"ListSubnetsByTags":            reqbody.Of[listByTagsRequest](),
	"ListVpcsByTags":               reqbody.Of[listByTagsRequest](),
	"UpdateSecurityGroup":          reqbody.Of[updateSecurityGroupRequest](),
	"UpdateSubnet":                 reqbody.Of[updateSubnetRequest](),
	"UpdateVpc":                    reqbody.Of[updateVPCRequest](),
}
