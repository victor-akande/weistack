package eip

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AddPublicipsIntoSharedBandwidth":    reqbody.Of[addPublicIPsIntoSharedBandwidthRequest](),
	"AssociatePublicips":                 reqbody.Of[associatePublicIPsRequest](),
	"BatchCreatePublicipTags":            reqbody.Of[batchPublicIPTagsRequest](),
	"CreatePublicip":                     reqbody.Of[createPublicIPRequest](),
	"CreatePublicipTag":                  reqbody.Of[createPublicIPTagRequest](),
	"CreateSharedBandwidth":              reqbody.Of[createSharedBandwidthRequest](),
	"ListPublicipsByTags":                reqbody.Of[listPublicIPsByTagsRequest](),
	"RemovePublicipsFromSharedBandwidth": reqbody.Of[removeFromSharedBandwidthRequest](),
	"UpdateBandwidth":                    reqbody.Of[updateBandwidthRequest](),
	"UpdatePrePaidBandwidth":             reqbody.Of[updateBandwidthRequest](),
	"UpdatePublicip":                     reqbody.Of[updatePublicIPRequest](),
	"UpdatePublicipV3":                   reqbody.Of[updatePublicIPV3Request](),
}
