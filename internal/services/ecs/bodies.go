package ecs

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AttachServerVolume":      reqbody.Of[attachVolumeRequest](),
	"BatchAction":             reqbody.Of[batchActionRequest](),
	"BatchServerTags":         reqbody.Of[tagActionRequest](),
	"CreatePostPaidServers":   reqbody.Of[createServersRequest](),
	"CreateServers":           reqbody.Of[createServersRequest](),
	"DeleteServers":           reqbody.Of[deleteServersRequest](),
	"NovaCreateKeypair":       reqbody.Of[novaCreateKeypairRequest](),
	"ResizePostPaidServer":    reqbody.Of[resizeRequest](),
	"UpdateServer":            reqbody.Of[updateServerRequest](),
	"UpdateServerBlockDevice": reqbody.Of[updateBlockDeviceRequest](),
}
