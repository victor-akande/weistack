package evs

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchVolumeTags":  reqbody.Of[batchVolumeTagsRequest](),
	"CreateSnapshot":   reqbody.Of[createSnapshotRequestBody](),
	"CreateVolume":     reqbody.Of[createVolumeRequestBody](),
	"ResizeVolume":     reqbody.Of[resizeVolumeRequest](),
	"RollbackSnapshot": reqbody.Of[rollbackSnapshotRequestBody](),
	"UpdateSnapshot":   reqbody.Of[updateSnapshotRequestBody](),
	"UpdateVolume":     reqbody.Of[updateVolumeRequestBody](),
}
