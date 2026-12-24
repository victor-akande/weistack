package csms

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchCreateOrDeleteTags": reqbody.Of[batchTagsRequest](),
	"CreateSecret":            reqbody.Of[createSecretRequestBody](),
	"CreateSecretTag":         reqbody.Of[createTagRequest](),
	"CreateSecretVersion":     reqbody.Of[createVersionRequest](),
	"DeleteSecretForSchedule": reqbody.Of[scheduleDeleteRequest](),
	"GenerateRandomPassword":  reqbody.Of[generatePasswordRequest](),
	"ListResourceInstances":   reqbody.Of[listResourceInstancesRequest](),
	"UpdateSecret":            reqbody.Of[updateSecretRequestBody](),
	"UpdateSecretStage":       reqbody.Of[updateStageRequest](),
	"UpdateVersion":           reqbody.Of[updateVersionRequest](),
	"UploadSecretBlob":        reqbody.Of[uploadSecretBlobRequest](),
}
