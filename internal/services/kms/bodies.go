package kms

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchCreateKmsTags":            reqbody.Of[batchTagsRequest](),
	"CancelGrant":                   reqbody.Of[grantRef](),
	"CancelKeyDeletion":             reqbody.Of[keyRef](),
	"CancelSelfGrant":               reqbody.Of[grantRef](),
	"CreateDatakey":                 reqbody.Of[createDatakeyRequest](),
	"CreateDatakeyWithoutPlaintext": reqbody.Of[createDatakeyRequest](),
	"CreateGrant":                   reqbody.Of[createGrantRequest](),
	"CreateKey":                     reqbody.Of[createKeyRequest](),
	"CreateKmsTag":                  reqbody.Of[createTagRequest](),
	"CreateRandom":                  reqbody.Of[genRandomRequest](),
	"CreateSign":                    reqbody.Of[signRequest](),
	"DecryptData":                   reqbody.Of[decryptDataRequest](),
	"DecryptDatakey":                reqbody.Of[decryptDatakeyRequest](),
	"DeleteKey":                     reqbody.Of[scheduleDeletionRequest](),
	"DisableKey":                    reqbody.Of[keyRef](),
	"DisableKeyRotation":            reqbody.Of[keyRef](),
	"EnableKey":                     reqbody.Of[keyRef](),
	"EnableKeyRotation":             reqbody.Of[keyRef](),
	"EncryptData":                   reqbody.Of[encryptDataRequest](),
	"EncryptDatakey":                reqbody.Of[encryptDatakeyRequest](),
	"GenerateMac":                   reqbody.Of[macRequest](),
	"ListGrants":                    reqbody.Of[listGrantsRequest](),
	"ListKeyDetail":                 reqbody.Of[keyRef](),
	"ListKeys":                      reqbody.Of[listKeysRequest](),
	"ListKmsByTags":                 reqbody.Of[listByTagsRequest](),
	"ListRetirableGrants":           reqbody.Of[listRetirableGrantsRequest](),
	"ShowKeyRotationStatus":         reqbody.Of[keyRef](),
	"ShowPublicKey":                 reqbody.Of[keyRef](),
	"UpdateKeyAlias":                reqbody.Of[updateAliasRequest](),
	"UpdateKeyDescription":          reqbody.Of[updateDescriptionRequest](),
	"UpdateKeyRotationInterval":     reqbody.Of[rotationIntervalRequest](),
	"ValidateSignature":             reqbody.Of[signRequest](),
	"VerifyMac":                     reqbody.Of[macRequest](),
}
