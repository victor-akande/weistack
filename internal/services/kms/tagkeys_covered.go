package kms

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"kms:cmk:create",
	"kms:cmk:enable",
	"kms:cmk:disable",
	"kms:cmk:get",
	"kms:cmk:createDataKey",
	"kms:cmk:createDataKeyWithoutPlaintext",
	"kms:cmk:encryptDataKey",
	"kms:cmk:decryptDataKey",
	"kms:cmk:encryptData",
	"kms:cmk:decryptData",
	"kms:cmk:sign",
	"kms:cmk:verify",
	"kms:cmk:generateMac",
	"kms:cmk:verifyMac",
	"kms:cmk:getPublicKey",
	"kms:cmk:scheduleKeyDeletion",
	"kms:cmk:cancelKeyDeletion",
	"kms:cmk:updateKeyAlias",
	"kms:cmk:updateKeyDescription",
	"kms:cmk:createGrant",
	"kms:cmk:listGrants",
	"kms:cmk:retireGrant",
	"kms:cmk:revokeGrant",
	"kms:cmk:enableRotation",
	"kms:cmk:updateRotation",
	"kms:cmk:disableRotation",
	"kms:cmk:getRotation",
	"kms:cmk:createTag",
	"kms:cmk:createTags",
	"kms:cmk:deleteTag",
	"kms:cmk:getTags",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
