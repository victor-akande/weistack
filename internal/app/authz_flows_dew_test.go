package app

import "slices"

// kmsStep is a KMS operation on the key $k, guarded by kms:cmk:<action>.
func kmsStep(op, action, fields string, pure bool) authzStep {
	return kmsStepOn("$k", op, action, fields, pure)
}

func kmsStepOn(key, op, action, fields string, pure bool) authzStep {
	body := `{"key_id":"` + key + `"`
	if fields != "" {
		body += "," + fields
	}
	return authzStep{
		req: "kms POST /v1.0/$p/kms/" + op, body: body + "}", pure: pure,
		perm: "kms:cmk:" + action + " @ kms:KeyId:" + key,
	}
}

// saving returns the step with values to save.
func (s authzStep) saving(save string) authzStep {
	s.save = save
	return s
}

// keyCreate creates a key for data under the alias, and saves its ID as k.
func keyCreate(alias string) authzStep {
	return authzStep{
		req: "kms POST /v1.0/$p/kms/create-key", body: `{"key_alias":"` + alias + `-$n"}`,
		save: "k=key_info.key_id", perm: "kms:cmk:create @ kms:KeyId:*",
	}
}

const (
	zeroKey       = "0000000000000000000000000000000000000000000000000000000000000000"
	zeroKeySHA256 = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"

	messageText = `"message":"dGV4dA=="`
	signing     = `"signing_algorithm":"ECDSA_SHA_256","message_type":"RAW",` + messageText
	macOf       = `"mac_algorithm":"HMAC_SHA_256",` + messageText

	// What using a KMS key needs besides the operation's own permission.
	sealsWithKey = "; kms:cmk:createDataKey @ kms:KeyId:$k"
	opensWithKey = "; kms:cmk:decryptDataKey @ kms:KeyId:$k"
	// underKey protects a private key with the KMS key, and underAlias
	// with the one of that name.
	underKey   = `"encryption":{"type":"kms","kms_key_id":"$k"}`
	underAlias = `"encryption":{"type":"kms","kms_key_name":"kps-$n"}`
	protects   = "; kms:cmk:list @ kms:KeyId:*" + sealsWithKey

	onSecret = " @ csms:secretName:s-$n"
	onKey    = " @ kps:SSHKeyPair:k-$n"
	onSealed = " @ kps:SSHKeyPair:sealed-$n"
)

// dewFlows use keys (KMS), secrets (CSMS) and key pairs (KPS).
var dewFlows = []authzFlow{
	{name: "kms", steps: slices.Concat([]authzStep{
		keyCreate("k"),
		kmsStep("describe-key", "get", "", true),
		kmsStep("update-key-alias", "updateKeyAlias", `"key_alias":"k2-$n"`, false),
		kmsStep("update-key-description", "updateKeyDescription", `"key_description":"d"`, false),
		kmsStep("disable-key", "disable", "", false),
		kmsStep("enable-key", "enable", "", false),
	}, tagSteps("kms", "/v1.0/$p/kms/$k", "kms:KeyId:$k", tagActions{
		add: "kms:cmk:createTag", remove: "kms:cmk:deleteTag", list: "kms:cmk:getTags",
		batchAdd: "kms:cmk:createTags", batchRemove: "kms:cmk:deleteTag",
	}), []authzStep{
		kmsStep("enable-key-rotation", "enableRotation", "", false),
		kmsStep("get-key-rotation-status", "getRotation", "", true),
		kmsStep("update-key-rotation-interval", "updateRotation", `"rotation_interval":90`, false),
		kmsStep("disable-key-rotation", "disableRotation", "", false),
		kmsStep("encrypt-data", "encryptData", `"plain_text":"text"`, true).saving("ct=cipher_text"),
		kmsStep("decrypt-data", "decryptData", `"cipher_text":"$ct"`, true),
		kmsStep("create-datakey", "createDataKey", `"datakey_length":"512"`, true).saving("plain=plain_text sealed=cipher_text"),
		kmsStep("create-datakey-without-plaintext", "createDataKeyWithoutPlaintext", `"datakey_length":"512"`, true),
		kmsStep("decrypt-datakey", "decryptDataKey", `"cipher_text":"$sealed","datakey_cipher_length":"64"`, true),
		kmsStep("encrypt-datakey", "encryptDataKey", `"plain_text":"`+zeroKey+zeroKeySHA256+`","datakey_plain_length":"32"`, true),
		{req: "kms POST /v1.0/$p/kms/gen-random", body: `{"random_data_length":"512"}`, perm: "kms::generateRandom", pure: true},
		kmsStep("create-grant", "createGrant", `"grantee_principal":"$user","operations":["create-datakey"]`, false).saving("g=grant_id"),
		kmsStep("list-grants", "listGrants", "", true),
		kmsStep("revoke-grant", "revokeGrant", `"grant_id":"$g"`, false),
		kmsStep("create-grant", "createGrant", `"grantee_principal":"$user","operations":["create-datakey"],"retiring_principal":"$bystander"`, false).saving("g=grant_id"),
		kmsStep("retire-grant", "retireGrant", `"grant_id":"$g"`, false),
		kmsStep("schedule-key-deletion", "scheduleKeyDeletion", `"pending_days":"7"`, false),
		kmsStep("cancel-key-deletion", "cancelKeyDeletion", "", false),
		{req: "kms POST /v1.0/$p/kms/create-key", body: `{"key_alias":"s-$n","key_spec":"EC_P256","key_usage":"SIGN_VERIFY"}`, save: "s=key_info.key_id", perm: "kms:cmk:create @ kms:KeyId:*"},
		kmsStepOn("$s", "get-publickey", "getPublicKey", "", true),
		kmsStepOn("$s", "sign", "sign", signing, true).saving("sig=signature"),
		kmsStepOn("$s", "verify", "verify", signing+`,"signature":"$sig"`, true),
		{req: "kms POST /v1.0/$p/kms/create-key", body: `{"key_alias":"m-$n","key_spec":"HMAC_256","key_usage":"GENERATE_VERIFY_MAC"}`, save: "m=key_info.key_id", perm: "kms:cmk:create @ kms:KeyId:*"},
		kmsStepOn("$m", "generate-mac", "generateMac", macOf, true).saving("mac=mac"),
		kmsStepOn("$m", "verify-mac", "verifyMac", macOf+`,"mac":"$mac"`, true),
	})},
	{name: "csms", steps: slices.Concat([]authzStep{
		keyCreate("csms"),
		{req: "kms POST /v1/$p/secrets", body: `{"name":"s-$n","kms_key_id":"$k","secret_string":"value"}`, save: "s=secret.id", perm: "csms:secret:create" + onSecret + sealsWithKey},
		{req: "kms GET /v1/$p/secrets/s-$n", perm: "csms:secret:get" + onSecret},
		{req: "kms PUT /v1/$p/secrets/s-$n", body: `{"description":"d"}`, perm: "csms:secret:update" + onSecret},
		// Another key needs the permission on it; the key the secret has, none.
		{req: "kms POST /v1.0/$p/kms/create-key", body: `{"key_alias":"other-$n"}`, save: "other=key_info.key_id", perm: "kms:cmk:create @ kms:KeyId:*"},
		{req: "kms PUT /v1/$p/secrets/s-$n", body: `{"kms_key_id":"$other"}`, perm: "csms:secret:update" + onSecret + "; kms:cmk:createDataKey @ kms:KeyId:$other"},
		{req: "kms PUT /v1/$p/secrets/s-$n", body: `{"kms_key_id":"$k"}`, perm: "csms:secret:update" + onSecret + sealsWithKey},
		{req: "kms PUT /v1/$p/secrets/s-$n", body: `{"kms_key_id":"$k"}`, perm: "csms:secret:update" + onSecret},
	}, tagSteps("kms", "/v1/$p/csms/$s", "csms:secretName:s-$n", tagActions{
		add: "csms:secret:createTag", remove: "csms:secret:deleteTag", list: "csms:secret:listTags",
		batchAdd: "csms:secret:batchCreateOrDeleteTags", batchRemove: "csms:secret:batchCreateOrDeleteTags",
	}), []authzStep{
		{req: "kms POST /v1/$p/secrets/s-$n/versions", body: `{"secret_string":"second"}`, perm: "csms:secret:createVersion" + onSecret + sealsWithKey},
		{req: "kms GET /v1/$p/secrets/s-$n/versions", perm: "csms:secret:listVersion" + onSecret},
		{req: "kms GET /v1/$p/secrets/s-$n/versions/latest", perm: "csms:secret:getVersion" + onSecret + opensWithKey, changes: true},
		{req: "kms PUT /v1/$p/secrets/s-$n/versions/v1", body: `{"expire_time":4000000000000}`, perm: "csms:secret:updateVersion" + onSecret},
		{req: "kms PUT /v1/$p/secrets/s-$n/stages/extra", body: `{"version_id":"v1"}`, perm: "csms:secret:updateStage" + onSecret},
		{req: "kms GET /v1/$p/secrets/s-$n/stages/extra", perm: "csms:secret:getStage" + onSecret},
		{req: "kms DELETE /v1/$p/secrets/s-$n/stages/extra", perm: "csms:secret:deleteStage" + onSecret},
		{req: "kms POST /v1/$p/secrets/s-$n/backup", save: "blob=secret_blob", perm: "csms:secret:get" + onSecret + sealsWithKey + opensWithKey, pure: true},
		{req: "kms POST /v1/$p/secrets/s-$n/scheduled-deleted-tasks/create", body: `{"recovery_window_in_days":7}`, perm: "csms:secret:scheduleDeletion" + onSecret},
		{req: "kms POST /v1/$p/secrets/s-$n/scheduled-deleted-tasks/cancel", perm: "csms:secret:restoreSecret" + onSecret},
		{req: "kms DELETE /v1/$p/secrets/s-$n", perm: "csms:secret:delete" + onSecret},
		{req: "kms POST /v1/$p/secrets/restore", body: `{"secret_blob":"$blob"}`, perm: "csms:secret:create" + onSecret + opensWithKey},
	})},
	{name: "kps", steps: slices.Concat(networkSteps, []authzStep{
		{req: "kms POST /v3/$p/keypairs", body: `{"keypair":{"name":"k-$n"}}`, save: "private=keypair.private_key", perm: "kps:SSHKeyPair:create" + onKey},
		{req: "kms GET /v3/$p/keypairs/k-$n", perm: "kps:SSHKeyPair:get" + onKey},
		{req: "kms PUT /v3/$p/keypairs/k-$n", body: `{"keypair":{"description":"d"}}`, perm: "kps:SSHKeyPair:update" + onKey},
		{req: "kms POST /v3/$p/keypairs/private-key/import", body: `{"keypair":{"name":"k-$n","key_protection":{"private_key":"$private","encryption":{"type":"default"}}}}`, perm: "kps:SSHKeyPair:importPrivateKey" + onKey},
		{req: "kms POST /v3/$p/keypairs/private-key/export", body: `{"keypair":{"name":"k-$n"}}`, perm: "kps:SSHKeyPair:exportPrivateKey" + onKey, pure: true},
		{req: "kms POST /v3/$p/keypairs/private-key/batch-export", body: `[{"keypair":{"name":"k-$n"}}]`, perm: "kps:SSHKeyPair:exportPrivateKey" + onKey, pure: true},
		{req: "kms DELETE /v3/$p/keypairs/k-$n/private-key", perm: "kps:SSHKeyPair:clearPrivateKey" + onKey},
		{req: "kms POST /v3/$p/keypairs/batch-import", body: `[{"keypair":{"name":"k2-$n"}}]`, perm: "kps:SSHKeyPair:create @ kps:SSHKeyPair:k2-$n"},
		// The server does not exist, so the task is accepted and then fails.
		{req: "kms POST /v3/$p/keypairs/associate", body: `{"keypair_name":"k-$n","server":{"id":"missing"}}`, save: "task=task_id", perm: "kps:SSHKeyPair:bind" + onKey},
		{req: "kms DELETE /v3/$p/failed-tasks/$task", perm: "kps::deleteFailedTask"},
		{req: "kms POST /v3/$p/keypairs/batch-associate", body: `{"batch_keypairs":[{"keypair_name":"k-$n","server":{"id":"missing"}}]}`, perm: "kps:SSHKeyPair:bind" + onKey},
		{req: "kms DELETE /v3/$p/failed-tasks", perm: "kps::deleteFailedTask"},
		// Unbinding names the server, and acts on the key pair bound to it.
		{req: "ecs POST /v1/$p/cloudservers", body: `{"server":{"key_name":"k-$n",` + flowServerBody[len(`{"server":{`):], save: "server=serverIds.0", perm: "ecs:cloudServers:createServers @ ecs:instance:*"},
		{req: "kms POST /v3/$p/keypairs/disassociate", body: `{"server":{"id":"$server"}}`, perm: "kps:SSHKeyPair:unbind" + onKey},
		{req: "kms DELETE /v3/$p/keypairs/k-$n", perm: "kps:SSHKeyPair:delete" + onKey},
		keyCreate("kps"),
		{req: "kms POST /v3/$p/keypairs", body: `{"keypair":{"name":"sealed-$n","scope":"domain","key_protection":{` + underAlias + `}}}`, save: "private=keypair.private_key", perm: "kps:SSHKeyPair:create" + onSealed + protects},
		{req: "kms POST /v3/$p/keypairs/private-key/export", body: `{"keypair":{"name":"sealed-$n"}}`, perm: "kps:SSHKeyPair:exportPrivateKey" + onSealed + opensWithKey, pure: true},
		{req: "kms POST /v3/$p/keypairs/private-key/batch-export", body: `[{"keypair":{"name":"sealed-$n"}}]`, perm: "kps:SSHKeyPair:exportPrivateKey" + onSealed + opensWithKey, pure: true},
		{req: "kms POST /v3/$p/keypairs/private-key/import", body: `{"keypair":{"name":"sealed-$n","key_protection":{"private_key":"$private",` + underKey + `}}}`, perm: "kps:SSHKeyPair:importPrivateKey" + onSealed + protects},
		{req: "kms POST /v3/$p/keypairs/batch-import", body: `[{"keypair":{"name":"batch-$n","key_protection":{` + underKey + `}}}]`, perm: "kps:SSHKeyPair:create @ kps:SSHKeyPair:batch-$n" + protects},
	})},
}
