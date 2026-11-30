package actions

// DEW traces: KMS, CSMS and KPS, from Huawei's list of DEW operations
// CTS records (usermanual-dew dew_01_0020, Tables 1 to 3). Resource types
// are the Chinese page's lower-case ones (cmk, secret, keypair), which
// Huawei's example traces use.
//
// Read-only: the metadata reads (describe, list, show) are query traces.
// Key use (encrypt, decrypt, data keys, sign, verify, MAC, random) and
// reads of a secret value or a private key are not: they are what an
// audit of key and secret access is for, and Huawei's "Exclude DEW
// traces" tracker option, which drops createDataKey and decryptDatakey
// from transfer, implies those reach a tracker without read-only
// reporting.
//
// Secrets: the global names hide plain_text, random_data, secret_string,
// secret_binary, secret_blob, private_key and password. The paths here
// hide what only these operations make secret: the message signed or
// MACed (and the signature or MAC, which with a guessable message works
// as a bearer value), the data key decrypt-datakey returns, and the root
// password or key a KPS bind or unbind sends for the server.

func init() {
	signed := []string{"request.message", "request.signature", "response.signature"}
	maced := []string{"request.message", "request.mac", "response.mac"}
	serverAuth := []string{"request.server.auth.key"}

	registerTraces(
		// KMS keys.
		dewKms("CreateKey", "createKey"),
		dewKmsRead("ListKeys", "listKeys"),
		dewKmsRead("ListKeyDetail", "describeKey"),
		dewKms("EnableKey", "enableKey"),
		dewKms("DisableKey", "disableKey"),
		dewKms("DeleteKey", "scheduleKeyDeletion"),
		dewKms("CancelKeyDeletion", "cancelKeyDeletion"),
		dewKms("UpdateKeyAlias", "updateKeyAlias"),
		dewKms("UpdateKeyDescription", "updateKeyDescription"),

		// KMS key use.
		dewKms("EncryptData", "encryptData"),
		dewKms("DecryptData", "decryptData"),
		dewKms("CreateDatakey", "createDataKey"),
		dewKms("CreateDatakeyWithoutPlaintext", "createDataKeyWithoutPlaintext"),
		dewKms("EncryptDatakey", "encryptDatakey"),
		Trace{Service: "kms", Operation: "DecryptDatakey", Name: "decryptDatakey", Resource: "cmk",
			Secrets: []string{"response.data_key"}},
		Trace{Service: "kms", Operation: "CreateRandom", Name: "genRandom", Resource: "rng"},
		Trace{Service: "kms", Operation: "CreateSign", Name: "sign", Resource: "cmk", Secrets: signed},
		Trace{Service: "kms", Operation: "ValidateSignature", Name: "verify", Resource: "cmk", Secrets: signed},
		dewKmsRead("ShowPublicKey", "getPublickey"),
		Trace{Service: "kms", Operation: "GenerateMac", Name: "generateMac", Resource: "cmk", Secrets: maced},
		Trace{Service: "kms", Operation: "VerifyMac", Name: "verifyMac", Resource: "cmk", Secrets: maced},

		// KMS rotation.
		dewKms("EnableKeyRotation", "enableKeyRotation"),
		dewKms("DisableKeyRotation", "disableKeyRotation"),
		dewKms("UpdateKeyRotationInterval", "updateKeyRotationInterval"),
		dewKmsRead("ShowKeyRotationStatus", "getKeyRotationStatus"),

		// KMS grants. Huawei lists no create or list: both are Derived.
		Trace{Service: "kms", Operation: "CreateGrant", Name: "createGrant", Resource: "cmk", Source: Derived},
		Trace{Service: "kms", Operation: "ListGrants", Name: "listGrants", Resource: "cmk", Source: Derived, ReadOnly: true},
		dewKms("CancelGrant", "revokeGrant"),
		dewKms("CancelSelfGrant", "retireGrant"),
		dewKmsRead("ListRetirableGrants", "listRetirableGrants"),

		// KMS tags. The batch route creates or deletes, by its body.
		dewKmsRead("ListKmsTags", "listProjectTags"),
		dewKmsRead("ListKmsByTags", "listKmsByTags"),
		dewKmsRead("ShowKmsTags", "listKeyTags"),
		dewKms("CreateKmsTag", "createKeyTag"),
		dewKms("DeleteTag", "deleteKeyTag"),
		dewKms("BatchCreateKmsTags", "batchCreateKmsTags"),
		dewKms("BatchDeleteKmsTags", "batchDeleteKmsTags"),

		Trace{Service: "kms", Operation: "ShowUserInstances", Name: "userInstances", Resource: "N/A", ReadOnly: true},
		Trace{Service: "kms", Operation: "ShowUserQuotas", Name: "userQuotas", Resource: "N/A", ReadOnly: true},

		// CSMS secrets. Reading a version reads the value, so it is not a
		// query trace; nor is a backup, which carries every version.
		dewCsms("CreateSecret", "createSecret"),
		dewCsmsRead("ListSecrets", "listSecrets"),
		dewCsms("UploadSecretBlob", "restoreSecretFromBackupBlob"),
		dewCsmsRead("ShowSecret", "showSecret"),
		dewCsms("UpdateSecret", "updateSecret"),
		dewCsms("DeleteSecret", "forceDeleteSecret"),
		dewCsms("DownloadSecretBlob", "backupSecret"),
		dewCsms("CreateSecretVersion", "createSecretVersion"),
		dewCsmsRead("ListSecretVersions", "listSecretVersions"),
		dewCsms("ShowSecretVersion", "showSecretVersion"),
		dewCsms("UpdateVersion", "putSecretVersion"),
		dewCsmsRead("ShowSecretStage", "showSecretStage"),
		dewCsms("UpdateSecretStage", "updateSecretStage"),
		dewCsms("DeleteSecretStage", "deleteSecretStage"),
		dewCsms("DeleteSecretForSchedule", "scheduleDelSecret"),
		dewCsms("RestoreSecret", "restoreSecretFromDeletedStatus"),
		Trace{Service: "csms", Operation: "GenerateRandomPassword", Name: "generateRandomPassword", Resource: "secret", Source: Derived, ReadOnly: true},
		dewCsmsRead("ListProjectSecretsTags", "listProjectSecretsTags"),
		dewCsmsRead("ListResourceInstances", "listResourceInstances"),
		dewCsms("CreateSecretTag", "createResourceTag"),
		dewCsmsRead("ListSecretTags", "listSecretTags"),
		dewCsms("BatchCreateOrDeleteTags", "batchCreateOrDeleteTags"),
		dewCsms("DeleteSecretTag", "deleteResourceTag"),

		// KPS key pairs. Create and import share a name, as do single and
		// batch export, and single and batch bind.
		dewKps("CreateKeypair", "createOrImportKeypair"),
		dewKpsRead("ListKeypairs", "listKeypairs"),
		dewKps("ImportPrivateKey", "importPrivateKey"),
		dewKps("ExportPrivateKey", "exportPrivateKey"),
		dewKps("BatchExportPrivateKey", "exportPrivateKey"),
		Trace{Service: "kps", Operation: "AssociateKeypair", Name: "bindKeypair", Resource: "keypair", Secrets: serverAuth},
		Trace{Service: "kps", Operation: "DisassociateKeypair", Name: "unbindKeypair", Resource: "keypair", Secrets: serverAuth},
		Trace{Service: "kps", Operation: "BatchAssociateKeypair", Name: "bindKeypair", Resource: "keypair",
			Secrets: []string{"request.batch_keypairs[].server.auth.key"}},
		dewKps("BatchImportKeypair", "createOrImportKeypair"),
		dewKpsRead("ListKeypairDetail", "listKeypairDetail"),
		dewKps("UpdateKeypairDescription", "updateKeypairDescription"),
		dewKps("DeleteKeypair", "deleteKeypair"),
		dewKps("ClearPrivateKey", "clearPrivateKey"),

		// KPS tasks.
		Trace{Service: "kps", Operation: "ListKeypairTask", Name: "listKeypairTask", Resource: "keypair-task", ReadOnly: true},
		Trace{Service: "kps", Operation: "ListRunningTask", Name: "listRunningTask", Resource: "keypair-task", ReadOnly: true},
		Trace{Service: "kps", Operation: "ListFailedTask", Name: "listFailedTask", Resource: "keypair-task", ReadOnly: true},
		Trace{Service: "kps", Operation: "DeleteAllFailedTask", Name: "deleteAllFailedTask", Resource: "keypair-task"},
		Trace{Service: "kps", Operation: "DeleteFailedTask", Name: "deleteFailedTask", Resource: "keypair-task"},
	)
}

// dewKms, dewCsms and dewKps return the Documented trace of an operation on the
// service's main resource; the *Read forms mark it a query.
func dewKms(op, name string) Trace {
	return Trace{Service: "kms", Operation: op, Name: name, Resource: "cmk"}
}
func dewCsms(op, name string) Trace {
	return Trace{Service: "csms", Operation: op, Name: name, Resource: "secret"}
}
func dewKps(op, name string) Trace {
	return Trace{Service: "kps", Operation: op, Name: name, Resource: "keypair"}
}

func dewKmsRead(op, name string) Trace  { t := dewKms(op, name); t.ReadOnly = true; return t }
func dewCsmsRead(op, name string) Trace { t := dewCsms(op, name); t.ReadOnly = true; return t }
func dewKpsRead(op, name string) Trace  { t := dewKps(op, name); t.ReadOnly = true; return t }
