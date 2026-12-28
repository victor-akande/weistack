package app

import "net/http"

const (
	onBucket = " @ obs:bucket:flow-$n"
	onObject = " @ obs:object:flow-$n/"
	// withKey asks for encryption under the KMS key $k.
	withKey = "x-obs-server-side-encryption-kms-key-id: $k"
	sseKMS  = "x-obs-server-side-encryption: kms"
)

// bucketRead reads a part of a bucket's configuration.
func bucketRead(sub, action string) authzStep {
	return authzStep{req: "obs GET /flow-$n?" + sub, perm: "obs:bucket:" + action + onBucket}
}

// missingRead is bucketRead for a part that no bucket of WeiStack has.
func missingRead(sub, action string) authzStep {
	s := bucketRead(sub, action)
	s.status = http.StatusNotFound
	return s
}

// obsFlows use buckets and objects.
var obsFlows = []authzFlow{
	{name: "obs", steps: []authzStep{
		{req: "obs PUT /flow-$n", perm: "obs:bucket:createBucket" + onBucket},
		{req: "obs HEAD /flow-$n", perm: "obs:bucket:headBucket" + onBucket},
		bucketRead("location", "getBucketLocation"),
		bucketRead("uploads", "listBucketMultipartUploads"),
		bucketRead("quota", "getBucketQuota"),
		bucketRead("acl", "getBucketAcl"),
		bucketRead("versioning", "getBucketVersioning"),
		bucketRead("logging", "getBucketLogging"),
		bucketRead("storageinfo", "getBucketStorage"),
		bucketRead("storagePolicy", "getBucketStoragePolicy"),
		bucketRead("storageClass", "headBucket"),
		bucketRead("notification", "headBucket"),
		bucketRead("requestPayment", "headBucket"),
		bucketRead("customdomain", "getBucketCustomDomainConfiguration"),
		missingRead("policy", "getBucketPolicy"),
		missingRead("lifecycle", "getLifecycleConfiguration"),
		missingRead("cors", "getBucketCORS"),
		missingRead("tagging", "getBucketTagging"),
		missingRead("website", "getBucketWebsite"),
		{req: "obs GET /flow-$n", perm: "obs:bucket:listBucket" + onBucket},
		{req: "obs GET /flow-$n?list-type=2", perm: "obs:bucket:listBucket" + onBucket},
		{req: "obs PUT /flow-$n?encryption", body: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, perm: "obs:bucket:putEncryptionConfiguration" + onBucket},
		bucketRead("encryption", "getEncryptionConfiguration"),
		{req: "obs DELETE /flow-$n?encryption", perm: "obs:bucket:putEncryptionConfiguration" + onBucket},
		{req: "obs PUT /flow-$n/one", body: "data", perm: "obs:object:putObject" + onObject + "one"},
		{req: "obs GET /flow-$n/one", perm: "obs:object:getObject" + onObject + "one"},
		{req: "obs HEAD /flow-$n/one", perm: "obs:object:getObject" + onObject + "one"},
		{req: "obs PUT /flow-$n/two", header: []string{"x-obs-copy-source: /flow-$n/one"}, perm: "obs:object:putObject" + onObject + "two; obs:object:getObject" + onObject + "one"},
		{req: "obs POST /flow-$n?delete", body: `<Delete><Object><Key>two</Key></Object></Delete>`, perKey: true, perm: "obs:object:deleteObject" + onObject + "two"},
		{req: "obs DELETE /flow-$n/one", perm: "obs:object:deleteObject" + onObject + "one"},
		keyCreate("obs"),
		{req: "obs PUT /flow-$n/sealed", body: "data", header: []string{sseKMS, withKey}, perm: "obs:object:putObject" + onObject + "sealed" + sealsWithKey},
		{req: "obs GET /flow-$n/sealed", perm: "obs:object:getObject" + onObject + "sealed" + opensWithKey},
		{req: "obs PUT /flow-$n/copy", header: []string{"x-obs-copy-source: /flow-$n/sealed", sseKMS, withKey}, perm: "obs:object:putObject" + onObject + "copy; obs:object:getObject" + onObject + "sealed" + opensWithKey + sealsWithKey},
		{req: "obs DELETE /flow-$n/sealed", perm: "obs:object:deleteObject" + onObject + "sealed"},
		{req: "obs DELETE /flow-$n/copy", perm: "obs:object:deleteObject" + onObject + "copy"},
		{req: "obs POST /flow-$n/big?uploads", save: "upload=xml:UploadId", perm: "obs:object:putObject" + onObject + "big"},
		{req: "obs PUT /flow-$n/big?partNumber=1&uploadId=$upload", body: "data", save: "etag=header:Etag", perm: "obs:object:putObject" + onObject + "big"},
		{req: "obs GET /flow-$n/big?uploadId=$upload", perm: "obs:object:listMultipartUploadParts" + onObject + "big"},
		{req: "obs POST /flow-$n/big?uploadId=$upload", body: `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>$etag</ETag></Part></CompleteMultipartUpload>`, perm: "obs:object:putObject" + onObject + "big"},
		{req: "obs POST /flow-$n/big?uploads", save: "upload=xml:UploadId", perm: "obs:object:putObject" + onObject + "big"},
		{req: "obs DELETE /flow-$n/big?uploadId=$upload", perm: "obs:object:abortMultipartUpload" + onObject + "big"},
		{req: "obs DELETE /flow-$n/big", perm: "obs:object:deleteObject" + onObject + "big"},
		{req: "obs DELETE /flow-$n", perm: "obs:bucket:deleteBucket" + onBucket},
	}},
}
