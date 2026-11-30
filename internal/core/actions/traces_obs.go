package actions

// OBS traces (usermanual-obs obs_03_120201). OBS has two kinds:
//
//   - management traces, on buckets, which CTS's system tracker records:
//     lower camel case names, resource type "bucket" (Huawei's example
//     trace and the zh page; the en page writes "Bucket"). Bucket
//     configuration writes are set*, not put* (setBucketEncryption).
//   - data traces, on objects, which only a data tracker on the bucket
//     records: METHOD.RESOURCE[.SUBRESOURCE] names in upper case
//     (PUT.OBJECT), resource type "OBJECT". A data tracker selects reads,
//     writes or both; ReadOnly tells them apart (Data_Read, Data_Write).
//
// The resource type alone tells the two kinds apart: every data trace's is
// obsDataResource, and no management trace's is.
//
// Operations are the names obs/api.go's route gives, including the bucket
// configuration reads it names by subresource ("GetBucket?acl").
// Subresources WeiStack does not implement ("Bucket?replication",
// "Object?acl") and methods OBS refuses have no entry.
//
// OBS bodies are streamed and never kept in the audit log, and SSE-C keys
// travel in headers, which are never kept either, so no entry lists
// secret paths.

// obsDataResource is the resource type of OBS data traces.
const obsDataResource = "OBJECT"

func init() {
	registerTraces(
		// Buckets.
		obsRead("ListBuckets", "listAllMyBuckets"),
		obsWrite("CreateBucket", "createBucket"),
		obsRead("HeadBucket", "headBucket"),
		obsWrite("DeleteBucket", "deleteBucket"),
		obsRead("GetBucketLocation", "getBucketLocation"),
		// Listing objects and uploads is a management trace, not a data one.
		obsRead("ListObjects", "listObjects"),
		obsRead("ListObjectsV2", "listObjects"),
		obsRead("ListMultipartUploads", "listMultipartUploads"),
		obsWrite("PutBucketEncryption", "setBucketEncryption"),
		obsWrite("DeleteBucketEncryption", "deleteBucketEncryption"),

		// Bucket configuration reads, by subresource.
		obsRead("GetBucket?acl", "getBucketAcl"),
		obsDerivedRead("GetBucket?policy", "getBucketPolicy"),
		obsRead("GetBucket?lifecycle", "getBucketLifecycle"),
		obsRead("GetBucket?cors", "getBucketCors"),
		obsRead("GetBucket?tagging", "getBucketTagging"),
		obsRead("GetBucket?website", "getBucketWebsite"),
		obsRead("GetBucket?encryption", "getBucketEncryption"),
		obsRead("GetBucket?versioning", "getBucketVersioning"),
		obsRead("GetBucket?logging", "getBucketLogging"),
		obsRead("GetBucket?notification", "getBucketNotification"),
		obsRead("GetBucket?quota", "getBucketQuota"),
		obsRead("GetBucket?customdomain", "getBucketCustomdomain"),
		obsDerivedRead("GetBucket?requestPayment", "getBucketRequestPayment"),
		// Huawei has one storage class read; both dialects report it.
		obsRead("GetBucket?storagePolicy", "getBucketStorageclass"),
		obsRead("GetBucket?storageClass", "getBucketStorageclass"),
		obsRead("GetBucket?storageinfo", "getBucketStorageInfo"),

		// Objects: data traces. PostObject and CopyPart are answered 501,
		// but are still recorded under Huawei's names.
		obsDataWrite("DeleteObjects", "POST.OBJECT.MULTIDELETE"),
		obsDataWrite("PostObject", "POST.OBJECT"),
		obsDataWrite("InitiateMultipartUpload", "POST.UPLOAD.INIT"),
		obsDataWrite("UploadPart", "PUT.PART"),
		obsDataWrite("CopyPart", "PUT.PART.COPY"),
		obsDataWrite("CompleteMultipartUpload", "POST.UPLOAD.COMPLETE"),
		obsDataWrite("AbortMultipartUpload", "DELETE.UPLOAD"),
		obsDataRead("ListParts", "LIST.OBJECT.UPLOAD"),
		obsDataWrite("PutObject", "PUT.OBJECT"),
		obsDataWrite("CopyObject", "PUT.OBJECT.COPY"),
		obsDataRead("GetObject", "GET.OBJECT"),
		obsDataRead("HeadObject", "HEAD.OBJECT"),
		obsDataWrite("DeleteObject", "DELETE.OBJECT"),
	)
}

func obsWrite(op, name string) Trace {
	return Trace{Service: "obs", Operation: op, Name: name, Resource: "bucket", Source: Documented}
}

func obsRead(op, name string) Trace {
	t := obsWrite(op, name)
	t.ReadOnly = true
	return t
}

// obsDerivedRead is a bucket read Huawei lists no trace for.
func obsDerivedRead(op, name string) Trace {
	t := obsRead(op, name)
	t.Source = Derived
	return t
}

func obsDataWrite(op, name string) Trace {
	return Trace{Service: "obs", Operation: op, Name: name, Resource: obsDataResource, Source: Documented}
}

func obsDataRead(op, name string) Trace {
	t := obsDataWrite(op, name)
	t.ReadOnly = true
	return t
}
