package app

// obsFlows write buckets and objects.
var obsFlows = []authzFlow{
	{name: "obs", steps: []authzStep{
		{req: "obs PUT /flow-bucket"},
		{req: "obs PUT /flow-bucket?encryption", body: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`},
		{req: "obs DELETE /flow-bucket?encryption"},
		{req: "obs PUT /flow-bucket/one", body: "data"},
		{req: "obs PUT /flow-bucket/two", header: []string{"x-obs-copy-source: /flow-bucket/one"}},
		{req: "obs POST /flow-bucket?delete", body: `<Delete><Object><Key>two</Key></Object></Delete>`, perKey: true},
		{req: "obs DELETE /flow-bucket/one"},
		{req: "obs PUT /flow-bucket/sealed", body: "data", header: []string{"x-obs-server-side-encryption: kms"}},
		{req: "obs PUT /flow-bucket/copy", header: []string{"x-obs-copy-source: /flow-bucket/sealed", "x-obs-server-side-encryption: kms"}},
		{req: "obs DELETE /flow-bucket/sealed"},
		{req: "obs DELETE /flow-bucket/copy"},
		{req: "obs POST /flow-bucket/big?uploads", save: "upload=xml:UploadId"},
		{req: "obs PUT /flow-bucket/big?partNumber=1&uploadId=$upload", body: "data", save: "etag=header:Etag"},
		{req: "obs POST /flow-bucket/big?uploadId=$upload", body: `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>$etag</ETag></Part></CompleteMultipartUpload>`},
		{req: "obs POST /flow-bucket/big?uploads", save: "upload=xml:UploadId"},
		{req: "obs DELETE /flow-bucket/big?uploadId=$upload"},
		{req: "obs DELETE /flow-bucket/big"},
		{req: "obs DELETE /flow-bucket"},
	}},
}
