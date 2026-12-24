package sdk

import (
	"strings"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-obs/obs"
)

// TestOBSHeadersOfEitherFamily: the OBS SDK sends a few x-obs- headers
// whatever it signs with, so its AWS signature does not cover them. These
// requests must work with every signature it offers.
func TestOBSHeadersOfEitherFamily(t *testing.T) {
	t.Parallel()
	for _, sig := range []obs.SignatureType{obs.SignatureObs, obs.SignatureV2, obs.SignatureV4} {
		t.Run(string(sig), func(t *testing.T) {
			t.Parallel()
			c := newOBS(t, "AKfamily"+string(sig), sig, false)
			bucket := "sdk-family-" + strings.ToLower(string(sig))
			if _, err := c.CreateBucket(&obs.CreateBucketInput{
				Bucket: bucket, ACL: obs.AclPrivate, IsFSFileInterface: true,
				GrantReadDeliveredId: projectID, GrantFullControlDeliveredId: projectID,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			put := &obs.PutObjectInput{Body: strings.NewReader("x")}
			put.Bucket, put.Key, put.Expires = bucket, "key", 7
			put.Metadata = map[string]string{"team": "a"}
			if _, err := c.PutObject(put); err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			cp := &obs.CopyObjectInput{}
			cp.Bucket, cp.Key, cp.CopySourceBucket, cp.CopySourceKey = bucket, "copy", bucket, "key"
			if _, err := c.CopyObject(cp); err != nil {
				t.Fatalf("CopyObject: %v", err)
			}
			for _, key := range []string{"key", "copy"} {
				if _, err := c.DeleteObject(&obs.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
					t.Fatalf("DeleteObject: %v", err)
				}
			}
			if _, err := c.DeleteBucket(bucket); err != nil {
				t.Fatalf("DeleteBucket: %v", err)
			}
		})
	}
}
