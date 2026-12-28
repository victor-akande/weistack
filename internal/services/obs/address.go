package obs

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// target is what a request addresses: nothing (the service), a bucket,
// or an object in a bucket.
type target struct {
	Bucket string
	Key    string
}

// auditID is how CTS names the target: the bucket, or for an object
// "<bucket>:<key>", as Huawei's data traces do. It is "" for the service
// itself (ListBuckets).
func (t target) auditID() string {
	if t.Key == "" {
		return t.Bucket
	}
	return t.Bucket + ":" + t.Key
}

// resolve works out the bucket and key a request addresses, in either
// style:
//
//	virtual-hosted   my-bucket.obs.ap-southeast-1.myhuaweicloud.com/dir/key
//	path             obs.ap-southeast-1.myhuaweicloud.com/my-bucket/dir/key
//
// A bucket name may itself contain periods, so in the virtual-hosted
// style everything before the "obs" label is the bucket.
func resolve(r *http.Request) (target, error) {
	return resolveIn(sigcheck.HostBucket(r.Host), r.URL.EscapedPath())
}

// resolveIn is resolve for the bucket that the host names, "" if none, and
// the escaped path.
func resolveIn(bucket, path string) (target, error) {
	// The escaped path is used so that an encoded slash inside a key
	// (%2F) is not mistaken for a separator.
	path = strings.TrimPrefix(path, "/")
	if bucket == "" {
		var rest string
		bucket, rest, _ = strings.Cut(path, "/")
		path = rest
		var err error
		if bucket, err = url.PathUnescape(bucket); err != nil {
			return target{}, err
		}
	}
	key, err := url.PathUnescape(path)
	if err != nil {
		return target{}, err
	}
	return target{Bucket: bucket, Key: key}, nil
}

var (
	bucketNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`)
	ipLikeRE     = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
)

// validBucketName enforces the OBS naming rules: 3 to 63 characters of
// lowercase letters, digits, hyphens and periods; starting and ending
// with a letter or digit; not shaped like an IP address; and without
// adjacent periods or a period next to a hyphen.
func validBucketName(name string) bool {
	return bucketNameRE.MatchString(name) &&
		!ipLikeRE.MatchString(name) &&
		!strings.Contains(name, "..") &&
		!strings.Contains(name, ".-") &&
		!strings.Contains(name, "-.")
}
