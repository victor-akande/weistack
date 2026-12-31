package obs

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "obs", Global: true, NoAccount: true, Style: apierr.StyleXML, Deny: denied}

// BucketURN names a bucket, as a check on it does. Bucket names are
// global, so there is neither a region nor an account.
func BucketURN(name string) string {
	return authz.BuildURN(serviceOptions, "", "", "bucket", name)
}

// ObjectURN names an object, as a check on it does.
func ObjectURN(bucket, key string) string {
	return authz.BuildURN(serviceOptions, "", "", "object", bucket+"/"+key)
}
