package sigcheck

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// v2Vector is a signed request of a v2 scheme, header-signed or
// pre-signed, for /b/k.
func v2Vector(scheme string, presigned bool) *http.Request {
	if !presigned {
		r := obsRequest(http.MethodPut, "https://obs.ap-southeast-1.myhuaweicloud.com/b/k", nil)
		SignV2(r, scheme, obsAK, obsSK, "/b/k", obsVectorTime)
		return r
	}
	param := "AccessKeyId"
	if scheme == SchemeAWS {
		param = "AWSAccessKeyId"
	}
	const expires = "1794675234"
	return obsRequest(http.MethodPut, "https://obs.ap-southeast-1.myhuaweicloud.com/b/k?"+param+"="+obsAK+
		"&Expires="+expires+"&Signature="+PresignV2(http.MethodPut, obsSK, expires, "/b/k"), nil)
}

// TestUncoveredVendorHeaders: a vendor header the signature does not
// cover is refused, in either family, for every kind of signature.
func TestUncoveredVendorHeaders(t *testing.T) {
	t.Parallel()
	for _, header := range []string{
		"X-Obs-Copy-Source", "X-Amz-Copy-Source", "x-obs-acl", "x-amz-acl", "X-Obs-Meta-Team", "X-Amz-Meta-Team",
		"X-Obs-Security-Token", "X-Amz-Security-Token", "x-obs-anything", "x-amz-anything",
	} {
		for name, r := range map[string]*http.Request{
			"v4, header":     awsPut(),
			"v4, pre-signed": v4Request(http.MethodGet, awsPresigned, "", nil),
		} {
			if _, err := checkV4(t, r, v4Time); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			r.Header[header] = []string{"/a/b"}
			if _, err := checkV4(t, r, v4Time); !errors.Is(err, ErrMismatch) {
				t.Errorf("%s with %s: %v", name, header, err)
			}
		}
		for _, scheme := range []string{SchemeOBS, SchemeAWS} {
			for _, presigned := range []bool{false, true} {
				r := v2Vector(scheme, presigned)
				if err := checkV2(t, r, []string{"/b/k"}, obsVectorTime); err != nil {
					t.Fatalf("%s, pre-signed %v: %v", scheme, presigned, err)
				}
				r.Header[header] = []string{"/a/b"}
				if err := checkV2(t, r, []string{"/b/k"}, obsVectorTime); !errors.Is(err, ErrMismatch) {
					t.Errorf("%s, pre-signed %v, with %s: %v", scheme, presigned, header, err)
				}
			}
		}
	}
}

// TestSDKUncoveredHeaders: the headers the OBS SDK sends unsigned pass in
// a header-signed request, without effect, and only there.
func TestSDKUncoveredHeaders(t *testing.T) {
	t.Parallel()
	for scheme, names := range uncoveredBySDK {
		for name := range names {
			if strings.HasPrefix(name, v2Prefix(scheme)) {
				t.Errorf("%s signs %s: it needs no exception", scheme, name)
			}
			r := v2Vector(scheme, false)
			r.Header.Set(name, "v")
			if err := checkV2(t, r, []string{"/b/k"}, obsVectorTime); err != nil {
				t.Errorf("%s with %s: %v", scheme, name, err)
			}
			if r.Header.Get(name) != "" {
				t.Errorf("%s reaches OBS unsigned", name)
			}
			r = v2Vector(scheme, true)
			r.Header.Set(name, "v")
			if err := checkV2(t, r, []string{"/b/k"}, obsVectorTime); !errors.Is(err, ErrMismatch) {
				t.Errorf("%s, pre-signed, with %s: %v", scheme, name, err)
			}
		}
	}
}
