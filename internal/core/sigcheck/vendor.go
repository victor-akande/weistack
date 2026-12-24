package sigcheck

import (
	"net/http"
	"strings"
)

// OBS reads its own headers in either family, x-obs- or x-amz-, whatever
// signed the request. Each signature covers them differently: version 4
// the ones it lists, version 2 those of its own family. A vendor header
// the signature does not cover was not sent by the signer, or may not
// have been, so the request is refused.

const (
	prefixAMZ = "x-amz-"
	prefixOBS = "x-obs-"
)

// v2Prefix is the family of vendor headers a v2 scheme signs.
func v2Prefix(scheme string) string {
	if scheme == SchemeOBS {
		return prefixOBS
	}
	return prefixAMZ
}

// uncoveredBySDK are the headers of the other family that Huawei's OBS SDK
// (huaweicloud-sdk-go-obs v3.26.6: trait_bucket.go, trait_object.go) sends
// with a v2 signature that does not cover them, by the scheme it signs
// with. They are accepted in a header-signed request, and removed from
// it: nothing that is not signed may have an effect.
var uncoveredBySDK = map[string]map[string]bool{
	SchemeAWS: {
		"x-obs-bucket-type":                  true,
		"x-obs-expires":                      true,
		"x-obs-fs-file-interface":            true,
		"x-obs-grant-full-control-delivered": true,
		"x-obs-grant-read-delivered":         true,
	},
	SchemeOBS: {"x-amz-request-payer": true},
}

// uncoveredHeaders returns the vendor headers of r, as r spells them, for
// which covered, given the lower-case name, is false.
func uncoveredHeaders(r *http.Request, covered func(name string) bool) []string {
	var out []string
	for name := range r.Header {
		lower := strings.ToLower(strings.TrimSpace(name))
		if (strings.HasPrefix(lower, prefixAMZ) || strings.HasPrefix(lower, prefixOBS)) && !covered(lower) {
			out = append(out, name)
		}
	}
	return out
}
