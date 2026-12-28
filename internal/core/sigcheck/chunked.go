package sigcheck

import (
	"net/http"
	"strings"
)

// AWSChunked reports whether a request says that its body is in the
// "aws-chunked" encoding of the AWS SDKs.
func AWSChunked(r *http.Request) bool {
	if strings.HasPrefix(r.Header.Get("x-amz-content-sha256"), "STREAMING-") {
		return true
	}
	for _, enc := range r.Header.Values("Content-Encoding") {
		if strings.Contains(enc, "aws-chunked") {
			return true
		}
	}
	return false
}
