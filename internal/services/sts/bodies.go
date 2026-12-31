package sts

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AssumeAgency":               reqbody.Of[assumeRequest](),
	"DecodeAuthorizationMessage": reqbody.Of[decodeMessageRequest](),
}
