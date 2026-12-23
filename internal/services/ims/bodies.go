package ims

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AddImageTag":          reqbody.Of[addImageTagRequest](),
	"BatchAddOrDeleteTags": reqbody.Of[batchImageTagsRequest](),
	"CreateImage":          reqbody.Of[CreateImageOption](),
	"ListImageByTags":      reqbody.Of[listImageByTagsRequest](),
	"UpdateImage":          reqbody.Of[[]PatchOp](),
}
