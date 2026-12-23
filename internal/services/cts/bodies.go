package cts

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AddResourceTag":          reqbody.Of[addTagBody](),
	"BatchCreateResourceTags": reqbody.Of[batchCreateTagsBody](),
	"BatchDeleteResourceTags": reqbody.Of[batchDeleteTagsBody](),
	"CheckObsBuckets":         reqbody.Of[checkBucketBody](),
	"CreateNotification":      reqbody.Of[notificationBody](),
	"CreateTracker":           reqbody.Of[trackerBody](),
	"ListCountResources":      reqbody.Of[resourceQuery](),
	"ListFilterResources":     reqbody.Of[resourceQuery](),
	"UpdateConfiguration":     reqbody.Of[configurationBody](),
	"UpdateNotification":      reqbody.Of[notificationBody](),
	"UpdateTracker":           reqbody.Of[trackerBody](),
}
