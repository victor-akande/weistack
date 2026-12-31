package smn

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AddSubscription":                 reqbody.Of[addSubscriptionRequestBody](),
	"BatchCreateOrDeleteResourceTags": reqbody.Of[batchTagsRequestBody](),
	"CreateMessageTemplate":           reqbody.Of[createMessageTemplateRequestBody](),
	"CreateResourceTag":               reqbody.Of[createTagRequestBody](),
	"CreateTopic":                     reqbody.Of[createTopicRequestBody](),
	"PublishMessage":                  reqbody.Of[publishMessageRequestBody](),
	"UpdateMessageTemplate":           reqbody.Of[updateMessageTemplateRequestBody](),
	"UpdateSubscription":              reqbody.Of[updateSubscriptionRequestBody](),
	"UpdateTopic":                     reqbody.Of[updateTopicRequestBody](),
	"UpdateTopicAttribute":            reqbody.Of[updateTopicAttributeRequest](),
}
