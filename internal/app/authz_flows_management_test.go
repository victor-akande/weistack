package app

import "slices"

const (
	topicPath = "/v2/$p/notifications/topics/$t"
	onTopic   = " @ smn:topic:$id"
	onTemp    = " @ smn:template:$m"
)

// managementFlows use notifications (SMN), trackers (CTS) and the
// resource recorder (RMS).
var managementFlows = []authzFlow{
	{name: "smn", steps: slices.Concat([]authzStep{
		{req: "smn POST /v2/$p/notifications/topics", body: `{"name":"t-$n","display_name":"d"}`, save: "t=topic_urn", perm: "smn:topic:create @ smn:topic:*"},
		{req: "smn GET " + topicPath, save: "id=topic_id"},
		{req: "smn GET " + topicPath, perm: "smn:topic:get" + onTopic},
		{req: "smn PUT " + topicPath, body: `{"display_name":"renamed"}`, perm: "smn:topic:updateTopic" + onTopic},
	}, tagSteps("smn", "/v2/$p/smn_topic/$id", "smn:topic:$id", tagActions{
		add: "smn:tag:create", remove: "smn:tag:delete", list: "smn:tag:list",
		batchAdd: "smn:tag:batchModify", batchRemove: "smn:tag:batchModify",
	}), []authzStep{
		{req: "smn PUT " + topicPath + "/attributes/introduction", body: `{"value":"hello"}`, perm: "smn:topic:updateAttribute" + onTopic},
		{req: "smn GET " + topicPath + "/attributes", perm: "smn:topic:listAttributes" + onTopic},
		{req: "smn DELETE " + topicPath + "/attributes/introduction", perm: "smn:topic:deleteAttribute" + onTopic},
		{req: "smn PUT " + topicPath + "/attributes/introduction", body: `{"value":"hello"}`, perm: "smn:topic:updateAttribute" + onTopic},
		{req: "smn DELETE " + topicPath + "/attributes", perm: "smn:topic:deleteAttribute" + onTopic},
		{req: "smn POST " + topicPath + "/subscriptions", body: `{"protocol":"email","endpoint":"a@example.com"}`, save: "s=subscription_urn", perm: "smn:topic:subscribe" + onTopic},
		{req: "smn GET " + topicPath + "/subscriptions", perm: "smn:topic:listSubscriptionsByTopic" + onTopic},
		{req: "smn PUT " + topicPath + "/subscriptions/$s", body: `{"remark":"r"}`, perm: "smn:topic:updateSubscription" + onTopic},
		{req: "smn POST " + topicPath + "/publish", body: `{"message":"hi"}`, perm: "smn:topic:publish" + onTopic, pure: true},
		{req: "smn DELETE /v2/$p/notifications/subscriptions/$s", perm: "smn:topic:deleteSubscription" + onTopic},
		{req: "smn POST " + topicPath + "/subscriptions", body: `{"protocol":"email","endpoint":"b@example.com"}`, save: "s=subscription_urn", perm: "smn:topic:subscribe" + onTopic},
		{req: "smn DELETE " + topicPath + "/subscriptions/$s", perm: "smn:topic:deleteSubscription" + onTopic},
		{req: "smn POST /v2/$p/notifications/message_template", body: `{"message_template_name":"m-$n","protocol":"default","content":"hi"}`, save: "m=message_template_id", perm: "smn:template:create @ smn:template:*"},
		{req: "smn GET /v2/$p/notifications/message_template/$m", perm: "smn:template:get" + onTemp},
		{req: "smn PUT /v2/$p/notifications/message_template/$m", body: `{"content":"hello"}`, perm: "smn:template:update" + onTemp},
		{req: "smn DELETE /v2/$p/notifications/message_template/$m", perm: "smn:template:delete" + onTemp},
		{req: "smn DELETE " + topicPath, perm: "smn:topic:delete" + onTopic},
	})},
	{name: "cts trackers", steps: []authzStep{
		{req: "obs PUT /traced-$n"},
		{req: "cts POST /v3/$p/tracker", body: `{"tracker_type":"data","tracker_name":"data-$n","data_bucket":{"data_bucket_name":"traced-$n","data_event":["WRITE"]}}`, save: "id=id", perm: "cts:tracker:create"},
		{req: "cts POST /v3/$p/cts-tracker/$id/tags", body: addTag, perm: "cts:resourceTag:create @ cts:tracker:$id"},
		{req: "cts DELETE /v3/$p/cts-tracker/$id/tags/k", perm: "cts:resourceTag:delete @ cts:tracker:$id"},
		{req: "cts POST /v3/$p/cts-tracker/$id/tags/create", body: `{"tags":[{"key":"k","value":"v"}]}`, perm: "cts:tag:create @ cts:tracker:$id"},
		{req: "cts DELETE /v3/$p/cts-tracker/$id/tags/delete", body: `{"tags":[{"key":"k","value":"v"}]}`, perm: "cts:tag:delete @ cts:tracker:$id"},
		{req: "cts PUT /v3/$p/tracker", body: `{"tracker_type":"data","tracker_name":"data-$n","status":"disabled"}`, perm: "cts:tracker:update @ cts:tracker:$id"},
		{req: "cts DELETE /v3/$p/trackers?tracker_name=data-$n&tracker_type=data", perm: "cts:tracker:delete @ cts:tracker:$id"},
	}},
	{name: "cts notifications", steps: []authzStep{
		{req: "cts POST /v3/$p/notifications", body: `{"notification_name":"n_$n","operation_type":"complete"}`, save: "notice=notification_id", perm: "cts:notification:create"},
		{req: "cts PUT /v3/$p/notifications", body: `{"notification_id":"$notice","notification_name":"renamed_$n","operation_type":"complete","status":"disabled"}`, perm: "cts:notification:update @ cts:notification:$notice"},
		{req: "cts POST /v3/$p/notifications", body: `{"notification_name":"second_$n","operation_type":"complete"}`, save: "second=notification_id", perm: "cts:notification:create"},
		{req: "cts DELETE /v3/$p/notifications?notification_id=$notice,$second", perm: "cts:notification:delete @ cts:notification:$notice cts:notification:$second"},
	}},
	{name: "cts", once: "a project has one system tracker", steps: []authzStep{
		{req: "cts PUT /v3/$p/tracker", body: `{"tracker_type":"system","tracker_name":"system","status":"disabled"}`, perm: "cts:tracker:update @ cts:tracker:*"},
		{req: "cts GET /v3/$p/trackers?tracker_type=system", save: "system=trackers.0.id"},
		{req: "cts DELETE /v3/$p/trackers?tracker_name=system&tracker_type=system", perm: "cts:tracker:delete @ cts:tracker:$system"},
		{req: "cts POST /v3/$p/tracker", body: `{"tracker_type":"system","tracker_name":"system"}`, perm: "cts:tracker:create"},
	}},
	{name: "rms", once: "an account has one recorder", steps: []authzStep{
		{req: "obs PUT /flow-config"},
		{req: "iam POST /v3.0/OS-AGENCY/agencies", body: `{"agency":{"name":"rms_tracker_agency","domain_id":"$account","trust_domain_id":"$account"}}`},
		{req: "rms PUT /v1/resource-manager/domains/$account/tracker-config", body: `{"channel":{"obs":{"bucket_name":"flow-config","region_id":"ap-southeast-1"}},"selector":{"all_supported":true,"resource_types":[]},"agency_name":"rms_tracker_agency"}`, perm: "rms:trackerConfig:put"},
		{req: "rms DELETE /v1/resource-manager/domains/$account/tracker-config", perm: "rms:trackerConfig:delete"},
	}},
}
