package app

// managementFlows write notifications (SMN), trackers (CTS) and the
// resource recorder (RMS).
var managementFlows = []authzFlow{
	{name: "smn", steps: []authzStep{
		{req: "smn POST /v2/$p/notifications/topics", body: `{"name":"t","display_name":"d"}`, save: "t=topic_urn"},
		{req: "smn PUT /v2/$p/notifications/topics/$t", body: `{"display_name":"renamed"}`},
		{req: "smn GET /v2/$p/notifications/topics/$t", save: "id=topic_id"},
		{req: "smn POST /v2/$p/smn_topic/$id/tags", body: addTag},
		{req: "smn DELETE /v2/$p/smn_topic/$id/tags/k"},
		{req: "smn POST /v2/$p/smn_topic/$id/tags/action", body: addTags},
		{req: "smn POST /v2/$p/smn_topic/$id/tags/action", body: deleteTags},
		{req: "smn PUT /v2/$p/notifications/topics/$t/attributes/introduction", body: `{"value":"hello"}`},
		{req: "smn DELETE /v2/$p/notifications/topics/$t/attributes/introduction"},
		{req: "smn PUT /v2/$p/notifications/topics/$t/attributes/introduction", body: `{"value":"hello"}`},
		{req: "smn DELETE /v2/$p/notifications/topics/$t/attributes"},
		{req: "smn POST /v2/$p/notifications/topics/$t/subscriptions", body: `{"protocol":"email","endpoint":"a@example.com"}`, save: "s=subscription_urn"},
		{req: "smn PUT /v2/$p/notifications/topics/$t/subscriptions/$s", body: `{"remark":"r"}`},
		{req: "smn POST /v2/$p/notifications/topics/$t/publish", body: `{"message":"hi"}`, pure: true},
		{req: "smn DELETE /v2/$p/notifications/subscriptions/$s"},
		{req: "smn POST /v2/$p/notifications/topics/$t/subscriptions", body: `{"protocol":"email","endpoint":"b@example.com"}`, save: "s=subscription_urn"},
		{req: "smn DELETE /v2/$p/notifications/topics/$t/subscriptions/$s"},
		{req: "smn POST /v2/$p/notifications/message_template", body: `{"message_template_name":"m","protocol":"default","content":"hi"}`, save: "m=message_template_id"},
		{req: "smn PUT /v2/$p/notifications/message_template/$m", body: `{"content":"hello"}`},
		{req: "smn DELETE /v2/$p/notifications/message_template/$m"},
		{req: "smn DELETE /v2/$p/notifications/topics/$t"},
	}},
	{name: "cts", steps: []authzStep{
		{req: "obs PUT /flow-traces"},
		{req: "cts PUT /v3/$p/tracker", body: `{"tracker_type":"system","tracker_name":"system","status":"disabled"}`},
		{req: "cts GET /v3/$p/trackers", save: "id=trackers.0.id"},
		{req: "cts POST /v3/$p/cts-tracker/$id/tags", body: addTag},
		{req: "cts DELETE /v3/$p/cts-tracker/$id/tags/k"},
		{req: "cts POST /v3/$p/cts-tracker/$id/tags/create", body: `{"tags":[{"key":"k","value":"v"}]}`},
		{req: "cts DELETE /v3/$p/cts-tracker/$id/tags/delete", body: `{"tags":[{"key":"k","value":"v"}]}`},
		{req: "cts DELETE /v3/$p/trackers?tracker_name=system&tracker_type=system"},
		{req: "cts POST /v3/$p/tracker", body: `{"tracker_type":"system","tracker_name":"system"}`},
		{req: "cts POST /v3/$p/notifications", body: `{"notification_name":"n","operation_type":"complete"}`, save: "n=notification_id"},
		{req: "cts PUT /v3/$p/notifications", body: `{"notification_id":"$n","notification_name":"renamed","operation_type":"complete","status":"disabled"}`},
		{req: "cts DELETE /v3/$p/notifications?notification_id=$n"},
	}},
	{name: "rms", steps: []authzStep{
		{req: "obs PUT /flow-config"},
		{req: "iam POST /v3.0/OS-AGENCY/agencies", body: `{"agency":{"name":"rms_tracker_agency","domain_id":"$account","trust_domain_id":"$account"}}`},
		{req: "rms PUT /v1/resource-manager/domains/$account/tracker-config", body: `{"channel":{"obs":{"bucket_name":"flow-config","region_id":"ap-southeast-1"}},"selector":{"all_supported":true,"resource_types":[]},"agency_name":"rms_tracker_agency"}`},
		{req: "rms DELETE /v1/resource-manager/domains/$account/tracker-config"},
	}},
}
