package actions

// SMN traces from Huawei's CTS operations table for SMN.

func init() {
	registerTraces(
		// Topics.
		Trace{Service: "smn", Operation: "CreateTopic", Name: "createTopic", Resource: "topic"},
		Trace{Service: "smn", Operation: "ListTopics", Name: "listTopics", Resource: "topic", ReadOnly: true},
		Trace{Service: "smn", Operation: "ListTopicDetails", Name: "listTopicDetails", Resource: "topic", ReadOnly: true},
		Trace{Service: "smn", Operation: "UpdateTopic", Name: "updateTopic", Resource: "topic"},
		Trace{Service: "smn", Operation: "DeleteTopic", Name: "deleteTopic", Resource: "topic"},

		// Topic attributes.
		Trace{Service: "smn", Operation: "ListTopicAttributes", Name: "listTopicAttributes", Resource: "topic", ReadOnly: true},
		Trace{Service: "smn", Operation: "UpdateTopicAttribute", Name: "updateTopicAttribute", Resource: "topic"},
		Trace{Service: "smn", Operation: "DeleteTopicAttributeByName", Name: "deleteTopicAttributeByName", Resource: "topic"},
		Trace{Service: "smn", Operation: "DeleteTopicAttributes", Name: "deleteTopicAttributes", Resource: "topic"},

		// Topic tags.
		Trace{Service: "smn", Operation: "CreateResourceTag", Name: "createTag", Resource: "tag"},
		Trace{Service: "smn", Operation: "DeleteResourceTag", Name: "deleteTag", Resource: "tag"},
		Trace{Service: "smn", Operation: "ListResourceTags", Name: "listResourceTags", Resource: "tag", ReadOnly: true},
		Trace{Service: "smn", Operation: "BatchCreateResourceTags", Name: "batchCreateTag", Resource: "tag"},
		Trace{Service: "smn", Operation: "BatchDeleteResourceTags", Name: "batchDeleteTag", Resource: "tag"},
		Trace{Service: "smn", Operation: "ListProjectTags", Name: "listProjectTags", Resource: "tag", ReadOnly: true},

		// Message templates.
		Trace{Service: "smn", Operation: "CreateMessageTemplate", Name: "createMessageTemplate", Resource: "message_template"},
		Trace{Service: "smn", Operation: "ListMessageTemplates", Name: "listMessageTemplates", Resource: "message_template", ReadOnly: true},
		Trace{Service: "smn", Operation: "ListMessageTemplateDetails", Name: "listMessageTemplateDetails", Resource: "message_template", ReadOnly: true},
		Trace{Service: "smn", Operation: "UpdateMessageTemplate", Name: "updateMessageTemplate", Resource: "message_template"},
		Trace{Service: "smn", Operation: "DeleteMessageTemplate", Name: "deleteMessageTemplate", Resource: "message_template"},

		// Subscriptions.
		Trace{
			Service: "smn", Operation: "AddSubscription", Name: "subscribe", Resource: "subscription",
			Secrets: []string{
				"request.extension.client_secret",
				"request.extension.sign_secret",
				"request.extension.app_secret",
				"request.extension.header",
			},
		},
		Trace{Service: "smn", Operation: "ListSubscriptions", Name: "listSubscriptions", Resource: "subscription", ReadOnly: true},
		Trace{Service: "smn", Operation: "ListSubscriptionsByTopic", Name: "listSubscriptionsByTopic", Resource: "subscription", ReadOnly: true},
		Trace{Service: "smn", Operation: "UpdateSubscription", Name: "updateSubscriberRemark", Resource: "subscription"},
		Trace{Service: "smn", Operation: "CancelSubscription", Name: "delsubscribe", Resource: "subscription"},
		Trace{Service: "smn", Operation: "DeleteSubscriptionsByTopic", Name: "delsubscribe", Resource: "subscription"},
		Trace{Service: "smn", Operation: "ConfirmSubscription", Name: "confirmSubscription", Resource: "subscription", Source: Derived},
		Trace{Service: "smn", Operation: "UnsubscribeSubscription", Name: "unsubscribeSubscription", Resource: "subscription", Source: Derived},

		// Publishing and signing certificates.
		Trace{Service: "smn", Operation: "PublishMessage", Name: "publishMessage", Resource: "topic", Source: Derived},
		Trace{Service: "smn", Operation: "DownloadHttpCert", Name: "downloadHttpCert", Resource: "certificate", ReadOnly: true, Source: Derived},
		Trace{Service: "smn", Operation: "DownloadHttpSignCert", Name: "downloadHttpSignCert", Resource: "certificate", ReadOnly: true, Source: Derived},
	)
}
