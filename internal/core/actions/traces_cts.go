package actions

// CTS's own traces. Huawei lists the tracker, notification,
// configuration and trace-list traces in "CTS Operations Supported by
// CTS" (ug-auditing-cts-operations); the rest (operations, users,
// resources, quotas, the bucket check and tags) have no trace there, so
// theirs are Derived, named after the operation, read-only when they
// only read.

func init() {
	registerTraces(
		Trace{Service: "cts", Operation: "ListTraces", Name: "listTraces", Resource: "trace", ReadOnly: true},
		Trace{Service: "cts", Operation: "ShowConfiguration", Name: "showConfiguration", Resource: "configuration", ReadOnly: true},
		Trace{Service: "cts", Operation: "UpdateConfiguration", Name: "updateConfiguration", Resource: "configuration"},
		Trace{Service: "cts", Operation: "ListOperations", Name: "listOperations", Resource: "notification", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListUserResources", Name: "listUserResources", Resource: "trace", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListTraceResources", Name: "listTraceResources", Resource: "trace", Source: Derived, ReadOnly: true},

		// Trackers.
		Trace{Service: "cts", Operation: "CreateTracker", Name: "createTracker", Resource: "tracker"},
		Trace{Service: "cts", Operation: "UpdateTracker", Name: "updateTracker", Resource: "tracker"},
		Trace{Service: "cts", Operation: "DeleteTracker", Name: "deleteTracker", Resource: "tracker"},
		Trace{Service: "cts", Operation: "ListTrackers", Name: "listTrackers", Resource: "tracker", ReadOnly: true},
		Trace{Service: "cts", Operation: "ListQuotas", Name: "listQuotas", Resource: "tracker", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "CheckObsBuckets", Name: "checkObsBuckets", Resource: "tracker", Source: Derived, ReadOnly: true},

		// Key event notifications.
		Trace{Service: "cts", Operation: "CreateNotification", Name: "createNotification", Resource: "notification"},
		Trace{Service: "cts", Operation: "UpdateNotification", Name: "updateNotification", Resource: "notification"},
		Trace{Service: "cts", Operation: "DeleteNotification", Name: "deleteNotification", Resource: "notification"},
		Trace{Service: "cts", Operation: "ListNotifications", Name: "listNotification", Resource: "notification", ReadOnly: true},

		// Tracker tags.
		Trace{Service: "cts", Operation: "BatchCreateResourceTags", Name: "batchCreateResourceTags", Resource: "tracker", Source: Derived},
		Trace{Service: "cts", Operation: "BatchDeleteResourceTags", Name: "batchDeleteResourceTags", Resource: "tracker", Source: Derived},
		Trace{Service: "cts", Operation: "AddResourceTag", Name: "addResourceTag", Resource: "tracker", Source: Derived},
		Trace{Service: "cts", Operation: "DeleteResourceTag", Name: "deleteResourceTag", Resource: "tracker", Source: Derived},
		Trace{Service: "cts", Operation: "ListResourcesTag", Name: "listResourcesTag", Resource: "tracker", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListProjectsTag", Name: "listProjectsTag", Resource: "tracker", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListFilterResources", Name: "listFilterResources", Resource: "tracker", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListCountResources", Name: "listCountResources", Resource: "tracker", Source: Derived, ReadOnly: true},
	)
}
