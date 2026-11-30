package actions

// CTS's own traces. Huawei lists the configuration and trace-list
// traces in "CTS Operations Supported by CTS" (ug-auditing-cts-
// operations); the operation, user and resource lists have no trace
// there, so theirs are Derived, read-only, named after the operation.

func init() {
	registerTraces(
		Trace{Service: "cts", Operation: "ListTraces", Name: "listTraces", Resource: "trace", ReadOnly: true},
		Trace{Service: "cts", Operation: "ShowConfiguration", Name: "showConfiguration", Resource: "configuration", ReadOnly: true},
		Trace{Service: "cts", Operation: "UpdateConfiguration", Name: "updateConfiguration", Resource: "configuration"},
		Trace{Service: "cts", Operation: "ListOperations", Name: "listOperations", Resource: "notification", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListUserResources", Name: "listUserResources", Resource: "trace", Source: Derived, ReadOnly: true},
		Trace{Service: "cts", Operation: "ListTraceResources", Name: "listTraceResources", Resource: "trace", Source: Derived, ReadOnly: true},
	)
}
