package actions

import "unicode"

// Config (RMS) traces. Huawei's "Supported Config Operations" table
// (usermanual-rms rms_09_0100) lists the resource recorder's two writes;
// it lists no trace for a query, so the reads are Derived, named after
// the operation, and read-only.

func init() {
	rmsRead := func(op, resource string) Trace {
		return Trace{Service: "rms", Operation: op, Name: lowerFirst(op), Resource: resource, Source: Derived, ReadOnly: true}
	}
	registerTraces(
		Trace{Service: "rms", Operation: "CreateTrackerConfig", Name: "createOrUpdateTrackerConfig", Resource: "trackerConfig"},
		Trace{Service: "rms", Operation: "DeleteTrackerConfig", Name: "deleteTrackerConfig", Resource: "trackerConfig"},
		rmsRead("ShowTrackerConfig", "trackerConfig"),

		rmsRead("ListAllResources", "resource"),
		rmsRead("ShowResourceDetail", "resource"),
		rmsRead("CountAllResources", "resource"),
		rmsRead("ListAllTags", "resource"),
		rmsRead("CollectAllResourcesSummary", "resource"),
		rmsRead("ListResources", "resource"),
		rmsRead("ShowResourceById", "resource"),
		rmsRead("ListProviders", "provider"),
		rmsRead("ListRegions", "region"),
		rmsRead("ShowResourceRelations", "resource"),
		rmsRead("ShowResourceRelationsDetail", "resource"),
		rmsRead("ShowResourceHistory", "resource"),
		rmsRead("ListTrackedResources", "resource"),
		rmsRead("ShowTrackedResourceDetail", "resource"),
		rmsRead("CountTrackedResources", "resource"),
		rmsRead("ListTrackedResourceTags", "resource"),
		rmsRead("CollectTrackedResourcesSummary", "resource"),
	)
}

// lowerFirst is an operation's name with its first letter lower-cased,
// the form Config's documented trace names take.
func lowerFirst(op string) string {
	r := []rune(op)
	r[0] = unicode.ToLower(r[0])
	return string(r)
}
