package actions

import (
	"fmt"
	"sort"
	"strings"
)

// The trace catalogue gives each operation WeiStack serves the name CTS
// shows for it. It is keyed by service plus operation, not by IAM action,
// because one IAM action can serve several operations, each with its own
// trace.
//
// Each service's entries live in traces_<service>.go and register in an
// init function, so services can be added without touching this file.

// Source says where a trace name comes from.
type Source int

const (
	// Documented means the name is in Huawei's CTS list of supported
	// operations.
	Documented Source = iota
	// Derived means Huawei lists no trace for the operation, so WeiStack
	// names it by the rules in docs/audit.md and marks the event derived.
	Derived
)

// Trace is one operation's CTS identity.
type Trace struct {
	// Service is the authz.ServiceOptions.Name the operation is served
	// under ("vpc", also for the EIP routes it hosts), or for system
	// events the prefix of the task kind ("ecs").
	Service string
	// Operation is the name the route gives reqctx.Op or SetOperation
	// ("CreateVpc"), or for system events the task kind
	// ("ecs.server.build").
	Operation string
	// Name is the CTS trace_name, copied exactly from Huawei's list
	// ("createVpc", and irregular ones such as "createSecurity-group").
	Name string
	// Resource is the CTS resource_type ("vpc").
	Resource string
	// Secrets lists JSON paths to hide beyond the global list of secret
	// field names. A path starts with "request" or "response", then
	// object keys separated by dots; "[]" stands for every element of an
	// array: "request.server.metadata.admin_pass",
	// "response.keypairs[].keypair.private_key".
	Secrets []string
	// Source says whether Huawei documents the name.
	Source Source
	// ReadOnly marks query operations, which CTS shows only when its
	// configuration asks for read traces.
	ReadOnly bool
	// RequestName is where a create's request body names the resource
	// ("vpc.name"), for the event of one that made nothing (requested.go).
	RequestName string
}

type traceKey struct{ service, operation string }

var traces = map[traceKey]Trace{}

// registerTraces adds entries to the catalogue. It panics on an
// incomplete or duplicate entry or a malformed secret path, so a mistake
// fails every test at start.
func registerTraces(entries ...Trace) {
	for _, t := range entries {
		if t.Service == "" || t.Operation == "" || t.Name == "" || t.Resource == "" {
			panic(fmt.Sprintf("actions: incomplete trace %+v", t))
		}
		for _, p := range t.Secrets {
			if err := checkSecretPath(p); err != nil {
				panic(fmt.Sprintf("actions: trace %s %s: %v", t.Service, t.Operation, err))
			}
		}
		k := traceKey{t.Service, t.Operation}
		if _, dup := traces[k]; dup {
			panic(fmt.Sprintf("actions: duplicate trace %s %s", t.Service, t.Operation))
		}
		traces[k] = t
	}
}

func checkSecretPath(p string) error {
	parts := strings.Split(p, ".")
	if len(parts) < 2 || (parts[0] != "request" && parts[0] != "response") {
		return fmt.Errorf("secret path %q must start with request or response", p)
	}
	for _, part := range parts[1:] {
		if strings.TrimSuffix(part, "[]") == "" {
			return fmt.Errorf("secret path %q has an empty key", p)
		}
	}
	return nil
}

// LookupTrace returns the trace of service's operation.
func LookupTrace(service, operation string) (Trace, bool) {
	k := traceKey{service, operation}
	t, ok := traces[k]
	if ok {
		t.RequestName = requestPaths[k]
	}
	return t, ok
}

// MustTrace is LookupTrace for names known at compile time; it panics on
// a typo, as MustLookup does.
func MustTrace(service, operation string) Trace {
	t, ok := LookupTrace(service, operation)
	if !ok {
		panic("actions: no trace for " + service + " " + operation)
	}
	return t
}

// Traces returns every entry, sorted by service then operation.
func Traces() []Trace {
	out := make([]Trace, 0, len(traces))
	for k, t := range traces {
		t.RequestName = requestPaths[k]
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Service != out[j].Service {
			return out[i].Service < out[j].Service
		}
		return out[i].Operation < out[j].Operation
	})
	return out
}
