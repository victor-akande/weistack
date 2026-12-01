package actions

import "testing"

func TestRegisterTracesRefusesMistakes(t *testing.T) {
	ok := Trace{Service: "test", Operation: "CreateThing", Name: "createThing", Resource: "thing"}
	for name, bad := range map[string]Trace{
		"no name":       {Service: "test", Operation: "A", Resource: "thing"},
		"bad prefix":    {Service: "test", Operation: "B", Name: "b", Resource: "thing", Secrets: []string{"body.password"}},
		"empty key":     {Service: "test", Operation: "C", Name: "c", Resource: "thing", Secrets: []string{"request..x"}},
		"only a prefix": {Service: "test", Operation: "D", Name: "d", Resource: "thing", Secrets: []string{"response"}},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("registerTraces(%+v) did not panic", bad)
				}
			}()
			registerTraces(bad)
		})
	}

	defer delete(traces, traceKey{ok.Service, ok.Operation})
	ok.Secrets = []string{"request.thing.password", "response.things[].key"}
	registerTraces(ok)
	if got := MustTrace("test", "CreateThing"); got.Name != "createThing" {
		t.Fatalf("MustTrace = %+v", got)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("a duplicate trace did not panic")
			}
		}()
		registerTraces(ok)
	}()
	if _, found := LookupTrace("test", "Missing"); found {
		t.Fatal("LookupTrace found a missing operation")
	}
}

func TestRequestNamesNameTraces(t *testing.T) {
	t.Parallel()
	for k, path := range requestPaths {
		tr, ok := LookupTrace(k.service, k.operation)
		if !ok {
			t.Errorf("request name %q for %s %s, which has no trace", path, k.service, k.operation)
			continue
		}
		if tr.RequestName != path || tr.ReadOnly {
			t.Errorf("%s %s: RequestName %q, read-only %v", k.service, k.operation, tr.RequestName, tr.ReadOnly)
		}
	}
}
