package mcp

import "testing"

func TestSearchRanksTheNamedOperationFirst(t *testing.T) {
	t.Parallel()
	cat := Catalogue{Operations: []Operation{
		{Service: "vpc", Operation: "ListVpcsByTags", Path: "/v2.0/{project_id}/vpcs/resource_instances/action"},
		{Service: "vpc", Operation: "ListVpcTags", Path: "/v2.0/{project_id}/vpcs/tags"},
		{Service: "vpc", Operation: "ListVpcs", Path: "/v1/{project_id}/vpcs", ReadOnly: true},
		{Service: "ecs", Operation: "ListServersDetails", Path: "/v1/{project_id}/cloudservers/detail", ReadOnly: true},
	}}
	ops, partial := cat.search("list vpcs", "", nil)
	if partial || len(ops) == 0 || ops[0].Operation != "ListVpcs" {
		t.Errorf("list vpcs = %v (partial %v)", ops, partial)
	}
	ops, partial = cat.search("list servers firewall", "", nil)
	if !partial || len(ops) == 0 || ops[0].Operation != "ListServersDetails" {
		t.Errorf("a partial match = %v (partial %v)", ops, partial)
	}
	if ops, partial = cat.search("nothing", "", nil); len(ops) != 0 || partial {
		t.Errorf("one word that matches nothing = %v (partial %v)", ops, partial)
	}
	if ops, _ = cat.search("", "vpc", nil); len(ops) != 3 {
		t.Errorf("no words, service vpc = %d operations", len(ops))
	}
}

func TestSearchKnowsEverydayWords(t *testing.T) {
	t.Parallel()
	cat := Catalogue{Operations: []Operation{
		{Service: "kms", Operation: "CreateDatakey", Path: "/v1.0/{project_id}/kms/create-datakey"},
		{Service: "kms", Operation: "ListResourceInstances", Path: "/v1.0/{project_id}/kms/resource_instances/action"},
		{Service: "rds", Operation: "ListDatastores", Path: "/v3/{project_id}/datastores/{database_name}"},
		{Service: "rds", Operation: "CreateInstance", Path: "/v3/{project_id}/instances"},
		{Service: "rds", Operation: "DeleteInstance", Path: "/v3/{project_id}/instances/{instance_id}"},
	}}
	ops, partial := cat.search("create database", "", nil)
	if partial || len(ops) != 1 || ops[0].Operation != "CreateInstance" {
		t.Errorf("create database = %v (partial %v), want CreateInstance alone", ops, partial)
	}
	// "db" is not the end and the start of "load balancer".
	elb := Catalogue{Operations: []Operation{{Service: "elb", Operation: "ListLoadBalancers", Path: "/v3/{project_id}/elb/loadbalancers"}}}
	if ops, _ := elb.search("db", "", nil); len(ops) != 0 {
		t.Errorf("db = %v, want nothing of elb", ops)
	}
	// Every operation of RDS is about a database; none of KMS is.
	ops, partial = cat.search("Databases", "", nil)
	if partial || len(ops) != 3 {
		t.Errorf("databases = %v (partial %v), want the 3 of rds", ops, partial)
	}
	for _, op := range ops {
		if op.Service != "rds" {
			t.Errorf("databases found %s %s", op.Service, op.Operation)
		}
	}
}

func TestQueryValues(t *testing.T) {
	t.Parallel()
	q, err := queryValues(map[string]any{"limit": float64(10), "ok": true, "name": "a", "id": []any{"x", float64(2)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := q.Encode(); got != "id=x&id=2&limit=10&name=a&ok=true" {
		t.Errorf("query = %s", got)
	}
	if _, err := queryValues(map[string]any{"bad": map[string]any{}}); err == nil {
		t.Error("an object was accepted")
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	body := map[string]any{"servers": []any{map[string]any{"status": "ACTIVE"}}}
	if v, ok := lookup(body, "servers.0.status"); !ok || v != "ACTIVE" {
		t.Errorf("servers.0.status = %v %v", v, ok)
	}
	for _, path := range []string{"servers.1.status", "servers.x", "server.status", "servers.0.status.more"} {
		if _, ok := lookup(body, path); ok {
			t.Errorf("%s found", path)
		}
	}
}

func TestCombine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"allowed"}, "allowed"},
		{[]string{"denied", "denied"}, "denied"},
		{[]string{"allowed", "denied"}, "depends"},
		{[]string{"depends"}, "depends"},
		// C-044-2: an unknown action never lets an operation read as
		// allowed or denied.
		{[]string{"allowed", "unknown"}, "depends"},
		{[]string{"unknown", "denied"}, "depends"},
		{[]string{"unknown", "unknown"}, ""},
	} {
		if got := combine(c.in); got != c.want {
			t.Errorf("combine(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
