package actions

import (
	"strings"
	"testing"
)

// TestTagKeysAreCatalogued checks the tag-key table against the
// catalogue: every action is catalogued, and every listed type is a
// catalogued type of the service the entry names.
func TestTagKeysAreCatalogued(t *testing.T) {
	types := map[string]map[string]bool{}
	for _, a := range all {
		svc, _, _ := strings.Cut(a.Name, ":")
		if types[svc] == nil {
			types[svc] = map[string]bool{}
		}
		if a.Resource != "" {
			types[svc][strings.ToLower(a.Resource)] = true
		}
	}
	for name, k := range tagKeys {
		if _, ok := Lookup(name); !ok {
			t.Errorf("%s: not in the catalogue", name)
			continue
		}
		if !k.Any() {
			t.Errorf("%s: an entry that supplies no key", name)
		}
		own, _, _ := strings.Cut(name, ":")
		for _, typ := range k.ResourceTag {
			svc := typ.Service
			if svc == "" {
				svc = own
			}
			if !types[svc][strings.ToLower(typ.Type)] {
				t.Errorf("%s: %s is not a catalogued type of %s", name, typ.Type, svc)
			}
		}
	}
}

func TestTagKeysLists(t *testing.T) {
	k := TagKeysOf("vpc:subnets:create")
	if !k.Lists("VPC") || k.Lists("subnet") || !k.RequestTag || !k.Keys {
		t.Errorf("vpc:subnets:create = %+v", k)
	}
	// An action that supplies request tags but no g:ResourceTag (R3-1).
	k = TagKeysOf("ecs:cloudServers:batchCreateServerTags")
	if len(k.ResourceTag) != 0 || !k.RequestTag {
		t.Errorf("ecs:cloudServers:batchCreateServerTags = %+v", k)
	}
	if TagKeysOf("vpc:quotas:list").Any() {
		t.Error("an action with no keys supplies some")
	}
}

// The conflicts between Huawei's pages, and between the table and the
// catalogue, are settled as tagKeyConflicts says.
func TestTagKeyConflicts(t *testing.T) {
	for name, c := range tagKeyConflicts {
		if _, ok := Lookup(name); !ok {
			t.Errorf("%s: not in the catalogue", name)
		}
		if _, ok := tagKeys[name]; ok != c.inTable {
			t.Errorf("%s: in the table = %v, want %v (%s)", name, ok, c.inTable, c.why)
		}
	}
}
