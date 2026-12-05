package actions

import "strings"

// TagType is a resource type an action supplies g:ResourceTag for.
// Service is the service whose URNs name it ("" for the action's own
// service, as the route declares it: VPC for EIP's routes); it documents
// the table and is checked by tests. Matching uses the type alone: a
// resource is of a listed type when its URN's type is Type, whatever its
// service, and its tags come from the lookup registered for its URN's
// own service and type.
type TagType struct{ Service, Type string }

// TagKeys are the tag condition keys an action supplies, as its service's
// "Identity Policy-based Authorization" table lists them: g:ResourceTag
// for the listed resource types, g:RequestTag, and g:TagKeys.
type TagKeys struct {
	ResourceTag []TagType
	RequestTag  bool
	Keys        bool
}

// Lists reports whether the action lists the resource type typ for
// g:ResourceTag, ignoring case.
func (k TagKeys) Lists(typ string) bool {
	for _, t := range k.ResourceTag {
		if strings.EqualFold(t.Type, typ) {
			return true
		}
	}
	return false
}

// Any reports whether the action supplies any tag key.
func (k TagKeys) Any() bool { return len(k.ResourceTag) > 0 || k.RequestTag || k.Keys }

// TagKeysOf returns the tag condition keys the named action supplies; the
// zero value for an action that supplies none.
func TagKeysOf(name string) TagKeys { return tagKeys[name] }

// TagKeyActions returns every action that supplies a tag key.
func TagKeyActions() []string {
	out := make([]string, 0, len(tagKeys))
	for name := range tagKeys {
		out = append(out, name)
	}
	return out
}

// tagKeyConflicts lists the actions whose tag keys Huawei's pages, or
// Huawei's table and WeiStack's catalogue, disagree on, with how the
// table above settles each (#178). inTable says whether the action is in
// the table.
var tagKeyConflicts = map[string]struct {
	inTable bool
	why     string
}{
	"ims:images:get":         {false, "IMS's API reference lists g:ResourceTag, the service authorization reference does not; the authorization reference wins"},
	"evs:snapshots:get":      {true, "no catalogue resource type; the table gives snapshot"},
	"evs:snapshots:update":   {true, "no catalogue resource type; the table gives snapshot"},
	"evs:snapshots:delete":   {true, "no catalogue resource type; the table gives snapshot"},
	"evs:snapshots:rollback": {true, "no catalogue resource type; the table gives snapshot and volume"},
	"rds:instance:get":       {true, "no catalogue resource type; the table gives instance"},
	"sts::tagSession":        {true, "no catalogue resource type; checked on IAM's agency"},
	"sts::setSourceIdentity": {true, "no catalogue resource type; checked on IAM's agency"},
}
