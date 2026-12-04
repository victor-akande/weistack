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
