package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// taken is what a call destroys, releases or attaches besides its own
// target.
type taken struct {
	// actions would do the same to those resources by themselves.
	actions []string
	// inBody limits this to a request whose JSON body has one of these
	// names. Every version of the API counts: one that is forgotten is a
	// way round a rule.
	inBody []string
	// when is another condition; nil means none. It must answer true when
	// it cannot tell.
	when func(approval.Request, approval.Target) bool
}

// takesAlong is the closed table of actions that take other resources
// along. Without it a rule on deleting volumes would not stop a server's
// delete from destroying one, and a disk attached after a person approved
// the server's delete would go too, unseen.
//
// Nothing here says which resources they are. So a rule on any of the
// actions refuses the call, and so does a rule on the call itself: it
// cannot be approved before something lists them.
var takesAlong = map[string]taken{
	// Its publicip can name an EIP that exists.
	"ecs:cloudServers:createServers": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"publicip"}},
	"ecs:cloudServers:deleteServers": {actions: []string{"evs:volumes:delete", "evs:snapshots:delete", "eip:publicIps:delete", "eip:bandwidths:delete"}},

	"evs:volumes:create": {actions: []string{"ecs:cloudServers:attach"}, inBody: []string{"server_id"}},
	"evs:volumes:delete": {actions: []string{"evs:snapshots:delete"}},

	"eip:bandwidths:insertPublicIps": {actions: []string{"eip:bandwidths:delete"}},
	"eip:publicIps:create":           {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"port_id"}},
	"eip:publicIps:delete":           {actions: []string{"eip:bandwidths:delete"}},
	"eip:publicIps:update": {
		actions: []string{"eip:publicIps:associateInstance", "eip:publicIps:disassociateInstance"},
		inBody:  []string{"port_id", "associate_instance_type", "associate_instance_id"},
	},

	"elb:l7policies:delete": {actions: []string{"elb:l7rules:delete"}},
	"elb:l7policies:update": {actions: []string{"elb:l7rules:delete"}, inBody: []string{"rules"}},
	"elb:listeners:delete":  {actions: []string{"elb:l7policies:delete", "elb:l7rules:delete"}, when: forced},
	"elb:loadbalancers:create": {
		actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"publicip_ids"},
	},
	"elb:loadbalancers:delete": {actions: []string{
		"elb:listeners:delete", "elb:l7policies:delete", "elb:l7rules:delete",
		"elb:pools:delete", "elb:members:delete", "elb:healthmonitors:delete",
	}, when: forced},
	"elb:pools:delete": {actions: []string{"elb:members:delete", "elb:healthmonitors:delete"}, when: forced},

	"iam:users:delete":       {actions: []string{"iam::deleteAccessKey"}},
	"iam:users:deleteUserV5": {actions: []string{"iam:credentials:deleteCredentialV5"}},

	"nat:dnatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
	"nat:dnatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"floating_ip_id", "global_eip_id"}},
	"nat:snatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
	"nat:snatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"public_ip_address", "global_eip_id"}},

	"smn:topic:delete": {actions: []string{"smn:topic:deleteSubscription"}},

	"vpc:securityGroups:delete": {actions: []string{"vpc:securityGroupRules:delete"}},
}

// dependentsOf gives the actions that takesAlong has for t. They have no
// URN: a rule then matches them whatever resources it is limited to, and
// pinTargets refuses them. whole says that the request's body was read to
// its end: otherwise it may name anything.
func dependentsOf(whole bool) func(context.Context, approval.Request, approval.Target) ([]approval.Target, error) {
	return func(_ context.Context, r approval.Request, t approval.Target) ([]approval.Target, error) {
		along, ok := takesAlong[t.Action]
		if !ok || whole && !along.applies(r, t) {
			return nil, nil
		}
		out := make([]approval.Target, len(along.actions))
		for i, a := range along.actions {
			out[i] = approval.Target{Action: a, Of: t.URN}
		}
		return out, nil
	}
}

// forced reports whether a delete's path goes on after the resource's ID,
// as ELB's /force-elb, /force and /delete-cascade do. The ordinary deletes
// refuse while something is left.
func forced(r approval.Request, t approval.Target) bool {
	path, err := url.PathUnescape(r.Path)
	id := t.URN[strings.LastIndex(t.URN, ":")+1:]
	return err != nil || id == "" || !strings.HasSuffix(strings.TrimRight(path, "/"), "/"+id)
}

func (k taken) applies(r approval.Request, t approval.Target) bool {
	return (k.inBody == nil || bodyNames(r.Body, k.inBody)) && (k.when == nil || k.when(r, t))
}

// bodyNames reports whether a JSON body has one of these names. It looks
// at every string, in any case, as encoding/json does for names.
func bodyNames(body []byte, names []string) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		s, ok := tok.(string)
		if ok && slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(s, n) }) {
			return true
		}
	}
}
