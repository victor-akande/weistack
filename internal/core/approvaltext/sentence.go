package approvaltext

import (
	"slices"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// deletes names what each of these actions deletes, whole and for good.
// One that is not here is never called a deletion, only by its own name:
// deleting a tag or cancelling something must not read like this.
var deletes = map[string]string{
	"csms:secret:delete":             "secret",
	"cts:notification:delete":        "notification",
	"cts:tracker:delete":             "tracker",
	"ecs:cloudServers:deleteServers": "server",
	"ecs:serverKeypairs:delete":      "key pair",
	"eip:bandwidths:delete":          "bandwidth",
	"eip:publicIps:delete":           "EIP",
	"elb:certificates:delete":        "certificate",
	"elb:healthmonitors:delete":      "health monitor",
	"elb:ipgroups:delete":            "IP address group",
	"elb:listeners:delete":           "listener",
	"elb:loadbalancers:delete":       "load balancer",
	"elb:pools:delete":               "pool",
	"evs:snapshots:delete":           "snapshot",
	"evs:volumes:delete":             "disk",
	"iam:agencies:delete":            "agency",
	"iam:groups:delete":              "user group",
	"iam:roles:delete":               "role",
	"iam:users:delete":               "user",
	"ims:images:deleteImage":         "image",
	"kps:SSHKeyPair:delete":          "key pair",
	"nat:natGateways:delete":         "NAT gateway",
	"nat:privateNatGateways:delete":  "private NAT gateway",
	"obs:bucket:deleteBucket":        "bucket",
	"obs:object:deleteObject":        "object",
	"rds:backup:delete":              "database backup",
	"rds:instance:deleteInstance":    "database",
	"smn:template:delete":            "template",
	"smn:topic:delete":               "topic",
	"vpc:securityGroupRules:delete":  "security group rule",
	"vpc:securityGroups:delete":      "security group",
	"vpc:subnets:delete":             "subnet",
	"vpc:vpcs:delete":                "VPC",
}

// Deletes returns what an action deletes, or "" if it is no deletion.
func Deletes(action string) string { return deletes[action] }

// OnlyDeletes reports whether all that ts names is deleted, and so whether
// their names say what will happen.
func OnlyDeletes(ts []approval.Target) bool {
	named := acting(ts)
	return len(named) > 0 && !slices.ContainsFunc(named, func(t approval.Target) bool { return Deletes(t.Action) == "" })
}

// acting are the targets that a call names and policy lets it act on.
func acting(ts []approval.Target) []approval.Target {
	var out []approval.Target
	for _, t := range ts {
		if t.For == "" && !t.Refused {
			out = append(out, t)
		}
	}
	return out
}

// Wants says what a call would do: "delete the database orders-db". It is
// made from the actions; of the agent's own words it has only a name.
func Wants(ts []approval.Target) string {
	named := acting(ts)
	var actions, nouns []string
	for _, t := range named {
		if !slices.Contains(actions, t.Action) {
			actions = append(actions, t.Action)
		}
		if n := Deletes(t.Action); !slices.Contains(nouns, n) {
			nouns = append(nouns, n)
		}
	}
	for i, a := range actions {
		actions[i] = Shown(a)
	}
	which := ""
	if len(named) == 1 {
		if which = named[0].Name; which == "" {
			which = named[0].ID
		}
		which = Shown(which)
	}
	switch {
	case len(named) == 0:
		return "make a call"
	case !OnlyDeletes(ts) && which != "":
		return "do " + actions[0] + " on " + which
	case !OnlyDeletes(ts):
		return "do " + strings.Join(actions, ", ")
	case which != "":
		return "delete the " + nouns[0] + " " + which
	case len(named) == 1:
		return "delete a resource: " + nouns[0]
	case len(nouns) == 1:
		return "delete " + strconv.Itoa(len(named)) + " " + plural(nouns[0])
	}
	return "delete " + strconv.Itoa(len(named)) + " resources"
}

func plural(noun string) string {
	if s, ok := strings.CutSuffix(noun, "cy"); ok {
		return s + "cies"
	}
	return noun + "s"
}
