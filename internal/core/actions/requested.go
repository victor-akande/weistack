package actions

import (
	"fmt"
	"strings"
)

// A create names its resource in the request body ("vpc.name"). A service
// records the resource once it is made, so a create that is denied or
// fails names nothing; the audit recorder then takes the name the request
// asked for from the body, at the path the operation's trace gives
// (Trace.RequestName). CTS shows it as the trace's resource_name, as
// Huawei does for a refused create.
//
// A path is object keys separated by dots, from the top of the request
// body. Each is checked against the service's request type, not guessed
// from Huawei's pages: WeiStack's IAM 5.0 user, for one, takes "name".

func init() {
	requestNames("vpc", map[string]string{
		"CreateVpc":             "vpc.name",
		"CreateSubnet":          "subnet.name",
		"CreateSecurityGroup":   "security_group.name",
		"CreateSecurityGroupV1": "security_group.name",
		"CreatePublicip":        "publicip.alias",
	})
	requestNames("nat", map[string]string{
		"CreateNatGateway":    "nat_gateway.name",
		"CreatePrivateNat":    "gateway.name",
		"CreateTransitSubnet": "transit_subnet.name",
	})
	requestNames("ecs", map[string]string{
		"CreateServers":         "server.name",
		"CreatePostPaidServers": "server.name",
		"NovaCreateKeypair":     "keypair.name",
	})
	requestNames("evs", map[string]string{
		"CreateVolume":   "volume.name",
		"CreateSnapshot": "snapshot.name",
	})
	requestNames("ims", map[string]string{"CreateImage": "name"})
	requestNames("rds", map[string]string{
		"CreateInstance":     "name",
		"CreateManualBackup": "name",
	})
	requestNames("elb", map[string]string{
		"CreateLoadBalancer":   "loadbalancer.name",
		"CreateListener":       "listener.name",
		"CreatePool":           "pool.name",
		"CreateMember":         "member.name",
		"CreateHealthMonitor":  "healthmonitor.name",
		"CreateL7Policy":       "l7policy.name",
		"CreateIpGroup":        "ipgroup.name",
		"CreateCertificate":    "certificate.name",
		"CreateSecurityPolicy": "security_policy.name",
	})
	requestNames("kps", map[string]string{
		"CreateKeypair":    "keypair.name",
		"ImportPrivateKey": "keypair.name",
	})
	requestNames("kms", map[string]string{"CreateKey": "key_alias"})
	requestNames("csms", map[string]string{"CreateSecret": "name"})
	requestNames("iam", map[string]string{
		"CreateUser":                     "user.name",
		"KeystoneCreateUser":             "user.name",
		"CreateUserV5":                   "name",
		"KeystoneCreateGroup":            "group.name",
		"CreateGroupV5":                  "group_name",
		"CreateAgency":                   "agency.name",
		"CreateAgencyV5":                 "agency_name",
		"CreatePolicyV5":                 "policy_name",
		"CreateCloudServiceCustomPolicy": "role.display_name",
	})
	requestNames("cts", map[string]string{
		"CreateTracker":      "tracker_name",
		"CreateNotification": "notification_name",
	})
	requestNames("smn", map[string]string{
		"CreateTopic":           "name",
		"CreateMessageTemplate": "message_template_name",
	})
}

// requestPaths holds the RequestName of each operation that has one.
// It is kept apart from the catalogue, which other files' init functions
// fill in an order Go does not promise; LookupTrace joins the two, and a
// test checks that every entry names a trace.
var requestPaths = map[traceKey]string{}

// requestNames adds service's request name paths. It panics on a
// duplicate or a malformed path, so a mistake fails every test at start.
func requestNames(service string, paths map[string]string) {
	for op, path := range paths {
		k := traceKey{service, op}
		if _, dup := requestPaths[k]; dup {
			panic(fmt.Sprintf("actions: duplicate request name for %s %s", service, op))
		}
		for _, key := range strings.Split(path, ".") {
			if key == "" {
				panic(fmt.Sprintf("actions: %s %s: request name path %q has an empty key", service, op, path))
			}
		}
		requestPaths[k] = path
	}
}
