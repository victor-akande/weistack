package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/services/cts"
	"github.com/victor-akande/weistack/internal/services/ecs"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/elb"
	"github.com/victor-akande/weistack/internal/services/evs"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/kps"
	"github.com/victor-akande/weistack/internal/services/obs"
	"github.com/victor-akande/weistack/internal/services/smn"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// A lister names what goes along itself. It must be the name that a check
// of the resource's own action has: otherwise a rule on that resource does
// not match.
func TestDependentURNsAreTheGates(t *testing.T) {
	t.Parallel()
	const p, r = approvalProject, "ap-southeast-1"
	type call struct {
		action, method, path, body string
		want                       string
	}
	var calls []call
	e := newApprovalEnv(t, "")
	a := e.account.ID
	add := func(want, action, method, path, body string) {
		calls = append(calls, call{action, method, path, body, want})
	}

	b := e.balancer(t)
	add(elb.ListenerURN(r, a, b.listener), "elb:listeners:delete", http.MethodDelete, elbPath+"/listeners/"+b.listener, "")
	add(elb.PoolURN(r, a, b.pool), "elb:pools:delete", http.MethodDelete, elbPath+"/pools/"+b.pool, "")
	member, monitor := e.only(t, inventory.ELBMembers), e.only(t, inventory.ELBHealthMonitors)
	add(elb.MemberURN(r, a, b.pool, member), "elb:members:delete", http.MethodDelete, elbPath+"/pools/"+b.pool+"/members/"+member, "")
	add(elb.HealthMonitorURN(r, a, monitor), "elb:healthmonitors:delete", http.MethodDelete, elbPath+"/healthmonitors/"+monitor, "")
	add(elb.L7PolicyURN(r, a, b.policy), "elb:l7policies:delete", http.MethodDelete, elbPath+"/l7policies/"+b.policy, "")
	add(elb.L7RuleURN(r, a, b.policy, b.ruleID), "elb:l7rules:delete", http.MethodDelete, elbPath+"/l7policies/"+b.policy+"/rules/"+b.ruleID, "")

	disk := e.disk(t)
	snapshot := e.snapshot(t, disk)
	add(evs.VolumeURN(r, a, disk), "evs:volumes:delete", http.MethodDelete, evsPath+"/cloudvolumes/"+disk, "")
	add(evs.SnapshotURN(r, a, snapshot), "evs:snapshots:delete", http.MethodDelete, evsPath+"/cloudsnapshots/"+snapshot, "")

	server := e.server(t, b.vpc, b.subnet)
	port := e.port(t, server)
	add(ecs.ServerURN(r, a, server), "ecs:cloudServers:deleteServers", http.MethodPost, "/ecs/v1/"+p+"/cloudservers/delete", `{"servers":[{"id":"`+server+`"}]}`)

	const v3 = "/vpc/v3/" + p + "/vpc"
	group := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-groups", `{"security_group":{"name":"g"}}`), "security_group", "id")
	rule := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-group-rules",
		`{"security_group_rule":{"security_group_id":"`+group+`","direction":"ingress"}}`), "security_group_rule", "id")
	add(vpc.SecurityGroupRuleURN(r, a, rule), "vpc:securityGroupRules:delete", http.MethodDelete, v3+"/security-group-rules/"+rule, "")

	add(vpc.SecurityGroupURN(r, a, group), "vpc:securityGroups:update", http.MethodPut, v3+"/security-groups/"+group, `{"security_group":{"name":"g2"}}`)

	address, _ := e.eip(t)
	add(eip.PublicIPURN(r, a, address), "eip:publicIps:delete", http.MethodDelete, eipsPath+"/"+address, "")
	add(eip.PublicIPURN(r, a, address), "eip:publicIps:associateInstance", http.MethodPost, eipsPath3+"/"+address+"/associate-instance",
		`{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"`+port+`"}}`)
	add(eip.PublicIPURN(r, a, address), "eip:publicIps:disassociateInstance", http.MethodPost, eipsPath3+"/"+address+"/disassociate-instance", "")
	bandwidth := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, "/vpc/v2.0/"+p+"/bandwidths", `{"bandwidth":{"name":"shared","size":5}}`), "bandwidth", "id")
	add(eip.BandwidthURN(r, a, bandwidth), "eip:bandwidths:delete", http.MethodDelete, "/vpc/v2.0/"+p+"/bandwidths/"+bandwidth, "")

	const notifications = "/smn/v2/" + p + "/notifications/"
	topic := e.topic(t)
	id := e.only(t, inventory.SMNTopics)
	sub := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, notifications+"topics/"+topic+"/subscriptions",
		`{"protocol":"email","endpoint":"user@example.com"}`), "subscription_urn")
	add(smn.TopicResourceURN(r, a, id), "smn:topic:deleteSubscription", http.MethodDelete, notifications+"subscriptions/"+sub, "")
	add(smn.TopicResourceURN(r, a, id), "smn:topic:delete", http.MethodDelete, notifications+"topics/"+topic, "")

	e.must(t, http.StatusOK, http.MethodPost, "/kms/v3/"+p+"/keypairs", `{"keypair":{"name":"web"}}`)
	add(kps.KeyPairURN(r, a, "web"), "kps:SSHKeyPair:delete", http.MethodDelete, "/kms/v3/"+p+"/keypairs/web", "")
	add(ecs.KeyPairURN(r, a, "web"), "ecs:serverKeypairs:delete", http.MethodDelete, "/ecs/v2.1/"+p+"/os-keypairs/web", "")

	e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+p+"/trackers", "")
	tracker := e.only(t, inventory.CTSTrackers)
	add(cts.TrackerURN(r, a, tracker), "cts:tag:create", http.MethodPost, "/cts/v3/"+p+"/cts-tracker/"+tracker+"/tags/create", `{"tags":[{"key":"k","value":"v"}]}`)

	user := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3/users", `{"user":{"name":"bob"}}`), "user", "id")
	key := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+user+`"}}`), "credential", "access")
	add(iam.UserURN(a, "bob"), "iam:credentials:deleteCredentialV5", http.MethodDelete, "/iam/v5/users/"+user+"/access-keys/"+key, "")
	add(iam.UserURN(a, "bob"), "iam:users:deleteUserV5", http.MethodDelete, "/iam/v5/users/"+user, "")

	e.mustOBS(t, http.MethodPut, "/orders", "")
	add(obs.BucketURN("orders"), "obs:bucket:deleteBucket", http.MethodDelete, "/obs/orders", "")
	add(obs.ObjectURN("orders", "2030/may"), "obs:object:deleteObject", http.MethodDelete, "/obs/orders/2030/may", "")

	// A rule that is limited to the resource matches the call, and one that
	// is limited to another resource does not. That call goes on, so what
	// belongs to something comes before it: a check of what belongs to
	// nothing names no resource.
	limited := func(c call, urn string) bool {
		e.rules.use(t, `{"id":"r","actions":["`+c.action+`"],"resources":["`+urn+`"]}`)
		code, out := e.call(c.method, c.path, c.body)
		return code == http.StatusForbidden && strings.Contains(out, "WeiStack.09")
	}
	for _, c := range calls {
		if !limited(c, c.want) {
			t.Errorf("%s: a rule on %s does not match", c.action, c.want)
		}
	}
	for _, c := range calls {
		if limited(c, c.want+"0") {
			t.Errorf("%s: a rule on %s0 matches", c.action, c.want)
		}
	}
}

// testEntry is an entry function of a service, for a resource by its name.
type testEntry struct {
	name string
	of   func(name string) (approval.Target, bool, error)
}

func hostedAs[S any](t *testing.T, e approvalEnv) S {
	t.Helper()
	for _, svc := range e.services {
		if s, ok := svc.(S); ok {
			return s
		}
	}
	for _, reps := range e.hosted {
		for _, rep := range reps {
			if s, ok := rep.(S); ok {
				return s
			}
		}
	}
	var none S
	t.Fatalf("no %T", none)
	return none
}

// entries are those of populate's resources, for what a service says of
// its own to the listers of others.
func (e approvalEnv) entries(t *testing.T) map[string]testEntry {
	t.Helper()
	w := approval.Where{AccountID: e.account.ID, Region: "ap-southeast-1", ProjectID: approvalProject}
	pips, buckets, topics, pairs := hostedAs[*eip.Service](t, e), hostedAs[*obs.Service](t, e), hostedAs[*smn.Service](t, e), hostedAs[*kps.Service](t, e)
	attach := func(name string) (approval.Target, bool, error) {
		return pips.AttachEntry(t.Context(), w, name, "main")
	}
	id := e.only(t, inventory.EIPPublicIPs)
	entry, _, err := attach(id)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]testEntry{
		"an EIP by its ID":      {id, attach},
		"an EIP by its address": {entry.Name, attach},
		"a bucket": {"orders", func(name string) (approval.Target, bool, error) {
			return buckets.BucketEntry(t.Context(), name, "main")
		}},
		"a topic": {"urn:smn:ap-southeast-1:" + approvalProject + ":alerts", func(name string) (approval.Target, bool, error) {
			return topics.TopicEntry(t.Context(), w, name, "main")
		}},
		"a key pair": {"web", func(name string) (approval.Target, bool, error) {
			return pairs.KeyPairEntry(t.Context(), w, name, "main")
		}},
	}
}

func TestEntriesOfOtherServices(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	e.populate(t)
	const r = "ap-southeast-1"
	pip, topic := e.only(t, inventory.EIPPublicIPs), e.only(t, inventory.SMNTopics)
	want := map[string]approval.Target{
		"an EIP by its ID":      {Action: "eip:publicIps:associateInstance", URN: eip.PublicIPURN(r, e.account.ID, pip), Effect: approval.EffectAttached, ID: pip},
		"an EIP by its address": {Action: "eip:publicIps:associateInstance", URN: eip.PublicIPURN(r, e.account.ID, pip), Effect: approval.EffectAttached, ID: pip},
		"a bucket":              {URN: obs.BucketURN("orders"), Effect: approval.EffectUses, ID: "orders", Name: "bucket orders"},
		"a topic":               {URN: smn.TopicResourceURN(r, e.account.ID, topic), Effect: approval.EffectUses, ID: topic, Name: "topic alerts"},
		"a key pair":            {URN: kps.KeyPairURN(r, e.account.ID, "web"), Effect: approval.EffectUses, ID: "web", Name: "key pair web"},
	}
	for name, entry := range e.entries(t) {
		got, ok, err := entry.of(entry.name)
		if err != nil || !ok {
			t.Fatalf("%s: %v, %v", name, ok, err)
		}
		w := want[name]
		if got.Action != w.Action || got.URN != w.URN || got.Of != "main" || got.Effect != w.Effect || got.ID != w.ID || w.Name != "" && got.Name != w.Name {
			t.Errorf("%s: %+v, want %+v", name, got, w)
		}
		if name != "a topic" && got.Created.IsZero() {
			t.Errorf("%s has no creation time: one made again looks the same", name)
		}
		if (name == "a key pair") != (got.Hash != "") {
			t.Errorf("%s: the hash %q", name, got.Hash)
		}
		for _, none := range []string{"", "nothing", "198.51.100.7"} {
			if got, ok, err := entry.of(none); ok || err != nil {
				t.Errorf("%s: %q gives %+v, %v", name, none, got, err)
			}
		}
	}
	// The hash follows the key, as the name and the ID can stay.
	old, _, _ := e.entries(t)["a key pair"].of("web")
	const pairs = "/kms/v3/" + approvalProject + "/keypairs"
	e.must(t, http.StatusNoContent, http.MethodDelete, pairs+"/web", "")
	e.must(t, http.StatusOK, http.MethodPost, pairs, `{"keypair":{"name":"web"}}`)
	if again, _, _ := e.entries(t)["a key pair"].of("web"); again.Hash == old.Hash {
		t.Error("another key of the same name has the same hash")
	}
}
