package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
)

// approvalPrompt is the prompt on a terminal that is wide enough.
func approvalPrompt(d approvalDetailResp) string { return formatApprovalPrompt(d, 1000) }

func TestApproveText(t *testing.T) {
	t.Parallel()

	ts := time.Date(2027, 1, 2, 9, 58, 31, 0, time.UTC)
	base := approvalDetailResp{
		approvalStateResp: approvalStateResp{
			ID:        "ap-7k2m9qxw4tzb6c3d",
			State:     approval.Pending,
			Created:   "2027-01-02T10:12:10Z",
			ExpiresAt: "2027-01-02T10:42:10Z",
		},
		Set:     strings.Repeat("a", 64),
		Rules:   []string{"databases"},
		Service: "rds",
		Region:  "ap-southeast-1",
		Method:  "DELETE",
		Path:    "/v3/0123/instances/5f1c",
		Headers: []approval.Header{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "X-Subject-Token", Hidden: true, Hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		},
		Body: approvalBodyResp{Kind: "none"},
		Asker: approvalAskerResp{
			Name:          "weistack-agent-builder",
			Session:       "mcp-3f2a",
			AccessKeyID:   "TEMP1234",
			AccountID:     "acct-1",
			AgencyID:      "agency-1",
			RootKeyID:     "HPUA1234",
			RootUserID:    "u-1",
			RootUserName:  "alice",
			SessionPolicy: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		},
		Targets: []approval.Target{
			{Action: "rds:instance:deleteInstance", URN: "rds:ap-southeast-1:acct-1:instance:5f1c", ID: "5f1c", Name: "orders-db", Created: ts, Found: true, Rules: []string{"databases"}},
		},
	}

	want := "" +
		"Approval ap-7k2m9qxw4tzb6c3d, waiting until 10:42:10 UTC\n" +
		"  Asked by   weistack-agent-builder, session mcp-3f2a, at 10:12:10 UTC\n" +
		"  Identity   account acct-1, agency agency-1, key TEMP1234\n" +
		"  Started by key HPUA1234 of alice (u-1), limited by session policies fedcba9876543210\n" +
		"  Call       DELETE /v3/0123/instances/5f1c (rds, ap-southeast-1)\n" +
		"  Header     Content-Type: application/json\n" +
		"  Header     X-Subject-Token: (hidden, hash 0123456789abcdef)\n" +
		"  Body       none\n" +
		"  Set        aaaaaaaaaaaaaaaa\n" +
		"\n" +
		"It acts on 1 resource:\n" +
		"  rds:instance:deleteInstance   orders-db   5f1c   created 2027-01-02 09:58:31   [rule databases]\n" +
		"\n" +
		"This lets exactly this call through, once, within 10 minutes. It is for the\n" +
		"resources listed, whatever their tags and settings are by then.\n"
	if got := approvalPrompt(base); got != want {
		t.Errorf("the prompt:\n%s\nwant:\n%s", got, want)
	}

	// All target scenarios: every effect and every case.
	cases := []struct {
		name    string
		targets []approval.Target
		wants   []string
	}{
		{
			name: "delete server with dependents",
			targets: []approval.Target{
				{Action: "ecs:cloudServers:deleteServers", URN: "ecs:r:a:instance:3aa1", ID: "3aa1", Name: "web-1", Found: true},
				{Action: "evs:volumes:delete", URN: "evs:r:a:volume:90bd", ID: "90bd", Name: "web-1-system", Found: true, For: "ecs:cloudServers:deleteServers", Of: "ecs:r:a:instance:3aa1", Effect: approval.EffectDeleted, Rules: []string{"disks"}},
				{Action: "evs:snapshots:delete", URN: "evs:r:a:snapshot:c2f4", ID: "c2f4", Name: "nightly", Found: true, For: "ecs:cloudServers:deleteServers", Of: "ecs:r:a:instance:3aa1", Effect: approval.EffectDeleted},
				{Action: "eip:publicIps:delete", URN: "vpc:r:a:publicip:77aa", ID: "77aa", Name: "203.0.113.10", Found: true, For: "ecs:cloudServers:deleteServers", Of: "ecs:r:a:instance:3aa1", Effect: approval.EffectReleased},
			},
			wants: []string{
				"It acts on 4 resources, 1 of them named by a rule:",
				"ecs:cloudServers:deleteServers   web-1   3aa1   [no rule]",
				"also deleted  disk web-1-system   90bd   [rule disks]",
				"also deleted  snapshot nightly   c2f4   [no rule]",
				"also released EIP 203.0.113.10   77aa   [no rule]",
			},
		},
		{
			name: "delete object",
			targets: []approval.Target{
				{Action: "obs:object:deleteObject", URN: "obs:::object:acme-data/reports/2026.pdf", Name: "reports/2026.pdf", Rules: []string{"objects"}},
				{For: "obs:object:deleteObject", Of: "obs:::object:acme-data/reports/2026.pdf", Effect: approval.EffectUses, ID: "acme-data", Name: "acme-data", Created: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC), Found: true},
				{For: "obs:object:deleteObject", Of: "obs:::object:acme-data/reports/2026.pdf", URN: "obs:::object:acme-data/reports/2026.pdf", Effect: approval.EffectDeleted, Name: "48213 bytes, written 2027-01-02 09:58:31", Hash: "9f2c41aa07be1111"},
			},
			wants: []string{
				"It acts on 1 resource:",
				"obs:object:deleteObject   reports/2026.pdf   [rule objects]",
				"in bucket     acme-data, created 2027-01-02 08:00:00",
				"this one      48213 bytes, written 2027-01-02 09:58:31, version 9f2c41aa07be",
			},
		},
		{
			name: "obs batch of three with one protected and one refused",
			targets: []approval.Target{
				{Action: "obs:object:deleteObject", URN: "obs:::object:acme-data/a.txt", Name: "a.txt", Rules: []string{"objects"}},
				{For: "obs:object:deleteObject", Of: "obs:::object:acme-data/a.txt", Effect: approval.EffectUses, ID: "acme-data", Name: "acme-data", Created: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC), Found: true},
				{Action: "obs:object:deleteObject", URN: "obs:::object:acme-data/b.txt", Name: "b.txt"},
				{For: "obs:object:deleteObject", Of: "obs:::object:acme-data/b.txt", Effect: approval.EffectUses, ID: "acme-data", Name: "acme-data", Created: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC), Found: true},
				{Action: "obs:object:deleteObject", URN: "obs:::object:acme-data/c.txt", Name: "c.txt", Refused: true},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"obs:object:deleteObject   a.txt   [rule objects]",
				"obs:object:deleteObject   b.txt   [no rule]",
				"obs:object:deleteObject   c.txt   [will be refused by policy]",
			},
		},
		{
			name: "copy object over another",
			targets: []approval.Target{
				{Action: "obs:object:putObject", URN: "obs:::object:acme-data/reports/2026.pdf", Name: "reports/2026.pdf", Rules: []string{"objects"}},
				{For: "obs:object:putObject", Of: "obs:::object:acme-data/reports/2026.pdf", Effect: approval.EffectUses, ID: "acme-data", Name: "acme-data", Created: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC), Found: true},
				{For: "obs:object:putObject", Of: "obs:::object:acme-data/reports/2026.pdf", URN: "obs:::object:acme-data/reports/2026.pdf", Effect: "replaced", Name: "48213 bytes, written 2027-01-02 09:58:31", Hash: "9f2c41aa07be0000"},
				{Action: "obs:object:getObject", URN: "obs:::object:acme-data/drafts/new.pdf", Name: "drafts/new.pdf"},
				{For: "obs:object:getObject", Of: "obs:::object:acme-data/drafts/new.pdf", URN: "obs:::object:acme-data/drafts/new.pdf", Effect: approval.EffectUses, Name: "51002 bytes, written 2027-01-02 10:01:12", Hash: "77d0e1b3c9240000"},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"replaces      48213 bytes, written 2027-01-02 09:58:31, version 9f2c41aa07be",
				"now           51002 bytes, written 2027-01-02 10:01:12, version 77d0e1b3c924",
			},
		},
		{
			name: "publish message with template",
			targets: []approval.Target{
				{Action: "smn:topic:publish", URN: "smn:r:a:topic:5f1c", ID: "5f1c", Name: "alerts", Found: true, Rules: []string{"publish"}},
				{For: "smn:topic:publish", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:topic:5f1c", Effect: approval.EffectUses, Name: "alerts", Hash: "41c9d0aa5e120000"},
				{For: "smn:topic:publish", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:sub:1", Effect: approval.EffectSentTo, Name: "https to hooks.example.com"},
				{For: "smn:topic:publish", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:sub:2", Effect: approval.EffectSentTo, Name: "http to 192.0.2.7"},
				{For: "smn:topic:publish", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:template:1", Effect: approval.EffectUses, Name: "template welcome (https), 812 bytes", Hash: "1f3a90bc44d70000"},
			},
			wants: []string{
				"It acts on 4 resources, 1 of them named by a rule:",
				"now           alerts, sha256 41c9d0aa5e12",
				"will be sent to   https to hooks.example.com",
				"will be sent to   http to 192.0.2.7",
				"uses          template welcome (https), 812 bytes, sha256 1f3a90bc44d7",
				"This does not show the text of a template. Read it in SMN before you approve.",
			},
		},
		{
			name: "delete topic",
			targets: []approval.Target{
				{Action: "smn:topic:delete", URN: "smn:r:a:topic:5f1c", ID: "5f1c", Name: "alerts", Found: true, Rules: []string{"topics"}},
				{For: "smn:topic:delete", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:topic:5f1c", Effect: approval.EffectDeleted, Name: "alerts", Hash: "41c9d0aa5e120000"},
				{Action: "smn:topic:deleteSubscription", For: "smn:topic:delete", Of: "smn:r:a:topic:5f1c", URN: "smn:r:a:topic:5f1c", Effect: approval.EffectDeleted, Name: "https to hooks.example.com"},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"this one      alerts, sha256 41c9d0aa5e12",
				"also deleted  subscription: https to hooks.example.com   [no rule]",
			},
		},
		{
			name: "tracker update making a bucket",
			targets: []approval.Target{
				{Action: "cts:tracker:update", URN: "cts:r:a:tracker:8a20", ID: "8a20", Name: "system", Found: true},
				{For: "cts:tracker:update", Of: "cts:r:a:tracker:8a20", URN: "cts:r:a:tracker:8a20", Effect: approval.EffectUses, Name: "system", Created: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
				{Action: "obs:bucket:createBucket", For: "cts:tracker:update", Of: "cts:r:a:tracker:8a20", URN: "obs:::bucket:acme-traces", Effect: "created", Name: "acme-traces", Rules: []string{"buckets"}},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"now           system, created 2027-01-01 12:00:00",
				"also made     bucket acme-traces   [rule buckets]",
			},
		},
		{
			name: "bind key pair",
			targets: []approval.Target{
				{Action: "kps:SSHKeyPair:bind", URN: "kps:r:a:SSHKeyPair:deploy", ID: "deploy", Name: "deploy", Created: time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC), Found: true, Rules: []string{"keys"}},
				{For: "kps:SSHKeyPair:bind", Of: "kps:r:a:SSHKeyPair:deploy", URN: "kps:r:a:SSHKeyPair:deploy", Effect: approval.EffectUses, Name: "key deploy", Hash: "c01dfe92ab100000"},
				{For: "kps:SSHKeyPair:bind", Of: "kps:r:a:SSHKeyPair:deploy", URN: "ecs:r:a:instance:web1", Effect: approval.EffectUses, Name: "server web-1, which has key pair old", Hash: "5b7e6610fa020000"},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"kps:SSHKeyPair:bind   deploy   created 2027-01-02 09:00:00   [rule keys]",
				"now           key deploy, sha256 c01dfe92ab10",
				"uses          server web-1, which has key pair old, sha256 5b7e6610fa02",
			},
		},
		{
			name: "create server",
			targets: []approval.Target{
				{Action: "ecs:cloudServers:createServers", Rules: []string{"servers"}},
				{For: "ecs:cloudServers:createServers", Effect: approval.EffectUses, URN: "kps:r:a:SSHKeyPair:deploy", Name: "key pair deploy", Hash: "c01dfe92ab100000"},
				{Action: "eip:publicIps:associateInstance", For: "ecs:cloudServers:createServers", URN: "vpc:r:a:publicip:77aa", ID: "77aa", Name: "203.0.113.10", Found: true, Effect: approval.EffectAttached},
			},
			wants: []string{
				"It acts on 3 resources, 1 of them named by a rule:",
				"ecs:cloudServers:createServers   does not exist yet: read Call   [rule servers]",
				"uses          key pair deploy, sha256 c01dfe92ab10",
				"also attached EIP 203.0.113.10   77aa   [no rule]",
			},
		},
		{
			name: "create server, and what it makes first",
			targets: []approval.Target{
				{Action: "ecs:cloudServers:createServers", Rules: []string{"servers"}},
				{For: "ecs:cloudServers:createServers", Effect: approval.EffectCreated, Name: "security group default", Hash: "0a0b0c0d0e0f0000"},
				{For: "ecs:cloudServers:createServers", Effect: approval.EffectUses, Name: "image not there", Hash: "1a1b1c1d1e1f0000"},
			},
			wants: []string{
				"It acts on 3 resources, 1 of them named by a rule:",
				"also made     security group default\n",
				"uses          image not there, sha256 1a1b1c1d1e1f",
			},
		},
		{
			name: "create EIP on a server's port",
			targets: []approval.Target{
				{Action: "eip:publicIps:create", URN: "eip:r:a:publicip:*", Rules: []string{"eips"}},
				{Action: "eip:publicIps:associateInstance", For: "eip:publicIps:create", Of: "eip:r:a:publicip:*", URN: "eip:r:a:publicip:*", ID: "port-1", Name: "server web-1", Hash: "85ad75061da00000", Effect: approval.EffectAttached},
			},
			wants: []string{"server web-1, sha256 85ad75061da0   [no rule]"},
		},
		{
			name: "put object under a new key",
			targets: []approval.Target{
				{Action: "obs:object:putObject", URN: "obs:::object:acme-data/new.pdf", ID: "acme-data/new.pdf", Rules: []string{"uploads"}},
				{For: "obs:object:putObject", Of: "obs:::object:acme-data/new.pdf", URN: "obs:::object:acme-data/new.pdf", Effect: approval.EffectUses, Name: "nothing: this makes a new object", Hash: "4745e620ea6a0000"},
			},
			wants: []string{"now           nothing: this makes a new object\n"},
		},
		{
			name: "force delete load balancer",
			targets: []approval.Target{
				{Action: "elb:loadbalancers:delete", URN: "elb:r:a:loadbalancer:10ab", ID: "10ab", Name: "front", Found: true},
				{Action: "elb:listeners:delete", For: "elb:loadbalancers:delete", Of: "elb:r:a:loadbalancer:10ab", URN: "elb:r:a:listener:20cd", ID: "20cd", Name: "https-443", Found: true, Effect: approval.EffectDeleted},
				{Action: "elb:l7policies:delete", For: "elb:loadbalancers:delete", Of: "elb:r:a:loadbalancer:10ab", URN: "elb:r:a:l7policy:30ef", ID: "30ef", Name: "api", Found: true, Effect: approval.EffectDeleted},
				{Action: "elb:l7rules:delete", For: "elb:loadbalancers:delete", Of: "elb:r:a:loadbalancer:10ab", URN: "elb:r:a:l7rule:30ef/40aa", ID: "40aa", Name: "PATH /api", Found: true, Effect: approval.EffectDeleted},
				{Action: "elb:members:delete", For: "elb:loadbalancers:delete", Of: "elb:r:a:loadbalancer:10ab", URN: "elb:r:a:member:p1/50bb", ID: "50bb", Name: "web-1", Found: true, Effect: approval.EffectDeleted, Rules: []string{"members"}},
			},
			wants: []string{
				"It acts on 5 resources, 1 of them named by a rule:",
				"also deleted  listener https-443   20cd   [no rule]",
				"also deleted  L7 policy api   30ef   [no rule]",
				"also deleted  L7 rule PATH /api   40aa   [no rule]",
				"also deleted  member web-1   50bb   [rule members]",
			},
		},
		{
			name: "delete security group",
			targets: []approval.Target{
				{Action: "vpc:securityGroups:delete", URN: "vpc:r:a:securityGroup:66cc", ID: "66cc", Name: "web", Found: true, Rules: []string{"groups"}},
				{Action: "vpc:securityGroupRules:delete", For: "vpc:securityGroups:delete", Of: "vpc:r:a:securityGroup:66cc", URN: "vpc:r:a:securityGroupRule:r1", Name: "in tcp 443 from 0.0.0.0/0, of group web", Effect: approval.EffectDeleted},
				{Action: "vpc:securityGroupRules:delete", For: "vpc:securityGroups:delete", Of: "vpc:r:a:securityGroup:66cc", URN: "vpc:r:a:securityGroupRule:r2", Name: "in tcp 5432 from group web, of group database", Effect: approval.EffectDeleted},
			},
			wants: []string{
				"It acts on 3 resources, 1 of them named by a rule:",
				"also deleted  rule: in tcp 443 from 0.0.0.0/0, of group web   [no rule]",
				"also deleted  rule: in tcp 5432 from group web, of group database   [no rule]",
			},
		},
		{
			name: "change NAT rule",
			targets: []approval.Target{
				{Action: "nat:snatRules:update", URN: "nat:r:a:snatRule:71dd", ID: "71dd", Found: true},
				{Action: "eip:publicIps:associateInstance", For: "nat:snatRules:update", Of: "nat:r:a:snatRule:71dd", URN: "vpc:r:a:publicip:77aa", ID: "77aa", Name: "203.0.113.10", Found: true, Effect: approval.EffectAttached, Rules: []string{"eips"}},
			},
			wants: []string{
				"It acts on 2 resources, 1 of them named by a rule:",
				"nat:snatRules:update   71dd   [no rule]",
				"also attached EIP 203.0.113.10   77aa   [rule eips]",
			},
		},
		{
			name: "unknown inventory type",
			targets: []approval.Target{
				{Action: "elb:l7rules:delete", URN: "elb:r:a:l7rule:p/123", Rules: []string{"rules"}},
			},
			wants: []string{
				"elb:l7rules:delete   elb:r:a:l7rule:p/123   WeiStack has no name for this type   [rule rules]",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := formatApprovalTargets(tc.targets)
			for _, w := range tc.wants {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q\ngot:\n%s", w, out)
				}
			}
			// Bucket detail is printed at most once even for multiple objects.
			if tc.name == "obs batch of three with one protected and one refused" {
				if c := strings.Count(out, "in bucket"); c != 1 {
					t.Errorf("in bucket printed %d times, want 1\n%s", c, out)
				}
			}
		})
	}
}

// TestApproveEveryStarterAction checks that every starter action formats cleanly.
func TestApproveEveryStarterAction(t *testing.T) {
	t.Parallel()
	for _, r := range approval.Starter().Rules {
		for _, act := range r.Actions {
			out := formatApprovalTargets([]approval.Target{
				{Action: act, URN: "svc:r:a:type:id-1", ID: "id-1", Name: "res-1", Found: true, Rules: []string{r.ID}},
			})
			if !strings.Contains(out, act) || !strings.Contains(out, "[rule "+r.ID+"]") {
				t.Errorf("starter action %s did not render properly:\n%s", act, out)
			}
		}
	}
}

// TestApproveEveryDetailFieldIsShown changes every field of
// approvalDetailResp (found by reflection) and requires the rendered
// prompt to change too.
func TestApproveEveryDetailFieldIsShown(t *testing.T) {
	t.Parallel()

	sample := func() approvalDetailResp {
		return approvalDetailResp{
			approvalStateResp: approvalStateResp{
				ID:        "ap-1111111111111111",
				State:     approval.Pending,
				Created:   "2027-01-02T10:00:00Z",
				ExpiresAt: "2027-01-02T10:30:00Z",
				EndedAt:   "2027-01-02T10:15:00Z",
			},
			Set:     strings.Repeat("1", 64),
			Rules:   []string{"r1"},
			Service: "rds",
			Region:  "ap-southeast-1",
			Method:  "POST",
			Path:    "/v3/proj/instances",
			Bucket:  "b1",
			Query:   "a=1&b=2",
			Headers: []approval.Header{{Name: "X-Test", Value: "v1"}},
			Body:    approvalBodyResp{Bytes: 9, SHA256: strings.Repeat("2", 64), Kind: "json", Text: `{"k":"v"}`},
			Asker: approvalAskerResp{
				Name:          "alice",
				Session:       "s1",
				AccessKeyID:   "AK1",
				AccountID:     "acct1",
				AgencyID:      "ag1",
				UserID:        "u1",
				Lineage:       []string{"acct1/ag0/u0"},
				RootKeyID:     "ROOT1",
				RootUserID:    "root-u1",
				SessionPolicy: strings.Repeat("3", 64),
			},
			How:     "administrator",
			Reason:  "because",
			Targets: []approval.Target{{Action: "rds:instance:deleteInstance", ID: "id1", Name: "n1", Found: true}},
		}
	}

	base := approvalPrompt(sample())
	mutations := map[string]func(*approvalDetailResp){
		"approvalStateResp": func(d *approvalDetailResp) { d.ID = "ap-2222222222222222" },
		"Set":               func(d *approvalDetailResp) { d.Set = strings.Repeat("9", 64) },
		"Rules":             func(d *approvalDetailResp) { d.Rules = []string{"r2"} },
		"Service":           func(d *approvalDetailResp) { d.Service = "ecs" },
		"Region":            func(d *approvalDetailResp) { d.Region = "eu-west-1" },
		"Method":            func(d *approvalDetailResp) { d.Method = "DELETE" },
		"Path":              func(d *approvalDetailResp) { d.Path = "/v3/proj/other" },
		"Bucket":            func(d *approvalDetailResp) { d.Bucket = "b2" },
		"Query":             func(d *approvalDetailResp) { d.Query = "b=2&a=1" },
		"Headers":           func(d *approvalDetailResp) { d.Headers = []approval.Header{{Name: "X-Test", Value: "v2"}} },
		"Body":              func(d *approvalDetailResp) { d.Body.Text = `{"k":"v2"}` },
		"Asker":             func(d *approvalDetailResp) { d.Asker.RootKeyID = "ROOT2" },
		"How":               func(d *approvalDetailResp) { d.How = "other" },
		"Reason":            func(d *approvalDetailResp) { d.Reason = "other reason" },
		"Tier":              func(d *approvalDetailResp) { d.Tier = "high" },
		"Passkey":           func(d *approvalDetailResp) { d.Passkey = "laptop" },
		"Targets":           func(d *approvalDetailResp) { d.Targets[0].Name = "n2" },
	}
	rt := reflect.TypeOf(approvalDetailResp{})
	for i := range rt.NumField() {
		name := rt.Field(i).Name
		if name == "Page" { // with it, the command shows nothing but the page's address
			continue
		}
		fn, ok := mutations[name]
		if !ok {
			t.Fatalf("approvalDetailResp.%s has no mutation case", name)
		}
		d := sample()
		fn(&d)
		if approvalPrompt(d) == base {
			t.Errorf("changing approvalDetailResp.%s did not change the rendered prompt", name)
		}
	}

	askerMutations := map[string]func(*approvalAskerResp){
		"Name":          func(a *approvalAskerResp) { a.Name = "bob" },
		"Session":       func(a *approvalAskerResp) { a.Session = "s2" },
		"AccessKeyID":   func(a *approvalAskerResp) { a.AccessKeyID = "AK2" },
		"AccountID":     func(a *approvalAskerResp) { a.AccountID = "acct2" },
		"AgencyID":      func(a *approvalAskerResp) { a.AgencyID = "ag2" },
		"UserID":        func(a *approvalAskerResp) { a.UserID = "u2" },
		"Lineage":       func(a *approvalAskerResp) { a.Lineage = []string{"acct2/ag2/u2"} },
		"RootKeyID":     func(a *approvalAskerResp) { a.RootKeyID = "ROOT2" },
		"RootUserID":    func(a *approvalAskerResp) { a.RootUserID = "root-u2" },
		"RootUserName":  func(a *approvalAskerResp) { a.RootUserName = "carol" },
		"SessionPolicy": func(a *approvalAskerResp) { a.SessionPolicy = strings.Repeat("4", 64) },
	}
	at := reflect.TypeOf(approvalAskerResp{})
	for i := range at.NumField() {
		name := at.Field(i).Name
		fn, ok := askerMutations[name]
		if !ok {
			t.Fatalf("approvalAskerResp.%s has no mutation case", name)
		}
		d := sample()
		fn(&d.Asker)
		if approvalPrompt(d) == base {
			t.Errorf("changing approvalAskerResp.%s did not change the rendered prompt", name)
		}
	}

	// Non-text body shows size, Content-Type and full 64-hex SHA256.
	bin := sample()
	bin.Headers = []approval.Header{{Name: "Content-Type", Value: "application/pdf"}}
	bin.Body = approvalBodyResp{Bytes: 812, SHA256: strings.Repeat("c", 64), Kind: "other"}
	if got := approvalPrompt(bin); !strings.Contains(got, "812 bytes of application/pdf, sha256 "+strings.Repeat("c", 64)) {
		t.Errorf("binary body format wrong:\n%s", got)
	}
}

func TestApproveCommandFlow(t *testing.T) {
	tls := filepath.Join(t.TempDir(), "tls")
	port, admin := startApprovalServer(t, tls)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)

	if _, err := authority.Apply(authority.Options{TLSDir: tls}, []byte(testApprovalRules)); err != nil {
		t.Fatal(err)
	}
	user := createAllAccessUser(t, base, admin)
	dbID := createRDSInstance(t, base, admin)

	// Wait until the server sees the rules.
	runApprove := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		full := append([]string{"approve"}, args...)
		full = append(full, "-port", strconv.Itoa(port), "-tls-dir", tls)
		code := Main(context.Background(), Env{
			Args:   full,
			Getenv: func(string) string { return "" },
			Stdout: &out, Stderr: &errOut,
			stdin: strings.NewReader(stdin),
		})
		return code, out.String(), errOut.String()
	}

	deleteURL := base + "/rds/v3/" + approvalProject + "/instances/" + dbID
	statusCode, body := signedRequest(t, user, http.MethodDelete, deleteURL, "")
	if statusCode != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("expected 0901, got %d %s", statusCode, body)
	}
	apID := extractApprovalID(t, body)

	// A person reads who is behind the key by name.
	if _, out, _ := runApprove("", apID); !strings.Contains(out, " of builder") {
		t.Fatalf("the prompt does not name the user: %s", out)
	}

	// Any answer other than exact "yes" approves nothing and exits 1.
	for _, ans := range []string{"", "no\n", "Yes\n", "y\n"} {
		code, out, errOut := runApprove(ans, apID)
		if code != exitInternal || !strings.Contains(out, "Nothing was approved.\n") || errOut != "" {
			t.Fatalf("answer %q: exit %d, out %q, err %q", ans, code, out, errOut)
		}
	}

	// Approve with "yes" (and test flag before ID).
	code, out, errOut := runApprove("yes\n", "-port", strconv.Itoa(port), apID)
	if code != exitOK || errOut != "" || !strings.Contains(out, "Approved. The same call works once, until ") {
		t.Fatalf("approve yes: exit %d, out %q, err %q", code, out, errOut)
	}

	// Already approved -> exit 4.
	code, _, errOut = runApprove("yes\n", apID)
	if code != exitAPI || !strings.Contains(errOut, "not waiting any more") {
		t.Fatalf("already approved: exit %d, err %q", code, errOut)
	}

	// Retry the exact call -> succeeds (200/202).
	statusCode, body = signedRequest(t, user, http.MethodDelete, deleteURL, "")
	if statusCode != http.StatusOK && statusCode != http.StatusAccepted {
		t.Fatalf("retry after approve: %d %s", statusCode, body)
	}

	// Create a second DB and test -deny + JSON mode.
	dbID2 := createRDSInstance(t, base, admin)
	statusCode, body = signedRequest(t, user, http.MethodDelete, base+"/rds/v3/"+approvalProject+"/instances/"+dbID2, "")
	if statusCode != http.StatusForbidden {
		t.Fatalf("expected 0901, got %d %s", statusCode, body)
	}
	apID2 := extractApprovalID(t, body)
	code, out, errOut = runApprove("", apID2, "-deny")
	if code != exitOK || out != "Denied.\n" || errOut != "" {
		t.Fatalf("-deny: exit %d, out %q, err %q", code, out, errOut)
	}

	// Third DB: approve with -output json (prompt to stderr, state JSON to stdout).
	dbID3 := createRDSInstance(t, base, admin)
	statusCode, body = signedRequest(t, user, http.MethodDelete, base+"/rds/v3/"+approvalProject+"/instances/"+dbID3, "")
	if statusCode != http.StatusForbidden {
		t.Fatalf("expected 0901, got %d %s", statusCode, body)
	}
	apID3 := extractApprovalID(t, body)
	code, out, errOut = runApprove("yes\n", apID3, "-output", "json")
	var st approvalStateResp
	if code != exitOK || json.Unmarshal([]byte(out), &st) != nil || st.State != approval.Approved || !strings.Contains(errOut, "Type yes to approve") {
		t.Fatalf("approve json: exit %d, out %q, err %q", code, out, errOut)
	}
}

// TestNoPasskeyNoWordOfIt checks that, without a passkey, the outputs of
// the approval commands and errors do not mention passkeys, Isolated, 8782
// or coming features.
func TestNoPasskeyNoWordOfIt(t *testing.T) {
	t.Parallel()

	forbidden := []string{"passkey", "Isolated", "8782", "coming"}
	checkText := func(label, text string) {
		t.Helper()
		lower := strings.ToLower(text)
		for _, w := range forbidden {
			needle := strings.ToLower(w)
			if w == "Isolated" {
				if strings.Contains(text, "Isolated") {
					t.Errorf("%s contains %q", label, w)
				}
				continue
			}
			if strings.Contains(lower, needle) {
				t.Errorf("%s contains %q", label, w)
			}
		}
	}

	tls := filepath.Join(t.TempDir(), "tls")
	_, out, errOut := approvals(t, tls, "", "rules", "starter")
	checkText("rules starter stdout", out)
	checkText("rules starter stderr", errOut)

	_, out, errOut = approvals(t, tls, testApprovalRules, "rules", "test", "-f", "-")
	checkText("rules test", out+errOut)

	_, out, errOut = approvals(t, tls, testApprovalRules, "rules", "apply", "-")
	checkText("rules apply", out+errOut)

	_, out, errOut = approvals(t, tls, "", "status")
	checkText("approvals status", strings.ReplaceAll(out+errOut, tls, "DIR")) // the directory has the test's name

	_, _, errOut = approvals(t, tls, "", "-h")
	checkText("approvals help", errOut)

	var hOut, hErr bytes.Buffer
	_ = Main(context.Background(), Env{Args: []string{"approve", "-h"}, Getenv: func(string) string { return "" }, Stdout: &hOut, Stderr: &hErr})
	checkText("approve help", hOut.String()+hErr.String())

	checkText("approve prompt", approvalPrompt(approvalDetailResp{
		approvalStateResp: approvalStateResp{ID: "ap-1", State: approval.Pending, Created: "2027-01-02T10:00:00Z", ExpiresAt: "2027-01-02T10:30:00Z"},
		Service:           "rds", Method: "DELETE", Path: "/v3/p/instances/1",
		Targets: []approval.Target{{Action: "rds:instance:deleteInstance", ID: "1", Name: "db", Found: true, Rules: []string{"databases"}}},
	}))

	// Check the five 09xx error messages (via ErrHighTier excluded by name).
	for _, msg := range []string{
		approval.ReasonOff, approval.ReasonUnavailable, approval.ReasonTooLarge,
		approval.ReasonUnreadable, approval.ReasonUnclear, approval.ReasonMissing,
		approval.ReasonPresigned, approval.ReasonTargets(100),
	} {
		checkText("reason", msg)
	}

}

func extractApprovalID(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "ap-")
	if i < 0 || i+19 > len(body) {
		t.Fatalf("no approval ID in %q", body)
	}
	return body[i : i+19]
}
