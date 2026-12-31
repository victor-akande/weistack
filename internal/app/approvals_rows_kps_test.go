package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/services/ecs"
)

// kpsCases are those of key pairs, and of making a server, which can name
// one.
var kpsCases = map[string]alongCase{
	"bind a key pair": bindKeyPairs("/associate", func(server string) string {
		return `{"keypair_name":"web","server":{"id":"` + server + `"}}`
	}),
	"bind key pairs in a batch": bindKeyPairs("/batch-associate", func(server string) string {
		return `{"batch_keypairs":[{"keypair_name":"web","server":{"id":"` + server + `"}}]}`
	}),
	"delete a key pair":                   deleteKeyPair("kps:SSHKeyPair:delete", keyPairsPath+"/web"),
	"delete a key pair, through ECS":      deleteKeyPair("ecs:serverKeypairs:delete", "/ecs/v2.1/"+approvalProject+"/os-keypairs/web"),
	"make a server with a key pair, v1":   newServerWithKeyPair("v1"),
	"make a server with a key pair, v1.1": newServerWithKeyPair("v1.1"),
	"make a server with an EIP, v1":       newServerWithEIP("v1"),
	"make a server with an EIP, v1.1":     newServerWithEIP("v1.1"),
	"make a server with an EIP and an encrypted disk": {
		checked: "ecs:cloudServers:createServers", on: []string{"eip:publicIps:associateInstance"},
		takes: append([]string{"attached vpc.publicips", "made evs.volumes", "made kms.keys"}, madeWithServer...),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			eip, _ := e.eip(t)
			return http.MethodPost, serversPath, serverBody(vpc, subnet, `,"publicip":{"id":"`+eip+`"},`+encryptedDisk), nil
		},
	},
	"make a server with an EIP in a shared bandwidth": {
		checked: "ecs:cloudServers:createServers", on: []string{"eip:bandwidths:insertPublicIps"},
		takes: append(slices.Repeat([]string{"made vpc.securityGroupRules"}, 4),
			"made ecs.cloudservers", "made evs.volumes", "made vpc.publicips", "made vpc.securityGroups"),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			return http.MethodPost, "/ecs/v1/" + approvalProject + "/cloudservers", serverBody(vpc, subnet,
				`,"publicip":{"eip":{"iptype":"5_bgp","bandwidth":{"sharetype":"WHOLE","id":"`+e.sharedBandwidth(t)+`"}}}`), nil
		},
	},
}

const keyPairsPath = "/kms/v3/" + approvalProject + "/keypairs"

// keyPair makes one that everybody in the project may use.
func (e approvalEnv) keyPair(t *testing.T, name string) {
	t.Helper()
	e.must(t, http.StatusOK, http.MethodPost, keyPairsPath, `{"keypair":{"name":"`+name+`","scope":"domain"}}`)
}

// remakeKeyPair puts another key pair in the place of one.
func (e approvalEnv) remakeKeyPair(t *testing.T, name string) {
	t.Helper()
	e.must(t, http.StatusNoContent, http.MethodDelete, keyPairsPath+"/"+name, "")
	e.keyPair(t, name)
}

// keyOf is the name of the key pair that a server has.
func (e approvalEnv) keyOf(t *testing.T, server string) string {
	t.Helper()
	name, err := hostedAs[*ecs.Service](t, e).ServerKeyName(t.Context(), "ap-southeast-1", approvalProject, server)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func bindKeyPairs(route string, body func(server string) string) alongCase {
	return alongCase{
		checked: "kps:SSHKeyPair:bind",
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			server := e.server(t, vpc, subnet)
			e.keyPair(t, "web")
			return http.MethodPost, keyPairsPath + route, body(server), func() bool { return e.keyOf(t, server) == "" }
		},
	}
}

func deleteKeyPair(action, path string) alongCase {
	return alongCase{
		checked: action, takes: []string{"gone kps.keypairs"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.keyPair(t, "web")
			return http.MethodDelete, path, "", nil
		},
	}
}

// keyPairBind binds a key pair to a server that has another.
var keyPairBind = laterEffect{
	action: "kps:SSHKeyPair:bind",
	prepare: func(t *testing.T, e approvalEnv) laterCall {
		vpc, subnet := e.network(t)
		server := e.server(t, vpc, subnet)
		e.keyPair(t, "old")
		e.keyPair(t, "web")
		e.setKey(t, server, "old")
		return laterCall{method: http.MethodPost, path: keyPairsPath + "/associate", body: `{"keypair_name":"web","server":{"id":"` + server + `"}}`, changes: map[string]laterChange{
			"the key pair is made again": {
				do: func(t *testing.T, e approvalEnv) { e.remakeKeyPair(t, "web") },
				spared: func(t *testing.T, e approvalEnv) {
					if got := e.keyOf(t, server); got != "old" {
						t.Errorf("the server has the key pair %q, want old", got)
					}
					if out := e.must(t, http.StatusOK, http.MethodGet, "/kms/v3/"+approvalProject+"/failed-tasks", ""); !strings.Contains(out, "KPS.4016") {
						t.Errorf("the failed tasks: %s", out)
					}
				},
			},
		}}
	},
}

// keyPairUnbind takes the key pair off a server.
var keyPairUnbind = laterEffect{
	action: "kps:SSHKeyPair:unbind", recheck: true,
	prepare: func(t *testing.T, e approvalEnv) laterCall {
		vpc, subnet := e.network(t)
		server := e.server(t, vpc, subnet)
		e.keyPair(t, "old")
		e.keyPair(t, "web")
		e.setKey(t, server, "old")
		return laterCall{method: http.MethodPost, path: keyPairsPath + "/disassociate", body: `{"server":{"id":"` + server + `"}}`, changes: map[string]laterChange{
			"the server gets another key pair": {
				do: func(t *testing.T, e approvalEnv) { e.setKey(t, server, "web") },
				spared: func(t *testing.T, e approvalEnv) {
					if got := e.keyOf(t, server); got != "web" {
						t.Errorf("the server has the key pair %q, want web", got)
					}
				},
			},
		}}
	},
}

// A person sees which key pair goes to which server, and what each server
// has now. A change of any needs a new answer, and a batch waits as one.
func TestBindingAKeyPairShowsKeyAndServer(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	vpc, subnet := e.network(t)
	first, second := e.server(t, vpc, subnet), e.server(t, vpc, subnet)
	for _, name := range []string{"old", "web", "spare"} {
		e.keyPair(t, name)
	}
	e.setKey(t, first, "old")
	secret := madeUpPassword()
	path := keyPairsPath + "/batch-associate"
	body := `{"batch_keypairs":[{"keypair_name":"web","server":{"id":"` + first + `","auth":{"type":"password","key":"` + secret + `"}}},` +
		`{"keypair_name":"","server":{"id":"x"}},{"keypair_name":"spare","server":{"id":"` + second + `"}}]}`
	// One rule on one of the key pairs holds the whole batch.
	e.rules.use(t, `{"id":"keys","actions":["kps:SSHKeyPair:bind"],"resources":["kps:*:*:SSHKeyPair:spare"]}`)

	seen := map[string]bool{}
	ask := func(why string, want ...string) string {
		t.Helper()
		asked := e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
		if id := waitsAs(asked); seen[id] {
			t.Errorf("%s: %s was for something else", why, id)
		} else {
			seen[id] = true
		}
		raw := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+waitsAs(asked)+"/details", "")
		var details approvalDetailResp
		if err := json.Unmarshal([]byte(raw), &details); err != nil {
			t.Fatal(err)
		}
		prompt := approvalPrompt(details)
		if strings.Contains(raw+prompt, secret) {
			t.Errorf("%s: the password is shown", why)
		}
		for _, w := range want {
			if !strings.Contains(prompt, w) {
				t.Errorf("%s: %q is missing:\n%s", why, w, prompt)
			}
		}
		e.finish(t)
		if a, b := e.keyOf(t, first), e.keyOf(t, second); b != "" || a == "web" {
			t.Fatalf("%s: held back, and the servers have %q and %q", why, a, b)
		}
		return asked
	}
	e.approve(t, ask("at first", "key pair web", "key pair spare", "server web, which has key pair old", "server web, which has no key pair"))
	e.setKey(t, first, "")
	e.approve(t, ask("the server lost its key pair"))
	e.setKey(t, first, "old")
	e.remakeKeyPair(t, "old")
	e.approve(t, ask("the server's key pair was made again"))
	e.must(t, http.StatusNoContent, http.MethodDelete, keyPairsPath+"/old", "")
	e.approve(t, ask("the server's key pair is gone", "server web, which has key pair old (deleted since)"))
	e.remakeKeyPair(t, "web")
	e.approve(t, ask("the key pair was made again"))

	// The item without a name does nothing, as without rules.
	if code, out := e.call(http.MethodPost, path, body); code != http.StatusAccepted || strings.Count(out, `"FAILED"`) != 1 {
		t.Fatalf("approved: %d %s", code, out)
	}
	e.finish(t)
	if a, b := e.keyOf(t, first), e.keyOf(t, second); a != "web" || b != "spare" {
		t.Errorf("approved, and the servers have %q and %q", a, b)
	}
}

// A rule on binding a key pair can be approved, and says what it misses.
func TestRulesTestOnBindingAKeyPair(t *testing.T) {
	t.Parallel()
	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"keys","actions":["kps:SSHKeyPair:bind","kps:SSHKeyPair:delete"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	for _, want := range []string{
		"  does not cover: new servers. ecs:cloudServers:createServers puts a key pair on a server without asking; name it too to stop that\n",
		"  does not cover: the ECS route. ecs:serverKeypairs:delete deletes a key pair without asking; name it too to stop that\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	if strings.Contains(got, "cannot be approved") {
		t.Errorf("a key pair's bind and delete can be approved:\n%s", got)
	}
}

// encryptedDisk is a server's data disk under the project's default key.
const encryptedDisk = `"data_volumes":[{"volumetype":"SSD","size":10,"metadata":{"__system__encrypted":"1"}}]`

// madeWithServer is what the first server of a project makes: it has the
// default security group and its rules made.
var madeWithServer = append(slices.Repeat([]string{"made vpc.securityGroupRules"}, 4),
	"made ecs.cloudservers", "made evs.volumes", "made vpc.securityGroups")

func newServerWithKeyPair(version string) alongCase {
	return alongCase{
		checked: "ecs:cloudServers:createServers", takes: madeWithServer,
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			e.keyPair(t, "web")
			return http.MethodPost, "/ecs/" + version + "/" + approvalProject + "/cloudservers", serverBody(vpc, subnet, `,"key_name":"web"`), nil
		},
	}
}

func newServerWithEIP(version string) alongCase {
	return alongCase{
		checked: "ecs:cloudServers:createServers", on: []string{"eip:publicIps:associateInstance"},
		// The first server of a project makes the default security group.
		takes: append(slices.Repeat([]string{"made vpc.securityGroupRules"}, 4),
			"attached vpc.publicips", "made ecs.cloudservers", "made evs.volumes", "made vpc.securityGroups"),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			eip, _ := e.eip(t)
			return http.MethodPost, "/ecs/" + version + "/" + approvalProject + "/cloudservers",
				serverBody(vpc, subnet, `,"publicip":{"id":"`+eip+`"}`), nil
		},
	}
}

// prompt is what the person sees who is asked by a refused call.
func (e approvalEnv) prompt(t *testing.T, asked string) string {
	t.Helper()
	var details approvalDetailResp
	raw := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+waitsAs(asked)+"/details", "")
	if err := json.Unmarshal([]byte(raw), &details); err != nil {
		t.Fatal(err)
	}
	return approvalPrompt(details)
}

// A rule on attaching an EIP, or on putting one into a shared bandwidth,
// holds back a new server that does it, and no other one.
func TestCreatingAServerNeedsTheAttachRule(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		rule, wrong string
		publicip    func(*testing.T, approvalEnv) (body, shown string)
	}{
		"an EIP": {"eip:publicIps:associateInstance", `{"id":"no-such-eip"}`, func(t *testing.T, e approvalEnv) (string, string) {
			id, address := e.eip(t)
			return `{"id":"` + id + `"}`, address
		}},
		"a shared bandwidth": {"eip:bandwidths:insertPublicIps", `{"eip":{"iptype":"5_bgp","bandwidth":{"sharetype":"WHOLE","id":"no-such-bandwidth"}}}`,
			func(t *testing.T, e approvalEnv) (string, string) {
				id := e.sharedBandwidth(t)
				return `{"eip":{"iptype":"5_bgp","bandwidth":{"sharetype":"WHOLE","id":"` + id + `"}}}`, id
			}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, `{"id":"r","actions":["`+tt.rule+`"]}`)
			vpc, subnet := e.network(t)
			publicip, shown := tt.publicip(t, e)
			_, address := e.eip(t)
			before := e.resources(t)

			wrong := []string{tt.wrong}
			if tt.rule == "eip:publicIps:associateInstance" {
				wrong = append(wrong, `{"id":"`+address+`"}`) // a server takes an EIP by its ID only
			}
			for _, w := range wrong {
				e.refused(t, approval.CodeUnavailable, http.MethodPost, serversPath, serverBody(vpc, subnet, `,"publicip":`+w))
			}
			body := serverBody(vpc, subnet, `,"publicip":`+publicip)
			asked := e.refused(t, approval.CodeNeeded, http.MethodPost, serversPath, body)
			if got := e.prompt(t, asked); !strings.Contains(got, shown) || !strings.Contains(got, "[rule r]") {
				t.Errorf("%s is not shown:\n%s", shown, got)
			}
			if what, _ := changes(before, e.resources(t)); len(what) != 0 {
				t.Errorf("held back, and it did %v", what)
			}
			e.approve(t, asked)
			if code, out := e.call(http.MethodPost, serversPath, body); code != http.StatusOK {
				t.Errorf("approved: %d %s", code, out)
			}
			for _, more := range []string{"", `,"publicip":{"eip":{"iptype":"5_bgp","bandwidth":{"sharetype":"PER","size":1}}}`} {
				if code, out := e.call(http.MethodPost, serversPath, serverBody(vpc, subnet, more)); code != http.StatusOK {
					t.Errorf("a server that the rule does not name: %d %s", code, out)
				}
			}
		})
	}
}

// What a new server gets by a name is shown as what has that name now, and
// another one in its place needs a new answer.
func TestCreatingAServerShowsWhatItNames(t *testing.T) {
	t.Parallel()
	password := madeUpPassword()
	e := newApprovalEnv(t, `{"id":"r","actions":["ecs:cloudServers:createServers"]}`)
	vpc, subnet := e.network(t)
	e.keyPair(t, "web")
	body := serverBody(vpc, subnet, `,"key_name":"web","adminPass":"`+password+`"`)
	seen := map[string]bool{}
	ask := func(why string, want ...string) string {
		t.Helper()
		before := e.resources(t)
		asked := e.refused(t, approval.CodeNeeded, http.MethodPost, serversPath, body)
		if what, _ := changes(before, e.resources(t)); len(what) != 0 {
			t.Errorf("%s: held back, and it did %v", why, what)
		}
		if id := waitsAs(asked); seen[id] {
			t.Errorf("%s: %s was for something else", why, id)
		} else {
			seen[id] = true
		}
		got := e.prompt(t, asked)
		if strings.Contains(got, password) {
			t.Errorf("%s: the password is shown", why)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q is missing:\n%s", why, w, got)
			}
		}
		return asked
	}
	e.approve(t, ask("at first", "key pair web", "security group default, the first of the project"))
	e.remakeKeyPair(t, "web")
	e.approve(t, ask("the key pair was made again", "key pair web"))
	groups := e.must(t, http.StatusOK, http.MethodGet, "/vpc/v1/"+approvalProject+"/security-groups", "") // makes the default one
	var list struct {
		Groups []struct{ ID string } `json:"security_groups"`
	}
	if err := json.Unmarshal([]byte(groups), &list); err != nil || len(list.Groups) != 1 {
		t.Fatalf("%v %s", err, groups)
	}
	e.approve(t, ask("the default group is there now", "key pair web", list.Groups[0].ID))
	if code, out := e.call(http.MethodPost, serversPath, body); code != http.StatusOK {
		t.Fatalf("approved: %d %s", code, out)
	}

	// The first encrypted disk of a project makes its key, and the next does
	// not.
	const newKey = "KMS key evs/default"
	body = serverBody(vpc, subnet, `,"key_name":"web",`+encryptedDisk)
	e.approve(t, ask("an encrypted disk", newKey))
	if code, out := e.call(http.MethodPost, serversPath, body); code != http.StatusOK {
		t.Fatalf("approved: %d %s", code, out)
	}
	if got := e.prompt(t, ask("the key is there now")); strings.Contains(got, newKey) {
		t.Errorf("no key is made:\n%s", got)
	}

	// With a group of its own, a server does not get the default one.
	body = serverBody(vpc, subnet, `,"key_name":"web","security_groups":[{"id":"`+list.Groups[0].ID+`"}]`)
	if got := e.prompt(t, ask("a group in the body", "key pair web")); strings.Count(got, list.Groups[0].ID) != 1 { // in the body
		t.Errorf("the group is listed too:\n%s", got)
	}
}

// Rules on a new server can be approved, and those on an EIP say that they
// hold back a server that takes one.
func TestRulesTestOnCreatingAServer(t *testing.T) {
	t.Parallel()
	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"servers","actions":["ecs:cloudServers:createServers"]},{"id":"eips","actions":["eip:publicIps:associateInstance","eip:bandwidths:insertPublicIps"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	if strings.Contains(got, "cannot be approved: ecs:") {
		t.Errorf("a new server can be approved:\n%s", got)
	}
	rs, err = approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"eips","actions":["eip:publicIps:associateInstance","eip:bandwidths:insertPublicIps"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got = formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	for _, want := range []string{
		"  also holds back: ecs:cloudServers:createServers, when it attaches an EIP (eip:publicIps:associateInstance)\n",
		"  also holds back: ecs:cloudServers:createServers, when it takes other resources along (eip:bandwidths:insertPublicIps)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
}
