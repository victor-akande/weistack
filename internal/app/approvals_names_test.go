package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// obs sends an OBS request, whose signature covers no body.
func (e approvalEnv) obs(c identity.Credentials, method, target, body string, header ...string) (int, string) {
	r := httptest.NewRequest(method, "/obs"+target, strings.NewReader(body))
	r.Host = "localhost"
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	sigcheck.SignV2(r, sigcheck.SchemeOBS, c.AccessKey, c.SecretKey, strings.TrimPrefix(r.URL.EscapedPath(), "/obs"), e.engine.Clock().Now())
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	out, _ := io.ReadAll(w.Body)
	return w.Code, string(out)
}

func (e approvalEnv) mustOBS(t *testing.T, method, target, body string, header ...string) string {
	t.Helper()
	code, out := e.obs(e.admin, method, target, body, header...)
	if code/100 != 2 {
		t.Fatalf("%s %s = %d %s", method, target, code, out)
	}
	return out
}

// nothingWaits fails if a refused call has left something for a person.
func (e approvalEnv) nothingWaits(t *testing.T) {
	t.Helper()
	if out := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals", ""); strings.Contains(out, "ap-") {
		t.Errorf("something waits: %s", out)
	}
}

// A call that names what it acts on by a name in its body or query, or by
// a key that another object can take, cannot be approved: by the time it
// is used the name may mean something else.
func TestUnpinnedCallsAreRefused(t *testing.T) {
	t.Parallel()
	const p = approvalProject
	// unchanged runs calls, and compares what there is before and after.
	unchanged := func(t *testing.T, e approvalEnv, calls func()) {
		t.Helper()
		before := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", "")
		calls()
		if after := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/inventory", ""); after != before {
			t.Errorf("something changed: %s\nbefore: %s", after, before)
		}
		e.nothingWaits(t)
	}

	t.Run("object", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["obs:object:*"]}`)
		e.mustOBS(t, http.MethodPut, "/orders", "")
		e.mustOBS(t, http.MethodPut, "/orders/may", "the original")
		upload := "/orders/may?uploadId=" + e.upload(t, "/orders/may")
		etag := e.part(t, upload, "part one")
		unchanged(t, e, func() {
			for name, c := range map[string]struct {
				method, target, body string
				header               []string
			}{
				"read":                       {http.MethodGet, "/orders/may", "", nil},
				"look at":                    {http.MethodHead, "/orders/may", "", nil},
				"list parts":                 {http.MethodGet, upload, "", nil},
				"abort an upload":            {http.MethodDelete, upload, "", nil},
				"copy of nothing":            {http.MethodPut, "/orders/may", "", []string{"X-Obs-Copy-Source", "/orders/none"}},
				"copy from no bucket":        {http.MethodPut, "/orders/may", "", []string{"X-Obs-Copy-Source", "/nothing/may"}},
				"copy of no key":             {http.MethodPut, "/orders/may", "", []string{"X-Obs-Copy-Source", "orders"}},
				"finish with no part":        {http.MethodPost, upload, "<CompleteMultipartUpload></CompleteMultipartUpload>", nil},
				"finish with another part":   {http.MethodPost, upload, completion(strings.Repeat("0", len(etag))), nil},
				"finish an unknown upload":   {http.MethodPost, "/orders/may?uploadId=none", completion(etag), nil},
				"finish it for another key":  {http.MethodPost, strings.Replace(upload, "may", "june", 1), completion(etag), nil},
				"a part of another's upload": {http.MethodPut, strings.Replace(upload, "may", "june", 1) + "&partNumber=1", "{}", nil},
				"of no such bucket":          {http.MethodDelete, "/nothing/may", "", nil},
				"too large to show":          {http.MethodPut, "/orders/may", strings.Repeat("x", audit.MaxBodyBytes+1), nil},
			} {
				code, out := e.obs(e.user, c.method, c.target, c.body, c.header...)
				if code != http.StatusForbidden || c.method != http.MethodHead && !strings.Contains(out, approval.CodeUnavailable) {
					t.Errorf("%s: %d %s, want 403 %s", name, code, out, approval.CodeUnavailable)
				}
			}
		})
		if got := e.mustOBS(t, http.MethodGet, "/orders/may", ""); got != "the original" {
			t.Errorf("the object is now %q", got)
		}
		if out := e.mustOBS(t, http.MethodGet, upload, ""); !strings.Contains(out, etag) {
			t.Errorf("the upload is now %s", out)
		}
	})

	t.Run("publish", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["smn:topic:publish"]}`)
		const base = "/smn/v2/" + p + "/notifications/"
		urn := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics", `{"name":"alerts","display_name":"d"}`), "topic_urn")
		e.must(t, http.StatusCreated, http.MethodPost, base+"message_template", `{"message_template_name":"hello","protocol":"default","content":"Hello {who}"}`)
		pubPath := base + "topics/" + urn + "/publish"
		unchanged(t, e, func() {
			for _, body := range []string{
				`{"subject":"s","message_template_name":"missing","tags":{"who":"world"}}`,
				`{"subject":"s","message_template_name":"hello","tags":{}}`,
				`{}`,
			} {
				if out := e.refused(t, approval.CodeUnavailable, http.MethodPost, pubPath, body); strings.Contains(out, "message_id") {
					t.Errorf("published unplannable body: %s", out)
				}
			}
		})
		for _, body := range []string{
			`{"subject":"s","message":"by text"}`,
			`{"subject":"s","message_template_name":"hello","tags":{"who":"world"}}`,
			`{"subject":"s","message_structure":"{\"default\":\"by protocol\"}"}`,
		} {
			asked := e.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			if strings.Contains(asked, "message_id") {
				t.Errorf("published before approval: %s", asked)
			}
			e.approve(t, asked)
			if code, out := e.do(e.user, http.MethodPost, pubPath, body); code != http.StatusOK || !strings.Contains(out, "message_id") {
				t.Errorf("approved publish: %d %s, want 200 with message_id", code, out)
			}
		}
	})

	t.Run("tracker", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["cts:tracker:delete"]}`)
		e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+p+"/trackers", "") // the first use makes the system tracker
		unchanged(t, e, func() {
			for _, query := range []string{"", "?tracker_name=system", "?tracker_type=data"} {
				e.refused(t, approval.CodeUnavailable, http.MethodDelete, "/cts/v3/"+p+"/trackers"+query, "")
			}
		})
	})

	// The tracker and the notification are known by ID, but the bucket or
	// the topic that the body names is not.
	t.Run("tracker and notification updates", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["cts:tracker:update","cts:notification:update"]}`)
		e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+p+"/trackers", "")
		made := e.must(t, http.StatusCreated, http.MethodPost, "/cts/v3/"+p+"/notifications", `{"notification_name":"n1","operation_type":"complete"}`)
		id := jsonField(t, made, "notification_id")
		unchanged(t, e, func() {
			e.refused(t, approval.CodeUnavailable, http.MethodPut, "/cts/v3/"+p+"/tracker", `{"tracker_type":"system","tracker_name":"system","status":"disabled"}`)
			e.refused(t, approval.CodeUnavailable, http.MethodPut, "/cts/v3/"+p+"/notifications",
				`{"notification_id":"`+id+`","notification_name":"n1","operation_type":"complete","status":"disabled"}`)
		})
	})

	// A server's lister pins the key pair.
	t.Run("server", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["ecs:cloudServers:createServers"]}`)
		vpc, subnet := e.network(t)
		e.must(t, http.StatusOK, http.MethodPost, "/kms/v3/"+p+"/keypairs", `{"keypair":{"name":"web"}}`)
		unchanged(t, e, func() {
			for _, more := range []string{`,"key_name":"web"`, `,"key_name":"other"`} { // the first is the administrator's own
				e.refused(t, approval.CodeUnavailable, http.MethodPost, "/ecs/v1/"+p+"/cloudservers", serverBody(vpc, subnet, more))
			}
		})
	})

	t.Run("SNAT rule", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"r","actions":["nat:snatRules:update"]}`)
		vpc, subnet := e.network(t)
		rule, gateway := e.snatRule(t, vpc, subnet)
		_, address := e.eip(t)
		path := "/nat/v2/" + p + "/snat_rules/" + rule
		unchanged(t, e, func() {
			// An address that no EIP has cannot be pinned.
			e.refused(t, approval.CodeUnavailable, http.MethodPut, path,
				`{"snat_rule":{"nat_gateway_id":"`+gateway+`","public_ip_address":"203.0.113.99"}}`)
		})
		body := `{"snat_rule":{"nat_gateway_id":"` + gateway + `","public_ip_address":"` + address + `"}}`
		asked := e.refused(t, approval.CodeNeeded, http.MethodPut, path, body)
		e.approve(t, asked)
		if code, out := e.do(e.user, http.MethodPut, path, body); code != http.StatusOK || !strings.Contains(out, address) {
			t.Errorf("approved SNAT update: %d %s", code, out)
		}
	})
}

// eip makes an elastic IP.
func (e approvalEnv) eip(t *testing.T) (id, address string) {
	t.Helper()
	const base = "/vpc/v1/" + approvalProject + "/publicips"
	out := e.must(t, http.StatusOK, http.MethodPost, base, `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":1,"share_type":"PER"}}`)
	id = jsonField(t, out, "publicip", "id")
	e.await(t, base+"/"+id, `"status":"DOWN"`)
	return id, jsonField(t, out, "publicip", "public_ip_address")
}

// snatRule makes a NAT gateway with a rule.
func (e approvalEnv) snatRule(t *testing.T, vpc, subnet string) (rule, gateway string) {
	t.Helper()
	const base = "/nat/v2/" + approvalProject
	gateway = jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"/nat_gateways",
		`{"nat_gateway":{"name":"n","router_id":"`+vpc+`","internal_network_id":"`+subnet+`","spec":"1"}}`), "nat_gateway", "id")
	e.await(t, base+"/nat_gateways/"+gateway, `"status":"ACTIVE"`)
	eip, _ := e.eip(t)
	rule = jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"/snat_rules",
		`{"snat_rule":{"nat_gateway_id":"`+gateway+`","network_id":"`+subnet+`","floating_ip_id":"`+eip+`"}}`), "snat_rule", "id")
	e.await(t, base+"/snat_rules/"+rule, `"status":"ACTIVE"`)
	return rule, gateway
}

// A bucket or a key pair deleted and made again under its name is not the
// one that was approved, however fast that goes. Other things have the
// same name, and are not taken for it.
func TestReusedNameNeedsANewApproval(t *testing.T) {
	t.Parallel()
	const (
		p    = approvalProject
		kps  = "/kms/v3/" + p + "/keypairs"
		pair = `{"keypair":{"name":"orders","key_protection":{"encryption":{"type":"default"}}}}`
	)
	makePair := func(t *testing.T, e approvalEnv) { // each user has their own
		t.Helper()
		if code, out := e.do(e.user, http.MethodPost, kps, pair); code != http.StatusOK {
			t.Fatalf("make the key pair: %d %s", code, out)
		}
	}
	for name, tt := range map[string]struct {
		rule   string
		call   func(approvalEnv) (int, string)
		remake func(*testing.T, approvalEnv)
	}{
		"a bucket": {
			rule: `"actions":["obs:bucket:deleteBucket"]`,
			call: func(e approvalEnv) (int, string) { return e.obs(e.user, http.MethodDelete, "/orders", "") },
			remake: func(t *testing.T, e approvalEnv) {
				e.mustOBS(t, http.MethodDelete, "/orders", "")
				e.mustOBS(t, http.MethodPut, "/orders", "")
			},
		},
		"a key pair": {
			rule: `"actions":["kps:SSHKeyPair:exportPrivateKey"]`,
			call: func(e approvalEnv) (int, string) {
				return e.do(e.user, http.MethodPost, kps+"/private-key/export", `{"keypair":{"name":"orders"}}`)
			},
			remake: func(t *testing.T, e approvalEnv) {
				if code, out := e.do(e.user, http.MethodDelete, kps+"/orders", ""); code/100 != 2 {
					t.Fatalf("delete the key pair: %d %s", code, out)
				}
				makePair(t, e)
			},
		},
	} {
		for _, namesake := range []string{"", ", with a namesake"} {
			t.Run(name+namesake, func(t *testing.T) {
				t.Parallel()
				e := newApprovalEnv(t, `{"id":"r",`+tt.rule+`}`)
				if name == "a bucket" || namesake != "" {
					e.mustOBS(t, http.MethodPut, "/orders", "")
				}
				if name == "a key pair" || namesake != "" {
					makePair(t, e)
				}
				wait := func(when string) string {
					t.Helper()
					code, out := tt.call(e)
					if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
						t.Fatalf("%s: %d %s, want 403 %s", when, code, out, approval.CodeNeeded)
					}
					return strings.ReplaceAll(out, "&#34;", `"`)
				}
				wait("the first call")
				tt.remake(t, e)
				second := wait("made again while it waits")
				e.approve(t, second)
				tt.remake(t, e)
				third := wait("made again once it is approved")
				e.approve(t, third)
				if code, out := tt.call(e); code/100 != 2 {
					t.Errorf("approved, and the same one still: %d %s", code, out)
				}
			})
		}
	}
}

// Whatever way temporary credentials are made, they carry the permanent
// key at their root, and the user it belongs to: rules name them, and
// approvals are bound to them.
func TestRootKeyFollowsEveryWayToGetCredentials(t *testing.T) {
	t.Parallel()
	const p = approvalProject
	const tokens = "/iam/v3.0/OS-CREDENTIAL/securitytokens"
	e := newApprovalEnv(t, `{"id":"r","actions":["vpc:vpcs:delete"],"principals":["user:ann"]}`)
	vpc, _ := e.network(t)
	trust := `{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\",\"sts::setSourceIdentity\",\"sts::tagSession\"],\"Principal\":{\"IAM\":[\"iam::` + e.account.ID + `:user:ann\"]}}]}`
	agency := e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/agencies", `{"agency_name":"ops","trust_policy":"`+trust+`"}`)
	all := e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all2","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`)
	e.must(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+jsonField(t, all, "policy", "policy_id")+"/attach-agency",
		`{"agency_id":"`+jsonField(t, agency, "agency", "agency_id")+`"}`)

	oneself := func(t *testing.T, c tempCreds) tempCreds {
		out := c.must(t, e, http.StatusCreated, http.MethodPost, tokens, `{"auth":{"identity":{"methods":["token"]}}}`)
		return tempCreds{identity.Credentials{AccessKey: jsonField(t, out, "credential", "access"), SecretKey: jsonField(t, out, "credential", "secret")}, jsonField(t, out, "credential", "securitytoken")}
	}
	assume := func(t *testing.T, c tempCreds) tempCreds {
		out := c.must(t, e, http.StatusOK, http.MethodPost, "/sts/v5/agencies/assume",
			`{"agency_urn":"iam::`+e.account.ID+`:agency:ops","agency_session_name":"s1"}`)
		return tempCreds{identity.Credentials{AccessKey: jsonField(t, out, "credentials", "access_key_id"), SecretKey: jsonField(t, out, "credentials", "secret_access_key")}, jsonField(t, out, "credentials", "security_token")}
	}
	key := tempCreds{Credentials: e.user}
	for name, made := range map[string]func(*testing.T) tempCreds{
		"for oneself":            func(t *testing.T) tempCreds { return oneself(t, key) },
		"by assuming an agency":  func(t *testing.T) tempCreds { return assume(t, key) },
		"for oneself, then more": func(t *testing.T) tempCreds { return oneself(t, oneself(t, key)) },
		"a session that assumes": func(t *testing.T) tempCreds { return assume(t, oneself(t, key)) },
	} {
		c := made(t)
		code, out := c.do(e, http.MethodDelete, "/vpc/v1/"+p+"/vpcs/"+vpc, "")
		// Credentials of one root key and identity share what waits.
		id := regexp.MustCompile(`ap-[a-z0-9]+`).FindString(out)
		if code != http.StatusForbidden || id == "" {
			t.Errorf("%s: %d %s, want 403 with an approval's ID", name, code, out)
			continue
		}
		if got := jsonField(t, e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", ""), "asker", "root_key_id"); got != e.user.AccessKey {
			t.Errorf("%s: the root key is %q, want the user's", name, got)
		}
	}
}

// tempCreds are an access key, and the security token of a temporary one.
type tempCreds struct {
	identity.Credentials
	token string
}

func (c tempCreds) do(e approvalEnv, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "localhost"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		r.Header.Set("X-Security-Token", c.token)
	}
	sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (c tempCreds) must(t *testing.T, e approvalEnv, want int, method, path, body string) string {
	t.Helper()
	code, out := c.do(e, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

// Two people who sign in with a password and act as one agency are two
// callers: what a person approves for Alice, Bob cannot use. Whatever way
// a session is made from her token, it is hers, so new ones give her no
// new share of what may wait.
func TestTwoUsersOfOneAgencyShareNoApproval(t *testing.T) {
	t.Parallel()
	const tokens = "/iam/v3.0/OS-CREDENTIAL/securitytokens"
	e := newApprovalEnv(t, `{"id":"r","actions":["vpc:vpcs:delete"]}`)
	newVPC := func() string {
		vpc := "/vpc/v1/" + approvalProject + "/vpcs/" + jsonField(t, e.must(t, http.StatusOK, http.MethodPost,
			"/vpc/v1/"+approvalProject+"/vpcs", `{"vpc":{"name":"n","cidr":"10.0.0.0/16"}}`), "vpc", "id")
		e.await(t, vpc, `"status":"OK"`) // or its delete is refused
		return vpc
	}
	target := newVPC()
	all := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all2","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`), "policy", "policy_id")
	trust := `{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"IAM\":[\"` + e.account.ID + `\"]}}]}`
	agency := e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/agencies", `{"agency_name":"ops","trust_policy":"`+trust+`"}`)
	e.must(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+all+"/attach-agency", `{"agency_id":"`+jsonField(t, agency, "agency", "agency_id")+`"}`)

	send := func(token, path, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("X-Auth-Token", token)
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s = %d %s, want %d", path, w.Code, w.Body, want)
		}
		if token == "" {
			return w.Header().Get("X-Subject-Token")
		}
		return w.Body.String()
	}
	signIn := func(name string) string {
		id := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3/users", `{"user":{"name":"`+name+`","password":"Weistack@2026"}}`), "user", "id")
		e.must(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+all+"/attach-user", `{"user_id":"`+id+`"}`)
		return send("", "/iam/v3/auth/tokens", `{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"`+name+
			`","password":"Weistack@2026","domain":{"name":"`+e.account.Name+`"}}}},"scope":{"domain":{"name":"`+e.account.Name+`"}}}}`, http.StatusCreated)
	}
	classic := func(out string) tempCreds {
		return tempCreds{identity.Credentials{AccessKey: jsonField(t, out, "credential", "access"), SecretKey: jsonField(t, out, "credential", "secret")}, jsonField(t, out, "credential", "securitytoken")}
	}
	assumed := func(out string) tempCreds {
		return tempCreds{identity.Credentials{AccessKey: jsonField(t, out, "credentials", "access_key_id"), SecretKey: jsonField(t, out, "credentials", "secret_access_key")}, jsonField(t, out, "credentials", "security_token")}
	}
	assume := `{"agency_urn":"iam::` + e.account.ID + `:agency:ops","agency_session_name":"same"}`
	ways := map[string]func(token string) tempCreds{
		"STS, with the token": func(token string) tempCreds {
			return assumed(send(token, "/sts/v5/agencies/assume", assume, http.StatusOK))
		},
		"classic, with the token": func(token string) tempCreds {
			return classic(send(token, tokens, `{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"ops","domain_name":"`+e.account.Name+`","session_user":{"name":"together"}}}}}`, http.StatusCreated))
		},
		"STS, with keys from the token": func(token string) tempCreds {
			own := classic(send(token, tokens, `{"auth":{"identity":{"methods":["token"]}}}`, http.StatusCreated))
			return assumed(own.must(t, e, http.StatusOK, http.MethodPost, "/sts/v5/agencies/assume", assume))
		},
		"STS, with keys from a token in the body": func(token string) tempCreds {
			own := classic(tempCreds{Credentials: e.user}.must(t, e, http.StatusCreated, http.MethodPost, tokens, `{"auth":{"identity":{"methods":["token"],"token":{"id":"`+token+`"}}}}`))
			return assumed(own.must(t, e, http.StatusOK, http.MethodPost, "/sts/v5/agencies/assume", assume))
		},
	}
	alice, bob := signIn("alice"), signIn("bob")
	idRE := regexp.MustCompile(`ap-[a-z0-9]+`)
	held := func(who string, c tempCreds) string {
		t.Helper()
		code, out := c.do(e, http.MethodDelete, target, "")
		id := idRE.FindString(out)
		if code != http.StatusForbidden || id == "" {
			t.Fatalf("%s: %d %s, want 403 with an approval's ID", who, code, out)
		}
		return id
	}
	for name, way := range ways {
		hers := held(name+": Alice", way(alice))
		if again := held(name+": Alice, a new session", way(alice)); again != hers {
			t.Errorf("%s: Alice's new session waits as %s, and the first as %s", name, again, hers)
		}
		details := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+hers+"/details", "")
		if got := jsonField(t, details, "asker", "root_key_id"); got != identity.RootPassword {
			t.Errorf("%s: the root key is %q", name, got)
		}
		if jsonField(t, details, "state") == "pending" {
			e.must(t, http.StatusOK, http.MethodPost, "/_weistack/approvals/"+hers+"/approve", `{"set":"`+jsonField(t, details, "set")+`"}`)
		}
		his := way(bob)
		if code, out := his.do(e, http.MethodDelete, target, ""); code != http.StatusForbidden || strings.Contains(out, hers) {
			t.Fatalf("%s: Bob used Alice's approval: %d %s", name, code, out)
		}
		if code, out := his.do(e, http.MethodGet, "/_weistack/approvals/"+hers, ""); code != http.StatusNotFound {
			t.Errorf("%s: Bob sees Alice's: %d %s", name, code, out)
		}
		e.must(t, http.StatusNoContent, http.MethodDelete, target, "") // for the next way
		target = newVPC()
	}
}

// A rule does not tell who asks whether something exists in another
// account: the answer is the same as for something that exists nowhere.
func TestAnotherAccountsResourcesStayUnknown(t *testing.T) {
	t.Parallel()
	tls := t.TempDir()
	applyRules(t, tls, `{"version":1,"rules":[{"id":"all","actions":["*:*:*"]}]}`)
	r := startRuled(t, tls, t.TempDir()).populate(t)
	account := r.admin.mustDo(t, http.MethodPost, "/_weistack/accounts", `{"name":"other"}`, http.StatusCreated)
	other := &canaryClient{inst: r.inst, project: backupProject, observed: map[string]bool{},
		creds: identity.Credentials{AccessKey: jsonField(t, account, "credentials", "access_key"), SecretKey: jsonField(t, account, "credentials", "secret_key")}}
	otherID := jsonField(t, account, "account", "id")
	// The other account's administrator is one more user to the rules.
	must := func(method, path, body string, want int) string {
		t.Helper()
		code, out := other.do(t, method, path, body, false, nil)
		if code == http.StatusForbidden {
			r.approve(t, out)
			code, out = other.do(t, method, path, body, false, nil)
		}
		if code != want {
			t.Fatalf("%s %s: %d %s", method, path, code, out)
		}
		return out
	}
	group := jsonField(t, must(http.MethodPost, "/iam/v3/groups", `{"group":{"name":"theirs"}}`, http.StatusCreated), "group", "id")
	user := jsonField(t, must(http.MethodPost, "/iam/v3/users", `{"user":{"name":"bob"}}`, http.StatusCreated), "user", "id")
	agency := jsonField(t, must(http.MethodPost, "/iam/v3.0/OS-AGENCY/agencies",
		`{"agency":{"name":"ops","domain_id":"`+otherID+`","trust_domain_name":"other"}}`, http.StatusCreated), "agency", "id")
	mine := jsonField(t, r.admin.mustDo(t, http.MethodPost, "/iam/v3/groups", `{"group":{"name":"mine"}}`, http.StatusCreated), "group", "id")

	same := regexp.MustCompile(`ap-[0-9a-z]+|"request_id":"[^"]*"|[0-9a-f]{32}`)
	for name, tt := range map[string]struct{ method, path, body, theirs, nobody string }{
		"a group":              {http.MethodPatch, "/iam/v3/groups/%s", `{"group":{"description":"x"}}`, group, strings.Repeat("0", 32)},
		"a user":               {http.MethodDelete, "/iam/v3/users/%s", "", user, strings.Repeat("0", 32)},
		"an agency":            {http.MethodDelete, "/iam/v3.0/OS-AGENCY/agencies/%s", "", agency, strings.Repeat("0", 32)},
		"a user, for my group": {http.MethodPut, "/iam/v3/groups/" + mine + "/users/%s", "", user, strings.Repeat("0", 32)},
		"an agency to assume": {http.MethodPost, "/sts/v5/agencies/assume",
			`{"agency_urn":"iam::` + otherID + `:agency:%s","agency_session_name":"s-1"}`, "ops", "off"},
	} {
		ask := func(id string) (int, string) {
			path, body := strings.Replace(tt.path, "%s", id, 1), strings.Replace(tt.body, "%s", id, 1)
			code, out := r.user.do(t, tt.method, path, body, false, nil)
			return code, same.ReplaceAllString(strings.ReplaceAll(out, id, "ID"), "")
		}
		code, theirs := ask(tt.theirs)
		none, nobody := ask(tt.nobody)
		if code != none || theirs != nobody {
			t.Errorf("%s: another account's: %d %s\none that exists nowhere: %d %s", name, code, theirs, none, nobody)
		}
	}
}
