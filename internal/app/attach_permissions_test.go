package app

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestAttachPermissionsAreScoped: attaching and detaching a policy is
// checked on the user, group or agency the body names, so a statement
// limited to one of them applies.
func TestAttachPermissionsAreScoped(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	const missing = "0123456789abcdef0123456789abcdef"
	post := func(want int, path, body string, field ...string) string {
		t.Helper()
		out := e.call(t, want, e.admin, http.MethodPost, "/iam/v5/"+path, body)
		if len(field) == 0 {
			return ""
		}
		return jsonField(t, out, field...)
	}
	policy := func(name, doc string) string {
		quoted, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return post(http.StatusCreated, "policies", `{"policy_name":"`+name+`","policy_document":`+string(quoted)+`}`, "policy", "policy_id")
	}
	readOnly := policy("readonly", `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:list"]}]}`)
	agency := func(name string) string {
		return post(http.StatusCreated, "agencies", `{"agency_name":"`+name+`","path":"team/","trust_policy":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"Service\":[\"service.ECS\"]}}]}"}`, "agency", "agency_id")
	}
	group := func(name string) string {
		return post(http.StatusCreated, "groups", `{"group_name":"`+name+`"}`, "group", "group_id")
	}
	user := func(name string) string { id, _ := e.newUser(t, name, false); return id }

	for _, tc := range []struct {
		kind, plural, prefix string
		create               func(string) string
	}{
		{"user", "users", "", user},
		{"group", "groups", "", group},
		{"agency", "agencies", "team/", agency},
	} {
		named, other := tc.create(tc.kind+"-named"), tc.create(tc.kind+"-other")
		actions := `"Action":["iam:` + tc.plural + `:attachPolicyV5","iam:` + tc.plural + `:detachPolicyV5"]`
		urn := `"Resource":["iam::*:` + tc.kind + `:` + tc.prefix + tc.kind + `-named"]`
		for name, c := range map[string]struct {
			doc                         string
			onNamed, onOther, onMissing int
		}{
			"denied-" + tc.kind: {
				`{"Effect":"Allow","Action":["*:*:*"]},{"Effect":"Deny",` + actions + `,` + urn + `}`,
				http.StatusForbidden, http.StatusOK, http.StatusNotFound,
			},
			"allowed-" + tc.kind: {
				`{"Effect":"Allow",` + actions + `,` + urn + `}`,
				http.StatusOK, http.StatusForbidden, http.StatusForbidden,
			},
		} {
			uid, caller := e.newUser(t, name, false)
			post(http.StatusOK, "policies/"+policy(name, `{"Version":"5.0","Statement":[`+c.doc+`]}`)+"/attach-user", `{"user_id":"`+uid+`"}`)
			for id, want := range map[string]int{named: c.onNamed, other: c.onOther, missing: c.onMissing} {
				body := `{"` + tc.kind + `_id":"` + id + `"}`
				for _, op := range []string{"attach-", "detach-"} {
					if want == http.StatusForbidden && id != missing && op == "detach-" {
						// Refused, although there is something to detach.
						post(http.StatusOK, "policies/"+readOnly+"/attach-"+tc.kind, body)
					}
					if code, out := e.do(t, caller, "", http.MethodPost, "/iam/v5/policies/"+readOnly+"/"+op+tc.kind, body); code != want {
						t.Errorf("%s: %s%s %s = %d %s, want %d", name, op, tc.kind, id, code, out, want)
					}
				}
				if want == http.StatusForbidden && id != missing {
					post(http.StatusOK, "policies/"+readOnly+"/detach-"+tc.kind, body)
				}
			}
		}
	}
}
