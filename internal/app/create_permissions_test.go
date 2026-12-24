package app

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestCreatePermissionsAreScoped: creating an IAM 5.0 user, group, policy
// or agency is checked on its name, and renaming a user or group on both
// names, so a statement limited to some names applies
// (iam::<account-id>:user:<user-name>, usermanual-permissions iam_11_0085).
func TestCreatePermissionsAreScoped(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	post := func(want int, path, body string, field ...string) string {
		t.Helper()
		out := e.call(t, want, e.admin, http.MethodPost, "/iam/v5/"+path, body)
		if len(field) == 0 {
			return ""
		}
		return jsonField(t, out, field...)
	}
	const document = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:vpcs:list\"]}]}"`
	const trust = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"Service\":[\"service.ECS\"]}}]}"`

	for _, tc := range []struct {
		kind, action, path string
		prefix             string // the path before the name in the URN
		body, rename       func(name string) string
	}{
		{
			"user", "iam:users:*UserV5", "users", "",
			func(n string) string { return `{"name":"` + n + `"}` },
			func(n string) string { return `{"new_user_name":"` + n + `"}` },
		},
		{
			"group", "iam:groups:*GroupV5", "groups", "",
			func(n string) string { return `{"group_name":"` + n + `"}` },
			func(n string) string { return `{"new_group_name":"` + n + `"}` },
		},
		{
			"policy", "iam:policies:createV5", "policies", "team/",
			func(n string) string {
				return `{"policy_name":"` + n + `","path":"team/","policy_document":` + document + `}`
			}, nil,
		},
		{
			"agency", "iam:agencies:createV5", "agencies", "team/",
			func(n string) string {
				return `{"agency_name":"` + n + `","path":"team/","trust_policy":` + trust + `}`
			}, nil,
		},
	} {
		statement := func(effect, name string) string {
			return `{"Effect":"` + effect + `","Action":["` + tc.action + `"],"Resource":["iam::*:` + tc.kind + `:` + tc.prefix + name + `"]}`
		}
		for how, doc := range map[string]string{
			"denied":  `{"Effect":"Allow","Action":["*:*:*"]},` + statement("Deny", "prod-*"),
			"allowed": statement("Allow", "dev-*"),
		} {
			uid, caller := e.newUser(t, how+"-"+tc.kind, false)
			quoted, err := json.Marshal(`{"Version":"5.0","Statement":[` + doc + `]}`)
			if err != nil {
				t.Fatal(err)
			}
			id := post(http.StatusCreated, "policies", `{"policy_name":"`+how+"-"+tc.kind+`","policy_document":`+string(quoted)+`}`, "policy", "policy_id")
			post(http.StatusOK, "policies/"+id+"/attach-user", `{"user_id":"`+uid+`"}`)

			do := func(want int, method, path, body string) string {
				t.Helper()
				code, out := e.do(t, caller, "", method, "/iam/v5/"+path, body)
				if code != want {
					t.Errorf("%s %s: %s %s %s = %d %s, want %d", how, tc.kind, method, path, body, code, out, want)
				}
				return out
			}
			prod, dev := "prod-"+how, "dev-"+how
			do(http.StatusForbidden, http.MethodPost, tc.path, tc.body(prod))
			made := do(http.StatusCreated, http.MethodPost, tc.path, tc.body(dev))
			if tc.rename == nil || t.Failed() {
				continue
			}
			field := tc.kind + "_id"
			own := tc.path + "/" + jsonField(t, made, tc.kind, field)
			do(http.StatusOK, http.MethodPut, own, tc.rename(dev+"-2"))
			do(http.StatusForbidden, http.MethodPut, own, tc.rename(prod))
			theirs := tc.path + "/" + post(http.StatusCreated, tc.path, tc.body(prod), tc.kind, field)
			do(http.StatusForbidden, http.MethodPut, theirs, tc.rename(dev+"-3"))
			do(http.StatusForbidden, http.MethodPut, theirs, `{}`)
		}
	}

	// A service-linked agency's name follows its service.
	const linked = `{"Effect":"Deny","Action":["iam:agencies:createServiceLinkedAgencyV5"],"Resource":["iam::*:agency:service-linked-agency/service.ECS/*"]}`
	uid, caller := e.newUser(t, "linker", false)
	quoted, _ := json.Marshal(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]},` + linked + `]}`)
	id := post(http.StatusCreated, "policies", `{"policy_name":"linker","policy_document":`+string(quoted)+`}`, "policy", "policy_id")
	post(http.StatusOK, "policies/"+id+"/attach-user", `{"user_id":"`+uid+`"}`)
	for principal, want := range map[string]int{"service.ECS": http.StatusForbidden, "service.RDS": http.StatusCreated} {
		if code, out := e.do(t, caller, "", http.MethodPut, "/iam/v5/service-linked-agencies", `{"service_principal":"`+principal+`"}`); code != want {
			t.Errorf("the agency of %s = %d %s, want %d", principal, code, out, want)
		}
	}
}
