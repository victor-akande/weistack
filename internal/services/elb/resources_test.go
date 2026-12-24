package elb

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestChildPermissionsAreScoped: an operation on a pool's members, its
// health monitor or a forwarding policy's rules is checked on every
// resource Huawei's action table requires for it, by its documented URN
// (usermanual-permissions iam_11_0024). A statement limited to one of them
// applies: its Deny refuses, and an Allow of just these is enough.
func TestChildPermissionsAreScoped(t *testing.T) {
	t.Parallel()
	const member, rule = `{"member":{"address":"192.168.0.20","protocol_port":%d,"subnet_cidr_id":"$subnet"}}`,
		`{"rule":{"type":"PATH","compare_type":"EQUAL_TO","value":"/1"}}`
	for _, tc := range []struct {
		action, method, path, body string
		want                       int
		resources                  []string // all the request needs
	}{
		{"members:create", http.MethodPost, "/pools/$pool/members", fmt.Sprintf(member, 81), http.StatusCreated, []string{"pool:$pool", "member:$pool/*"}},
		{"members:list", http.MethodGet, "/pools/$pool/members", "", http.StatusOK, []string{"member:$pool/*"}},
		{"members:show", http.MethodGet, "/pools/$pool/members/$member", "", http.StatusOK, []string{"member:$pool/$member"}},
		{"members:update", http.MethodPut, "/pools/$pool/members/$member", `{"member":{"weight":2}}`, http.StatusOK, []string{"member:$pool/$member"}},
		{"members:delete", http.MethodDelete, "/pools/$pool/members/$member", "", http.StatusNoContent, []string{"member:$pool/$member"}},
		{"healthmonitors:create", http.MethodPost, "/healthmonitors", `{"healthmonitor":{"pool_id":"$pool","type":"TCP","delay":5,"timeout":3,"max_retries":3}}`, http.StatusCreated, []string{"pool:$pool", "healthmonitor:*"}},
		{"l7rules:create", http.MethodPost, "/l7policies/$policy/rules", `{"rule":{"type":"HOST_NAME","compare_type":"EQUAL_TO","value":"www.example.com"}}`, http.StatusCreated, []string{"l7policy:$policy", "l7rule:$policy/*"}},
		{"l7rules:list", http.MethodGet, "/l7policies/$policy/rules", "", http.StatusOK, []string{"l7policy:$policy", "l7rule:$policy/*"}},
		{"l7rules:list", http.MethodGet, "/l7policies/rules", "", http.StatusOK, []string{"l7policy:*", "l7rule:*"}},
		{"l7rules:show", http.MethodGet, "/l7policies/$policy/rules/$rule", "", http.StatusOK, []string{"l7rule:$policy/$rule"}},
		{"l7rules:update", http.MethodPut, "/l7policies/$policy/rules/$rule", `{"rule":{"value":"/3"}}`, http.StatusOK, []string{"l7rule:$policy/$rule"}},
		{"l7rules:delete", http.MethodDelete, "/l7policies/$policy/rules/$rule", "", http.StatusNoContent, []string{"l7rule:$policy/$rule"}},
	} {
		t.Run(tc.action+" "+tc.path, func(t *testing.T) {
			t.Parallel()
			rig := newELBTagRig(t)
			lb := mustELBLB(t, rig.e, "lb")
			lsn := mustELBListener(t, rig.e, lb.ID, "lsn", 80)
			pol := mustELBL7Policy(t, rig.e, lsn.ID, "pol")
			vars := []string{"$subnet", rig.e.neutronSubnetID, "$policy", pol.Policy.ID}
			seed := func(path, body, object, name string) {
				t.Helper()
				code, out, _ := rig.do(t, allowAllELB, http.MethodPost, elbV3Path(strings.NewReplacer(vars...).Replace(path)), strings.NewReplacer(vars...).Replace(body))
				if code != http.StatusCreated {
					t.Fatalf("%s = %d %s", path, code, out)
				}
				vars = append(vars, name, createdID(t, out, object))
			}
			seed("/pools", `{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"`+lb.ID+`"}}`, "pool", "$pool")
			seed("/pools/$pool/members", fmt.Sprintf(member, 80), "member", "$member")
			seed("/l7policies/$policy/rules", rule, "rule", "$rule")
			expand := strings.NewReplacer(vars...).Replace

			statement := func(effect string, resources ...string) string {
				return `{"Effect":"` + effect + `","Action":["elb:` + tc.action + `"],"Resource":["` + strings.Join(resources, `","`) + `"]}`
			}
			check := func(want int, statements string) {
				t.Helper()
				code, out, _ := rig.do(t, `{"Version":"5.0","Statement":[`+statements+`]}`, tc.method, elbV3Path(expand(tc.path)), expand(tc.body))
				if code != want {
					t.Errorf("with %s = %d %s, want %d", statements, code, out, want)
				}
			}
			var all []string
			for _, r := range tc.resources {
				all = append(all, "elb:*:*:"+expand(r))
			}
			for i, r := range all {
				check(http.StatusForbidden, statement("Allow", "*")+","+statement("Deny", r))
				if len(all) > 1 {
					check(http.StatusForbidden, statement("Allow", append(append([]string{}, all[:i]...), all[i+1:]...)...))
				}
			}
			check(http.StatusForbidden, strings.ReplaceAll(statement("Allow", all...), "elb:*:*:", "elb:*:*:other"))
			// The name without the parent, from earlier releases, still
			// refuses, and allows nothing.
			if last := tc.resources[len(tc.resources)-1]; strings.HasSuffix(last, "/$member") || strings.HasSuffix(last, "/$rule") {
				typ, path, _ := strings.Cut(expand(last), ":")
				old := "elb:*:*:" + typ + ":" + path[strings.LastIndex(path, "/")+1:]
				check(http.StatusForbidden, statement("Allow", "*")+","+statement("Deny", old))
				check(http.StatusForbidden, strings.Replace(statement("Allow", old), `"Resource"`, `"NotResource"`, 1))
				check(http.StatusForbidden, statement("Allow", old))
			}
			check(tc.want, statement("Allow", all...))
		})
	}
}

// createdID is the ID of the object a create returned.
func createdID(t *testing.T, body, object string) string {
	t.Helper()
	var out map[string]json.RawMessage
	var made struct{ ID string }
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out[object], &made); err != nil || made.ID == "" {
		t.Fatalf("no %s in %s", object, body)
	}
	return made.ID
}
