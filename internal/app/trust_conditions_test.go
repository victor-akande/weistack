package app

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestTrustPolicyConditions: the conditions of an agency's trust policy
// are evaluated for the caller and the request, in both ways to assume it.
func TestTrustPolicyConditions(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	acct := e.accountID(t)
	_, caller := e.newUser(t, "caller", true)
	const (
		allow = "Allow"
		deny  = "Deny" // of what an unconditional Allow gives
	)
	for name, tc := range map[string]struct {
		effect, cond string
		tags         string
		want         bool
	}{
		"allow-user":          {allow, `{"StringEquals":{"g:UserName":["caller"]}}`, "", true},
		"allow-other-user":    {allow, `{"StringEquals":{"g:UserName":["other"]}}`, "", false},
		"allow-account":       {allow, `{"StringEquals":{"g:DomainId":["` + acct + `"]}}`, "", true},
		"allow-variable":      {allow, `{"StringEquals":{"g:DomainId":["${g:DomainId}"]}}`, "", true},
		"allow-mfa":           {allow, `{"Bool":{"g:MFAPresent":["true"]}}`, "", false},
		"allow-tag":           {allow, `{"StringEquals":{"g:RequestTag/team":["a"]}}`, `,"tags":[{"key":"team","value":"a"}]`, true},
		"allow-unknown":       {allow, `{"StringNotEquals":{"g:PrincipalOrgId":["o"]}}`, "", false},
		"deny-user":           {deny, `{"StringEquals":{"g:UserName":["caller"]}}`, "", false},
		"deny-other-user":     {deny, `{"StringEquals":{"g:UserName":["other"]}}`, "", true},
		"deny-address":        {deny, `{"IpAddress":{"g:SourceIp":["127.0.0.0/8","::1"]}}`, "", false},
		"deny-other-address":  {deny, `{"IpAddress":{"g:SourceIp":["192.0.2.0/24"]}}`, "", true},
		"deny-time":           {deny, `{"DateGreaterThan":{"g:CurrentTime":["2000-01-01T00:00:00Z"]}}`, "", false},
		"deny-no-mfa":         {deny, `{"Bool":{"g:MFAPresent":["false"]}}`, "", false},
		"deny-tag":            {deny, `{"StringEquals":{"g:RequestTag/team":["a"]}}`, `,"tags":[{"key":"team","value":"a"}]`, false},
		"deny-tag-not-passed": {deny, `{"StringEquals":{"g:RequestTag/team":["a"]}}`, "", true},
		"deny-unknown":        {deny, `{"StringEquals":{"g:PrincipalOrgId":["o"]}}`, "", false},
		"deny-unknown-var":    {deny, `{"StringEquals":{"g:UserName":["${g:PrincipalOrgId}"]}}`, "", false},
	} {
		statement := func(effect, cond string) string {
			if cond != "" {
				cond = `,"Condition":` + cond
			}
			return `{"Effect":"` + effect + `","Action":["sts:agencies:assume"],"Principal":{"IAM":["` + acct + `"]}` + cond + `}`
		}
		doc := statement(tc.effect, tc.cond)
		if tc.effect == deny {
			doc += "," + statement(allow, "")
		}
		trust, err := json.Marshal(`{"Version":"5.0","Statement":[` + doc + `]}`)
		if err != nil {
			t.Fatal(err)
		}
		e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v5/agencies", `{"agency_name":"`+name+`","trust_policy":`+string(trust)+`}`)
		check := func(how string, code, ok int, out string) {
			if want := map[bool]int{true: ok, false: http.StatusForbidden}[tc.want]; code != want {
				t.Errorf("%s, %s = %d %s, want %d", name, how, code, out, want)
			}
		}
		code, out := e.do(t, caller, "", http.MethodPost, "/sts/v5/agencies/assume",
			`{"agency_urn":"iam::`+acct+`:agency:`+name+`","agency_session_name":"session"`+tc.tags+`}`)
		check("STS", code, http.StatusOK, out)
		if tc.tags != "" {
			continue // the classic operation passes no tags
		}
		code, out = e.do(t, caller, "", http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens",
			`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"`+name+`","domain_id":"`+acct+`"}}}}`)
		check("securitytokens", code, http.StatusCreated, out)
	}
}
