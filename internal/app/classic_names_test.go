package app

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// policyGrants is a provider for a principal holding one policy.
type policyGrants []policy.Source

func (p policyGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: p}, nil
}

func grantsOf(t *testing.T, doc string) policyGrants {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return policyGrants{{Name: "test", Policy: p}}
}

// TestClassicActionNames: a classic policy may name an action by the
// classic name Huawei's action tables list for it ("Alias"): api-iam5
// iam_02_1124 for agencies, usermanual-permissions iam_11_0033 for RDS and
// api-dew Permission_2 for KPS. Its Deny refuses exactly that action's
// routes, and its Allow allows them.
func TestClassicActionNames(t *testing.T) {
	t.Parallel()
	const (
		agencies = "iam %s /v3.0/OS-AGENCY/agencies"
		domain   = "iam %s /v3.0/OS-AGENCY/domains/{domain_id}/agencies/{agency_id}/roles"
		project  = "iam %s /v3.0/OS-AGENCY/projects/{project_id}/agencies/{agency_id}/roles"
		all      = "iam %s /v3.0/OS-INHERIT/domains/{domain_id}/agencies/{agency_id}/roles"
		ep       = "iam %s /v3.0/OS-PERMISSION/subjects/agency/scopes/enterprise-project/role-assignments"
	)
	names := map[string][]string{
		"iam:agencies:listAgencies":                               {http.MethodGet, agencies},
		"iam:agencies:getAgency":                                  {http.MethodGet, agencies + "/{agency_id}"},
		"iam:agencies:createAgency":                               {http.MethodPost, agencies},
		"iam:agencies:updateAgency":                               {http.MethodPut, agencies + "/{agency_id}"},
		"iam:agencies:deleteAgency":                               {http.MethodDelete, agencies + "/{agency_id}"},
		"iam:permissions:listRolesForAgencyOnDomain":              {http.MethodGet, domain},
		"iam:permissions:grantRoleToAgencyOnDomain":               {http.MethodPut, domain + "/{role_id}"},
		"iam:permissions:checkRoleForAgencyOnDomain":              {http.MethodHead, domain + "/{role_id}"},
		"iam:permissions:revokeRoleFromAgencyOnDomain":            {http.MethodDelete, domain + "/{role_id}"},
		"iam:permissions:listRolesForAgencyOnProject":             {http.MethodGet, project},
		"iam:permissions:grantRoleToAgencyOnProject":              {http.MethodPut, project + "/{role_id}"},
		"iam:permissions:checkRoleForAgencyOnProject":             {http.MethodHead, project + "/{role_id}"},
		"iam:permissions:revokeRoleFromAgencyOnProject":           {http.MethodDelete, project + "/{role_id}"},
		"iam:permissions:listRolesForAgency":                      {http.MethodGet, all + "/inherited_to_projects"},
		"iam:permissions:grantRoleToAgency":                       {http.MethodPut, all + "/{role_id}/inherited_to_projects"},
		"iam:permissions:checkRoleForAgency":                      {http.MethodHead, all + "/{role_id}/inherited_to_projects"},
		"iam:permissions:revokeRoleFromAgency":                    {http.MethodDelete, all + "/{role_id}/inherited_to_projects"},
		"iam:permissions:grantRoleToAgencyOnEnterpriseProject":    {http.MethodPut, ep},
		"iam:permissions:revokeRoleFromAgencyOnEnterpriseProject": {http.MethodDelete, ep},
		"ecs:serverKeypairs:unbind":                               {http.MethodPost, "kms %s /v3/{project_id}/keypairs/disassociate"},
		"rds:instance:list":                                       {http.MethodGet, "rds %s /v3/{project_id}/instances/{instance_id}/tags"},
	}
	// refused returns the routes that refuse a principal holding statements.
	refused := func(t *testing.T, statements string) map[string]bool {
		out := map[string]bool{}
		probeRoutesAs(t, "{}", grantsOf(t, `{"Version":"1.1","Statement":[`+statements+`]}`), func(p probe) {
			if p.res.Code == http.StatusForbidden {
				out[p.service+" "+p.method+" "+p.route] = true
			}
		})
		return out
	}
	everything := refused(t, `{"Effect":"Allow","Action":["*:*:*"]}`)
	for name, r := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			route := strings.Replace(r[1], "%s", r[0], 1)
			denied := refused(t, `{"Effect":"Allow","Action":["*:*:*"]},{"Effect":"Deny","Action":["`+name+`"]}`)
			maps.DeleteFunc(denied, func(k string, _ bool) bool { return everything[k] })
			if !denied[route] {
				t.Errorf("a Deny refuses %v, not %s", slices.Sorted(maps.Keys(denied)), route)
			}
			if strings.HasPrefix(name, "iam:") && len(denied) != 1 {
				t.Errorf("a Deny refuses %v, want only %s", slices.Sorted(maps.Keys(denied)), route)
			}
			if refused(t, `{"Effect":"Allow","Action":["`+name+`"]}`)[route] {
				t.Errorf("an Allow does not allow %s", route)
			}
		})
	}
}
