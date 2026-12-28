package app

import "slices"

const (
	classicPolicy = `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:object:getObject"]}]}`
	// These two are JSON strings that hold a document, as the 5.0 API
	// takes them.
	policyText = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"obs:object:getObject\"]}]}"`
	trustText  = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"IAM\":[\"$account\"]},\"Action\":[\"sts:agencies:assume\"]}]}"`

	onUser    = " @ iam:user:u-$n"
	onRenamed = " @ iam:user:u2-$n"
	onGroup   = " @ iam:group:g-$n"
	onAgency  = " @ iam:agency:a-$n"
	onPolicy  = " @ iam:policy:p-$n"
)

// roleStep creates a custom role, $r.
var roleStep = authzStep{req: "iam POST /v3.0/OS-ROLE/roles", body: `{"role":{"display_name":"r-$n","type":"AX","description":"d","policy":` + classicPolicy + `}}`, save: "r=role.id", perm: "iam:roles:create"}

// grantSteps grant and revoke a role by a path.
func grantSteps(path, kind, scope string) []authzStep {
	return []authzStep{
		{req: "iam PUT " + path, perm: "iam:" + kind + ":grantRole" + scope},
		{req: "iam DELETE " + path, perm: "iam:" + kind + ":revokeRole" + scope},
	}
}

// attachSteps attach the policy $pol to an identity, list it, and detach it.
func attachSteps(kind, plural, id, on string) []authzStep {
	body := `{"` + kind + `_id":"` + id + `"}`
	return []authzStep{
		{req: "iam POST /v5/policies/$pol/attach-" + kind, body: body, perm: "iam:" + plural + ":attachPolicyV5" + on},
		{req: "iam GET /v5/" + plural + "/" + id + "/attached-policies", perm: "iam:" + plural + ":listAttachedPoliciesV5" + on},
		{req: "iam POST /v5/policies/$pol/detach-" + kind, body: body, perm: "iam:" + plural + ":detachPolicyV5" + on},
	}
}

// iamFlows use identities, their permissions and credentials. Huawei lists
// no resource type for the classic (v3) actions but one, iam:tokens:assume,
// which classic policies limit by the agency's URI.
var iamFlows = []authzFlow{
	{name: "iam users and groups", steps: []authzStep{
		{req: "iam POST /v3/users", body: `{"user":{"name":"u1-$n"}}`, save: "u1=user.id", perm: "iam:users:create"},
		{req: "iam PATCH /v3/users/$u1", body: `{"user":{"description":"d"}}`, perm: "iam:users:update"},
		{req: "iam POST /v3.0/OS-USER/users", body: `{"user":{"name":"u2-$n","domain_id":"$account"}}`, save: "u2=user.id", perm: "iam:users:create"},
		{req: "iam PUT /v3.0/OS-USER/users/$u2", body: `{"user":{"description":"d"}}`, perm: "iam:users:update"},
		{req: "iam PUT /v3.0/OS-USER/users/$u2/login-protect", body: `{"login_protect":{"enabled":true,"verification_method":"email"}}`, perm: "iam:users:updateLoginProtectSetting"},
		{req: "iam POST /v3/groups", body: `{"group":{"name":"g-$n"}}`, save: "g=group.id", perm: "iam:groups:create"},
		{req: "iam PATCH /v3/groups/$g", body: `{"group":{"description":"d"}}`, perm: "iam:groups:update"},
		{req: "iam PUT /v3/groups/$g/users/$u1", perm: "iam:groups:addUser"},
		{req: "iam DELETE /v3/groups/$g/users/$u1", perm: "iam:groups:removeUser"},
		{req: "iam POST /v3.0/OS-CREDENTIAL/credentials", body: `{"credential":{"user_id":"$u1"}}`, save: "ak=credential.access", perm: "iam::createAccessKey"},
		{req: "iam GET /v3.0/OS-CREDENTIAL/credentials?user_id=$u1", perm: "iam::listAccessKeys"},
		{req: "iam GET /v3.0/OS-CREDENTIAL/credentials/$ak", perm: "iam::getAccessKey"},
		{req: "iam PUT /v3.0/OS-CREDENTIAL/credentials/$ak", body: `{"credential":{"status":"inactive"}}`, perm: "iam::updateAccessKey"},
		{req: "iam DELETE /v3.0/OS-CREDENTIAL/credentials/$ak", perm: "iam::deleteAccessKey"},
		{req: "iam DELETE /v3/users/$u1", perm: "iam:users:delete"},
		{req: "iam DELETE /v3/groups/$g", perm: "iam:groups:delete"},
	}},
	{name: "iam roles and grants", steps: slices.Concat([]authzStep{
		roleStep,
		{req: "iam PATCH /v3.0/OS-ROLE/roles/$r", body: `{"role":{"display_name":"r-$n","type":"AX","description":"e","policy":` + classicPolicy + `}}`, perm: "iam:roles:update"},
		{req: "iam POST /v3/groups", body: `{"group":{"name":"g-$n"}}`, save: "g=group.id", perm: "iam:groups:create"},
	},
		grantSteps("/v3/domains/$account/groups/$g/roles/$r", "groups", "OnDomain"),
		grantSteps("/v3/projects/$p/groups/$g/roles/$r", "groups", "OnProject"),
		grantSteps("/v3/OS-INHERIT/domains/$account/groups/$g/roles/$r/inherited_to_projects", "groups", ""),
		grantSteps("/v3.0/OS-PERMISSION/enterprise-projects/0/groups/$g/roles/$r", "groups", "OnEnterpriseProject"),
		grantSteps("/v3.0/OS-PERMISSION/enterprise-projects/0/users/$user/roles/$r", "users", "OnEnterpriseProject"),
		[]authzStep{{req: "iam DELETE /v3.0/OS-ROLE/roles/$r", perm: "iam:roles:delete"}})},
	{name: "iam agencies", steps: slices.Concat([]authzStep{
		{req: "iam POST /v3.0/OS-AGENCY/agencies", body: `{"agency":{"name":"a-$n","domain_id":"$account","trust_domain_id":"$account"}}`, save: "a=agency.id", perm: "iam:agencies:create"},
		{req: "iam PUT /v3.0/OS-AGENCY/agencies/$a", body: `{"agency":{"description":"d"}}`, perm: "iam:agencies:update"},
		roleStep,
	},
		grantSteps("/v3.0/OS-AGENCY/domains/$account/agencies/$a/roles/$r", "agencies", "OnDomain"),
		grantSteps("/v3.0/OS-AGENCY/projects/$p/agencies/$a/roles/$r", "agencies", "OnProject"),
		grantSteps("/v3.0/OS-INHERIT/domains/$account/agencies/$a/roles/$r/inherited_to_projects", "agencies", ""), []authzStep{
			{req: "iam PUT /v3.0/OS-PERMISSION/subjects/agency/scopes/enterprise-project/role-assignments", body: `{"role_assignments":[{"agency_id":"$a","enterprise_project_id":"0","role_id":"$r"}]}`, perm: "iam:agencies:grantRoleOnEnterpriseProject"},
			{req: "iam DELETE /v3.0/OS-PERMISSION/subjects/agency/scopes/enterprise-project/role-assignments", body: `{"role_assignments":[{"agency_id":"$a","enterprise_project_id":"0","role_id":"$r"}]}`, perm: "iam:agencies:revokeRoleOnEnterpriseProject"},
			{req: "iam POST /v3.0/OS-CREDENTIAL/securitytokens", body: `{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"a-$n","domain_id":"$account"}}}}`, perm: "iam:tokens:assume @ uri:/iam/agencies/$a", pure: true},
			{req: "iam DELETE /v3.0/OS-AGENCY/agencies/$a", perm: "iam:agencies:delete"},
		})},
	{name: "iam v5", steps: slices.Concat([]authzStep{
		{req: "iam POST /v5/users", body: `{"name":"u-$n"}`, save: "u=user.user_id", perm: "iam:users:createUserV5" + onUser},
		{req: "iam GET /v5/users/$u", perm: "iam:users:getUserV5" + onUser},
		{req: "iam GET /v5/users/$u/last-login", perm: "iam:users:showUserLastLoginV5" + onUser},
		{req: "iam PUT /v5/users/$u", body: `{"new_user_name":"u2-$n"}`, perm: "iam:users:updateUserV5" + onUser + " iam:user:u2-$n"},
		{req: "iam POST /v5/users/$u/access-keys", save: "ak=access_key.access_key_id", perm: "iam:credentials:createCredentialV5" + onRenamed},
		{req: "iam GET /v5/users/$u/access-keys", perm: "iam:credentials:listCredentialsV5" + onRenamed},
		{req: "iam GET /v5/users/$u/access-keys/$ak/last-used", perm: "iam:credentials:showAccessKeyLastUsedV5" + onRenamed},
		{req: "iam PUT /v5/users/$u/access-keys/$ak", body: `{"status":"inactive"}`, perm: "iam:credentials:updateCredentialV5" + onRenamed},
		{req: "iam DELETE /v5/users/$u/access-keys/$ak", perm: "iam:credentials:deleteCredentialV5" + onRenamed},
		{req: "iam POST /v5/groups", body: `{"group_name":"g-$n"}`, save: "g=group.group_id", perm: "iam:groups:createGroupV5" + onGroup},
		{req: "iam GET /v5/groups/$g", perm: "iam:groups:getGroupV5" + onGroup},
		{req: "iam PUT /v5/groups/$g", body: `{"new_description":"d"}`, perm: "iam:groups:updateGroupV5" + onGroup},
		{req: "iam POST /v5/groups/$g/add-user", body: `{"user_id":"$u"}`, perm: "iam:permissions:addUserToGroupV5" + onGroup},
		{req: "iam POST /v5/groups/$g/remove-user", body: `{"user_id":"$u"}`, perm: "iam:permissions:removeUserFromGroupV5" + onGroup},
		{req: "iam POST /v5/agencies", body: `{"agency_name":"a-$n","trust_policy":` + trustText + `}`, save: "a=agency.agency_id urn=agency.urn", perm: "iam:agencies:createV5" + onAgency},
		{req: "iam GET /v5/agencies/$a", perm: "iam:agencies:getV5" + onAgency},
		{req: "iam PUT /v5/agencies/$a", body: `{"description":"d"}`, perm: "iam:agencies:updateV5" + onAgency},
		{req: "iam PUT /v5/agencies/$a/trust-policy", body: `{"trust_policy":` + trustText + `}`, perm: "iam:agencies:updateTrustPolicyV5" + onAgency},
		{req: "iam POST /v5/policies", body: `{"policy_name":"p-$n","policy_document":` + policyText + `}`, save: "pol=policy.policy_id", perm: "iam:policies:createV5" + onPolicy},
		{req: "iam GET /v5/policies/$pol", perm: "iam:policies:getV5" + onPolicy},
		{req: "iam PUT /v5/policies/$pol", body: `{"description":"d"}`, perm: "iam:policies:updateV5" + onPolicy},
		{req: "iam POST /v5/policies/$pol/versions", body: `{"policy_document":` + policyText + `}`, perm: "iam:policies:createVersionV5" + onPolicy},
		{req: "iam GET /v5/policies/$pol/versions", perm: "iam:policies:listVersionsV5" + onPolicy},
		{req: "iam GET /v5/policies/$pol/versions/v2", perm: "iam:policies:getVersionV5" + onPolicy},
		{req: "iam POST /v5/policies/$pol/versions/v2/set-default", perm: "iam:policies:setDefaultVersionV5" + onPolicy},
		{req: "iam DELETE /v5/policies/$pol/versions/v1", perm: "iam:policies:deleteVersionV5" + onPolicy},
		{req: "iam GET /v5/policies/$pol/attached-entities", perm: "iam:policies:listEntitiesV5" + onPolicy},
	},
		attachSteps("user", "users", "$u", onRenamed),
		attachSteps("group", "groups", "$g", onGroup),
		attachSteps("agency", "agencies", "$a", onAgency), []authzStep{
			{req: "sts POST /v5/agencies/assume", body: `{"agency_urn":"$urn","agency_session_name":"session"}`, perm: "sts:agencies:assume" + onAgency, pure: true},
			{req: "iam DELETE /v5/policies/$pol", perm: "iam:policies:deleteV5" + onPolicy},
			{req: "iam DELETE /v5/agencies/$a", perm: "iam:agencies:deleteV5" + onAgency},
			{req: "iam DELETE /v5/groups/$g", perm: "iam:groups:deleteGroupV5" + onGroup},
			{req: "iam DELETE /v5/users/$u", perm: "iam:users:deleteUserV5" + onRenamed},
			{req: "iam PUT /v5/service-linked-agencies", body: `{"service_principal":"$service"}`, save: "sla=agency.agency_id path=agency.path linked=agency.agency_name", perm: "iam:agencies:createServiceLinkedAgencyV5 @ iam:agency:service-linked-agency/$service/*"},
			{req: "iam DELETE /v5/service-linked-agencies/$sla", perm: "iam:agencies:deleteServiceLinkedAgencyV5 @ iam:agency:$path$linked"},
		})},
}
