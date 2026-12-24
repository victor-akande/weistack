package iam

import (
	"cmp"
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// IAM's routes, each with the IAM action it needs. The actions are those
// of IAM's action table (usermanual-permissions iam_11_0085), and for
// IAM 5.0 of each operation's API page (api-iam5). Classic IAM's API
// pages say which operations need no permission: signing in, a user's own
// password and contact details, and reading oneself; those are Public or
// SelfOr. A user also manages its own access keys without permission
// (keys.go).

// Classic IAM denies with its documented IAM.0003 "Policy doesn't allow
// %(actions)s to be performed."; IAM 5.0 with PAP5.0001, whose documented
// body carries encoded_authorization_message (api-iam5 ErrorCode).
func classicDenied(d *authz.Denial) *apierr.Error {
	return apierr.New(http.StatusForbidden, "IAM.0003", "%s", d.Message()).WithAuthorizationMessage(d.Encoded)
}

func v5Denied(d *authz.Denial) *apierr.Error {
	return apierr.New(http.StatusForbidden, "PAP5.0001", "access denied: %s", d.Message()).WithAuthorizationMessage(d.Encoded)
}

// Routes implements server.Service.
func (s *Service) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat, Deny: classicDenied}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(recordPathResource)
		s.classicRoutes(r)
		s.roleRoutes(r)
		s.classicAgencyRoutes(r)
	})
	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat, Deny: v5Denied}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(recordPathResource)
		s.v5Routes(r)
		s.policyRoutes(r)
		s.v5AgencyRoutes(r)
	})
}

func (s *Service) classicRoutes(r chi.Router) {
	act, public := authz.Action, authz.Public
	self := func(name string) func(http.Handler) http.Handler { return authz.SelfOr("user_id", name) }

	r.With(reqctx.Op("KeystoneListAuthDomains"), public()).Get("/v3/auth/domains", s.handle(s.handleListAuthDomains))
	r.With(reqctx.Op("KeystoneListAuthProjects"), public()).Get("/v3/auth/projects", s.handle(s.handleListAuthProjects))
	r.With(reqctx.Op("KeystoneListProjects"), act("iam:projects:list")).Get("/v3/projects", s.handle(s.handleListProjects))
	r.With(reqctx.Op("KeystoneShowProject"), public()).Get("/v3/projects/{project_id}", s.handle(s.handleShowProject))
	r.With(reqctx.Op("ShowDomainQuota"), public()).Get("/v3.0/OS-QUOTA/domains/{domain_id}", s.handle(s.handleShowDomainQuota))
	r.With(reqctx.Op("ShowProjectQuota"), public()).Get("/v3.0/OS-QUOTA/projects/{project_id}", s.handle(s.handleShowProjectQuota))

	r.With(reqctx.Op("KeystoneCreateUserToken"), public()).Post("/v3/auth/tokens", s.handle(s.handleCreateToken))
	// Validating a token names no action in IAM's table: a holder of
	// the token may check it.
	r.With(reqctx.Op("KeystoneValidateToken"), public()).Get("/v3/auth/tokens", s.handle(s.handleValidateToken))

	r.With(reqctx.Op("CreateUser"), act("iam:users:create")).Post("/v3.0/OS-USER/users", s.handle(s.handleCreateUser))
	r.With(reqctx.Op("ShowUser"), self("iam:users:get")).Get("/v3.0/OS-USER/users/{user_id}", s.handle(s.handleShowUser))
	r.With(reqctx.Op("UpdateUser"), act("iam:users:update")).Put("/v3.0/OS-USER/users/{user_id}", s.handle(s.handleUpdateUser))
	r.With(reqctx.Op("UpdateUserInformation"), public()).Put("/v3.0/OS-USER/users/{user_id}/info", s.handle(s.handleUpdateUserInformation))
	r.With(reqctx.Op("ShowUserLoginProtect"), self("iam:users:getLoginProtectSetting")).Get("/v3.0/OS-USER/users/{user_id}/login-protect", s.handle(s.handleShowLoginProtect))
	r.With(reqctx.Op("UpdateLoginProtect"), act("iam:users:updateLoginProtectSetting")).Put("/v3.0/OS-USER/users/{user_id}/login-protect", s.handle(s.handleUpdateLoginProtect))
	r.With(reqctx.Op("KeystoneCreateUser"), act("iam:users:create")).Post("/v3/users", s.handle(s.handleKeystoneCreateUser))
	r.With(reqctx.Op("KeystoneListUsers"), act("iam:users:list")).Get("/v3/users", s.handle(s.handleKeystoneListUsers))
	r.With(reqctx.Op("KeystoneShowUser"), self("iam:users:get")).Get("/v3/users/{user_id}", s.handle(s.handleKeystoneShowUser))
	r.With(reqctx.Op("KeystoneUpdateUserByAdmin"), act("iam:users:update")).Patch("/v3/users/{user_id}", s.handle(s.handleKeystoneUpdateUser))
	r.With(reqctx.Op("KeystoneDeleteUser"), act("iam:users:delete")).Delete("/v3/users/{user_id}", s.handle(s.handleKeystoneDeleteUser))
	r.With(reqctx.Op("KeystoneUpdateUserPassword"), public()).Post("/v3/users/{user_id}/password", s.handle(s.handleChangePassword))
	r.With(reqctx.Op("KeystoneListGroupsForUser"), self("iam:users:listGroups")).Get("/v3/users/{user_id}/groups", s.handle(s.handleListGroupsForUser))
	r.With(reqctx.Op("KeystoneListProjectsForUser"), self("iam:projects:listForUser")).Get("/v3/users/{user_id}/projects", s.handle(s.handleListProjectsForUser))

	r.With(reqctx.Op("KeystoneCreateGroup"), act("iam:groups:create")).Post("/v3/groups", s.handle(s.handleCreateGroup))
	r.With(reqctx.Op("KeystoneListGroups"), act("iam:groups:list")).Get("/v3/groups", s.handle(s.handleListGroups))
	r.With(reqctx.Op("KeystoneShowGroup"), act("iam:groups:get")).Get("/v3/groups/{group_id}", s.handle(s.handleShowGroup))
	r.With(reqctx.Op("KeystoneUpdateGroup"), act("iam:groups:update")).Patch("/v3/groups/{group_id}", s.handle(s.handleUpdateGroup))
	r.With(reqctx.Op("KeystoneDeleteGroup"), act("iam:groups:delete")).Delete("/v3/groups/{group_id}", s.handle(s.handleDeleteGroup))
	r.With(reqctx.Op("KeystoneListUsersForGroupByAdmin"), act("iam:groups:listUsers")).Get("/v3/groups/{group_id}/users", s.handle(s.handleListUsersInGroup))
	r.With(reqctx.Op("KeystoneAddUserToGroup"), act("iam:groups:addUser")).Put("/v3/groups/{group_id}/users/{user_id}", s.handle(s.handleAddUserToGroup))
	r.With(reqctx.Op("KeystoneCheckUserInGroup"), act("iam:groups:checkUser")).Head("/v3/groups/{group_id}/users/{user_id}", s.handle(s.handleCheckUserInGroup))
	r.With(reqctx.Op("KeystoneRemoveUserFromGroup"), act("iam:groups:removeUser")).Delete("/v3/groups/{group_id}/users/{user_id}", s.handle(s.handleRemoveUserFromGroup))

	// A user's own keys need no permission, so the handlers check once
	// they know whose key it is.
	r.With(reqctx.Op("CreatePermanentAccessKey"), authz.DeferActions("iam::createAccessKey")).Post("/v3.0/OS-CREDENTIAL/credentials", s.handle(s.handleCreateCredential))
	// Temporary credentials for oneself need no permission; assuming an
	// agency is checked in the handler (iam:tokens:assume).
	r.With(reqctx.Op("CreateTemporaryAccessKey"), authz.DeferActions("iam:tokens:assume")).Post("/v3.0/OS-CREDENTIAL/securitytokens", s.handle(s.handleCreateSecurityToken))
	r.With(reqctx.Op("ListPermanentAccessKeys"), authz.DeferActions("iam::listAccessKeys")).Get("/v3.0/OS-CREDENTIAL/credentials", s.handle(s.handleListCredentials))
	r.With(reqctx.Op("ShowPermanentAccessKey"), authz.DeferActions("iam::getAccessKey")).Get("/v3.0/OS-CREDENTIAL/credentials/{access_key}", s.handle(s.handleShowCredential))
	r.With(reqctx.Op("UpdatePermanentAccessKey"), authz.DeferActions("iam::updateAccessKey")).Put("/v3.0/OS-CREDENTIAL/credentials/{access_key}", s.handle(s.handleUpdateCredential))
	r.With(reqctx.Op("DeletePermanentAccessKey"), authz.DeferActions("iam::deleteAccessKey")).Delete("/v3.0/OS-CREDENTIAL/credentials/{access_key}", s.handle(s.handleDeleteCredential))
}

// roleRoutes registers the classic permission operations.
func (s *Service) roleRoutes(r chi.Router) {
	act := authz.Action
	r.With(reqctx.Op("KeystoneListPermissions"), act("iam:roles:list")).Get("/v3/roles", s.handle(s.handleListRoles))
	r.With(reqctx.Op("KeystoneShowPermission"), act("iam:roles:get")).Get("/v3/roles/{role_id}", s.handle(s.handleShowRole))

	r.With(reqctx.Op("CreateCloudServiceCustomPolicy"), act("iam:roles:create")).Post("/v3.0/OS-ROLE/roles", s.handle(createdRole(s.handleCreateCustomRole)))
	r.With(reqctx.Op("ListCustomPolicies"), act("iam:roles:list")).Get("/v3.0/OS-ROLE/roles", s.handle(s.handleListCustomRoles))
	r.With(reqctx.Op("ShowCustomPolicy"), act("iam:roles:get")).Get("/v3.0/OS-ROLE/roles/{role_id}", s.handle(s.handleShowCustomRole))
	r.With(reqctx.Op("UpdateCloudServiceCustomPolicy"), act("iam:roles:update")).Patch("/v3.0/OS-ROLE/roles/{role_id}", s.handle(s.handleUpdateCustomRole))
	r.With(reqctx.Op("DeleteCustomPolicy"), act("iam:roles:delete")).Delete("/v3.0/OS-ROLE/roles/{role_id}", s.handle(s.handleDeleteCustomRole))

	// Grants to groups, by scope: the actions are named <op>On<Scope>
	// for domains and projects, and plain for all projects.
	type scoped struct {
		prefix, scope, op, action string
	}
	for _, sc := range []scoped{
		{"/v3/domains/{domain_id}/groups/{group_id}/roles", scopeDomain, "Domain", "OnDomain"},
		{"/v3/projects/{project_id}/groups/{group_id}/roles", scopeProject, "Project", "OnProject"},
	} {
		r.With(reqctx.Op("KeystoneList"+sc.op+"PermissionsForGroup"), act("iam:groups:listRoles"+sc.action)).Get(sc.prefix, s.handle(s.listGranted(subjectGroup, sc.scope)))
		r.With(reqctx.Op("KeystoneAssociateGroupWith"+sc.op+"Permission"), act("iam:groups:grantRole"+sc.action)).Put(sc.prefix+"/{role_id}", s.handle(s.grant(subjectGroup, sc.scope)))
		r.With(reqctx.Op("KeystoneCheck"+sc.op+"PermissionForGroup"), act("iam:groups:checkRole"+sc.action)).Head(sc.prefix+"/{role_id}", s.handle(s.check(subjectGroup, sc.scope)))
		r.With(reqctx.Op("KeystoneRemove"+sc.op+"PermissionFromGroup"), act("iam:groups:revokeRole"+sc.action)).Delete(sc.prefix+"/{role_id}", s.handle(s.revoke(subjectGroup, sc.scope)))
	}
	const inherited = "/v3/OS-INHERIT/domains/{domain_id}/groups/{group_id}/roles"
	r.With(reqctx.Op("KeystoneListAllProjectPermissionsForGroup"), act("iam:groups:listRoles")).Get(inherited+"/inherited_to_projects", s.handle(s.listGranted(subjectGroup, scopeInherited)))
	r.With(reqctx.Op("UpdateDomainGroupInheritRole"), act("iam:groups:grantRole")).Put(inherited+"/{role_id}/inherited_to_projects", s.handle(s.grant(subjectGroup, scopeInherited)))
	r.With(reqctx.Op("KeystoneCheckroleForGroup"), act("iam:groups:checkRole")).Head(inherited+"/{role_id}/inherited_to_projects", s.handle(s.check(subjectGroup, scopeInherited)))
	r.With(reqctx.Op("DeleteDomainGroupInheritedRole"), act("iam:groups:revokeRole")).Delete(inherited+"/{role_id}/inherited_to_projects", s.handle(s.revoke(subjectGroup, scopeInherited)))

	const ep = "/v3.0/OS-PERMISSION/enterprise-projects/{enterprise_project_id}"
	r.With(reqctx.Op("ListRolesForGroupOnEnterpriseProject"), act("iam:groups:listRolesOnEnterpriseProject")).Get(ep+"/groups/{group_id}/roles", s.handle(s.listGranted(subjectGroup, scopeEP)))
	r.With(reqctx.Op("AssociateRoleToGroupOnEnterpriseProject"), act("iam:groups:grantRoleOnEnterpriseProject")).Put(ep+"/groups/{group_id}/roles/{role_id}", s.handle(s.grant(subjectGroup, scopeEP)))
	r.With(reqctx.Op("RevokeRoleFromGroupOnEnterpriseProject"), act("iam:groups:revokeRoleOnEnterpriseProject")).Delete(ep+"/groups/{group_id}/roles/{role_id}", s.handle(s.revoke(subjectGroup, scopeEP)))
	r.With(reqctx.Op("ListRolesForUserOnEnterpriseProject"), act("iam:users:listRolesOnEnterpriseProject")).Get(ep+"/users/{user_id}/roles", s.handle(s.listGranted(subjectUser, scopeEP)))
	r.With(reqctx.Op("AssociateRoleToUserOnEnterpriseProject"), act("iam:users:grantRoleOnEnterpriseProject")).Put(ep+"/users/{user_id}/roles/{role_id}", s.handle(s.grant(subjectUser, scopeEP)))
	r.With(reqctx.Op("RevokeRoleFromUserOnEnterpriseProject"), act("iam:users:revokeRoleOnEnterpriseProject")).Delete(ep+"/users/{user_id}/roles/{role_id}", s.handle(s.revoke(subjectUser, scopeEP)))
	r.With(reqctx.Op("ListGroupsForEnterpriseProject"), act("iam::listGroupsAssignedEnterpriseProject")).Get(ep+"/groups", s.handle(s.handleListEPGroups))
	r.With(reqctx.Op("ListUsersForEnterpriseProject"), act("iam::listUsersAssignedEnterpriseProject")).Get(ep+"/users", s.handle(s.handleListEPUsers))
	r.With(reqctx.Op("ListEnterpriseProjectsForGroup"), act("iam:groups:listAssignedEnterpriseProjects")).Get("/v3.0/OS-PERMISSION/groups/{group_id}/enterprise-projects", s.handle(s.listEPsOf(subjectGroup)))
	r.With(reqctx.Op("ListEnterpriseProjectsForUser"), act("iam:users:listAssignedEnterpriseProjects")).Get("/v3.0/OS-PERMISSION/users/{user_id}/enterprise-projects", s.handle(s.listEPsOf(subjectUser)))
	r.With(reqctx.Op("ShowDomainRoleAssignments"), act("iam::listRoleAssignments")).Get("/v3.0/OS-PERMISSION/role-assignments", s.handle(s.handleListRoleAssignments))
}

// The resources of IAM 5.0 operations, whose URNs name users, groups and
// policies (iam::<account>:user:<name>): found by the ID in the path. An
// operation that lists them acts on every one ("*"); a create or a rename
// is checked by its handler, on the name in the body. A path
// naming nothing that exists is checked on no particular resource, and
// the handler then answers that it does not exist.
func (s *Service) userResource(r *http.Request) (authz.Resource, bool) {
	return s.subjectResource(r.Context(), policyUser, chi.URLParam(r, "user_id"))
}

func (s *Service) groupResource(r *http.Request) (authz.Resource, bool) {
	return s.subjectResource(r.Context(), policyGroup, chi.URLParam(r, "group_id"))
}

// subjectResource is the user, group or agency with the given ID.
func (s *Service) subjectResource(ctx context.Context, sub policySubject, id string) (authz.Resource, bool) {
	var (
		name string
		err  error
	)
	switch sub.kind {
	case subjectUser:
		var u user
		u, err = s.users(ctx).Get(ctx, id)
		name = u.Name
	case subjectGroup:
		var g group
		g, err = s.groups(ctx).Get(ctx, id)
		name = g.Name
	case subjectAgency:
		var a agency
		a, err = s.agencies(ctx).Get(ctx, id)
		name = a.Path + a.Name
	}
	return authz.Resource{Type: sub.kind, Path: name}, err == nil
}

func (s *Service) policyResource(r *http.Request) (authz.Resource, bool) {
	ctx := r.Context()
	p, err := s.policies(ctx).Get(ctx, chi.URLParam(r, "policy_id"))
	return authz.Resource{Type: "policy", Path: p.Path + p.Name}, err == nil
}

// checkCreate reports whether the caller may create the user, group, policy
// or agency the body names, by its path and name. A body that does not
// decode (decodeErr) or gives no name is checked on every one, before the
// handler reports what is wrong with it.
func checkCreate(r *http.Request, action, typ, name string, decodeErr error) error {
	if decodeErr != nil {
		name = ""
	}
	return cmp.Or(authz.Check(r, action, authz.Resource{Type: typ, Path: cmp.Or(name, "*")}), decodeErr)
}

func (s *Service) v5Routes(r chi.Router) {
	act := authz.Action
	user, group, anyUser, anyGroup := s.userResource, s.groupResource, authz.Fixed("user", "*"), authz.Fixed("group", "*")

	r.With(reqctx.Op("CreateUserV5"), authz.DeferAction("iam:users:createUserV5")).Post("/v5/users", s.handle(s.handleCreateUserV5))
	r.With(reqctx.Op("ListUsersV5"), act("iam:users:listUsersV5", anyUser)).Get("/v5/users", s.handle(s.handleListUsersV5))
	r.With(reqctx.Op("ShowUserV5"), act("iam:users:getUserV5", user)).Get("/v5/users/{user_id}", s.handle(s.handleShowUserV5))
	r.With(reqctx.Op("UpdateUserV5"), authz.DeferAction("iam:users:updateUserV5")).Put("/v5/users/{user_id}", s.handle(s.handleUpdateUserV5))
	r.With(reqctx.Op("DeleteUserV5"), act("iam:users:deleteUserV5", user)).Delete("/v5/users/{user_id}", s.handle(s.handleDeleteUserV5))
	r.With(reqctx.Op("ShowUserLastLoginV5"), act("iam:users:showUserLastLoginV5", user)).Get("/v5/users/{user_id}/last-login", s.handle(s.handleShowUserLastLoginV5))
	r.With(reqctx.Op("CreateAccessKeyV5"), act("iam:credentials:createCredentialV5", user)).Post("/v5/users/{user_id}/access-keys", s.handle(s.handleCreateAccessKeyV5))
	r.With(reqctx.Op("ListAccessKeysV5"), act("iam:credentials:listCredentialsV5", user)).Get("/v5/users/{user_id}/access-keys", s.handle(s.handleListAccessKeysV5))
	r.With(reqctx.Op("UpdateAccessKeyV5"), act("iam:credentials:updateCredentialV5", user)).Put("/v5/users/{user_id}/access-keys/{access_key_id}", s.handle(s.handleUpdateAccessKeyV5))
	r.With(reqctx.Op("DeleteAccessKeyV5"), act("iam:credentials:deleteCredentialV5", user)).Delete("/v5/users/{user_id}/access-keys/{access_key_id}", s.handle(s.handleDeleteAccessKeyV5))
	r.With(reqctx.Op("ShowAccessKeyLastUsedV5"), act("iam:credentials:showAccessKeyLastUsedV5", user)).Get("/v5/users/{user_id}/access-keys/{access_key_id}/last-used", s.handle(s.handleShowAccessKeyLastUsedV5))

	r.With(reqctx.Op("CreateGroupV5"), authz.DeferAction("iam:groups:createGroupV5")).Post("/v5/groups", s.handle(s.handleCreateGroupV5))
	r.With(reqctx.Op("ListGroupsV5"), act("iam:groups:listGroupsV5", anyGroup)).Get("/v5/groups", s.handle(s.handleListGroupsV5))
	r.With(reqctx.Op("ShowGroupV5"), act("iam:groups:getGroupV5", group)).Get("/v5/groups/{group_id}", s.handle(s.handleShowGroupV5))
	r.With(reqctx.Op("UpdateGroupV5"), authz.DeferAction("iam:groups:updateGroupV5")).Put("/v5/groups/{group_id}", s.handle(s.handleUpdateGroupV5))
	r.With(reqctx.Op("DeleteGroupV5"), act("iam:groups:deleteGroupV5", group)).Delete("/v5/groups/{group_id}", s.handle(s.handleDeleteGroupV5))
	r.With(reqctx.Op("AddUserToGroupV5"), act("iam:permissions:addUserToGroupV5", group)).Post("/v5/groups/{group_id}/add-user", s.handle(s.v5Membership(true)))
	r.With(reqctx.Op("RemoveUserFromGroupV5"), act("iam:permissions:removeUserFromGroupV5", group)).Post("/v5/groups/{group_id}/remove-user", s.handle(s.v5Membership(false)))
}

func (s *Service) policyRoutes(r chi.Router) {
	act := authz.Action
	pol, anyPolicy := s.policyResource, authz.Fixed("policy", "*")

	r.With(reqctx.Op("CreatePolicyV5"), authz.DeferAction("iam:policies:createV5")).Post("/v5/policies", s.handle(s.handleCreatePolicyV5))
	r.With(reqctx.Op("ListPoliciesV5"), act("iam:policies:listV5", anyPolicy)).Get("/v5/policies", s.handle(s.handleListPoliciesV5))
	r.With(reqctx.Op("GetPolicyV5"), act("iam:policies:getV5", pol)).Get("/v5/policies/{policy_id}", s.handle(s.handleGetPolicyV5))
	r.With(reqctx.Op("UpdatePolicyV5"), act("iam:policies:updateV5", pol)).Put("/v5/policies/{policy_id}", s.handle(s.handleUpdatePolicyV5))
	r.With(reqctx.Op("DeletePolicyV5"), act("iam:policies:deleteV5", pol)).Delete("/v5/policies/{policy_id}", s.handle(s.handleDeletePolicyV5))

	r.With(reqctx.Op("CreatePolicyVersionV5"), act("iam:policies:createVersionV5", pol)).Post("/v5/policies/{policy_id}/versions", s.handle(s.handleCreatePolicyVersionV5))
	r.With(reqctx.Op("ListPolicyVersionsV5"), act("iam:policies:listVersionsV5", pol)).Get("/v5/policies/{policy_id}/versions", s.handle(s.handleListPolicyVersionsV5))
	r.With(reqctx.Op("GetPolicyVersionV5"), act("iam:policies:getVersionV5", pol)).Get("/v5/policies/{policy_id}/versions/{version_id}", s.handle(s.handleGetPolicyVersionV5))
	r.With(reqctx.Op("DeletePolicyVersionV5"), act("iam:policies:deleteVersionV5", pol)).Delete("/v5/policies/{policy_id}/versions/{version_id}", s.handle(s.handleDeletePolicyVersionV5))
	r.With(reqctx.Op("SetDefaultPolicyVersionV5"), act("iam:policies:setDefaultVersionV5", pol)).Post("/v5/policies/{policy_id}/versions/{version_id}/set-default", s.handle(s.handleSetDefaultPolicyVersionV5))

	// Attaching acts on the user, group or agency the body names: the
	// handler checks it there.
	r.With(reqctx.Op("AttachUserPolicyV5"), authz.DeferAction("iam:users:attachPolicyV5")).Post("/v5/policies/{policy_id}/attach-user", s.handle(s.attach("iam:users:attachPolicyV5", policyUser, true)))
	r.With(reqctx.Op("DetachUserPolicyV5"), authz.DeferAction("iam:users:detachPolicyV5")).Post("/v5/policies/{policy_id}/detach-user", s.handle(s.attach("iam:users:detachPolicyV5", policyUser, false)))
	r.With(reqctx.Op("AttachGroupPolicyV5"), authz.DeferAction("iam:groups:attachPolicyV5")).Post("/v5/policies/{policy_id}/attach-group", s.handle(s.attach("iam:groups:attachPolicyV5", policyGroup, true)))
	r.With(reqctx.Op("DetachGroupPolicyV5"), authz.DeferAction("iam:groups:detachPolicyV5")).Post("/v5/policies/{policy_id}/detach-group", s.handle(s.attach("iam:groups:detachPolicyV5", policyGroup, false)))
	r.With(reqctx.Op("ListEntitiesForPolicyV5"), act("iam:policies:listEntitiesV5", pol)).Get("/v5/policies/{policy_id}/attached-entities", s.handle(s.handleListEntitiesForPolicyV5))
	r.With(reqctx.Op("ListAttachedUserPoliciesV5"), act("iam:users:listAttachedPoliciesV5", s.userResource)).Get("/v5/users/{user_id}/attached-policies", s.handle(s.listAttached(policyUser)))
	r.With(reqctx.Op("ListAttachedGroupPoliciesV5"), act("iam:groups:listAttachedPoliciesV5", s.groupResource)).Get("/v5/groups/{group_id}/attached-policies", s.handle(s.listAttached(policyGroup)))
	r.With(reqctx.Op("AttachAgencyPolicyV5"), authz.DeferAction("iam:agencies:attachPolicyV5")).Post("/v5/policies/{policy_id}/attach-agency", s.handle(s.attach("iam:agencies:attachPolicyV5", policyAgency, true)))
	r.With(reqctx.Op("DetachAgencyPolicyV5"), authz.DeferAction("iam:agencies:detachPolicyV5")).Post("/v5/policies/{policy_id}/detach-agency", s.handle(s.attach("iam:agencies:detachPolicyV5", policyAgency, false)))
	r.With(reqctx.Op("ListAttachedAgencyPoliciesV5"), act("iam:agencies:listAttachedPoliciesV5", s.agencyResource)).Get("/v5/agencies/{agency_id}/attached-policies", s.handle(s.listAttached(policyAgency)))
}

// classicAgencyRoutes are classic IAM's agencies and their grants
// (agencies.go).
func (s *Service) classicAgencyRoutes(r chi.Router) {
	act := authz.Action
	const agencies = "/v3.0/OS-AGENCY/agencies"
	r.With(reqctx.Op("CreateAgency"), act("iam:agencies:create")).Post(agencies, s.handle(s.handleCreateAgency))
	r.With(reqctx.Op("ListAgencies"), act("iam:agencies:list")).Get(agencies, s.handle(s.handleListAgencies))
	r.With(reqctx.Op("ShowAgency"), act("iam:agencies:get")).Get(agencies+"/{agency_id}", s.handle(s.handleShowAgency))
	r.With(reqctx.Op("UpdateAgency"), act("iam:agencies:update")).Put(agencies+"/{agency_id}", s.handle(s.handleUpdateAgency))
	r.With(reqctx.Op("DeleteAgency"), act("iam:agencies:delete")).Delete(agencies+"/{agency_id}", s.handle(s.handleDeleteAgency))

	type scoped struct {
		prefix, scope, op, action string
	}
	for _, sc := range []scoped{
		{"/v3.0/OS-AGENCY/domains/{domain_id}/agencies/{agency_id}/roles", scopeDomain, "Domain", "OnDomain"},
		{"/v3.0/OS-AGENCY/projects/{project_id}/agencies/{agency_id}/roles", scopeProject, "Project", "OnProject"},
	} {
		r.With(reqctx.Op("List"+sc.op+"PermissionsForAgency"), act("iam:agencies:listRoles"+sc.action)).Get(sc.prefix, s.handle(s.listGranted(subjectAgency, sc.scope)))
		r.With(reqctx.Op("AssociateAgencyWith"+sc.op+"Permission"), act("iam:agencies:grantRole"+sc.action)).Put(sc.prefix+"/{role_id}", s.handle(s.grant(subjectAgency, sc.scope)))
		r.With(reqctx.Op("Check"+sc.op+"PermissionForAgency"), act("iam:agencies:checkRole"+sc.action)).Head(sc.prefix+"/{role_id}", s.handle(s.check(subjectAgency, sc.scope)))
		r.With(reqctx.Op("Remove"+sc.op+"PermissionFromAgency"), act("iam:agencies:revokeRole"+sc.action)).Delete(sc.prefix+"/{role_id}", s.handle(s.revoke(subjectAgency, sc.scope)))
	}
	const inherited = "/v3.0/OS-INHERIT/domains/{domain_id}/agencies/{agency_id}/roles"
	r.With(reqctx.Op("ListAllProjectsPermissionsForAgency"), act("iam:agencies:listRoles")).Get(inherited+"/inherited_to_projects", s.handle(s.listGranted(subjectAgency, scopeInherited)))
	r.With(reqctx.Op("AssociateAgencyWithAllProjectsPermission"), act("iam:agencies:grantRole")).Put(inherited+"/{role_id}/inherited_to_projects", s.handle(s.grant(subjectAgency, scopeInherited)))
	r.With(reqctx.Op("CheckAllProjectsPermissionForAgency"), act("iam:agencies:checkRole")).Head(inherited+"/{role_id}/inherited_to_projects", s.handle(s.check(subjectAgency, scopeInherited)))
	r.With(reqctx.Op("RemoveAllProjectsPermissionFromAgency"), act("iam:agencies:revokeRole")).Delete(inherited+"/{role_id}/inherited_to_projects", s.handle(s.revoke(subjectAgency, scopeInherited)))

	// The enterprise-project grants name their agencies in the body.
	const ep = "/v3.0/OS-PERMISSION/subjects/agency/scopes/enterprise-project/role-assignments"
	r.With(reqctx.Op("AssociateRoleToAgencyOnEnterpriseProject"), act("iam:agencies:grantRoleOnEnterpriseProject")).Put(ep, s.handle(s.agencyEPGrants(true)))
	r.With(reqctx.Op("RevokeRoleFromAgencyOnEnterpriseProject"), act("iam:agencies:revokeRoleOnEnterpriseProject")).Delete(ep, s.handle(s.agencyEPGrants(false)))
}

func (s *Service) v5AgencyRoutes(r chi.Router) {
	act := authz.Action
	agency, anyAgency := s.agencyResource, authz.Fixed("agency", "*")
	r.With(reqctx.Op("CreateAgencyV5"), authz.DeferAction("iam:agencies:createV5")).Post("/v5/agencies", s.handle(s.handleCreateAgencyV5))
	r.With(reqctx.Op("ListAgenciesV5"), act("iam:agencies:listV5", anyAgency)).Get("/v5/agencies", s.handle(s.handleListAgenciesV5))
	r.With(reqctx.Op("GetAgencyV5"), act("iam:agencies:getV5", agency)).Get("/v5/agencies/{agency_id}", s.handle(s.handleGetAgencyV5))
	r.With(reqctx.Op("UpdateAgencyV5"), act("iam:agencies:updateV5", agency)).Put("/v5/agencies/{agency_id}", s.handle(s.handleUpdateAgencyV5))
	r.With(reqctx.Op("DeleteAgencyV5"), act("iam:agencies:deleteV5", agency)).Delete("/v5/agencies/{agency_id}", s.handle(s.handleDeleteAgencyV5))
	r.With(reqctx.Op("UpdateTrustPolicyV5"), act("iam:agencies:updateTrustPolicyV5", agency)).Put("/v5/agencies/{agency_id}/trust-policy", s.handle(s.handleUpdateTrustPolicyV5))
	r.With(reqctx.Op("CreateServiceLinkedAgencyV5"), authz.DeferAction("iam:agencies:createServiceLinkedAgencyV5")).Put("/v5/service-linked-agencies", s.handle(s.handleCreateServiceLinkedAgencyV5))
	r.With(reqctx.Op("DeleteServiceLinkedAgencyV5"), act("iam:agencies:deleteServiceLinkedAgencyV5", agency)).Delete("/v5/service-linked-agencies/{agency_id}", s.handle(s.handleDeleteServiceLinkedAgencyV5))
	r.With(reqctx.Op("GetServiceLinkedAgencyDeletionStatusV5"), act("iam:agencies:getServiceLinkedAgencyDeletionStatusV5", anyAgency)).Get("/v5/service-linked-agencies/deletion-task/{deletion_task_id}", s.handle(s.handleGetDeletionTaskV5))
}

func (s *Service) agencyResource(r *http.Request) (authz.Resource, bool) {
	return s.subjectResource(r.Context(), policyAgency, chi.URLParam(r, "agency_id"))
}

// authorizeOwn checks action unless the caller is ownerID: IAM users
// manage their own access keys without permission (api-iam
// OS-CREDENTIAL pages, "Authorization Information").
func (s *Service) authorizeOwn(r *http.Request, ownerID, action string) error {
	if authz.IsCaller(r, ownerID) {
		return nil
	}
	return authz.Check(r, action)
}
