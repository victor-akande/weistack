package actions

// The traces of the identity services: IAM (classic and 5.0), STS and
// EPS. The names and resource types are those of Huawei's CTS tables for
// IAM (usermanual-iam iam_01_0012 for classic IAM, usermanual-iam5
// iam_01_1177 for IAM 5.0 and STS) and EPS (usermanual-em em_eps_08_0004),
// copied exactly: classic IAM writes "Policy" for custom-policy writes and
// "policy" for reads, and IAM 5.0 writes "AccessKey".
//
// Operations Huawei does not list are Derived, named after the operation
// in lower camel case: the reads it does not list (keystoneListAuthDomains,
// the agency grant checks, listEntitiesForPolicyV5, EPS's list), the
// classic group grants on projects and on all projects, the agency grants
// on enterprise projects, IAM 5.0's updatePolicyV5, and rescoping a token
// (createTokenByToken, after createTokenByPwd and createTokenByMfa).
//
// Passwords, MFA codes, secret keys and security tokens are hidden by the
// global secret names (password, original_password, token_code, secret,
// securitytoken, secret_access_key, security_token); access key IDs are
// kept, as Huawei keeps them. The paths below add what those names miss.

// tokenSecrets are the bearer secrets a token or temporary-credential
// request can carry in its body: the token it rescopes or exchanges
// (auth.identity.token.id) and a password login's MFA passcode
// (auth.identity.totp.user.passcode). Every method's operation hides
// both, since a body can carry another method's fields too.
var tokenSecrets = []string{
	"request.auth.identity.token.id",
	"request.auth.identity.totp.user.passcode",
}

func init() {
	registerTraces([]Trace{
		// IAM.
		{Service: "iam", Operation: "KeystoneListAuthDomains", Name: "keystoneListAuthDomains", Resource: "domain", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "KeystoneListAuthProjects", Name: "listProjectsForUser", Resource: "projects", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneListProjects", Name: "listProjects", Resource: "projects", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneShowProject", Name: "showProject", Resource: "project", ReadOnly: true},
		{Service: "iam", Operation: "ShowDomainQuota", Name: "showDomainQuota", Resource: "quota", ReadOnly: true},
		{Service: "iam", Operation: "ShowProjectQuota", Name: "showProjectQuota", Resource: "project", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneCreateUserToken", Name: "createTokenByPwd", Resource: "token", Secrets: tokenSecrets},
		// A token request names its operation by its methods, as the SDK's
		// KeystoneCreateUserTokenByPasswordAndMfa and KeystoneCreateScopedToken
		// do. Huawei lists no trace for rescoping a token.
		{Service: "iam", Operation: "KeystoneCreateUserTokenByPasswordAndMfa", Name: "createTokenByMfa", Resource: "token", Secrets: tokenSecrets},
		{Service: "iam", Operation: "KeystoneCreateScopedToken", Name: "createTokenByToken", Resource: "token", Secrets: tokenSecrets, Source: Derived},
		{Service: "iam", Operation: "KeystoneValidateToken", Name: "verifyToken", Resource: "token", ReadOnly: true},
		{Service: "iam", Operation: "CreateUser", Name: "createUser", Resource: "user"},
		{Service: "iam", Operation: "ShowUser", Name: "showUser", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "UpdateUser", Name: "updateUser", Resource: "user"},
		{Service: "iam", Operation: "UpdateUserInformation", Name: "updateUser", Resource: "user"},
		{Service: "iam", Operation: "ShowUserLoginProtect", Name: "showLoginProtect", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "UpdateLoginProtect", Name: "modifyLoginProtect", Resource: "user"},
		{Service: "iam", Operation: "KeystoneCreateUser", Name: "createUser", Resource: "user"},
		{Service: "iam", Operation: "KeystoneListUsers", Name: "listUsers", Resource: "users", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneShowUser", Name: "showUser", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneUpdateUserByAdmin", Name: "updateUser", Resource: "user"},
		{Service: "iam", Operation: "KeystoneDeleteUser", Name: "deleteUser", Resource: "user"},
		{Service: "iam", Operation: "KeystoneUpdateUserPassword", Name: "updateUserPwd", Resource: "user"},
		{Service: "iam", Operation: "KeystoneListGroupsForUser", Name: "listGroupsForUser", Resource: "groups", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneListProjectsForUser", Name: "listProjectsForUser", Resource: "projects", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneCreateGroup", Name: "createGroup", Resource: "userGroup"},
		{Service: "iam", Operation: "KeystoneListGroups", Name: "listGroups", Resource: "group", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneShowGroup", Name: "showGroup", Resource: "group", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneUpdateGroup", Name: "updateGroup", Resource: "userGroup"},
		{Service: "iam", Operation: "KeystoneDeleteGroup", Name: "deleteGroup", Resource: "userGroup"},
		{Service: "iam", Operation: "KeystoneListUsersForGroupByAdmin", Name: "listUsersForGroup", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneAddUserToGroup", Name: "addUserToGroup", Resource: "userGroup"},
		{Service: "iam", Operation: "KeystoneCheckUserInGroup", Name: "checkUserInGroup", Resource: "users", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneRemoveUserFromGroup", Name: "removeUserFromGroup", Resource: "userGroup"},
		{Service: "iam", Operation: "CreatePermanentAccessKey", Name: "createCredential", Resource: "credential"},
		{Service: "iam", Operation: "CreateTemporaryAccessKey", Name: "createV3SecurityTokenByToken", Resource: "securityToken", Secrets: tokenSecrets},
		// The assume_role method: the SDK's CreateTemporaryAccessKeyByAgency.
		{Service: "iam", Operation: "CreateTemporaryAccessKeyByAgency", Name: "createV3SecurityTokenByAssumeRole", Resource: "securityToken", Secrets: tokenSecrets},
		{Service: "iam", Operation: "ListPermanentAccessKeys", Name: "listCredentials", Resource: "credentials", ReadOnly: true},
		{Service: "iam", Operation: "ShowPermanentAccessKey", Name: "showCredential", Resource: "credential", ReadOnly: true},
		{Service: "iam", Operation: "UpdatePermanentAccessKey", Name: "updateCredential", Resource: "credential"},
		{Service: "iam", Operation: "DeletePermanentAccessKey", Name: "deleteCredential", Resource: "credential"},
		{Service: "iam", Operation: "KeystoneListPermissions", Name: "listRoles", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneShowPermission", Name: "showRole", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "CreateCloudServiceCustomPolicy", Name: "createRole", Resource: "Policy"},
		{Service: "iam", Operation: "ListCustomPolicies", Name: "listRoles", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "ShowCustomPolicy", Name: "showRole", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "UpdateCloudServiceCustomPolicy", Name: "updateRole", Resource: "Policy"},
		{Service: "iam", Operation: "DeleteCustomPolicy", Name: "deleteRole", Resource: "Policy"},
		{Service: "iam", Operation: "KeystoneListDomainPermissionsForGroup", Name: "listDomainPermissionsForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneAssociateGroupWithDomainPermission", Name: "createAssignment", Resource: "assignment"},
		{Service: "iam", Operation: "KeystoneCheckDomainPermissionForGroup", Name: "checkDomainPermissionForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneRemoveDomainPermissionFromGroup", Name: "deleteAssignment", Resource: "assignment"},
		{Service: "iam", Operation: "KeystoneListProjectPermissionsForGroup", Name: "listProjectPermissionsForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneAssociateGroupWithProjectPermission", Name: "keystoneAssociateGroupWithProjectPermission", Resource: "assignment", Source: Derived},
		{Service: "iam", Operation: "KeystoneCheckProjectPermissionForGroup", Name: "checkProjectPermissionForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "KeystoneRemoveProjectPermissionFromGroup", Name: "keystoneRemoveProjectPermissionFromGroup", Resource: "assignment", Source: Derived},
		{Service: "iam", Operation: "KeystoneListAllProjectPermissionsForGroup", Name: "listAllProjectPermissionsForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "UpdateDomainGroupInheritRole", Name: "updateDomainGroupInheritRole", Resource: "assignment", Source: Derived},
		{Service: "iam", Operation: "KeystoneCheckroleForGroup", Name: "checkroleForGroup", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "DeleteDomainGroupInheritedRole", Name: "deleteDomainGroupInheritedRole", Resource: "assignment", Source: Derived},
		{Service: "iam", Operation: "ListRolesForGroupOnEnterpriseProject", Name: "listRolesForGroupOnEnterpriseProject", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "AssociateRoleToGroupOnEnterpriseProject", Name: "updateRoleFromGroupOnEnterpriseProject", Resource: "enterpriseProject"},
		{Service: "iam", Operation: "RevokeRoleFromGroupOnEnterpriseProject", Name: "updateRoleFromGroupOnEnterpriseProject", Resource: "enterpriseProject"},
		{Service: "iam", Operation: "ListRolesForUserOnEnterpriseProject", Name: "listRolesForUserOnEnterpriseProject", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "AssociateRoleToUserOnEnterpriseProject", Name: "grantRoleToUserOnEnterpriseProject", Resource: "assignment"},
		{Service: "iam", Operation: "RevokeRoleFromUserOnEnterpriseProject", Name: "revokeRoleFromUserOnEnterpriseProject", Resource: "enterpriseProject"},
		{Service: "iam", Operation: "ListGroupsForEnterpriseProject", Name: "listGroupsOnEnterpriseProject", Resource: "groups", ReadOnly: true},
		{Service: "iam", Operation: "ListUsersForEnterpriseProject", Name: "listUsersOnEnterpriseProject", Resource: "users", ReadOnly: true},
		{Service: "iam", Operation: "ListEnterpriseProjectsForGroup", Name: "listEnterpriseProjectsForGroup", Resource: "enterpriseProjects", ReadOnly: true},
		{Service: "iam", Operation: "ListEnterpriseProjectsForUser", Name: "listEnterpriseProjectsForUser", Resource: "enterpriseProjects", ReadOnly: true},
		{Service: "iam", Operation: "ShowDomainRoleAssignments", Name: "showAssignment", Resource: "assignment", ReadOnly: true},
		{Service: "iam", Operation: "CreateAgency", Name: "createAgency", Resource: "agency"},
		{Service: "iam", Operation: "ListAgencies", Name: "listAgencies", Resource: "agencies", ReadOnly: true},
		{Service: "iam", Operation: "ShowAgency", Name: "showAgency", Resource: "agency", ReadOnly: true},
		{Service: "iam", Operation: "UpdateAgency", Name: "updateAgency", Resource: "agency"},
		{Service: "iam", Operation: "DeleteAgency", Name: "deleteAgency", Resource: "agency"},
		{Service: "iam", Operation: "ListDomainPermissionsForAgency", Name: "listDomainPermissionsForAgency", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "AssociateAgencyWithDomainPermission", Name: "assignRoleToAgencyOnDomain", Resource: "roleAgencyDomain"},
		{Service: "iam", Operation: "CheckDomainPermissionForAgency", Name: "checkDomainPermissionForAgency", Resource: "policies", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "RemoveDomainPermissionFromAgency", Name: "unassignRoleToAgencyOnDomain", Resource: "roleAgencyDomain"},
		{Service: "iam", Operation: "ListProjectPermissionsForAgency", Name: "listProjectPermissionsForAgency", Resource: "policies", ReadOnly: true},
		{Service: "iam", Operation: "AssociateAgencyWithProjectPermission", Name: "assignRoleToAgencyOnProject", Resource: "roleAgencyProject"},
		{Service: "iam", Operation: "CheckProjectPermissionForAgency", Name: "checkProjectPermissionForAgency", Resource: "policies", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "RemoveProjectPermissionFromAgency", Name: "unassignRoleToAgencyOnProject", Resource: "roleAgencyProject"},
		{Service: "iam", Operation: "ListAllProjectsPermissionsForAgency", Name: "listAllProjectsPermissionsForAgency", Resource: "policies", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "AssociateAgencyWithAllProjectsPermission", Name: "updateAgencyInheritedGrants", Resource: "agency"},
		{Service: "iam", Operation: "CheckAllProjectsPermissionForAgency", Name: "checkAllProjectsPermissionForAgency", Resource: "policies", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "RemoveAllProjectsPermissionFromAgency", Name: "deleteAgencyInheritedGrants", Resource: "agency"},
		{Service: "iam", Operation: "AssociateRoleToAgencyOnEnterpriseProject", Name: "associateRoleToAgencyOnEnterpriseProject", Resource: "enterpriseProject", Source: Derived},
		{Service: "iam", Operation: "RevokeRoleFromAgencyOnEnterpriseProject", Name: "revokeRoleFromAgencyOnEnterpriseProject", Resource: "enterpriseProject", Source: Derived},
		{Service: "iam", Operation: "CreateUserV5", Name: "createUserV5", Resource: "user"},
		{Service: "iam", Operation: "ListUsersV5", Name: "listUsersV5", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "ShowUserV5", Name: "showUserV5", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "UpdateUserV5", Name: "updateUserV5", Resource: "user"},
		{Service: "iam", Operation: "DeleteUserV5", Name: "deleteUserV5", Resource: "user"},
		{Service: "iam", Operation: "ShowUserLastLoginV5", Name: "showUserLastLoginV5", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "CreateAccessKeyV5", Name: "createAccessKeyV5", Resource: "AccessKey"},
		{Service: "iam", Operation: "ListAccessKeysV5", Name: "listAccessKeysV5", Resource: "AccessKey", ReadOnly: true},
		{Service: "iam", Operation: "UpdateAccessKeyV5", Name: "updateAccessKeyV5", Resource: "AccessKey"},
		{Service: "iam", Operation: "DeleteAccessKeyV5", Name: "deleteAccessKeyV5", Resource: "AccessKey"},
		{Service: "iam", Operation: "ShowAccessKeyLastUsedV5", Name: "showAccessKeyLastUsedV5", Resource: "AccessKey", ReadOnly: true},
		{Service: "iam", Operation: "CreateGroupV5", Name: "createGroupV5", Resource: "group"},
		{Service: "iam", Operation: "ListGroupsV5", Name: "listGroupsV5", Resource: "group", ReadOnly: true},
		{Service: "iam", Operation: "ShowGroupV5", Name: "showGroupV5", Resource: "group", ReadOnly: true},
		{Service: "iam", Operation: "UpdateGroupV5", Name: "updateGroupV5", Resource: "group"},
		{Service: "iam", Operation: "DeleteGroupV5", Name: "deleteGroupV5", Resource: "group"},
		{Service: "iam", Operation: "AddUserToGroupV5", Name: "addUserToGroupV5", Resource: "group"},
		{Service: "iam", Operation: "RemoveUserFromGroupV5", Name: "removeUserFromGroupV5", Resource: "group"},
		{Service: "iam", Operation: "CreatePolicyV5", Name: "createPolicyV5", Resource: "policy"},
		{Service: "iam", Operation: "ListPoliciesV5", Name: "listPoliciesV5", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "GetPolicyV5", Name: "getPolicyV5", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "UpdatePolicyV5", Name: "updatePolicyV5", Resource: "policy", Source: Derived},
		{Service: "iam", Operation: "DeletePolicyV5", Name: "deletePolicyV5", Resource: "policy"},
		{Service: "iam", Operation: "CreatePolicyVersionV5", Name: "createPolicyVersionV5", Resource: "policy"},
		{Service: "iam", Operation: "ListPolicyVersionsV5", Name: "listPolicyVersionsV5", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "GetPolicyVersionV5", Name: "getPolicyVersionV5", Resource: "policy", ReadOnly: true},
		{Service: "iam", Operation: "DeletePolicyVersionV5", Name: "deletePolicyVersionV5", Resource: "policy"},
		{Service: "iam", Operation: "SetDefaultPolicyVersionV5", Name: "setDefaultPolicyVersionV5", Resource: "policy"},
		{Service: "iam", Operation: "AttachUserPolicyV5", Name: "attachUserPolicyV5", Resource: "user"},
		{Service: "iam", Operation: "DetachUserPolicyV5", Name: "detachUserPolicyV5", Resource: "user"},
		{Service: "iam", Operation: "AttachGroupPolicyV5", Name: "attachGroupPolicyV5", Resource: "group"},
		{Service: "iam", Operation: "DetachGroupPolicyV5", Name: "detachGroupPolicyV5", Resource: "group"},
		{Service: "iam", Operation: "AttachAgencyPolicyV5", Name: "attachAgencyPolicyV5", Resource: "agency"},
		{Service: "iam", Operation: "DetachAgencyPolicyV5", Name: "detachAgencyPolicyV5", Resource: "agency"},
		{Service: "iam", Operation: "ListEntitiesForPolicyV5", Name: "listEntitiesForPolicyV5", Resource: "policy", Source: Derived, ReadOnly: true},
		{Service: "iam", Operation: "ListAttachedUserPoliciesV5", Name: "listAttachedUserPoliciesV5", Resource: "user", ReadOnly: true},
		{Service: "iam", Operation: "ListAttachedGroupPoliciesV5", Name: "listAttachedGroupPoliciesV5", Resource: "group", ReadOnly: true},
		{Service: "iam", Operation: "ListAttachedAgencyPoliciesV5", Name: "listAttachedAgencyPoliciesV5", Resource: "agency", ReadOnly: true},
		{Service: "iam", Operation: "CreateAgencyV5", Name: "createAgencyV5", Resource: "agency"},
		{Service: "iam", Operation: "ListAgenciesV5", Name: "listAgenciesV5", Resource: "agency", ReadOnly: true},
		{Service: "iam", Operation: "GetAgencyV5", Name: "getAgencyV5", Resource: "agency", ReadOnly: true},
		{Service: "iam", Operation: "UpdateAgencyV5", Name: "updateAgencyV5", Resource: "agency"},
		{Service: "iam", Operation: "DeleteAgencyV5", Name: "deleteAgencyV5", Resource: "agency"},
		{Service: "iam", Operation: "UpdateTrustPolicyV5", Name: "updateTrustPolicyV5", Resource: "agency"},
		{Service: "iam", Operation: "CreateServiceLinkedAgencyV5", Name: "createServiceLinkedAgencyV5", Resource: "agency"},
		{Service: "iam", Operation: "DeleteServiceLinkedAgencyV5", Name: "deleteServiceLinkedAgencyV5", Resource: "agency"},
		{Service: "iam", Operation: "GetServiceLinkedAgencyDeletionStatusV5", Name: "getServiceLinkedAgencyDeletionStatusV5", Resource: "agency", ReadOnly: true},

		// STS, in the IAM 5.0 table.
		{Service: "sts", Operation: "AssumeAgency", Name: "agencyAssume", Resource: "agency"},
		{Service: "sts", Operation: "GetCallerIdentity", Name: "callerIdentity", Resource: "identity", ReadOnly: true},
		{Service: "sts", Operation: "DecodeAuthorizationMessage", Name: "decodeAuthorizationMessage", Resource: "authorizationMessage", ReadOnly: true},

		// EPS: Huawei lists only writes, which WeiStack does not serve.
		{Service: "eps", Operation: "ListEnterpriseProject", Name: "listEnterpriseProject", Resource: "enterpriseProject", Source: Derived, ReadOnly: true},
	}...)
}
