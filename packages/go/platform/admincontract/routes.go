package admincontract

// Routes is the complete declaration of registered management endpoints, in
// registration order. IDs match the handler names used by the gin dispatch
// map; Intents in intents.go reference these IDs.
var Routes = []Route{
	// 租户管理（平台级，不经过租户过滤）
	route("createTenant", MethodPost, "/api/v1/tenants", ScopePlatform, ""),
	route("listTenants", MethodGet, "/api/v1/tenants", ScopePlatform, ""),
	route("getTenant", MethodGet, "/api/v1/tenants/:id", ScopePlatform, ""),
	route("updateTenant", MethodPatch, "/api/v1/tenants/:id", ScopePlatform, ""),
	route("deleteTenant", MethodDelete, "/api/v1/tenants/:id", ScopePlatform, ""),
	route("getTenantConfig", MethodGet, "/api/v1/tenants/:id/config", ScopePlatform, ""),
	route("updateTenantConfig", MethodPut, "/api/v1/tenants/:id/config", ScopePlatform, ""),
	// 租户自助配置：只作用于当前租户，和平台级 tenants/:id 路由分开鉴权。
	route("getOwnTenantConfig", MethodGet, "/api/v1/tenants/me/config", ScopeTenant, ""),
	route("updateOwnTenantConfig", MethodPut, "/api/v1/tenants/me/config", ScopeTenant, "POLICY_SAVE"),
	// 品牌草稿只对管理端可见；公开端点仍由 auth-service 的 published 视图提供。
	route("getOwnBranding", MethodGet, "/api/v1/tenants/me/branding", ScopeTenant, ""),
	route("saveBrandingDraft", MethodPut, "/api/v1/tenants/me/branding", ScopeTenant, "BRANDING_SAVE"),
	route("publishBranding", MethodPost, "/api/v1/tenants/me/branding/publish", ScopeTenant, "BRANDING_PUBLISH"),

	// 组织管理（租户级）
	route("createOrg", MethodPost, "/api/v1/orgs", ScopeTenant, "ORG_CREATE"),
	route("listOrgs", MethodGet, "/api/v1/orgs", ScopeTenant, ""),
	route("getOrg", MethodGet, "/api/v1/orgs/:id", ScopeTenant, ""),
	route("moveOrg", MethodPatch, "/api/v1/orgs/:id/move", ScopeTenant, ""),
	route("descendantsOrg", MethodGet, "/api/v1/orgs/:id/descendants", ScopeTenant, ""),
	route("getOrgMFAPolicy", MethodGet, "/api/v1/orgs/:id/mfa-policy", ScopeTenant, ""),
	route("updateOrgMFAPolicy", MethodPut, "/api/v1/orgs/:id/mfa-policy", ScopeTenant, "ORG_MFA_SAVE"),
	route("deleteOrg", MethodDelete, "/api/v1/orgs/:id", ScopeTenant, "ORG_DELETE"),

	// 用户管理（租户级）
	route("createUser", MethodPost, "/api/v1/users", ScopeTenant, "USER_CREATE"),
	route("listUsers", MethodGet, "/api/v1/users", ScopeTenant, ""),
	route("exportUsers", MethodGet, "/api/v1/users/export", ScopeTenant, ""),
	route("getUser", MethodGet, "/api/v1/users/:id", ScopeTenant, ""),
	route("setMembershipStatus", MethodPatch, "/api/v1/orgs/:id/users/:membership_id/status", ScopeTenant, ""),
	route("updateUser", MethodPatch, "/api/v1/users/:id", ScopeTenant, "USER_UPDATE"),
	route("setUserStatus", MethodPatch, "/api/v1/users/:id/status", ScopeTenant, "USER_STATUS"),
	route("unlockUser", MethodPost, "/api/v1/users/:id/unlock", ScopeTenant, "USER_UNLOCK"),
	route("resendUserEmailVerification", MethodPost, "/api/v1/users/:id/email-verification/resend", ScopeTenant, "USER_EMAIL_RESEND"),
	route("markUserEmailVerified", MethodPost, "/api/v1/users/:id/email-verification/confirm", ScopeTenant, "USER_EMAIL_VERIFY"),
	route("logoutAllUser", MethodPost, "/api/v1/users/:id/logout-all", ScopeTenant, "USER_FORCE_LOGOUT"),
	route("deleteUser", MethodDelete, "/api/v1/users/:id", ScopeTenant, "USER_DELETE"),
	route("changeUserPassword", MethodPost, "/api/v1/users/:id/password", ScopeTenant, ""),
	route("resetUserPassword", MethodPost, "/api/v1/users/:id/reset-password", ScopeTenant, "USER_PASSWORD_RESET"),
	route("bindUserPhone", MethodPatch, "/api/v1/users/:id/phone", ScopeTenant, "USER_PHONE_UPDATE"),
	route("bindUserEmail", MethodPatch, "/api/v1/users/:id/email", ScopeTenant, "USER_EMAIL_UPDATE"),
	route("setUserOrgs", MethodPut, "/api/v1/users/:id/orgs", ScopeTenant, "USER_ORGS_UPDATE"),
	route("addMembership", MethodPost, "/api/v1/users/:id/memberships", ScopeTenant, ""),
	route("getUserOrgs", MethodGet, "/api/v1/users/:id/orgs", ScopeTenant, ""),
	route("listOrgUsers", MethodGet, "/api/v1/orgs/:id/users", ScopeTenant, ""),
	route("exportOrgUsers", MethodGet, "/api/v1/orgs/:id/users/export", ScopeTenant, ""),

	// 外部 IdP 配置与 SCIM Token（租户级）
	route("createIdP", MethodPost, "/api/v1/identity-providers", ScopeTenant, "IDP_CREATE"),
	route("listIdPs", MethodGet, "/api/v1/identity-providers", ScopeTenant, ""),
	route("updateIdP", MethodPut, "/api/v1/identity-providers/:key", ScopeTenant, "IDP_SAVE"),
	route("deleteIdP", MethodDelete, "/api/v1/identity-providers/:key", ScopeTenant, "IDP_DELETE"),
	route("createIdentityMapping", MethodPost, "/api/v1/identity-mappings", ScopeTenant, "IDENTITY_MAPPING_PREBIND"),
	route("createSCIMToken", MethodPost, "/api/v1/scim-tokens", ScopeTenant, "SCIM_TOKEN_CREATE"),
	route("listSCIMTokens", MethodGet, "/api/v1/scim-tokens", ScopeTenant, ""),
	route("revokeSCIMToken", MethodDelete, "/api/v1/scim-tokens/:id", ScopeTenant, "SCIM_TOKEN_REVOKE"),

	// 角色 / 权限点 / 绑定管理（租户级）
	route("createRole", MethodPost, "/api/v1/roles", ScopeTenant, "ROLE_CREATE"),
	route("listRoles", MethodGet, "/api/v1/roles", ScopeTenant, ""),
	route("updateRole", MethodPatch, "/api/v1/roles/:id", ScopeTenant, "ROLE_UPDATE"),
	route("deleteRole", MethodDelete, "/api/v1/roles/:id", ScopeTenant, ""),
	route("createPermission", MethodPost, "/api/v1/permissions", ScopeTenant, "PERMISSION_CREATE"),
	route("listPermissions", MethodGet, "/api/v1/permissions", ScopeTenant, ""),
	route("deletePermission", MethodDelete, "/api/v1/permissions/:id", ScopeTenant, "PERMISSION_DELETE"),
	route("createBinding", MethodPost, "/api/v1/role-bindings", ScopeTenant, "ROLE_BINDING_ADD"),
	route("listBindings", MethodGet, "/api/v1/role-bindings", ScopeTenant, ""),
	route("deleteBinding", MethodDelete, "/api/v1/role-bindings/:id", ScopeTenant, "ROLE_BINDING_REMOVE"),
	route("createRoleExclusion", MethodPost, "/api/v1/role-exclusions", ScopeTenant, "ROLE_EXCLUSION_CREATE"),
	route("listRoleExclusions", MethodGet, "/api/v1/role-exclusions", ScopeTenant, ""),
	route("deleteRoleExclusion", MethodDelete, "/api/v1/role-exclusions/:id", ScopeTenant, "ROLE_EXCLUSION_DELETE"),
	route("publishDelegation", MethodPost, "/api/v1/role-delegations", ScopeTenant, ""),
	route("listDelegations", MethodGet, "/api/v1/role-delegations", ScopeTenant, ""),
	route("revokeDelegation", MethodDelete, "/api/v1/role-delegations/:id", ScopeTenant, ""),
	route("grantPermission", MethodPost, "/api/v1/roles/:id/permissions", ScopeTenant, ""),
	route("revokePermission", MethodDelete, "/api/v1/roles/:id/permissions/:permission_id", ScopeTenant, ""),
	route("setRolePermissions", MethodPut, "/api/v1/roles/:id/permissions", ScopeTenant, "ROLE_PERMISSIONS_SET"),
	route("listRolePermissions", MethodGet, "/api/v1/roles/:id/permissions", ScopeTenant, ""),

	// 组 → 角色授权（租户级，SCIM Group 是本批唯一组来源）
	route("createGroupBinding", MethodPost, "/api/v1/group-bindings", ScopeTenant, "GROUP_BINDING_ADD"),
	route("listGroupBindings", MethodGet, "/api/v1/group-bindings", ScopeTenant, ""),
	route("listGroupEffectiveGrants", MethodGet, "/api/v1/group-bindings/effective", ScopeTenant, ""),
	route("deleteGroupBinding", MethodDelete, "/api/v1/group-bindings/:id", ScopeTenant, "GROUP_BINDING_REMOVE"),
	route("listGroups", MethodGet, "/api/v1/groups", ScopeTenant, ""),

	// 运行时 OIDC 客户端登记（租户级）
	route("createApp", MethodPost, "/api/v1/apps", ScopeTenant, "APP_CREATE"),
	route("listApps", MethodGet, "/api/v1/apps", ScopeTenant, ""),
	route("getApp", MethodGet, "/api/v1/apps/:id", ScopeTenant, ""),
	route("updateApp", MethodPatch, "/api/v1/apps/:id", ScopeTenant, "APP_TOGGLE"),
	route("deleteApp", MethodDelete, "/api/v1/apps/:id", ScopeTenant, "APP_DELETE"),
	route("rotateAppSecret", MethodPost, "/api/v1/apps/:id/secret", ScopeTenant, ""),

	// ABAC 策略管理（租户级）
	route("createABACPolicy", MethodPost, "/api/v1/abac-policies", ScopeTenant, "ABAC_CREATE"),
	route("listABACPolicies", MethodGet, "/api/v1/abac-policies", ScopeTenant, ""),
	route("getABACPolicy", MethodGet, "/api/v1/abac-policies/:id", ScopeTenant, ""),
	route("updateABACPolicy", MethodPut, "/api/v1/abac-policies/:id", ScopeTenant, "ABAC_SAVE"),
	route("deleteABACPolicy", MethodDelete, "/api/v1/abac-policies/:id", ScopeTenant, "ABAC_DELETE"),

	// 运营分析（租户级）
	route("analyticsOverview", MethodGet, "/api/v1/analytics/overview", ScopeTenant, ""),
	// 概览待办：只读聚合，不暴露明细行，也不需要独立的写意图。
	route("analyticsPending", MethodGet, "/api/v1/analytics/pending", ScopeTenant, ""),

	// 审计查询与完整性校验（租户级，只读）
	route("listAuditLogs", MethodGet, "/api/v1/audit-logs", ScopeTenant, ""),
	route("exportAuditLogs", MethodGet, "/api/v1/audit-logs/export", ScopeTenant, ""),
	route("verifyAuditChain", MethodGet, "/api/v1/audit-logs/verify", ScopeTenant, ""),

	// Webhook 订阅管理（租户级）
	route("createWebhook", MethodPost, "/api/v1/webhooks", ScopeTenant, "WEBHOOK_CREATE"),
	route("listWebhooks", MethodGet, "/api/v1/webhooks", ScopeTenant, ""),
	route("updateWebhook", MethodPut, "/api/v1/webhooks/:id", ScopeTenant, "WEBHOOK_TOGGLE"),
	route("deleteWebhook", MethodDelete, "/api/v1/webhooks/:id", ScopeTenant, "WEBHOOK_DELETE"),
	route("testWebhook", MethodPost, "/api/v1/webhooks/:id/test", ScopeTenant, "WEBHOOK_TEST"),
	route("listWebhookDeliveries", MethodGet, "/api/v1/webhooks/:id/deliveries", ScopeTenant, ""),
}

func route(id string, method Method, path string, scope Scope, intent string) Route {
	return Route{ID: id, Method: method, Path: path, Scope: scope, Intent: intent}
}
