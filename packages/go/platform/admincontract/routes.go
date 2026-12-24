package admincontract

// Routes is the complete declaration of registered management endpoints, in
// registration order. IDs match the handler names used by the gin dispatch
// map; Intents in intents.go reference these IDs.
var Routes = []Route{
	// 租户管理（平台级，不经过租户过滤）
	route("createTenant", MethodPost, "/api/v1/tenants", ScopePlatform, DataScopePlatform, "", "tenant:create", "create"),
	route("listTenants", MethodGet, "/api/v1/tenants", ScopePlatform, DataScopePlatform, "", "tenant:read", "read"),
	route("getTenant", MethodGet, "/api/v1/tenants/:id", ScopePlatform, DataScopePlatform, "", "tenant:read", "read"),
	route("updateTenant", MethodPatch, "/api/v1/tenants/:id", ScopePlatform, DataScopePlatform, "", "tenant:update", "update"),
	route("deleteTenant", MethodDelete, "/api/v1/tenants/:id", ScopePlatform, DataScopePlatform, "", "tenant:delete", "delete"),
	route("getTenantConfig", MethodGet, "/api/v1/tenants/:id/config", ScopePlatform, DataScopePlatform, "", "tenant-config:read", "read"),
	route("updateTenantConfig", MethodPut, "/api/v1/tenants/:id/config", ScopePlatform, DataScopePlatform, "",
		"tenant-config:update", "update"),
	// 租户自助配置：只作用于当前租户，和平台级 tenants/:id 路由分开鉴权。
	route("getOwnTenantConfig", MethodGet, "/api/v1/tenants/me/config", ScopeTenant, DataScopeTenantOnly, "", "own-tenant-config:read", "read"),
	route("updateOwnTenantConfig", MethodPut, "/api/v1/tenants/me/config", ScopeTenant, DataScopeTenantOnly, "POLICY_SAVE",
		"own-tenant-config:update", "update"),
	// 品牌草稿只对管理端可见；公开端点仍由 auth-service 的 published 视图提供。
	route("getOwnBranding", MethodGet, "/api/v1/tenants/me/branding", ScopeTenant, DataScopeTenantOnly, "", "own-branding:read", "read"),
	route("saveBrandingDraft", MethodPut, "/api/v1/tenants/me/branding", ScopeTenant, DataScopeTenantOnly, "BRANDING_SAVE",
		"branding-draft:update", "update"),
	route("publishBranding", MethodPost, "/api/v1/tenants/me/branding/publish", ScopeTenant, DataScopeTenantOnly, "BRANDING_PUBLISH",
		"branding:update", "update"),

	// 组织管理（ADR-0015：树结构写操作限定租户级；读取与组织 MFA 策略按组织数据范围）
	route("createOrg", MethodPost, "/api/v1/orgs", ScopeTenant, DataScopeTenantOnly, "ORG_CREATE", "org:create", "create"),
	route("listOrgs", MethodGet, "/api/v1/orgs", ScopeTenant, DataScopeOrgScoped, "", "org:read", "read"),
	route("getOrg", MethodGet, "/api/v1/orgs/:id", ScopeTenant, DataScopeOrgScoped, "", "org:read", "read"),
	route("moveOrg", MethodPatch, "/api/v1/orgs/:id/move", ScopeTenant, DataScopeTenantOnly, "ORG_MOVE", "org:update", "update"),
	route("descendantsOrg", MethodGet, "/api/v1/orgs/:id/descendants", ScopeTenant, DataScopeOrgScoped, "", "org:read", "read"),
	route("getOrgMFAPolicy", MethodGet, "/api/v1/orgs/:id/mfa-policy", ScopeTenant, DataScopeOrgScoped, "", "org-mfa-policy:read", "read"),
	route("updateOrgMFAPolicy", MethodPut, "/api/v1/orgs/:id/mfa-policy", ScopeTenant, DataScopeOrgScoped, "ORG_MFA_SAVE",
		"org-mfa-policy:update", "update"),
	route("deleteOrg", MethodDelete, "/api/v1/orgs/:id", ScopeTenant, DataScopeTenantOnly, "ORG_DELETE", "org:delete", "delete"),

	// 用户账号与组织成员关系管理（ADR-0001：共享账号与成员分配要求租户级，成员视图与状态按组织数据范围）
	route("createUser", MethodPost, "/api/v1/users", ScopeTenant, DataScopeTenantOnly, "USER_CREATE", "user:create", "create"),
	route("listUsers", MethodGet, "/api/v1/users", ScopeTenant, DataScopeOrgScoped, "", "user:read", "read"),
	route("exportUsers", MethodGet, "/api/v1/users/export", ScopeTenant, DataScopeOrgScoped, "", "user:read", "read"),
	route("getUser", MethodGet, "/api/v1/users/:id", ScopeTenant, DataScopeOrgScoped, "", "user:read", "read"),
	route("setMembershipStatus", MethodPatch, "/api/v1/orgs/:id/users/:membership_id/status", ScopeTenant, DataScopeOrgScoped, "ORG_MEMBERSHIP_STATUS",
		"membership-statu:update", "update"),
	route("updateUser", MethodPatch, "/api/v1/users/:id", ScopeTenant, DataScopeTenantOnly, "USER_UPDATE", "user:update", "update"),
	route("setUserStatus", MethodPatch, "/api/v1/users/:id/status", ScopeTenant, DataScopeTenantOnly, "USER_STATUS",
		"user-statu:update", "update"),
	route("unlockUser", MethodPost, "/api/v1/users/:id/unlock", ScopeTenant, DataScopeTenantOnly, "USER_UNLOCK", "user:update", "update"),
	route("resendUserEmailVerification", MethodPost, "/api/v1/users/:id/email-verification/resend", ScopeTenant, DataScopeTenantOnly, "USER_EMAIL_RESEND",
		"user-email-verification:update", "update"),
	route("markUserEmailVerified", MethodPost, "/api/v1/users/:id/email-verification/confirm", ScopeTenant, DataScopeTenantOnly, "USER_EMAIL_VERIFY",
		"user-email-verified:update", "update"),
	route("logoutAllUser", MethodPost, "/api/v1/users/:id/logout-all", ScopeTenant, DataScopeTenantOnly, "USER_FORCE_LOGOUT",
		"all-user:logout", "logout"),
	route("deleteUser", MethodDelete, "/api/v1/users/:id", ScopeTenant, DataScopeTenantOnly, "USER_DELETE", "user:delete", "delete"),
	route("changeUserPassword", MethodPost, "/api/v1/users/:id/password", ScopeTenant, DataScopeTenantOnly, "",
		"user-password:update", "update"),
	route("resetUserPassword", MethodPost, "/api/v1/users/:id/reset-password", ScopeTenant, DataScopeTenantOnly, "USER_PASSWORD_RESET",
		"user-password:update", "update"),
	route("bindUserPhone", MethodPatch, "/api/v1/users/:id/phone", ScopeTenant, DataScopeTenantOnly, "USER_PHONE_UPDATE",
		"user-phone:create", "create"),
	route("bindUserEmail", MethodPatch, "/api/v1/users/:id/email", ScopeTenant, DataScopeTenantOnly, "USER_EMAIL_UPDATE",
		"user-email:create", "create"),
	route("setUserOrgs", MethodPut, "/api/v1/users/:id/orgs", ScopeTenant, DataScopeTenantOnly, "USER_ORGS_UPDATE",
		"user-org:update", "update"),
	route("addMembership", MethodPost, "/api/v1/users/:id/memberships", ScopeTenant, DataScopeTenantOnly, "", "membership:create", "create"),
	route("getUserOrgs", MethodGet, "/api/v1/users/:id/orgs", ScopeTenant, DataScopeTenantOnly, "", "user-org:read", "read"),
	route("listOrgUsers", MethodGet, "/api/v1/orgs/:id/users", ScopeTenant, DataScopeOrgScoped, "", "org-user:read", "read"),
	route("exportOrgUsers", MethodGet, "/api/v1/orgs/:id/users/export", ScopeTenant, DataScopeOrgScoped, "", "org-user:read", "read"),

	// 外部 IdP 配置与 SCIM Token（租户级）
	route("createIdP", MethodPost, "/api/v1/identity-providers", ScopeTenant, DataScopeTenantOnly, "IDP_CREATE", "id-p:create", "create"),
	route("listIdPs", MethodGet, "/api/v1/identity-providers", ScopeTenant, DataScopeTenantOnly, "", "id-p:read", "read"),
	route("updateIdP", MethodPut, "/api/v1/identity-providers/:key", ScopeTenant, DataScopeTenantOnly, "IDP_SAVE", "id-p:update", "update"),
	route("deleteIdP", MethodDelete, "/api/v1/identity-providers/:key", ScopeTenant, DataScopeTenantOnly, "IDP_DELETE",
		"id-p:delete", "delete"),
	route("createIdentityMapping", MethodPost, "/api/v1/identity-mappings", ScopeTenant, DataScopeTenantOnly, "IDENTITY_MAPPING_PREBIND",
		"identity-mapping:create", "create"),
	route("listIdentityMappings", MethodGet, "/api/v1/users/:id/identities", ScopeTenant, DataScopeTenantOnly, "",
		"identity-mapping:read", "read"),
	route("deleteIdentityMapping", MethodDelete, "/api/v1/users/:id/identities/:identity_id", ScopeTenant, DataScopeTenantOnly, "",
		"identity-mapping:delete", "delete"),
	route("createSCIMToken", MethodPost, "/api/v1/scim-tokens", ScopeTenant, DataScopeTenantOnly, "SCIM_TOKEN_CREATE",
		"scim-token:create", "create"),
	route("listSCIMTokens", MethodGet, "/api/v1/scim-tokens", ScopeTenant, DataScopeTenantOnly, "", "scim-token:read", "read"),
	route("revokeSCIMToken", MethodDelete, "/api/v1/scim-tokens/:id", ScopeTenant, DataScopeTenantOnly, "SCIM_TOKEN_REVOKE",
		"scim-token:delete", "delete"),

	// 角色 / 权限点 / 绑定与受控委派（ADR-0003 / D2：角色与权限定义维护及互斥规则为租户级；绑定、委派目录及角色可见读取按组织数据范围）
	route("createRole", MethodPost, "/api/v1/roles", ScopeTenant, DataScopeTenantOnly, "ROLE_CREATE", "role:create", "create"),
	route("listRoles", MethodGet, "/api/v1/roles", ScopeTenant, DataScopeOrgScoped, "", "role:read", "read"),
	route("updateRole", MethodPatch, "/api/v1/roles/:id", ScopeTenant, DataScopeTenantOnly, "ROLE_UPDATE", "role:update", "update"),
	route("deleteRole", MethodDelete, "/api/v1/roles/:id", ScopeTenant, DataScopeTenantOnly, "ROLE_DELETE", "role:delete", "delete"),
	route("createPermission", MethodPost, "/api/v1/permissions", ScopeTenant, DataScopeTenantOnly, "PERMISSION_CREATE",
		"permission:create", "create"),
	route("listPermissions", MethodGet, "/api/v1/permissions", ScopeTenant, DataScopeTenantOnly, "", "permission:read", "read"),
	route("deletePermission", MethodDelete, "/api/v1/permissions/:id", ScopeTenant, DataScopeTenantOnly, "PERMISSION_DELETE",
		"permission:delete", "delete"),
	route("createBinding", MethodPost, "/api/v1/role-bindings", ScopeTenant, DataScopeOrgScoped, "ROLE_BINDING_ADD",
		"binding:create", "create"),
	route("listBindings", MethodGet, "/api/v1/role-bindings", ScopeTenant, DataScopeOrgScoped, "", "binding:read", "read"),
	route("deleteBinding", MethodDelete, "/api/v1/role-bindings/:id", ScopeTenant, DataScopeOrgScoped, "ROLE_BINDING_REMOVE",
		"binding:delete", "delete"),
	route("createRoleExclusion", MethodPost, "/api/v1/role-exclusions", ScopeTenant, DataScopeTenantOnly, "ROLE_EXCLUSION_CREATE",
		"role-exclusion:create", "create"),
	route("listRoleExclusions", MethodGet, "/api/v1/role-exclusions", ScopeTenant, DataScopeTenantOnly, "", "role-exclusion:read", "read"),
	route("deleteRoleExclusion", MethodDelete, "/api/v1/role-exclusions/:id", ScopeTenant, DataScopeTenantOnly, "ROLE_EXCLUSION_DELETE",
		"role-exclusion:delete", "delete"),
	route("publishDelegation", MethodPost, "/api/v1/role-delegations", ScopeTenant, DataScopeOrgScoped, "ROLE_DELEGATION_PUBLISH", "delegation:update", "update"),
	route("listDelegations", MethodGet, "/api/v1/role-delegations", ScopeTenant, DataScopeOrgScoped, "", "delegation:read", "read"),
	route("revokeDelegation", MethodDelete, "/api/v1/role-delegations/:id", ScopeTenant, DataScopeOrgScoped, "ROLE_DELEGATION_REVOKE",
		"delegation:delete", "delete"),
	route("grantPermission", MethodPost, "/api/v1/roles/:id/permissions", ScopeTenant, DataScopeTenantOnly, "", "permission:create", "create"),
	route("revokePermission", MethodDelete, "/api/v1/roles/:id/permissions/:permission_id", ScopeTenant, DataScopeTenantOnly, "",
		"permission:delete", "delete"),
	route("setRolePermissions", MethodPut, "/api/v1/roles/:id/permissions", ScopeTenant, DataScopeTenantOnly, "ROLE_PERMISSIONS_SET",
		"role-permission:update", "update"),
	route("listRolePermissions", MethodGet, "/api/v1/roles/:id/permissions", ScopeTenant, DataScopeOrgScoped, "",
		"role-permission:read", "read"),

	// 组 → 角色授权（租户级，SCIM Group 是本批唯一组来源）
	route("createGroupBinding", MethodPost, "/api/v1/group-bindings", ScopeTenant, DataScopeTenantOnly, "GROUP_BINDING_ADD",
		"group-binding:create", "create"),
	route("listGroupBindings", MethodGet, "/api/v1/group-bindings", ScopeTenant, DataScopeTenantOnly, "", "group-binding:read", "read"),
	route("listGroupEffectiveGrants", MethodGet, "/api/v1/group-bindings/effective", ScopeTenant, DataScopeTenantOnly, "",
		"group-effective-grant:read", "read"),
	route("deleteGroupBinding", MethodDelete, "/api/v1/group-bindings/:id", ScopeTenant, DataScopeTenantOnly, "GROUP_BINDING_REMOVE",
		"group-binding:delete", "delete"),
	route("listGroups", MethodGet, "/api/v1/groups", ScopeTenant, DataScopeTenantOnly, "", "group:read", "read"),

	// 运行时 OIDC 客户端登记（租户级）
	route("createApp", MethodPost, "/api/v1/apps", ScopeTenant, DataScopeTenantOnly, "APP_CREATE", "app:create", "create"),
	route("listApps", MethodGet, "/api/v1/apps", ScopeTenant, DataScopeTenantOnly, "", "app:read", "read"),
	route("getApp", MethodGet, "/api/v1/apps/:id", ScopeTenant, DataScopeTenantOnly, "", "app:read", "read"),
	route("updateApp", MethodPatch, "/api/v1/apps/:id", ScopeTenant, DataScopeTenantOnly, "APP_UPDATE", "app:update", "update"),
	route("deleteApp", MethodDelete, "/api/v1/apps/:id", ScopeTenant, DataScopeTenantOnly, "APP_DELETE", "app:delete", "delete"),
	route("rotateAppSecret", MethodPost, "/api/v1/apps/:id/secret", ScopeTenant, DataScopeTenantOnly, "APP_SECRET_ROTATE", "app-secret:update", "update"),
	route("getAppBranding", MethodGet, "/api/v1/apps/:id/branding", ScopeTenant, DataScopeTenantOnly, "", "app:read", "read"),
	route("saveAppBrandingDraft", MethodPut, "/api/v1/apps/:id/branding", ScopeTenant, DataScopeTenantOnly,
		"APP_BRANDING_SAVE", "app:update", "update"),
	route("publishAppBranding", MethodPost, "/api/v1/apps/:id/branding/publish", ScopeTenant, DataScopeTenantOnly,
		"APP_BRANDING_PUBLISH", "app:update", "update"),

	// ABAC 策略管理（租户级）
	route("createABACPolicy", MethodPost, "/api/v1/abac-policies", ScopeTenant, DataScopeTenantOnly, "ABAC_CREATE",
		"abac-policy:create", "create"),
	route("listABACPolicies", MethodGet, "/api/v1/abac-policies", ScopeTenant, DataScopeTenantOnly, "", "abac-policy:read", "read"),
	route("getABACPolicy", MethodGet, "/api/v1/abac-policies/:id", ScopeTenant, DataScopeTenantOnly, "", "abac-policy:read", "read"),
	route("updateABACPolicy", MethodPut, "/api/v1/abac-policies/:id", ScopeTenant, DataScopeTenantOnly, "ABAC_SAVE",
		"abac-policy:update", "update"),
	route("deleteABACPolicy", MethodDelete, "/api/v1/abac-policies/:id", ScopeTenant, DataScopeTenantOnly, "ABAC_DELETE",
		"abac-policy:delete", "delete"),

	// 运营分析（租户级）
	route("analyticsOverview", MethodGet, "/api/v1/analytics/overview", ScopeTenant, DataScopeTenantOnly, "", "overview:read", "read"),
	// 概览待办：只读聚合，不暴露明细行，也不需要独立的写意图。
	route("analyticsPending", MethodGet, "/api/v1/analytics/pending", ScopeTenant, DataScopeTenantOnly, "", "pending:read", "read"),

	// 审计查询与完整性校验（租户级，只读）
	route("listAuditLogs", MethodGet, "/api/v1/audit-logs", ScopeTenant, DataScopeTenantOnly, "", "audit-log:read", "read"),
	route("exportAuditLogs", MethodGet, "/api/v1/audit-logs/export", ScopeTenant, DataScopeTenantOnly, "", "audit-log:read", "read"),
	route("verifyAuditChain", MethodGet, "/api/v1/audit-logs/verify", ScopeTenant, DataScopeTenantOnly, "", "audit-chain:verify", "verify"),

	// Webhook 订阅管理（租户级）
	route("createWebhook", MethodPost, "/api/v1/webhooks", ScopeTenant, DataScopeTenantOnly, "WEBHOOK_CREATE", "webhook:create", "create"),
	route("listWebhooks", MethodGet, "/api/v1/webhooks", ScopeTenant, DataScopeTenantOnly, "", "webhook:read", "read"),
	route("updateWebhook", MethodPut, "/api/v1/webhooks/:id", ScopeTenant, DataScopeTenantOnly, "WEBHOOK_UPDATE", "webhook:update", "update"),
	route("deleteWebhook", MethodDelete, "/api/v1/webhooks/:id", ScopeTenant, DataScopeTenantOnly, "WEBHOOK_DELETE",
		"webhook:delete", "delete"),
	route("testWebhook", MethodPost, "/api/v1/webhooks/:id/test", ScopeTenant, DataScopeTenantOnly, "WEBHOOK_TEST", "webhook:update", "update"),
	route("listWebhookDeliveries", MethodGet, "/api/v1/webhooks/:id/deliveries", ScopeTenant, DataScopeTenantOnly, "",
		"webhook-delivery:read", "read"),
}

// route 声明一个管理端点及其数据范围维度与显式语义权限坐标。
// resource/action 是稳定业务标识，不从 ID 推导——改 ID 不得改变权限坐标。
func route(id string, method Method, path string, scope Scope, dataScope DataScope, intent string,
	resource, action string) Route {
	return Route{
		ID: id, Method: method, Path: path, Scope: scope, DataScope: dataScope, Intent: intent,
		Perm: Permission{Resource: resource, Action: action},
	}
}
