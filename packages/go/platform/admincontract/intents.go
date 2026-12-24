package admincontract

// Intents is the complete declaration of console write intents, including the
// two local-only ones that have no server endpoint. Every live intent names a
// Route.ID; the generated TS INTENTS table is derived from this declaration.
//
// Read-only actions that need a non-Envelope response (audit CSV export) are
// NOT intents: the console calls the declared route directly, since a GET has
// no write to bind here.
var Intents = []Intent{
	// Live intents: the server owns the domain rules and each maps to a route.
	live("ORG_CREATE", "createOrg", "创建组织"),
	live("ORG_MOVE", "moveOrg", "移动组织"),
	live("ORG_MFA_SAVE", "updateOrgMFAPolicy", "保存组织 MFA 策略"),
	live("ORG_DELETE", "deleteOrg", "删除组织"),
	live("ORG_MEMBERSHIP_STATUS", "setMembershipStatus", "更新成员状态"),
	live("USER_CREATE", "createUser", "创建用户"),
	live("USER_UPDATE", "updateUser", "编辑用户资料"),
	live("USER_PHONE_UPDATE", "bindUserPhone", "修改手机号"),
	live("USER_EMAIL_UPDATE", "bindUserEmail", "修改邮箱"),
	live("USER_STATUS", "setUserStatus", "更新账号状态"),
	live("USER_DELETE", "deleteUser", "删除用户"),
	live("USER_PASSWORD_RESET", "resetUserPassword", "重置密码"),
	live("USER_FORCE_LOGOUT", "logoutAllUser", "强制下线"),
	live("USER_UNLOCK", "unlockUser", "解锁用户"),
	live("USER_EMAIL_RESEND", "resendUserEmailVerification", "重发验证邮件"),
	live("USER_EMAIL_VERIFY", "markUserEmailVerified", "标记邮箱已验证"),
	live("USER_ORGS_UPDATE", "setUserOrgs", "更新组织归属"),
	live("ROLE_CREATE", "createRole", "创建角色"),
	live("ROLE_UPDATE", "updateRole", "编辑角色"),
	live("ROLE_DELETE", "deleteRole", "删除角色"),
	// One target-set intent is one server-owned atomic mutation.
	live("ROLE_PERMISSIONS_SET", "setRolePermissions", "保存角色权限"),
	live("ROLE_BINDING_ADD", "createBinding", "添加成员"),
	live("ROLE_BINDING_REMOVE", "deleteBinding", "移除成员"),
	live("ROLE_EXCLUSION_CREATE", "createRoleExclusion", "添加互斥角色"),
	live("ROLE_EXCLUSION_DELETE", "deleteRoleExclusion", "移除互斥角色"),
	live("ROLE_DELEGATION_PUBLISH", "publishDelegation", "发布角色委派"),
	live("ROLE_DELEGATION_REVOKE", "revokeDelegation", "撤销角色委派"),
	live("GROUP_BINDING_ADD", "createGroupBinding", "组授权角色"),
	live("GROUP_BINDING_REMOVE", "deleteGroupBinding", "撤销组授权"),
	live("PERMISSION_CREATE", "createPermission", "创建权限"),
	live("PERMISSION_DELETE", "deletePermission", "删除权限"),
	live("IDP_CREATE", "createIdP", "添加身份来源"),
	live("IDP_SAVE", "updateIdP", "保存配置"),
	live("IDP_DELETE", "deleteIdP", "删除身份来源"),
	live("IDENTITY_MAPPING_PREBIND", "createIdentityMapping", "预置外部身份"),
	live("SCIM_TOKEN_CREATE", "createSCIMToken", "创建 Token"),
	live("SCIM_TOKEN_REVOKE", "revokeSCIMToken", "吊销 Token"),
	live("APP_CREATE", "createApp", "注册应用"),
	live("APP_UPDATE", "updateApp", "更新应用"),
	live("APP_DELETE", "deleteApp", "删除应用"),
	live("APP_SECRET_ROTATE", "rotateAppSecret", "轮换应用密钥"),
	live("APP_BRANDING_SAVE", "saveAppBrandingDraft", "保存应用品牌"),
	live("APP_BRANDING_PUBLISH", "publishAppBranding", "发布应用品牌"),
	live("POLICY_SAVE", "updateOwnTenantConfig", "保存策略"),
	live("ABAC_CREATE", "createABACPolicy", "创建 ABAC 策略"),
	live("ABAC_SAVE", "updateABACPolicy", "保存 ABAC 策略"),
	live("ABAC_DELETE", "deleteABACPolicy", "删除 ABAC 策略"),
	live("BRANDING_SAVE", "saveBrandingDraft", "保存品牌草稿"),
	live("BRANDING_PUBLISH", "publishBranding", "发布品牌"),
	live("WEBHOOK_CREATE", "createWebhook", "添加 Webhook"),
	live("WEBHOOK_UPDATE", "updateWebhook", "更新 Webhook"),
	live("WEBHOOK_DELETE", "deleteWebhook", "删除 Webhook"),
	live("WEBHOOK_TEST", "testWebhook", "测试 Webhook"),

	// Local-only intents: no registered endpoint; never routed to the HTTP port.
	local("ROLE_DATA_SCOPE", "更新数据范围"),
	local("IDP_TEST", "测试连接"),
}

func live(id, routeID, label string) Intent {
	return liveWith(id, routeID, label)
}

func liveWith(id, routeID, label string, alsoRouteIDs ...string) Intent {
	return Intent{ID: id, RouteID: routeID, AlsoRouteIDs: alsoRouteIDs, Label: label, Refresh: RefreshServer}
}

func local(id, label string) Intent {
	return Intent{ID: id, Label: label, LocalOnly: true, Refresh: RefreshNone}
}
