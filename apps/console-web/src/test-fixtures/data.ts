// Test samples only; never imported by the console application.
import type { ConsoleData, RoleBinding } from "../data.ts";
import type { TenantConfig } from "../tenant-config.ts";
import { roleScope, tenantScope } from "../scope.ts";
import { toInstant } from "../audit-time.ts";

/** 后端完整 TenantConfig 的确定性样本；auth/login 段用于验证全量回传不丢字段。 */
export function tenantConfigFixture(): TenantConfig {
  return {
    auth: {
      sso_enabled: true, sso_session_ttl: 43200, allow_register: true,
      captcha_image_enabled: false, captcha_behavior_enabled: true, require_mfa: false,
      token: { access_ttl_seconds: 900, refresh_ttl_seconds: 604800 },
    },
    password: {
      min_length: 8, max_length: 128,
      require_upper: true, require_lower: true, require_digit: true,
      require_symbol: true, check_leaked: true, reset_token_ttl_minutes: 15,
    },
    login: {
      behavior_captcha_after: 3, max_failures: 5, lock_minutes: 15, backoff_factor: 2,
      mfa_challenge_ttl_seconds: 300, mfa_challenge_max_attempts: 5,
    },
  };
}

export function fixtureData(): ConsoleData {
  const now = new Date("2026-12-03T12:00:00.000Z");
  // 测试样本的时间固定，并使用 ISO instant。
  // 避免样本随测试运行日期变化。
  const instant = (daysAgo: number, hour: number, minute: number): string => {
    const d = new Date(now);
    d.setUTCDate(d.getUTCDate() - daysAgo);
    d.setUTCHours(hour, minute, 0, 0);
    return toInstant(d);
  };
  const r3Bindings: RoleBinding[] = [
    { id: "b1", userId: "u_8f2a", userName: "林知远", org: { id: "o1", name: "研发中心" }, inherit: true, createdAt: "11月12日" },
    { id: "b2", userId: "u_5e30", userName: "周雅", org: { id: "o3", name: "应用组" }, inherit: false, createdAt: "11月20日" },
  ];
  return {
    tenant: { key: "acme-corp", name: "Acme Corp" },
    orgs: [
      { id: "o1", name: "研发中心", code: "engineering", parentId: null, path: "/1/12", memberCount: 42, bindingCount: 6, status: "active" },
      { id: "o2", name: "平台组", code: "platform", parentId: "o1", path: "/1/12/18", memberCount: 18, bindingCount: 2, status: "active" },
      { id: "o3", name: "应用组", code: "apps", parentId: "o1", path: "/1/12/24", memberCount: 24, bindingCount: 3, status: "active" },
      { id: "o4", name: "市场部", code: "marketing", parentId: null, path: "/1/31", memberCount: 31, bindingCount: 2, status: "active" },
      { id: "o5", name: "财务", code: "finance", parentId: null, path: "/1/18", memberCount: 18, bindingCount: 1, status: "active" },
      { id: "o6", name: "客户成功", code: "success", parentId: null, path: "/1/37", memberCount: 37, bindingCount: 2, status: "active" },
    ],
    users: [
      { id: "u_8f2a", name: "林知远", username: "lin.zhiyuan", status: "active", orgIds: ["o1", "o2"], phone: "138****0021", email: "lin@acme.com", lastLogin: "今天 09:14", mfa: true, sessions: 3, roles: ["研发成员", "应用管理员"] },
      { id: "u_3c91", name: "陈舒", username: "chen.shu", status: "active", orgIds: ["o4"], phone: "139****0188", email: "chen@acme.com", lastLogin: "昨天 18:42", mfa: true, sessions: 1, roles: ["只读审计员"] },
      { id: "u_71bd", name: "赵启明", username: "zhao.qiming", status: "disabled", orgIds: ["o5"], phone: "137****0042", email: "zhao@acme.com", lastLogin: "11月21日", mfa: false, sessions: 0, roles: ["应用管理员"] },
      { id: "u_5e30", name: "周雅", username: "zhou.ya", status: "active", orgIds: ["o3"], phone: "136****0091", email: "zhou@acme.com", lastLogin: "今天 08:30", mfa: true, sessions: 2, roles: ["研发成员"] },
      { id: "u_9a14", name: "吴桐", username: "wu.tong", status: "active", orgIds: ["o6"], phone: "135****0077", email: "wu@acme.com", lastLogin: "11月26日", mfa: false, sessions: 1, roles: [] },
    ],
    roles: [
      { id: "r1", code: "platform_admin", name: "超级管理员", description: "平台级全量权限", parentId: "", scope: tenantScope, members: 3, permissions: ["users:read", "users:write", "orgs:manage", "apps:manage", "branding:publish", "audit:read"], permissionIds: ["p_users_read", "p_users_write", "p_orgs_manage", "p_apps_manage", "p_branding_publish", "p_audit_read"], bindings: [] },
      { id: "r2", code: "app_admin", name: "应用管理员", description: "管理应用注册与授权", parentId: "", scope: tenantScope, members: 8, permissions: ["users:read", "apps:manage"], permissionIds: ["p_users_read", "p_apps_manage"], bindings: [] },
      { id: "r3", code: "dev_member", name: "研发成员", description: "研发团队日常访问", parentId: "", scope: roleScope("organization", r3Bindings), members: 42, permissions: ["users:read", "users:write", "orgs:read"], permissionIds: ["p_users_read", "p_users_write", "p_orgs_read"], bindings: r3Bindings },
      { id: "r4", code: "audit_viewer", name: "只读审计员", description: "仅查看审计与用户", parentId: "", scope: tenantScope, members: 5, permissions: ["users:read", "audit:read"], permissionIds: ["p_users_read", "p_audit_read"], bindings: [] },
    ],
    permissions: [
      { id: "p1", code: "users:read", resource: "users", action: "read", description: "查看用户与组织归属", roleCount: 3 },
      { id: "p2", code: "users:write", resource: "users", action: "write", description: "创建、修改、停用用户", roleCount: 2 },
      { id: "p3", code: "orgs:manage", resource: "orgs", action: "manage", description: "维护组织树与成员", roleCount: 2 },
      { id: "p4", code: "apps:manage", resource: "apps", action: "manage", description: "注册与配置应用", roleCount: 1 },
      { id: "p5", code: "branding:publish", resource: "branding", action: "publish", description: "发布品牌配置", roleCount: 1 },
      { id: "p6", code: "audit:read", resource: "audit_logs", action: "read", description: "查看审计日志", roleCount: 2 },
    ],
    providers: [
      { key: "corp", name: "企业 SSO", type: "OIDC", status: "active", callback: "https://auth.acme.com/callback/corp", lastUsed: "今天 09:14", clientId: "corp_prod", issuer: "https://idp.acme.com", claims: "subject → sub · email → email · 角色 → groups" },
      { key: "partner", name: "合作伙伴", type: "SAML", status: "active", callback: "https://auth.acme.com/saml/partner/acs", lastUsed: "昨天 16:40", clientId: "saml_partner", issuer: "https://idp.partner.com", claims: "subject → NameID · email → email" },
      { key: "ldap", name: "内部目录", type: "LDAP", status: "disabled", callback: "ldap://dir.acme.com:389", lastUsed: "11月18日", clientId: "—", issuer: "ldap://dir.acme.com", claims: "uid → subject · mail → email" },
      { key: "wechat", name: "企业微信", type: "微信", status: "active", callback: "https://auth.acme.com/callback/wechat", lastUsed: "11月17日", clientId: "wechat_corp", issuer: "https://open.weixin.qq.com", claims: "unionid → subject" },
    ],
    scimTokens: [
      { id: "s1", name: "hr-sync", prefix: "scim_8f2a…", lastUsed: "今天 08:30" },
      { id: "s2", name: "okta", prefix: "scim_3c91…", lastUsed: "11月20日" },
    ],
    webhooks: [
      { id: "w1", url: "https://archive.example.com/iam", events: ["audit.logged"], status: "active", hasSecret: true },
      { id: "w2", url: "https://notify.example.com/role", events: ["policy.changed"], status: "active", hasSecret: true },
    ],
    apps: [
      { id: "a1", name: "控制台", protocol: "OIDC", clientId: "cli_console", callback: "https://console.acme.com/callback", status: "active" },
      { id: "a2", name: "移动端", protocol: "OIDC", clientId: "cli_mobile", callback: "com.acme.app://oauth/callback", status: "active" },
      { id: "a3", name: "合作伙伴门户", protocol: "SAML", clientId: "saml_partner", callback: "https://partner.acme.com/acs", status: "disabled" },
    ],
    branding: {
      tenantId: "acme-corp", productName: "Acme Corp", organizationName: "Acme Corp",
      copyright: "© 2026 Acme Corp", primaryColor: "#FFE3D6", logoUrl: "acme-logo.svg",
      draftVersion: 4, publishedAt: "11 月 24 日",
    },
    audit: [
      { id: "e1", occurredAt: instant(0, 9, 14), event: "login", actor: "林知远", ip: "10.0.2.31", result: "success" },
      { id: "e2", occurredAt: instant(1, 16, 40), event: "role", actor: "陈舒", ip: "10.0.2.44", result: "success" },
      { id: "e3", occurredAt: instant(8, 0, 0), event: "branding", actor: "赵启明", ip: "203.0.113.8", result: "success" },
      { id: "e4", occurredAt: instant(7, 0, 0), event: "password", actor: "未知", ip: "198.51.100.12", result: "failure" },
    ],
    overview: null,
    activities: [
      { id: "ac1", text: "林知远 登录成功", occurredAt: instant(0, 9, 14), tone: "ok" },
      { id: "ac2", text: "角色「研发成员」权限更新", occurredAt: instant(0, 8, 52), tone: "info" },
      { id: "ac3", text: "赵启明 账号已停用", occurredAt: instant(1, 0, 0), tone: "off" },
      { id: "ac4", text: "品牌草稿 v4 已保存", occurredAt: instant(1, 0, 0), tone: "info" },
    ],
    pending: [
      { id: "t1", text: "陈舒申请研发中心访问权限", occurredAt: instant(0, 7, 0), action: "审批" },
      { id: "t2", text: "新设备登录需要确认", occurredAt: instant(0, 4, 0), action: "查看" },
      { id: "t3", text: "2 个用户密码即将过期", occurredAt: instant(1, 0, 0), action: "通知" },
    ],
  };
}
