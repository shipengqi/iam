// console-web 领域模型与演示数据。真实后端返回字段由 api.ts 映射成这些视图模型。

import type { Branding as BrandingWire } from "@iam/ui";
import { roleScope, tenantScope, type RoleScope } from "./scope.ts";
import { toInstant } from "./audit-time.ts";
import type {
  AccountStatus, AuditResult, ClientStatus, OrganizationStatus, ProviderStatus, WebhookStatus,
} from "./status.ts";

export type PageKey =
  | "overview" | "orgs" | "users" | "roles" | "permissions"
  | "identity" | "integrations" | "apps" | "branding" | "policies" | "audit";

export interface Org {
  id: string;
  name: string;
  code: string;
  parentId: string | null;
  /** 服务端物化路径。UI 不解析、不展示它；层级由 org-directory 按 parentId 解释。 */
  path: string;
  memberCount: number;
  bindingCount: number;
  status: OrganizationStatus;
}

export interface User {
  id: string;
  name: string;
  username: string;
  status: AccountStatus;
  orgIds: string[];
  phone: string;
  email: string;
  /** 服务端计算的最近登录时间；本地新建/未知时为 null，页面显示 —。 */
  lastLogin: string | null;
  /** 服务端计算的 MFA 状态；本地未知时为 null，页面显示 —。 */
  mfa: boolean | null;
  /** 服务端结算的活动会话数；本地未知时为 null，页面显示 —。 */
  sessions: number | null;
  roles: string[];
}

/** 绑定的组织身份：id 是权威键，name 只用于展示。 */
export interface OrgRef {
  id: string;
  name: string;
}

export interface RoleBinding {
  id: string;
  /** 绑定的角色 ID（live 数据由后端 role_id 映射；demo 数据可省略）。 */
  roleId?: string;
  userId: string;
  userName: string;
  /** 唯一的绑定组织身份；id 参与筛选，name 只用于展示。null = 租户级绑定。 */
  org: OrgRef | null;
  inherit: boolean;
  createdAt: string;
}

export interface Role {
  id: string;
  name: string;
  scope: RoleScope;
  members: number;
  permissions: string[];
  dataScope: string;
  bindings: RoleBinding[];
}

export interface Permission {
  id: string;
  code: string;
  resource: string;
  action: string;
  description: string;
  roleCount: number;
}

export interface Provider {
  key: string;
  name: string;
  type: string;
  status: ProviderStatus;
  callback: string;
  lastUsed: string;
  clientId: string;
  issuer: string;
  claims: string;
}

export interface ScimToken {
  id: string;
  name: string;
  prefix: string;
  lastUsed: string;
}

export interface Webhook {
  id: string;
  name: string;
  events: string;
  status: WebhookStatus;
}

export interface AppItem {
  id: string;
  name: string;
  protocol: "OIDC" | "SAML";
  clientId: string;
  callback: string;
  status: ClientStatus;
  /** 运行时登记的完整策略；演示数据可省略，live 数据由 api.ts 映射。 */
  clientType?: "public" | "confidential";
  tokenEndpointAuthMethod?: "none" | "client_secret_basic";
  redirectURIs?: string[];
}

/** 管理端草稿/发布模型：消费共享 Branding wire 形状，另加本地版本元数据。 */
export interface Branding extends BrandingWire {
  draftVersion: number;
  publishedAt: string;
}

export interface Policies {
  password: { minLength: number; reuse: number; blacklist: boolean };
  login: { sessionPolicy: string; maxSessions: number; idleMinutes: number; captcha: string };
  ssoMfa: { sso: boolean; mfaTenant: boolean; mfaOrg: boolean };
  version: number;
}

export interface AuditEvent {
  id: string;
  /** 唯一时间事实：UTC ISO instant。展示串由 audit-time.formatInstant 派生，绝不用于过滤/比较。 */
  occurredAt: string;
  event: string;
  actor: string;
  ip: string;
  result: AuditResult;
}

/** 共用同一时间事实的活动 / 待办视图模型。 */
export interface Activity {
  id: string;
  text: string;
  /** UTC ISO instant；展示串由 formatInstant 派生。 */
  occurredAt: string;
  tone: "ok" | "info" | "off";
}

export interface PendingItem {
  id: string;
  text: string;
  /** UTC ISO instant；展示串由 formatInstant 派生。 */
  occurredAt: string;
  action: string;
}

/** 数据来源：live = 来自 admin API；demo = 没有真实数据源，展示演示数据。 */
export type DataOrigin = "live" | "demo";

export const DATA_COLLECTIONS = [
  "orgs", "users", "roles", "permissions", "providers", "scimTokens",
  "webhooks", "apps", "branding", "policies", "audit", "activities", "pending",
] as const;

export type DataCollection = (typeof DATA_COLLECTIONS)[number];

/** 有 admin API 数据源的集合。 */
export const LIVE_COLLECTIONS: readonly DataCollection[] = ["orgs", "users", "roles", "permissions", "providers", "scimTokens"];

/** 真实模式下仍然没有数据源、必须如实标为 demo 的集合（后端无相应写端点）。 */
export const DEMO_ONLY_COLLECTIONS: readonly DataCollection[] = [
  "webhooks", "apps", "branding", "policies", "audit", "activities", "pending",
];

/** 每个集合的数据来源。未在 admin API 落地的集合必须如实标记为 demo。 */
export type DataOrigins = Record<DataCollection, DataOrigin>;

export function demoOrigins(): DataOrigins {
  const origins = {} as DataOrigins;
  for (const collection of DATA_COLLECTIONS) origins[collection] = "demo";
  return origins;
}

export interface ConsoleData {
  tenant: { key: string; name: string };
  orgs: Org[];
  users: User[];
  roles: Role[];
  permissions: Permission[];
  providers: Provider[];
  scimTokens: ScimToken[];
  webhooks: Webhook[];
  apps: AppItem[];
  branding: Branding;
  policies: Policies;
  audit: AuditEvent[];
  activities: Activity[];
  pending: PendingItem[];
}

export function demoData(): ConsoleData {
  const now = new Date();
  // demo adapter：与 wire / local-write 一样，时间一律经 toInstant 归一化成同形 ISO instant。
  // 相对当前 UTC 日历日生成，保持「今天 / 昨天 / 更早」的演示语义在任意时刻都成立。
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
      { id: "r1", name: "超级管理员", scope: tenantScope, members: 3, permissions: ["users:read", "users:write", "orgs:manage", "apps:manage", "branding:publish", "audit:read"], dataScope: "ALL", bindings: [] },
      { id: "r2", name: "应用管理员", scope: tenantScope, members: 8, permissions: ["users:read", "apps:manage"], dataScope: "ALL", bindings: [] },
      { id: "r3", name: "研发成员", scope: roleScope("organization", r3Bindings), members: 42, permissions: ["users:read", "users:write", "orgs:read"], dataScope: "DEPT_AND_CHILD", bindings: r3Bindings },
      { id: "r4", name: "只读审计员", scope: tenantScope, members: 5, permissions: ["users:read", "audit:read"], dataScope: "ALL", bindings: [] },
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
      { id: "w1", name: "审计归档", events: "audit.*", status: "active" },
      { id: "w2", name: "权限变更通知", events: "role.changed", status: "active" },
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
    policies: {
      password: { minLength: 8, reuse: 5, blacklist: true },
      login: { sessionPolicy: "multi", maxSessions: 10, idleMinutes: 30, captcha: "字符图" },
      ssoMfa: { sso: true, mfaTenant: true, mfaOrg: true },
      version: 12,
    },
    audit: [
      { id: "e1", occurredAt: instant(0, 9, 14), event: "用户登录", actor: "林知远", ip: "10.0.2.31", result: "success" },
      { id: "e2", occurredAt: instant(1, 16, 40), event: "角色绑定变更", actor: "陈舒", ip: "10.0.2.44", result: "success" },
      { id: "e3", occurredAt: instant(8, 0, 0), event: "品牌发布", actor: "赵启明", ip: "203.0.113.8", result: "success" },
      { id: "e4", occurredAt: instant(7, 0, 0), event: "密码重置尝试", actor: "未知", ip: "198.51.100.12", result: "failure" },
    ],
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
