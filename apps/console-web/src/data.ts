// console-web 领域模型与空状态。真实后端返回字段由 api.ts 映射成这些视图模型。

import type { Branding as BrandingWire, LoginCopy } from "@iam/ui";
import type { RoleScope } from "./scope.ts";
import { DEFAULT_BRAND } from "@iam/ui";
import type {
  AccountStatus, AuditResult, ClientStatus, OrganizationStatus, ProviderStatus, WebhookStatus,
} from "./status.ts";

export type PageKey =
  | "overview" | "orgs" | "users" | "roles" | "permissions"
  | "identity" | "integrations" | "apps" | "branding" | "policies" | "abac" | "audit";

export interface Org {
  id: string;
  name: string;
  code: string;
  parentId: string | null;
  /** 服务端物化路径。UI 不解析、不展示它；层级由 org-directory 按 parentId 解释。 */
  path: string;
  memberCount: number | null;
  bindingCount: number | null;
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
  /** MemberView 在 avatar_url 缺省时为空；undefined 表示服务端未提供该字段。 */
  avatarUrl?: string;
  /** undefined means the server did not provide verification/lockout state. */
  emailVerifiedAt?: string | null;
  lockedUntil?: string | null;
  /** 服务端计算的最近登录时间；本地新建/未知时为 null，页面显示 —。 */
  lastLogin: string | null;
  /** 服务端计算的 MFA 状态；本地未知时为 null，页面显示 —。 */
  mfa: boolean | null;
  /** 服务端结算的活动会话数；本地未知时为 null，页面显示 —。 */
  sessions: number | null;
  roles: string[];
}

/** 管理端编辑用户资料的差量补丁；未出现的字段不提交，避免空值覆盖。 */
export interface UserProfilePatch {
  displayName?: string;
  avatarUrl?: string;
}

/** 绑定的组织身份：id 是权威键，name 只用于展示。 */
export interface OrgRef {
  id: string;
  name: string;
}

export interface RoleBinding {
  id: string;
  /** 绑定的角色 ID（live 数据由后端 role_id 映射；测试样本可省略）。 */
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
  /** 后端稳定标识：编辑时原样回传，不在前端改写，避免破坏授权引用。 */
  code: string;
  name: string;
  description: string;
  /** 上级角色 ID；PATCH 是全量覆盖，编辑时必须带上原值。 */
  parentId: string;
  scope: RoleScope;
  members: number;
  /** UI 展示用的权限码；写入 Always 使用下面完整的服务端 ID 集合。 */
  permissions: string[];
  /** listRoles 内嵌的全量权限 ID，不受权限目录分页影响。 */
  permissionIds: string[];
  bindings: RoleBinding[];
}

export interface Permission {
  id: string;
  code: string;
  resource: string;
  action: string;
  /** 缺省 allow；显式 deny 覆盖 allow。 */
  effect?: "allow" | "deny";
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
  /** 后端 domain.IdPConfig 原始结构，供详情编辑与保存复用。 */
  rawConfig?: Record<string, unknown>;
}

export interface ScimToken {
  id: string;
  name: string;
  prefix: string;
  lastUsed: string;
}

export interface Webhook {
  id: string;
  url: string;
  /** 订阅的事件类型；"*" 表示全部事件。 */
  events: string[];
  /** 只在创建/轮换时提交；读取接口不返回明文。 */
  secret?: string;
  status: WebhookStatus;
  /** 服务端是否已配置签名密钥；读取接口只返回这个布尔事实。 */
  hasSecret?: boolean;
  createdAt?: string;
}

export interface AppItem {
  id: string;
  name: string;
  protocol: "OIDC" | "SAML";
  clientId: string;
  callback: string;
  status: ClientStatus;
  /** 部署/种子登记的系统客户端：不能删除或停用；缺省视为普通应用。 */
  builtin?: boolean;
  /** 运行时登记的完整策略；字段可省略，服务端数据由 api.ts 映射。 */
  clientType?: "public" | "confidential";
  tokenEndpointAuthMethod?: "none" | "client_secret_basic";
  redirectURIs?: string[];
  postLogoutRedirectURIs?: string[];
  backChannelLogoutURI?: string;
  backChannelLogoutSessionRequired?: boolean;
  grantTypes?: string[];
  scopes?: string[];
  resourceAudiences?: string[];
  allowedOrigins?: string[];
}

export interface ABACPolicy {
  id: string;
  tenant_id?: string;
  name: string;
  effect: "allow" | "deny";
  resource: string;
  action: string;
  conditions: Record<string, unknown>;
  priority: number;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface ABACPolicyInput {
  name: string;
  effect: "allow" | "deny";
  resource: string;
  action: string;
  conditions: Record<string, unknown>;
  priority: number;
  enabled: boolean;
}

/** PATCH /api/v1/apps/:id 的允许字段；不含 client_type/secret，避免一次性凭据缺口。 */
export interface AppPolicyPatch {
  name?: string;
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  back_channel_logout_uri?: string;
  back_channel_logout_session_required?: boolean;
  grant_types?: string[];
  scopes?: string[];
  resource_audiences?: string[];
  allowed_origins?: string[];
}

/** 管理端草稿/发布模型：消费共享 Branding wire 形状，另加本地版本元数据。 */
export interface Branding extends BrandingWire {
  draftVersion: number;
  publishedAt: string;
}

/** 应用品牌覆盖的 wire 形状：只包含能覆盖的字段，空串等价于未设置。 */
export interface AppBrandingOverlay {
  productName?: string;
  logoUrl?: string;
  faviconUrl?: string;
  primaryColor?: string;
  login?: { copy?: Record<string, LoginCopy> };
}

/** 应用品牌管理视图：overlay 是当前编辑内容，resolved 是服务端算好的完整预览。 */
export interface AppBrandingView {
  overlay: AppBrandingOverlay;
  draftVersion: number;
  publishedAt: string;
  resolved: BrandingWire;
  verifiedDomains?: string[];
}

/** 审计事件类型的稳定 code：过滤与展示共用；文案只在渲染期由 i18n 派生。 */
export type AuditEventType = "login" | "role" | "branding" | "password" | "account" | "other";

export interface AuditEvent {
  id: string;
  /** 唯一时间事实：UTC ISO instant。展示串由 audit-time.formatInstant 派生，绝不用于过滤/比较。 */
  occurredAt: string;
  event: AuditEventType;
  /** 后端原始 action code；表格作为副文本展示，避免「其他事件」掩盖真实动作。 */
  action?: string;
  actor: string;
  ip: string;
  result: AuditResult;
}

/** analytics overview 的聚合事实。是与审计事件列表分离的摘要，绝不充当事件。 */
export interface OverviewMetrics {
  users: number;
  active: number;
  mfa: number;
  passkey: number;
  auditTotal: number;
  auditSuccess: number;
  auditFailure: number;
  trends: { date: string; events: number }[];
  topActions: { action: string; count: number }[];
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
  /** 同类待办的真实条数；概览指标按它求和，缺失时按单条计。 */
  count?: number;
  /** 操作按钮的目标页；存在时按钮走站内导航，不再只弹提示。 */
  page?: PageKey;
}

/** 数据来源：live = 来自 admin API；unavailable = 尚无服务端数据。 */
export type DataOrigin = "live" | "unavailable";

export const DATA_COLLECTIONS = [
  "orgs", "users", "roles", "permissions", "providers", "scimTokens",
  "webhooks", "apps", "branding", "policies", "audit", "activities", "pending",
  // 草稿集合：读取与错误归属由 draft-collection module 拥有，不进 console-read 的全量计划。
  "abac", "orgMfa",
] as const;

export type DataCollection = (typeof DATA_COLLECTIONS)[number];

/** 有 admin API 数据源的集合。 */
export const LIVE_COLLECTIONS: readonly DataCollection[] = ["orgs", "users", "roles", "permissions", "providers", "scimTokens", "webhooks", "apps", "branding", "policies", "audit", "activities", "pending"];

/** 尚无服务端数据源、必须如实标为 unavailable 的集合。当前所有集合都已接线。 */
export const UNAVAILABLE_COLLECTIONS: readonly DataCollection[] = [];

/** 每个集合的数据来源。未在 admin API 落地的集合必须如实标记为 unavailable。 */
export type DataOrigins = Record<DataCollection, DataOrigin>;

export function emptyOrigins(): DataOrigins {
  const origins = {} as DataOrigins;
  for (const collection of DATA_COLLECTIONS) origins[collection] = "unavailable";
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
  /** 真实审计事件；后端暂无列表端点时保持空，不拿摘要合成。 */
  audit: AuditEvent[];
  /** 独立呈现的聚合摘要；null 表示尚未取回。 */
  overview: OverviewMetrics | null;
  activities: Activity[];
  pending: PendingItem[];
}

export function emptyData(tenant = ""): ConsoleData {
  return {
    tenant: { key: tenant, name: tenant },
    orgs: [], users: [], roles: [], permissions: [], providers: [], scimTokens: [],
    webhooks: [], apps: [], audit: [], overview: null, activities: [], pending: [],
    branding: { ...DEFAULT_BRAND, tenantId: tenant, draftVersion: 0, publishedAt: "" },
  };
}
