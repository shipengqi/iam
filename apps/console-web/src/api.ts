import { t } from "./i18n/index.ts";
// console-web 的 admin API 客户端（P2-7）：Bearer Token 来自 OIDC 会话
// （由 oidc.ts 经托管登录页换发），不再手工填写；响应统一为 {success,data,error}。
// 未登录时必须先完成认证。

import { IAMClient, TokenSession } from "@iam/sdk-js";
import type { ABACPolicy, Activity, AppBrandingView, AppItem, AuditEvent, Branding, Org, User, PendingItem, Provider, ScimToken, Role, Permission, RoleBinding, OverviewMetrics, Webhook } from "./data";
import { auditTypeFromAction, toInstant } from "./audit-time.ts";
import { RECENT_ACTIVITY_LIMIT, recentActivities } from "./recent-activity.ts";
import { pendingItemsFromWire } from "./pending-items.ts";
import { attachmentFilename } from "./download.ts";
import type { AuditResult } from "./status.ts";

// 审计行的 outcome 存在 metadata JSON 里；失败/未知一律按 failure 展示，
// 不把缺失结果美化为 success。accepted 是「请求已受理」（如验证邮件已接收），
// committed 是「事务已提交」（uow 领域变更事实的默认 outcome），两者都按成功展示。
function auditResultFromOutcome(outcome: string): AuditResult {
  const code = outcome.toLowerCase();
  if (code === "success" || code === "accepted" || code === "committed") return "success";
  return "failure";
}
function auditResultFromWire(raw: Json): AuditResult {
  const outcome = text(raw.outcome);
  if (outcome) return auditResultFromOutcome(outcome);
  const metadata = raw.metadata;
  if (typeof metadata === "string" && metadata) {
    try {
      const parsed = JSON.parse(metadata) as Json;
      return auditResultFromOutcome(text(parsed.outcome));
    } catch { /* invalid metadata -> failure */ }
  }
  return "failure";
}
import { accessToken, isAuthenticated, login, oidcConfig, tokenStore } from "./oidc.ts";
import { consoleRuntimeConfig } from "./runtime-config.ts";
import { path } from "./admin-contract.generated.ts";
import { roleScope } from "./scope.ts";
import type { MfaFactor, TenantConfig } from "./tenant-config.ts";
import {
  accountStatusFromWire, clientStatusFromWire, organizationStatusFromWire, providerStatusFromWire, webhookStatusFromWire,
} from "./status.ts";

type Json = Record<string, unknown>;

/** 组织级 MFA 策略的 wire 形状；与 domain.OrgMFAPolicy 一一对应。 */
export interface OrgMFAPolicy {
  require_mfa: boolean;
  allowed_factors: MfaFactor[];
}

export interface Connection {
  token: string;
  tenant: string;
  base: string;
}

/** 所有管理面列表共用的查询入参；q 统一由后端解析，前端不做跨页猜测。 */
export interface CollectionQuery {
  q?: string;
  offset?: number;
  limit?: number;
  roleId?: string;
  status?: string;
  orgId?: string;
}

export interface CollectionPage<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

// 连接配置只来自部署的同源 /config.json（本地开发可用 VITE_* 兜底）。
// 页面不再读写租户 / API 地址，避免普通用户提供错误地址或冒用租户头。
export function readConnection(): Connection {
  return {
    // token 唯一来源是 OIDC 会话（auth-service 签发），不再支持手工 Token。
    token: accessToken(),
    tenant: oidcConfig().tenant,
    base: consoleRuntimeConfig().adminBase || import.meta.env?.VITE_IAM_ADMIN_BASE || "",
  };
}

export function isConnected(): boolean {
  return isAuthenticated();
}

// token 会话：刷新算法/单飞/401 重试都在 SDK TokenSession；
// app 只注入存储适配（oidc tokenStore）与「凭证失效 → 跳登录」回调。
let session: TokenSession | null = null;
let redirectingExpired = false;
/** 重置 token 会话单例（测试隔离 / 重新登录后清 in-flight 状态）。 */
export function resetTokenSession(): void {
  session?.invalidate();
  session = null;
  redirectingExpired = false;
}

function tokenSession(): TokenSession {
  if (!session) {
    const cfg = oidcConfig();
    const client = new IAMClient({
      baseURL: cfg.authBase,
      issuer: cfg.authBase || window.location.origin,
      tenantID: cfg.tenant,
      clientID: cfg.clientID,
      redirectURI: cfg.redirectURI,
    });
    session = new TokenSession(client, tokenStore(), {
      // 凭证彻底失效：清本地会话（TokenSession.expire 已清）后跳托管登录页。
      // 标记原因让托管登录页说明「会话已过期」，并保留当前页供回调后恢复。
      onExpired: () => {
        if (redirectingExpired) return;
        redirectingExpired = true;
        // 后台刷新失效：跳转失败时不制造 unhandled rejection，也不猜备用地址。
        // 主登录路径（enterConsole / 重新登录按钮）负责把 code 渲染成显式错误态。
        void login("session-expired", cfg).then((result) => {
          if (!result.ok) console.error("login redirect refused", result.code);
        }).catch(() => { console.error("login redirect failed"); });
      },
    });
  }
  return session;
}

// 管理面 adapter：Bearer Token + X-Tenant-ID；401 自动刷新重试一次由
// TokenSession 收口，Envelope 解析与错误语义由共享 module 提供。
export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const conn = readConnection();
  const headers = new Headers(init?.headers);
  headers.set("X-Tenant-ID", conn.tenant);
  return tokenSession().request<T>(`${conn.base}${path}`, init, headers);
}

// 原始响应请求：CSV / 附件等非 Envelope 成功体（审计导出）。认证头与 401 刷新
// 仍走同一个 TokenSession，只是不解包 data。
async function requestRaw(path: string, init?: RequestInit): Promise<Response> {
  const conn = readConnection();
  const headers = new Headers(init?.headers);
  headers.set("X-Tenant-ID", conn.tenant);
  return tokenSession().requestRaw(`${conn.base}${path}`, init, headers);
}

function text(value: unknown, fallback = ""): string {
  return typeof value === "string" || typeof value === "number" ? String(value) : fallback;
}

function flag(value: unknown): boolean {
  return value === true || value === "true";
}

function list(value: unknown): Json[] {
  return Array.isArray(value) ? value.filter((item): item is Json => !!item && typeof item === "object") : [];
}

function optionalCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function orgView(raw: Json): Org {
  return {
    id: text(raw.id),
    name: text(raw.name, t("orgs.unnamed")),
    code: text(raw.code),
    parentId: raw.parent_id == null ? null : text(raw.parent_id),
    path: text(raw.path),
    memberCount: optionalCount(raw.member_count),
    bindingCount: optionalCount(raw.binding_count),
    status: organizationStatusFromWire(raw.status),
  };
}

function userView(raw: Json): User {
  return {
    id: text(raw.id),
    name: text(raw.display_name) || text(raw.username, t("users.unnamed")),
    username: text(raw.username),
    // 账号 wire 的 suspended / 未知值在 mapper 里一次收口为 disabled，绝不读作 active。
    status: accountStatusFromWire(raw.account_status ?? raw.status),
    orgIds: raw.memberships ? list(raw.memberships).map((item) => text(item.org_id)).filter(Boolean) : list(raw.orgs).map((item) => text(item.id)).filter(Boolean),
    phone: text(raw.phone),
    email: text(raw.email),
    avatarUrl: raw.avatar_url === undefined ? undefined : text(raw.avatar_url),
    emailVerifiedAt: raw.email_verified_at === undefined ? undefined : raw.email_verified_at ? text(raw.email_verified_at) : null,
    lockedUntil: raw.locked_until === undefined ? undefined : raw.locked_until ? text(raw.locked_until) : null,
    lastLogin: raw.last_login_at ? text(raw.last_login_at).slice(0, 16).replace("T", " ") : null,
    // 服务端未返回时保持未知（页面显示 —），不要把缺失字段伪造成 false/0。
    mfa: raw.mfa_enabled == null ? null : flag(raw.mfa_enabled),
    sessions: null,
    roles: Array.isArray(raw.roles) ? raw.roles.filter((role): role is string => typeof role === "string") : [],
  };
}

function parseProviderConfig(raw: unknown): Json {
  if (raw && typeof raw === "object") return raw as Json;
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") return parsed as Json;
    } catch { /* 配置 JSON 损坏时退回空对象，不中断列表渲染 */ }
  }
  return {};
}

function providerView(raw: Json): Provider {
  const config = parseProviderConfig(raw.config);
  const typeKey = text(raw.type).toLowerCase();
  const nested = config[typeKey] && typeof config[typeKey] === "object" ? (config[typeKey] as Json) : {};
  const clientId = text(nested.client_id) || text(nested.app_id) || text(nested.bind_dn) || text(config.client_id, "—");
  const issuer = text(nested.issuer) || text(nested.entity_id) || text(nested.base_url) || text(nested.url) || text(nested.api_url) || text(config.issuer, "—");
  const callback = text(nested.base_url) || text(nested.service_url) || text(config.callback_url) || text(config.redirect_uri);
  const mapping = config.mapping && typeof config.mapping === "object"
    ? Object.entries(config.mapping as Json).filter(([, v]) => typeof v === "string" && v).map(([k, v]) => `${k}→${String(v)}`).join(", ")
    : "";
  return {
    key: text(raw.key),
    name: text(raw.name, text(raw.key)),
    type: text(raw.type).toUpperCase(),
    status: providerStatusFromWire(raw.status),
    callback,
    lastUsed: "—",
    clientId,
    issuer,
    claims: mapping || "—",
    rawConfig: config,
  };
}

function tokenView(raw: Json): ScimToken {
  return {
    id: text(raw.id),
    name: text(raw.name, t("integrations.unnamedToken")),
    prefix: text(raw.prefix),
    lastUsed: raw.last_used_at ? text(raw.last_used_at).slice(0, 16).replace("T", " ") : t("users.neverUsed"),
  };
}

function webhookView(raw: Json): Webhook {
  return {
    id: text(raw.id),
    url: text(raw.url),
    events: stringList(raw.events),
    status: webhookStatusFromWire(raw.status),
    hasSecret: flag(raw.has_secret),
    createdAt: text(raw.created_at),
  };
}

function permissionView(raw: Json): Permission {
  return {
    id: text(raw.id),
    code: text(raw.code),
    resource: text(raw.resource),
    action: text(raw.action),
    description: text(raw.description),
    roleCount: 0, // 后端 listPermissions 不返回引用计数；展示字段，保持 0 不伪造。
  };
}

// bindings 的 userName / 组织展示名后端不返回（只有 user_id / org_id），由调用方用已加载的
// users / orgs 反查填入；反查不到时退回 ID，绝不编造姓名。
function bindingView(raw: Json, userName: (id: string) => string, orgName: (id: string) => string): RoleBinding {
  const userID = text(raw.user_id);
  const orgID = text(raw.org_id);
  return {
    id: text(raw.id),
    roleId: text(raw.role_id),
    userId: userID,
    userName: userName(userID) || userID,
    org: orgID ? { id: orgID, name: orgName(orgID) || orgID } : null,
    inherit: flag(raw.inherit),
    createdAt: raw.created_at ? text(raw.created_at).slice(0, 16).replace("T", " ") : "—",
  };
}

/** 角色行 + 内嵌 permission_ids 的唯一装配点；分页与全量读取共用。 */
function rolesFromWire(rawRoles: Json[], permissions: Permission[], bindings: RoleBinding[]): Role[] {
  const roles = rawRoles.map((raw): Role => {
    const roleID = text(raw.id);
    const roleBindings = bindings.filter((b) => b.roleId === roleID);
    const permissionIds = stringList(raw.permission_ids).filter((id) => id.length > 0);
    return {
      id: roleID,
      code: text(raw.code),
      name: text(raw.name, text(raw.code, t("roles.unnamed"))),
      description: text(raw.description),
      parentId: text(raw.parent_id),
      // Definition ownership does not determine permission scope; bindings do.
      scope: roleScope(text(raw.scope_type), roleBindings),
      members: new Set(roleBindings.map((b) => b.userId)).size,
      permissions: [], // 由 permissionIds 经 permissions 目录映射为 code
      permissionIds, // listRoles 内嵌的全量 ID，不再逐角色请求
      bindings: roleBindings,
    };
  });
  const codeByID = new Map(permissions.map((p) => [p.id, p.code]));
  for (const role of roles) {
    role.permissions = role.permissionIds
      .map((id) => codeByID.get(id))
      .filter((code): code is string => !!code);
  }
  return roles;
}

function stringList(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.filter((item): item is string => typeof item === "string");
  if (typeof raw !== "string" || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

function appView(raw: Json): AppItem {
  const redirects = stringList(raw.redirect_uris);
  const clientType = text(raw.client_type);
  const authMethod = text(raw.token_endpoint_auth_method);
  return {
    id: text(raw.id),
    name: text(raw.name, t("apps.unnamed")),
    protocol: "OIDC",
    clientId: text(raw.client_id),
    callback: redirects.length ? redirects[0] : "",
    status: clientStatusFromWire(raw.status),
    builtin: raw.is_builtin === true,
    ...(clientType === "public" || clientType === "confidential" ? { clientType } : {}),
    ...(authMethod === "none" || authMethod === "client_secret_basic" ? { tokenEndpointAuthMethod: authMethod } : {}),
    redirectURIs: redirects,
    postLogoutRedirectURIs: stringList(raw.post_logout_redirect_uris),
    backChannelLogoutURI: text(raw.back_channel_logout_uri),
    backChannelLogoutSessionRequired: raw.back_channel_logout_session_required === true,
    grantTypes: stringList(raw.grant_types),
    scopes: stringList(raw.scopes),
    resourceAudiences: stringList(raw.resource_audiences),
    allowedOrigins: stringList(raw.allowed_origins),
  };
}

/** 审计列表游标分页查询。actorLike / from / to 下推服务端，避免只筛已加载的一页。 */
export interface AuditEventsQuery {
  cursor?: number;
  limit?: number;
  actorLike?: string;
  from?: string;
  to?: string;
}

export interface AuditEventsPage {
  items: AuditEvent[];
  nextCursor: number | null;
}

/** 审计导出产物：文件名取自 Content-Disposition，内容保持服务端字节不变。 */
export interface AuditExportFile {
  filename: string;
  blob: Blob;
}

// 审计列表的唯一 wire 映射：审计页列表与概览「最近活动」共用同一条路径，
// 避免两处各自解释 actor / outcome / 时间字段。
async function fetchAuditEvents(query: AuditEventsQuery = {}): Promise<AuditEventsPage> {
  const data = await request<{ items?: Json[]; next_cursor?: number | string }>(path("listAuditLogs", {}, {
    limit: query.limit ?? 100,
    cursor: query.cursor && query.cursor > 0 ? query.cursor : undefined,
    actor_like: query.actorLike || undefined,
    from: query.from || undefined,
    to: query.to || undefined,
  }));
  const items = (data.items || []).map((raw): AuditEvent => ({
    id: text(raw.event_id, text(raw.id)),
    occurredAt: toInstant(String(raw.created_at ?? "")),
    event: auditTypeFromAction(text(raw.action)),
    action: text(raw.action),
    actor: text(raw.actor_id),
    ip: text(raw.ip),
    result: auditResultFromWire(raw),
  }));
  const cursor = Number(data.next_cursor);
  return { items, nextCursor: Number.isFinite(cursor) && cursor > 0 ? cursor : null };
}

export const api = {
  async loadOrgs(query: CollectionQuery = {}): Promise<Org[]> {
    const data = await request<Json[] | { items?: Json[] }>(path("listOrgs", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 200,
    }));
    return (Array.isArray(data) ? data : data.items || []).map(orgView);
  },

  async loadUsers(query: CollectionQuery = {}): Promise<User[]> {
    const data = await request<Json[] | { items?: Json[] }>(path("listUsers", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 200,
    }));
    return (Array.isArray(data) ? data : data.items || []).map(userView);
  },

  async loadUsersPage(query: CollectionQuery = {}): Promise<CollectionPage<User>> {
    const data = await request<{ items?: Json[]; total?: number; offset?: number; limit?: number }>(path(query.orgId ? "listOrgUsers" : "listUsers", query.orgId ? { id: query.orgId } : {}, {
      q: query.q, status: query.status, offset: query.offset ?? 0, limit: query.limit ?? 50,
    }));
    return {
      items: (data.items || []).map(userView),
      total: Number(data.total || 0),
      offset: Number(data.offset ?? query.offset ?? 0),
      limit: Number(data.limit ?? query.limit ?? 50),
    };
  },

  async loadProviders(): Promise<Provider[]> {
    const data = await request<{ providers?: Json[] }>(path("listIdPs"));
    return (data.providers || []).map(providerView);
  },

  async loadScimTokens(): Promise<ScimToken[]> {
    const data = await request<{ tokens?: Json[] }>(path("listSCIMTokens"));
    return (data.tokens || []).map(tokenView);
  },

  // RBAC 三集合：登录后从后端加载数据，写操作使用服务端 ID
  // 打真库 404。Role.permissions 对外保持 code 语义（与 UI 勾选一致），
  // 由 permission_id 列表经 permissions 映射反查得到。
  async loadPermissions(query: CollectionQuery = {}): Promise<Permission[]> {
    const data = await request<Json[] | { items?: Json[] }>(path("listPermissions", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 200,
    }));
    return (Array.isArray(data) ? data : data.items || []).map(permissionView);
  },

  async loadPermissionsPage(query: CollectionQuery = {}): Promise<CollectionPage<Permission>> {
    const data = await request<{ items?: Json[]; total?: number; offset?: number; limit?: number }>(path("listPermissions", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 50,
    }));
    return {
      items: (data.items || []).map(permissionView),
      total: Number(data.total || 0),
      offset: Number(data.offset ?? query.offset ?? 0),
      limit: Number(data.limit ?? query.limit ?? 50),
    };
  },

  async loadBindings(users: User[], orgs: Org[]): Promise<RoleBinding[]> {
    const data = await request<{ items?: Json[] }>(path("listBindings", {}, { offset: 0, limit: 200 }));
    const usersByID = new Map(users.map((user) => [user.id, user.name]));
    const orgsByID = new Map(orgs.map((org) => [org.id, org.name]));
    const userName = (id: string) => usersByID.get(id) || "";
    const orgName = (id: string) => orgsByID.get(id) || "";
    return (data.items || []).map((raw) => bindingView(raw, userName, orgName));
  },

  async loadBindingsPage(users: User[], orgs: Org[], query: CollectionQuery = {}): Promise<CollectionPage<RoleBinding>> {
    const data = await request<{ items?: Json[]; total?: number; offset?: number; limit?: number }>(path("listBindings", {}, {
      q: query.q, role_id: query.roleId, offset: query.offset ?? 0, limit: query.limit ?? 50,
    }));
    const usersByID = new Map(users.map((user) => [user.id, user.name]));
    const orgsByID = new Map(orgs.map((org) => [org.id, org.name]));
    const userName = (id: string) => usersByID.get(id) || "";
    const orgName = (id: string) => orgsByID.get(id) || "";
    return {
      items: (data.items || []).map((raw) => bindingView(raw, userName, orgName)),
      total: Number(data.total || 0),
      offset: Number(data.offset ?? query.offset ?? 0),
      limit: Number(data.limit ?? query.limit ?? 50),
    };
  },

  async loadRoles(permissions: Permission[], bindings: RoleBinding[], query: CollectionQuery = {}): Promise<Role[]> {
    const data = await request<Json[] | { items?: Json[] }>(path("listRoles", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 200,
    }));
    return rolesFromWire(Array.isArray(data) ? data : data.items || [], permissions, bindings);
  },

  /** 角色目录分页读取；total 来自服务端，不把一页长度误当总数。 */
  async loadRolesPage(permissions: Permission[], bindings: RoleBinding[], query: CollectionQuery = {}): Promise<CollectionPage<Role>> {
    const data = await request<{ items?: Json[]; total?: number; offset?: number; limit?: number }>(path("listRoles", {}, {
      q: query.q, org_id: query.orgId, offset: query.offset ?? 0, limit: query.limit ?? 50,
    }));
    const items = rolesFromWire(data.items || [], permissions, bindings);
    return {
      items,
      total: Number(data.total ?? items.length),
      offset: Number(data.offset ?? query.offset ?? 0),
      limit: Number(data.limit ?? query.limit ?? 50),
    };
  },

  /** 角色权限写入依据：不受权限目录分页影响的全量 ID 集合。 */
  async loadRolePermissionIDs(roleID: string): Promise<string[]> {
    const rp = await request<{ items?: Json[] }>(path("listRolePermissions", { id: roleID }));
    return (rp.items || []).map((item) => text(item.permission_id)).filter(Boolean);
  },

  // 租户自助配置：目标租户由 X-Tenant-ID 决定，URL 不含可伪造的租户 ID。
  loadOwnTenantConfig(): Promise<TenantConfig> {
    return request<TenantConfig>(path("getOwnTenantConfig"));
  },

  // 品牌草稿与已发布配置由 admin API 提供；公开登录页仍读 auth-service 的 published 视图。
  loadBranding(): Promise<Branding> {
    return request<Branding>(path("getOwnBranding"));
  },

  // 应用品牌：路径由契约生成；client_id 不参与管理端 URL，品牌归属由应用 ID 决定。
  loadAppBranding(id: string): Promise<AppBrandingView> {
    return request<AppBrandingView>(path("getAppBranding", { id }));
  },

  loadOrgMFAPolicy(id: string): Promise<OrgMFAPolicy> {
    return request<OrgMFAPolicy>(path("getOrgMFAPolicy", { id }));
  },

  async loadWebhooks(): Promise<Webhook[]> {
    const data = await request<{ items?: Json[] }>(path("listWebhooks"));
    return (data.items || []).map(webhookView);
  },

  listRoleExclusions() {
    return request<{ items?: Json[] }>(path("listRoleExclusions"));
  },

  async loadApps(): Promise<AppItem[]> {
    const raw = await request<Json[]>(path("listApps"));
    return (Array.isArray(raw) ? raw : []).map(appView);
  },

  async loadABACPolicies(query: CollectionQuery = {}): Promise<ABACPolicy[]> {
    const raw = await request<{ items?: Json[] }>(path("listABACPolicies", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 200,
    }));
    return Array.isArray(raw?.items) ? raw.items as unknown as ABACPolicy[] : [];
  },

  async loadABACPoliciesPage(query: CollectionQuery = {}): Promise<CollectionPage<ABACPolicy>> {
    const raw = await request<{ items?: Json[]; total?: number; offset?: number; limit?: number }>(path("listABACPolicies", {}, {
      q: query.q, offset: query.offset ?? 0, limit: query.limit ?? 50,
    }));
    return {
      items: Array.isArray(raw?.items) ? raw.items as unknown as ABACPolicy[] : [],
      total: Number(raw?.total || 0),
      offset: Number(raw?.offset ?? query.offset ?? 0),
      limit: Number(raw?.limit ?? query.limit ?? 50),
    };
  },

  // 审计事件列表来自真实后端行；主体/IP/instant 都是服务端事实，
  // 分类规则由 audit-time 的 auditTypeFromAction 唯一拥有。
  loadAuditEvents(query: AuditEventsQuery = {}): Promise<AuditEventsPage> {
    return fetchAuditEvents(query);
  },

  // 概览「最近活动」= 同一审计端点的最新若干行，映射交给 recent-activity 模块。
  // 读不到就抛，让读取模块把失败归属到 activities 集合，而不是返回空列表冒充「没有活动」。
  async loadRecentActivity(): Promise<Activity[]> {
    const page = await fetchAuditEvents({ limit: RECENT_ACTIVITY_LIMIT });
    return recentActivities(page.items);
  },

  // 审计导出：GET /api/v1/audit-logs/export 返回 CSV 附件。
  // 与列表共用同一组服务端过滤（actor 模糊 + 时间范围），保证「筛选条件 = 导出范围」；
  // 事件类别是前端分类规则，服务端没有等价谓词，因此不参与导出过滤。
  async exportAuditLogs(query: AuditEventsQuery = {}): Promise<AuditExportFile> {
    const response = await requestRaw(path("exportAuditLogs", {}, {
      actor_like: query.actorLike || undefined,
      from: query.from || undefined,
      to: query.to || undefined,
    }));
    return {
      filename: attachmentFilename(response.headers.get("content-disposition")) ?? "audit-logs.csv",
      blob: await response.blob(),
    };
  },

  verifyAuditChain(): Promise<{ valid: boolean; sequence: number; head_hash: string; checkpoint?: boolean; reason?: string }> {
    return request(path("verifyAuditChain"));
  },

  rotateAppSecret(id: string): Promise<{ client_id: string; client_secret: string }> {
    return request(path("rotateAppSecret", { id }), { method: "POST" });
  },

  deleteRole(id: string): Promise<void> {
    return request(path("deleteRole", { id }), { method: "DELETE" });
  },

  moveOrg(id: string, parentId: string | null): Promise<void> {
    return request(path("moveOrg", { id }), {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ parent_id: parentId ?? "" }),
    });
  },

  listGroups(): Promise<{ items?: Array<{ id: string; display_name: string; external_id?: string }> }> {
    return request(path("listGroups"));
  },

  listGroupBindings(): Promise<{ items?: Array<{ id: string; group_id: string; role_id: string; created_at?: string }> }> {
    return request(path("listGroupBindings"));
  },

  listDelegations(): Promise<{ items?: Array<{ id: string; delegate_binding_id?: string; role_id: string; org_id?: string; inherit?: boolean; created_at?: string }> }> {
    return request(path("listDelegations"));
  },

  publishDelegation(body: { delegate_binding_id: string; role_id: string; org_id?: string; inherit?: boolean }): Promise<unknown> {
    return request(path("publishDelegation"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  },

  revokeDelegation(id: string): Promise<void> {
    return request(path("revokeDelegation", { id }), { method: "DELETE" });
  },

  getUserMemberships(id: string): Promise<{ items?: Array<{ id: string; org_id: string; status: string }> } | Array<{ id: string; org_id: string; status: string }>> {
    return request(path("getUserOrgs", { id }));
  },

  setMembershipStatus(orgId: string, membershipId: string, status: "active" | "suspended"): Promise<unknown> {
    return request(path("setMembershipStatus", { id: orgId, membership_id: membershipId }), {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
  },

  async exportUsers(query: { q?: string; status?: string; orgId?: string } = {}): Promise<AuditExportFile> {
    const endpoint = query.orgId
      ? path("exportOrgUsers", { id: query.orgId }, { q: query.q || undefined, status: query.status && query.status !== "all" ? query.status : undefined })
      : path("exportUsers", {}, { q: query.q || undefined, status: query.status && query.status !== "all" ? query.status : undefined });
    const response = await requestRaw(endpoint);
    return {
      filename: attachmentFilename(response.headers.get("content-disposition")) ?? "users.csv",
      blob: await response.blob(),
    };
  },

  listWebhookDeliveries(id: string, limit = 50): Promise<{ items?: Array<{ id: string; event_id: string; status: string; attempts: number; last_error?: string; created_at: string; next_attempt_at?: string }> }> {
    return request(path("listWebhookDeliveries", { id }, { limit }));
  },

  updateWebhookFull(id: string, patch: { url?: string; events?: string[]; secret?: string; status?: "active" | "inactive" }): Promise<unknown> {
    return request(path("updateWebhook", { id }), {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
  },

  // 概览待办：只读聚合，后端只给 kind / 条数 / 最早时刻；
  // 文案与跳转由 pending-items 视图模型派生，读不到就抛给集合错误。
  async loadPending(): Promise<PendingItem[]> {
    const data = await request<{ items?: unknown[] }>(path("analyticsPending"));
    return pendingItemsFromWire(data.items);
  },

  async loadOverview(): Promise<OverviewMetrics> {
    const data = await request<Json>(path("analyticsOverview", {}, { days: 7 }));
    const users = data.users && typeof data.users === "object" ? (data.users as Json) : {};
    const audit = data.audit && typeof data.audit === "object" ? (data.audit as Json) : {};
    return {
      users: Number(users.total || 0),
      active: Number(users.active || 0),
      mfa: Number(users.mfa_enabled || 0),
      passkey: Number(users.passkey_users || 0),
      auditTotal: Number(audit.total || 0),
      auditSuccess: Number(audit.success || 0),
      auditFailure: Number(audit.failure || 0),
      trends: list(data.trends).map((item) => ({ date: text(item.date), events: Number(item.events || 0) })),
      topActions: list(data.top_actions).map((item) => ({ action: text(item.action), count: Number(item.count || 0) })),
    };
  },
};
