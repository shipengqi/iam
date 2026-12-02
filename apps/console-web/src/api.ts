// console-web 的 admin API 客户端（P2-7）：Bearer Token 来自 OIDC 会话
// （由 oidc.ts 经托管登录页换发），不再手工填写；响应统一为 {success,data,error}。
// 未登录时页面使用演示数据。

import { IAMClient, TokenSession } from "@iam/sdk-js";
import type { AppItem, Org, User, Provider, ScimToken, Role, Permission, RoleBinding, AuditEvent } from "./data";
import { accessToken, isAuthenticated, login, oidcConfig, tokenStore } from "./oidc.ts";
import { consoleRuntimeConfig } from "./runtime-config.ts";
import { toInstant } from "./audit-time.ts";
import { roleScope, toBackendScope, type RoleScope } from "./scope.ts";
import {
  accountStatusFromWire, clientStatusFromWire, organizationStatusFromWire, providerStatusFromWire,
} from "./status.ts";

type Json = Record<string, unknown>;

export interface Connection {
  token: string;
  tenant: string;
  base: string;
}

const TENANT_KEY = "iam_console_tenant";
const BASE_KEY = "iam_console_base";

function stored(key: string): string {
  try {
    return localStorage.getItem(key) || "";
  } catch {
    return "";
  }
}

export function readConnection(): Connection {
  return {
    // token 唯一来源是 OIDC 会话（auth-service 签发），不再支持手工 Token。
    token: accessToken(),
    tenant: stored(TENANT_KEY) || oidcConfig().tenant,
    base: stored(BASE_KEY) || consoleRuntimeConfig().adminBase || import.meta.env?.VITE_IAM_ADMIN_BASE || "",
  };
}

export function saveConnection(next: Connection): void {
  // 仅保存非凭据的连接配置（租户 / API 地址）；token 由 oidc.ts 会话管理。
  localStorage.setItem(TENANT_KEY, next.tenant.trim() || oidcConfig().tenant);
  localStorage.setItem(BASE_KEY, next.base.trim());
}

export function clearConnection(): void {
  localStorage.removeItem(TENANT_KEY);
  localStorage.removeItem(BASE_KEY);
}

export function isConnected(): boolean {
  return isAuthenticated();
}

// token 会话：刷新算法/单飞/401 重试都在 SDK TokenSession；
// app 只注入存储适配（oidc tokenStore）与「凭证失效 → 跳登录」回调。
let session: TokenSession | null = null;
/** 重置 token 会话单例（测试隔离 / 重新登录后清 in-flight 状态）。 */
export function resetTokenSession(): void {
  session = null;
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
      onExpired: () => { void login(cfg); },
    });
  }
  return session;
}

// 管理面 adapter：Bearer Token + X-Tenant-ID；401 自动刷新重试一次由
// TokenSession 收口，Envelope 解析与错误语义由共享 module 提供。
async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const conn = readConnection();
  const headers = new Headers(init?.headers);
  headers.set("X-Tenant-ID", conn.tenant);
  return tokenSession().request<T>(`${conn.base}${path}`, init, headers);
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

function orgView(raw: Json): Org {
  return {
    id: text(raw.id),
    name: text(raw.name, "未命名组织"),
    code: text(raw.code),
    parentId: raw.parent_id == null ? null : text(raw.parent_id),
    path: text(raw.path),
    memberCount: 0,
    bindingCount: 0,
    status: organizationStatusFromWire(raw.status),
  };
}

function userView(raw: Json): User {
  return {
    id: text(raw.id),
    name: text(raw.display_name) || text(raw.username, "未命名用户"),
    username: text(raw.username),
    // 账号 wire 的 suspended / 未知值在 mapper 里一次收口为 disabled，绝不读作 active。
    status: accountStatusFromWire(raw.status),
    orgIds: list(raw.orgs).map((item) => text(item.id)).filter(Boolean),
    phone: text(raw.phone),
    email: text(raw.email),
    lastLogin: raw.last_login_at ? text(raw.last_login_at).slice(0, 16).replace("T", " ") : null,
    // 服务端未返回时保持未知（页面显示 —），不要把缺失字段伪造成 false/0。
    mfa: raw.mfa_enabled == null ? null : flag(raw.mfa_enabled),
    sessions: null,
    roles: [],
  };
}

function providerView(raw: Json): Provider {
  const config = raw.config && typeof raw.config === "object" ? (raw.config as Json) : {};
  return {
    key: text(raw.key),
    name: text(raw.name, text(raw.key)),
    type: text(raw.type).toUpperCase(),
    status: providerStatusFromWire(raw.status),
    callback: text(config.callback_url) || text(config.redirect_uri),
    lastUsed: "—",
    clientId: text(config.client_id, "—"),
    issuer: text(config.issuer, "—"),
    claims: "—",
  };
}

function tokenView(raw: Json): ScimToken {
  return {
    id: text(raw.id),
    name: text(raw.name, "未命名 Token"),
    prefix: text(raw.prefix),
    lastUsed: raw.last_used_at ? text(raw.last_used_at).slice(0, 16).replace("T", " ") : "从未使用",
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

function appView(raw: Json): AppItem {
  const redirects = Array.isArray(raw.redirect_uris) ? raw.redirect_uris : [];
  return {
    id: text(raw.id),
    name: text(raw.name, "未命名应用"),
    protocol: text(raw.client_type) === "confidential" ? "OIDC" : "OIDC",
    clientId: text(raw.client_id),
    callback: redirects.length ? text(redirects[0]) : "",
    status: clientStatusFromWire(raw.status),
  };
}

// wire adapter：把 analytics trend（UTC 日期串 "YYYY-MM-DD"）映射成审计事件视图。
// 时间与 demo / local-write 一样经 toInstant 归一成同一 ISO instant，绝不留展示串字段。
export function auditSummaryToView(trend: { date: string }, index: number): AuditEvent {
  return {
    id: `trend-${index}`,
    occurredAt: toInstant(trend.date),
    event: "审计事件汇总",
    actor: "—",
    ip: "—",
    result: "success",
  };
}

export const api = {
  async loadOrgs(): Promise<Org[]> {
    const data = await request<Json[] | { items?: Json[] }>("/api/v1/orgs?offset=0&limit=200");
    return (Array.isArray(data) ? data : data.items || []).map(orgView);
  },

  async loadUsers(): Promise<User[]> {
    const data = await request<Json[] | { items?: Json[] }>("/api/v1/users?offset=0&limit=200");
    return (Array.isArray(data) ? data : data.items || []).map(userView);
  },

  async loadProviders(): Promise<Provider[]> {
    const data = await request<{ providers?: Json[] }>("/api/v1/identity-providers");
    return (data.providers || []).map(providerView);
  },

  async loadScimTokens(): Promise<ScimToken[]> {
    const data = await request<{ tokens?: Json[] }>("/api/v1/scim-tokens");
    return (data.tokens || []).map(tokenView);
  },

  // RBAC 三集合：登录后从后端加载真实数据替换 demo，避免 live 写操作带 demo ID
  // 打真库 404。Role.permissions 对外保持 code 语义（与 UI 勾选一致），
  // 由 permission_id 列表经 permissions 映射反查得到。
  async loadPermissions(): Promise<Permission[]> {
    const data = await request<Json[] | { items?: Json[] }>("/api/v1/permissions?offset=0&limit=200");
    return (Array.isArray(data) ? data : data.items || []).map(permissionView);
  },

  async loadBindings(users: User[], orgs: Org[]): Promise<RoleBinding[]> {
    const data = await request<{ items?: Json[] }>("/api/v1/role-bindings");
    const userName = (id: string) => users.find((u) => u.id === id)?.name || "";
    const orgName = (id: string) => orgs.find((o) => o.id === id)?.name || "";
    return (data.items || []).map((raw) => bindingView(raw, userName, orgName));
  },

  async loadRoles(permissions: Permission[], bindings: RoleBinding[]): Promise<Role[]> {
    const data = await request<Json[] | { items?: Json[] }>("/api/v1/roles?offset=0&limit=200");
    const roles = (Array.isArray(data) ? data : data.items || []).map((raw): Role => {
      const roleID = text(raw.id);
      const roleBindings = bindings.filter((b) => b.roleId === roleID);
      return {
        id: roleID,
        name: text(raw.name, text(raw.code, "未命名角色")),
        // Definition ownership does not determine permission scope; bindings do.
        scope: roleScope(text(raw.scope_type), roleBindings),
        members: new Set(roleBindings.map((b) => b.userId)).size,
        permissions: [], // 由 role-permissions 端点填充
        dataScope: "ALL", // 后端无此字段，默认 ALL，不伪造继承语义
        bindings: roleBindings,
      };
    });
    const codeByID = new Map(permissions.map((p) => [p.id, p.code]));
    // 每个角色的权限点来自 GET /roles/:id/permissions（返回 permission_id）。
    await Promise.all(roles.map(async (role) => {
      try {
        const rp = await request<{ items?: Json[] }>(`/api/v1/roles/${encodeURIComponent(role.id)}/permissions`);
        role.permissions = (rp.items || [])
          .map((item) => codeByID.get(text(item.permission_id)))
          .filter((code): code is string => !!code);
      } catch {
        // 单个角色的权限加载失败不阻断列表；保留空权限，由 error 状态提示。
        role.permissions = [];
      }
    }));
    return roles;
  },

  async loadOverview(): Promise<OverviewMetrics> {
    const data = await request<Json>("/api/v1/analytics/overview?days=7");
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

  createOrg(input: { name: string; code: string; parentId?: string }) {
    return request<Json>("/api/v1/orgs", {
      method: "POST",
      body: JSON.stringify({
        name: input.name,
        code: input.code,
        ...(input.parentId ? { parent_id: input.parentId } : {}),
      }),
    });
  },

  moveOrg(id: string, parentId: string | null) {
    return request<Json>(`/api/v1/orgs/${encodeURIComponent(id)}/move`, {
      method: "PATCH",
      body: JSON.stringify({ parent_id: parentId }),
    });
  },

  deleteOrg(id: string) {
    return request<null>(`/api/v1/orgs/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  createUser(input: { username: string; password: string; displayName: string; email?: string; orgIds?: string[] }) {
    return request<Json>("/api/v1/users", {
      method: "POST",
      body: JSON.stringify({
        username: input.username,
        password: input.password,
        display_name: input.displayName,
        ...(input.email ? { email: input.email } : {}),
        ...(input.orgIds?.length ? { org_ids: input.orgIds } : {}),
      }),
    });
  },

  setUserStatus(id: string, status: "active" | "suspended") {
    return request<Json>(`/api/v1/users/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
  },

  logoutAll(id: string) {
    return request<Json>(`/api/v1/users/${encodeURIComponent(id)}/logout-all`, { method: "POST" });
  },

  // 管理端重置：不验旧密码，与自助改密 /password 是两条独立端点。
  resetUserPassword(id: string, newPassword: string) {
    return request<Json>(`/api/v1/users/${encodeURIComponent(id)}/reset-password`, {
      method: "POST",
      body: JSON.stringify({ new_password: newPassword }),
    });
  },

  setUserOrgs(id: string, orgIds: string[]) {
    return request<Json>(`/api/v1/users/${encodeURIComponent(id)}/orgs`, {
      method: "PUT",
      body: JSON.stringify({ org_ids: orgIds }),
    });
  },

  deleteUser(id: string) {
    return request<null>(`/api/v1/users/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  updateProvider(key: string, input: { name?: string; config?: Json; status?: "active" | "disabled" }) {
    return request<Json>(`/api/v1/identity-providers/${encodeURIComponent(key)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    });
  },

  deleteProvider(key: string) {
    return request<Json>(`/api/v1/identity-providers/${encodeURIComponent(key)}`, { method: "DELETE" });
  },

  // 角色 / 权限点 / 绑定：服务端拥有策略版本递增与租户校验，客户端只映射参数。
  createRole(input: { name: string; scope: RoleScope }) {
    return request<Json>("/api/v1/roles", {
      method: "POST",
      body: JSON.stringify({
        // 后端 RoleInput 必填 code；console 表单只收集名称与范围，据此生成稳定 code。
        code: input.name.trim().toLowerCase().replace(/\s+/g, "-"),
        name: input.name,
        // 组织身份由后续绑定表达，scope_type 只声明角色的作用范围类型。
        scope_type: toBackendScope(input.scope),
      }),
    });
  },

  // grantPermission 一次只接受一个 permission_id（rbac_admin_handler.go）。
  grantPermission(roleID: string, permissionID: string) {
    return request<null>(`/api/v1/roles/${encodeURIComponent(roleID)}/permissions`, {
      method: "POST",
      body: JSON.stringify({ permission_id: permissionID }),
    });
  },

  createBinding(input: { roleId: string; userId: string; orgId?: string; inherit: boolean }) {
    return request<Json>("/api/v1/role-bindings", {
      method: "POST",
      body: JSON.stringify({
        role_id: input.roleId,
        user_id: input.userId,
        ...(input.orgId ? { org_id: input.orgId } : {}),
        inherit: input.inherit,
      }),
    });
  },

  deleteBinding(id: string) {
    return request<null>(`/api/v1/role-bindings/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  createPermission(input: { code: string; resource: string; action: string; description: string }) {
    return request<Json>("/api/v1/permissions", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  deletePermission(id: string) {
    return request<null>(`/api/v1/permissions/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  createIdP(input: { key: string; name: string; type: string; callback: string }) {
    return request<Json>("/api/v1/identity-providers", {
      method: "POST",
      body: JSON.stringify({
        key: input.key,
        name: input.name,
        type: input.type,
        config: { callback_url: input.callback },
      }),
    });
  },

  createScimToken(name: string): Promise<{ token: string }> {
    return request<{ token: string }>("/api/v1/scim-tokens", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  },

  revokeScimToken(id: string) {
    return request<Json>(`/api/v1/scim-tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  createIdentityMapping(input: {
    userId: string; providerKey: string; subject: string; email?: string; emailVerified?: boolean;
  }) {
    return request<Json>("/api/v1/identity-mappings", {
      method: "POST",
      body: JSON.stringify({
        user_id: input.userId,
        provider_key: input.providerKey,
        subject: input.subject,
        ...(input.email ? { email: input.email } : {}),
        ...(input.emailVerified === undefined ? {} : { email_verified: input.emailVerified }),
      }),
    });
  },

  async loadApps(): Promise<AppItem[]> {
    const raw = await request<Json[]>("/api/v1/apps");
    return (Array.isArray(raw) ? raw : []).map(appView);
  },

  createApp(input: {
    name: string; clientID: string; clientType?: string; tokenEndpointAuthMethod?: string;
    redirectURIs: string[]; status?: "active" | "disabled";
  }): Promise<{ app: Json; client_secret?: string }> {
    return request<{ app: Json; client_secret?: string }>("/api/v1/apps", {
      method: "POST",
      body: JSON.stringify({
        name: input.name,
        client_id: input.clientID,
        ...(input.clientType ? { client_type: input.clientType } : {}),
        ...(input.tokenEndpointAuthMethod ? { token_endpoint_auth_method: input.tokenEndpointAuthMethod } : {}),
        redirect_uris: input.redirectURIs,
        ...(input.status ? { status: input.status } : {}),
      }),
    });
  },

  updateApp(id: string, patch: { status?: "active" | "disabled"; name?: string }): Promise<Json> {
    return request<Json>(`/api/v1/apps/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
  },

  deleteApp(id: string) {
    return request<Json>(`/api/v1/apps/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
};
