// console-web 的 admin API 客户端。管理端只认 Bearer Token（不走 pages-web 的 SSO Cookie），
// 且响应统一为 {success,data,error} Envelope。未配置 Token 时页面自动使用演示数据。

import type { Org, User, Provider, ScimToken } from "./data";

type Json = Record<string, unknown>;

export interface Connection {
  token: string;
  tenant: string;
  base: string;
}

const TOKEN_KEY = "iam_console_token";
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
    token: stored(TOKEN_KEY) || import.meta.env.VITE_IAM_CONSOLE_TOKEN || "",
    tenant: stored(TENANT_KEY) || import.meta.env.VITE_IAM_TENANT || "acme-corp",
    base: stored(BASE_KEY) || import.meta.env.VITE_IAM_ADMIN_BASE || "",
  };
}

export function saveConnection(next: Connection): void {
  localStorage.setItem(TOKEN_KEY, next.token.trim());
  localStorage.setItem(TENANT_KEY, next.tenant.trim() || "acme-corp");
  localStorage.setItem(BASE_KEY, next.base.trim());
}

export function clearConnection(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(TENANT_KEY);
  localStorage.removeItem(BASE_KEY);
}

export function isConnected(): boolean {
  return readConnection().token.length > 0;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const conn = readConnection();
  const headers = new Headers(init?.headers);
  headers.set("Authorization", `Bearer ${conn.token}`);
  headers.set("X-Tenant-ID", conn.tenant);
  if (init?.body) headers.set("Content-Type", "application/json");
  const response = await fetch(`${conn.base}${path}`, { ...init, headers });
  if (response.status === 204) return undefined as T;
  const payload = (await response.json().catch(() => ({}))) as {
    success?: boolean;
    data?: T;
    error?: { code?: string; message?: string };
  };
  if (!response.ok || !payload.success || payload.data === undefined) {
    throw new Error(payload.error?.message || `请求失败 (${response.status})`);
  }
  return payload.data;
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
    status: text(raw.status) === "disabled" ? "disabled" : "active",
  };
}

function userView(raw: Json): User {
  return {
    id: text(raw.id),
    name: text(raw.display_name) || text(raw.username, "未命名用户"),
    username: text(raw.username),
    status: text(raw.status) === "disabled" ? "disabled" : "active",
    orgIds: list(raw.orgs).map((item) => text(item.id)).filter(Boolean),
    phone: text(raw.phone),
    email: text(raw.email),
    lastLogin: raw.last_login_at ? text(raw.last_login_at).slice(0, 16).replace("T", " ") : "—",
    mfa: flag(raw.mfa_enabled),
    sessions: 0,
    roles: [],
  };
}

function providerView(raw: Json): Provider {
  const config = raw.config && typeof raw.config === "object" ? (raw.config as Json) : {};
  return {
    key: text(raw.key),
    name: text(raw.name, text(raw.key)),
    type: text(raw.type).toUpperCase(),
    status: text(raw.status) === "disabled" ? "disabled" : "active",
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

  setUserStatus(id: string, status: string) {
    return request<Json>(`/api/v1/users/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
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

  updateProvider(key: string, input: { name?: string; config?: Json; status?: string }) {
    return request<Json>(`/api/v1/identity-providers/${encodeURIComponent(key)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    });
  },

  deleteProvider(key: string) {
    return request<Json>(`/api/v1/identity-providers/${encodeURIComponent(key)}`, { method: "DELETE" });
  },

  createScimToken(name: string) {
    return request<{ token?: string }>("/api/v1/scim-tokens", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  },

  revokeScimToken(id: string) {
    return request<Json>(`/api/v1/scim-tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
};
