// console-web e2e 公共夹具：注入 OIDC 会话、同源运行配置与可写的 admin API 内存替身。
// 所有写操作只在浏览器进程内的 state 上生效，测试之间互不共享数据。
import type { Page, Route } from "@playwright/test";

type Row = Record<string, unknown>;

export interface ConsoleMockState {
  orgs: Row[];
  users: Row[];
  permissions: Row[];
  roles: Row[];
  bindings: Row[];
  roleExclusions: Row[];
  groups: Row[];
  groupBindings: Row[];
  delegations: Row[];
  identityMappings: Row[];
  providers: Row[];
  tokens: Row[];
  webhooks: Row[];
  apps: Row[];
  abacPolicies: Row[];
  auditLogs: Row[];
  pendingItems: Row[];
  grants: Record<string, string[]>;
  analytics: Row;
  tenantConfig: Row;
  branding: Row;
  /** 已发布品牌快照：草稿写入不得改动它，只有 publish 才推进。 */
  publishedBranding: Row;
  /** 应用级品牌草稿与已发布覆盖，按 app.id 索引。 */
  appBrandings: Record<string, { overlay: Row; publishedOverlay: Row; draftVersion: number; publishedAt: string | null }>;
  /** 组织级 MFA 策略按组织各存一份：切换组织必须读到各自的值。 */
  orgMfaPolicies: Record<string, Row>;
}

export interface RecordedRequest {
  method: string;
  path: string;
  /** 原始 query string（含 ?），便于断言搜索/分页参数确实下推到服务端夹具。 */
  query?: string;
  body?: unknown;
}

export interface ConsoleMock {
  state: ConsoleMockState;
  requests: RecordedRequest[];
  fail: (path: string) => void;
  clearFail: (path: string) => void;
}

export interface MockOptions {
  /** 默认 true；false 时不注入 token，用于验证未登录跳转。 */
  authenticated?: boolean;
  /** Seed once per tab so refresh retries and login callbacks retain real browser storage. */
  preserveSession?: boolean;
  /** 让指定路径返回 500 + INJECTED_FAILURE，用于验证逐集合错误与重试。 */
  fail?: string[];
  /** 跨应用 e2e：由调用方提供共享状态，使管理端写入能被托管页公开端点读到。 */
  state?: ConsoleMockState;
}

function obj(value: unknown): Row {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Row : {};
}
function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}
function arr(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}
function searchTerm(params?: URLSearchParams): string {
  return (params?.get("q") ?? "").trim().toLocaleLowerCase();
}
function matchesQuery(row: Row, q: string, fields: readonly string[]): boolean {
  if (!q) return true;
  return fields.some((field) => str(row[field]).toLocaleLowerCase().includes(q));
}
function pageParams(params?: URLSearchParams): { offset: number; limit: number } {
  const offset = Math.max(0, Number(params?.get("offset") ?? 0) || 0);
  const limit = Math.min(200, Math.max(1, Number(params?.get("limit") ?? 200) || 200));
  return { offset, limit };
}
function page(rows: Row[], params?: URLSearchParams): Row {
  const { offset, limit } = pageParams(params);
  return { items: rows.slice(offset, offset + limit), total: rows.length, offset, limit };
}

/** 公开 brand wire 不含草稿版本/发布时间；发布时只投影已发布字段。 */
export function stripBrandingMeta(branding: Row): Row {
  const { draftVersion: _draft, publishedAt: _published, ...published } = branding;
  void _draft; void _published;
  return published;
}

export function seedState(): ConsoleMockState {
  return {
    orgs: [
      { id: "o-root", name: "研发中心", code: "rd", parent_id: null, path: "/o-root", status: "active" },
      { id: "o-child", name: "算法组", code: "algo", parent_id: "o-root", path: "/o-root/o-child", status: "active" },
    ],
    users: [
      {
        id: "u-alice", username: "alice", display_name: "Alice", status: "active",
        orgs: [{ id: "o-root" }], email: "alice@example.com", last_login_at: "2026-12-03T09:00:00Z", mfa_enabled: true,
      },
      {
        id: "u-bob", username: "bob", display_name: "Bob", status: "suspended",
        orgs: [{ id: "o-child" }], email: "bob@example.com", last_login_at: null, mfa_enabled: false,
      },
    ],
    permissions: [
      { id: "p-read", code: "users:read", resource: "users", action: "read", description: "读取用户" },
      { id: "p-write", code: "users:write", resource: "users", action: "write", description: "写入用户" },
    ],
    roles: [{ id: "r-1", name: "管理员", code: "admin", description: "管理角色与成员", parent_id: "", scope_type: "tenant" }],
    bindings: [{ id: "b-1", role_id: "r-1", user_id: "u-alice", org_id: null, inherit: true, created_at: "2026-12-01T10:00:00Z" }],
    roleExclusions: [],
    groups: [{ id: "g-eng", display_name: "研发组" }],
    groupBindings: [],
    delegations: [],
    identityMappings: [],
    providers: [{
      key: "corp", name: "企业 IdP", type: "OIDC", status: "active",
      config: { client_id: "cid", issuer: "https://issuer.example", callback_url: "https://example.com/cb" },
    }],
    tokens: [],
    webhooks: [{
      id: "wh-1", url: "https://hooks.example.com/iam",
      events: ["audit.logged", "webhook.deliver"], status: "active", has_secret: true,
    }],
    apps: [{
      id: "app-1", name: "Demo", client_id: "demo", client_type: "public",
      token_endpoint_auth_method: "none",
      redirect_uris: ["https://example.com/cb"],
      post_logout_redirect_uris: [],
      back_channel_logout_uri: "",
      back_channel_logout_session_required: false,
      grant_types: ["authorization_code", "refresh_token"],
      scopes: ["openid", "profile"],
      resource_audiences: ["iam-userinfo"],
      allowed_origins: [],
      status: "active",
    }],
    abacPolicies: [{
      id: "abac-1", name: "Owner only", effect: "allow", resource: "/api/v1/orders/*",
      action: "get", conditions: { attr: "resource.owner_id", op: "eq", value: "${user.id}" },
      priority: 10, enabled: true,
    }],
    auditLogs: [
      {
        event_id: "a-verify", created_at: "2026-12-06T12:17:29.005Z",
        action: "account.verification_requested", actor_id: "u-bootstrap-admin",
        ip: "127.0.0.1", metadata: '{"outcome":"accepted"}',
      },
      {
        event_id: "a-login", created_at: "2026-12-06T12:20:00.000Z",
        action: "login", actor_id: "u-bootstrap-admin",
        ip: "127.0.0.1", metadata: '{"outcome":"success"}',
      },
    ],
    pendingItems: [
      { kind: "deletion_requests", count: 2, earliest_at: "2026-12-06T09:14:29.005Z" },
      { kind: "unconfirmed_authenticators", count: 1, earliest_at: "2026-12-06T11:00:00.000Z" },
    ],
    grants: { "r-1": ["p-read"] },
    analytics: {
      users: { total: 2, active: 1, mfa_enabled: 1, passkey_users: 0 },
      audit: { total: 3, success: 2, failure: 1 },
      trends: [{ date: "2026-12-02", events: 3 }, { date: "2026-12-03", events: 2 }],
      top_actions: [],
    },
    tenantConfig: {
      auth: {
        sso_enabled: true, sso_session_ttl: 43200, allow_register: true,
        captcha_image_enabled: true, captcha_behavior_enabled: true,
        require_mfa: false, require_verified_email: true,
        features: { passkey: true }, custom_claims: { tier: "gold" }, password_grant: false,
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
    },
    branding: {
      tenantId: "t-bootstrap", productName: "Acme Corp", organizationName: "Acme Ltd",
      copyright: "© 2026 Acme", primaryColor: "#FFE3D6", logoUrl: "/acme.svg",
      locale: ["zh-CN"], login: { showRegister: true, showForgotPassword: true },
      draftVersion: 4, publishedAt: "2026-11-24T00:00:00Z",
    },
    publishedBranding: {
      tenantId: "t-bootstrap", productName: "Acme Corp", organizationName: "Acme Ltd",
      copyright: "© 2026 Acme", primaryColor: "#FFE3D6", logoUrl: "/acme.svg",
      locale: ["zh-CN"], login: { showRegister: true, showForgotPassword: true },
    },
    appBrandings: {},
    orgMfaPolicies: {},
  };
}

export function respond(state: ConsoleMockState, method: string, pathname: string, body: unknown, params?: URLSearchParams): unknown {
  const payload = obj(body);
  let match: RegExpMatchArray | null;

  if (method === "GET" && pathname === "/api/v1/orgs") {
    const q = searchTerm(params);
    return state.orgs.filter((org) => matchesQuery(org, q, ["name", "code"]));
  }
  if (method === "POST" && pathname === "/api/v1/orgs") {
    const id = `o-${state.orgs.length + 1}`;
    const org: Row = {
      id, name: str(payload.name), code: str(payload.code),
      parent_id: str(payload.parent_id) || null, path: `/${id}`, status: "active",
    };
    state.orgs.push(org);
    return org;
  }
  if ((match = pathname.match(/^\/api\/v1\/orgs\/([^/]+)\/mfa-policy$/))) {
    const orgID = match[1];
    if (method === "GET") {
      // 每个组织各自一份策略；未登记过的组织按「不强制、允许全部因子」起步。
      return state.orgMfaPolicies[orgID] ?? { require_mfa: false, allowed_factors: ["totp", "webauthn"] };
    }
    if (method === "PUT") {
      state.orgMfaPolicies[orgID] = {
        require_mfa: payload.require_mfa === true,
        allowed_factors: arr(payload.allowed_factors).map(String),
      };
      return state.orgMfaPolicies[orgID];
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/orgs\/([^/]+)\/users$/)) && method === "GET") {
    const orgId = match[1];
    const q = searchTerm(params);
    const status = str(params?.get("status"));
    let users = state.users
      .filter((user) => arr(user.orgs).some((item) => str(obj(item).id) === orgId))
      .filter((user) => matchesQuery(user, q, ["username", "display_name", "email"]));
    if (status === "active") users = users.filter((user) => str(user.status) === "active");
    if (status === "suspended" || status === "disabled") {
      users = users.filter((user) => str(user.status) === "suspended");
    }
    return page(users, params);
  }
  if ((match = pathname.match(/^\/api\/v1\/orgs\/([^/]+)$/)) && method === "DELETE") {
    state.orgs = state.orgs.filter((org) => org.id !== match![1]);
    return {};
  }

  if (method === "POST" && pathname.startsWith("/api/v1/users/")) {
    const parts = pathname.split("/");
    const user = state.users.find((item) => item.id === parts[4]);
    const action = parts.slice(5).join("/");
    if (user && action === "unlock") { user.locked_until = null; return {}; }
    if (user && action === "email-verification/resend") return { queued: true };
    if (user && action === "email-verification/confirm") {
      if (payload.email !== user.email) throw new Error("email changed");
      user.email_verified_at = new Date().toISOString();
      return user;
    }
  }
  if (method === "GET" && pathname === "/api/v1/users") {
    const q = searchTerm(params);
    const status = str(params?.get("status"));
    const orgId = str(params?.get("org_id"));
    let users = state.users.filter((user) => matchesQuery(user, q, ["username", "display_name", "email"]));
    if (orgId) {
      users = users.filter((user) => arr(user.orgs).some((item) => str(obj(item).id) === orgId));
    }
    if (status === "active") users = users.filter((user) => str(user.status) === "active");
    if (status === "suspended" || status === "disabled") {
      users = users.filter((user) => str(user.status) === "suspended");
    }
    return page(users, params);
  }
  if (method === "POST" && pathname === "/api/v1/users") {
    const id = `u-${state.users.length + 1}`;
    const orgIds = arr(payload.org_ids).map(String);
    const user: Row = {
      id, username: str(payload.username), display_name: str(payload.display_name),
      status: "active", orgs: orgIds.map((orgId) => ({ id: orgId })),
      email: str(payload.email), last_login_at: null, mfa_enabled: false,
    };
    state.users.push(user);
    return user;
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)\/status$/)) && method === "PATCH") {
    const user = state.users.find((item) => item.id === match![1]);
    if (user) user.status = str(payload.status) || "suspended";
    return {};
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)\/phone$/)) && method === "PATCH") {
    const user = state.users.find((item) => item.id === match![1]);
    if (user) user.phone = str(payload.phone);
    return user ?? {};
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)\/email$/)) && method === "PATCH") {
    const user = state.users.find((item) => item.id === match![1]);
    if (user) {
      user.email = str(payload.email);
      user.email_verified_at = null;
    }
    return user ?? {};
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)\/orgs$/)) && method === "PUT") {
    const user = state.users.find((item) => item.id === match![1]);
    if (user) user.orgs = arr(payload.org_ids).map((orgId) => ({ id: String(orgId), status: "active" }));
    return user?.orgs ?? [];
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)$/)) && method === "PATCH") {
    const user = state.users.find((item) => item.id === match![1]);
    if (user) {
      if (payload.display_name !== undefined) user.display_name = str(payload.display_name);
      if (payload.avatar_url !== undefined) user.avatar_url = str(payload.avatar_url);
    }
    return user ?? {};
  }
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)\/(reset-password|logout-all)$/)) && method === "POST") return {};
  if ((match = pathname.match(/^\/api\/v1\/users\/([^/]+)$/)) && method === "DELETE") {
    state.users = state.users.filter((user) => user.id !== match![1]);
    return {};
  }

  if (method === "GET" && pathname === "/api/v1/permissions") {
    const q = searchTerm(params);
    return page(state.permissions.filter((permission) => matchesQuery(permission, q, ["code", "resource", "action", "description"])), params);
  }
  if (method === "POST" && pathname === "/api/v1/permissions") {
    const permission: Row = {
      id: `p-${state.permissions.length + 1}`, code: str(payload.code),
      resource: str(payload.resource), action: str(payload.action),
      effect: str(payload.effect) || "allow",
      description: str(payload.description),
    };
    state.permissions.push(permission);
    return permission;
  }
  if ((match = pathname.match(/^\/api\/v1\/permissions\/([^/]+)$/)) && method === "DELETE") {
    state.permissions = state.permissions.filter((item) => item.id !== match![1]);
    return {};
  }

  if (method === "GET" && pathname === "/api/v1/roles") {
    const q = searchTerm(params);
    const roles = state.roles
      .filter((role) => matchesQuery(role, q, ["name", "code", "description"]))
      .map((role) => ({ ...role, permission_ids: state.grants[str(role.id)] ?? [] }));
    return page(roles, params);
  }
  if (method === "POST" && pathname === "/api/v1/roles") {
    const role: Row = {
      id: `r-${state.roles.length + 1}`, name: str(payload.name),
      code: str(payload.code), description: str(payload.description), parent_id: str(payload.parent_id),
      scope_type: str(payload.scope_type) || "tenant",
    };
    state.roles.push(role);
    state.grants[role.id as string] = [];
    return role;
  }
  if ((match = pathname.match(/^\/api\/v1\/roles\/([^/]+)$/)) && method === "PATCH") {
    const role = state.roles.find((item) => item.id === match![1]);
    if (!role) return {};
    Object.assign(role, {
      code: str(payload.code) || str(role.code), name: str(payload.name) || str(role.name),
      description: str(payload.description) || str(role.description),
      parent_id: str(payload.parent_id) || str(role.parent_id),
    });
    return role;
  }
  if ((match = pathname.match(/^\/api\/v1\/roles\/([^/]+)$/)) && method === "DELETE") {
    const roleID = match[1];
    state.roles = state.roles.filter((item) => item.id !== roleID);
    state.bindings = state.bindings.filter((item) => item.role_id !== roleID);
    state.roleExclusions = state.roleExclusions.filter((item) => item.role_a_id !== roleID && item.role_b_id !== roleID);
    return {};
  }
  if ((match = pathname.match(/^\/api\/v1\/roles\/([^/]+)\/permissions\/([^/]+)$/)) && method === "DELETE") {
    const roleID = match[1];
    state.grants[roleID] = (state.grants[roleID] ?? []).filter((id) => id !== match![2]);
    return {};
  }
  if ((match = pathname.match(/^\/api\/v1\/roles\/([^/]+)\/permissions$/))) {
    const roleID = match[1];
    if (method === "GET") {
      return { items: (state.grants[roleID] ?? []).map((permissionId) => ({ permission_id: permissionId })) };
    }
    if (method === "POST") {
      const permissionID = str(payload.permission_id);
      state.grants[roleID] = [...new Set([...(state.grants[roleID] ?? []), permissionID])];
      return {};
    }
    // 写端口现在走一次原子 PUT：携带基准与目标 ID，整组替换。
    if (method === "PUT") {
      const current = arr(payload.current_permission_ids).map(str);
      const target = arr(payload.permission_ids).map(str);
      const actual = state.grants[roleID] ?? [];
      const same = current.length === actual.length && current.every((id) => actual.includes(id));
      if (same) state.grants[roleID] = [...new Set(target)];
      return {};
    }
  }
  if (method === "GET" && pathname === "/api/v1/role-bindings") {
    const q = searchTerm(params);
    const roleID = str(params?.get("role_id"));
    const bindings = state.bindings
      .filter((binding) => !roleID || str(binding.role_id) === roleID)
      .map((binding) => {
        const user = state.users.find((item) => item.id === binding.user_id) ?? {};
        const role = state.roles.find((item) => item.id === binding.role_id) ?? {};
        return {
          ...binding,
          user_name: str(user.display_name) || str(user.username),
          role_name: str(role.name),
          role_code: str(role.code),
        };
      })
      .filter((binding) => matchesQuery(binding, q, ["user_name", "user_id", "role_name", "role_code", "role_id"]));
    return page(bindings, params);
  }
  if (method === "POST" && pathname === "/api/v1/role-bindings") {
    const binding: Row = {
      id: `b-${state.bindings.length + 1}`,
      role_id: str(payload.role_id),
      user_id: str(payload.user_id),
      org_id: str(payload.org_id) || null,
      inherit: Boolean(payload.inherit),
      created_at: new Date().toISOString(),
    };
    state.bindings.push(binding);
    return binding;
  }
  if ((match = pathname.match(/^\/api\/v1\/role-bindings\/([^/]+)$/)) && method === "DELETE") {
    state.bindings = state.bindings.filter((item) => item.id !== match![1]);
    return {};
  }

  if (pathname === "/api/v1/role-exclusions") {
    if (method === "GET") return { items: state.roleExclusions };
    if (method === "POST") {
      const row: Row = {
        id: `ex-${state.roleExclusions.length + 1}`,
        role_a_id: str(payload.role_a_id),
        role_b_id: str(payload.role_b_id),
      };
      state.roleExclusions.push(row);
      return row;
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/role-exclusions\/([^/]+)$/)) && method === "DELETE") {
    state.roleExclusions = state.roleExclusions.filter((item) => item.id !== match![1]);
    return {};
  }

  if (method === "GET" && pathname === "/api/v1/groups") {
    return { items: state.groups };
  }
  if (pathname === "/api/v1/group-bindings") {
    if (method === "GET") return { items: state.groupBindings };
    if (method === "POST") {
      const row: Row = {
        id: `gb-${state.groupBindings.length + 1}`,
        group_id: str(payload.group_id),
        role_id: str(payload.role_id),
      };
      state.groupBindings.push(row);
      return row;
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/group-bindings\/([^/]+)$/)) && method === "DELETE") {
    state.groupBindings = state.groupBindings.filter((item) => item.id !== match![1]);
    return {};
  }

  if (pathname === "/api/v1/role-delegations") {
    if (method === "GET") return { items: state.delegations };
    if (method === "POST") {
      const row: Row = {
        id: `del-${state.delegations.length + 1}`,
        delegate_binding_id: str(payload.delegate_binding_id),
        role_id: str(payload.role_id),
        org_id: str(payload.org_id),
        inherit: Boolean(payload.inherit),
      };
      state.delegations.push(row);
      return row;
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/role-delegations\/([^/]+)$/)) && method === "DELETE") {
    state.delegations = state.delegations.filter((item) => item.id !== match![1]);
    return {};
  }

  if (method === "GET" && pathname === "/api/v1/identity-providers") return { providers: state.providers };
  if (method === "POST" && pathname === "/api/v1/identity-providers") {
    const provider: Row = {
      key: str(payload.key),
      name: str(payload.name),
      type: str(payload.type) || "oidc",
      status: str(payload.status) || "active",
      config: obj(payload.config),
    };
    state.providers.push(provider);
    return provider;
  }
  if ((match = pathname.match(/^\/api\/v1\/identity-providers\/([^/]+)$/))) {
    const key = decodeURIComponent(match[1]);
    if (method === "PUT") {
      const provider = state.providers.find((item) => item.key === key);
      if (provider) {
        if (str(payload.name)) provider.name = str(payload.name);
        if (str(payload.status)) provider.status = str(payload.status);
        if (payload.config && typeof payload.config === "object") provider.config = obj(payload.config);
      }
      return provider ?? {};
    }
    if (method === "DELETE") {
      state.providers = state.providers.filter((item) => item.key !== key);
      return {};
    }
  }
  if (method === "POST" && pathname === "/api/v1/identity-mappings") {
    const row: Row = {
      id: `im-${state.identityMappings.length + 1}`,
      user_id: str(payload.user_id),
      provider_key: str(payload.provider_key),
      external_subject: str(payload.external_subject),
      external_email: str(payload.external_email),
    };
    state.identityMappings.push(row);
    return row;
  }

  if (method === "GET" && pathname === "/api/v1/scim-tokens") return { tokens: state.tokens };
  if (method === "POST" && pathname === "/api/v1/scim-tokens") {
    const id = `t-${state.tokens.length + 1}`;
    state.tokens.push({ id, name: str(payload.name), prefix: `iam-${id}`, last_used_at: null });
    return { token: `plain-${id}-secret` };
  }
  if ((match = pathname.match(/^\/api\/v1\/scim-tokens\/([^/]+)$/)) && method === "DELETE") {
    state.tokens = state.tokens.filter((token) => token.id !== match![1]);
    return {};
  }

  if (method === "GET" && pathname === "/api/v1/webhooks") return { items: state.webhooks };
  if (method === "POST" && pathname === "/api/v1/webhooks") {
    const id = `wh-${state.webhooks.length + 1}`;
    const webhook: Row = {
      id, url: str(payload.url), events: arr(payload.events).map(String),
      status: str(payload.status) || "active", has_secret: Boolean(str(payload.secret)),
    };
    state.webhooks.push(webhook);
    return webhook;
  }
  if ((match = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/test$/)) && method === "POST") {
    return { event_id: `whtest-${match[1]}`, status: "queued" };
  }
  if ((match = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)$/))) {
    const webhook = state.webhooks.find((item) => item.id === match![1]);
    if (method === "PUT" && webhook) {
      if (str(payload.status)) webhook.status = str(payload.status);
      if (arr(payload.events).length) webhook.events = arr(payload.events).map(String);
      if (str(payload.url)) webhook.url = str(payload.url);
      if (str(payload.secret)) webhook.has_secret = true;
      return webhook;
    }
    if (method === "DELETE") {
      state.webhooks = state.webhooks.filter((item) => item.id !== match![1]);
      return {};
    }
  }

  if (method === "GET" && pathname === "/api/v1/apps") return state.apps;
  if (method === "POST" && pathname === "/api/v1/apps") {
    const id = `app-${state.apps.length + 1}`;
    const app: Row = {
      id, name: str(payload.name), client_id: str(payload.client_id),
      client_type: str(payload.client_type) || "public",
      redirect_uris: arr(payload.redirect_uris).map(String),
      status: str(payload.status) || "active",
    };
    state.apps.push(app);
    return { app, ...(app.client_type === "confidential" ? { client_secret: "plain-app-secret" } : {}) };
  }
  if ((match = pathname.match(/^\/api\/v1\/apps\/([^/]+)\/secret$/)) && method === "POST") {
    return { client_secret: `rotated-${match[1]}-secret` };
  }
  if ((match = pathname.match(/^\/api\/v1\/apps\/([^/]+)\/branding$/))) {
    const appId = match[1];
    const current = state.appBrandings[appId] ?? { overlay: {}, publishedOverlay: {}, draftVersion: 0, publishedAt: null };
    const mergeOverlay = (base: Row, overlay: Row): Row => ({
      ...stripBrandingMeta(base),
      ...(str(overlay.productName) ? { productName: overlay.productName } : {}),
      ...(str(overlay.primaryColor) ? { primaryColor: overlay.primaryColor } : {}),
      ...(str(overlay.logoUrl) ? { logoUrl: overlay.logoUrl } : {}),
      ...(str(overlay.faviconUrl) ? { faviconUrl: overlay.faviconUrl } : {}),
    });
    if (method === "GET") {
      return {
        appId, overlay: current.overlay,
        resolved: mergeOverlay(state.branding, current.overlay),
        draftVersion: current.draftVersion, publishedAt: current.publishedAt,
        verifiedDomains: ["cdn.example.com"],
      };
    }
    if (method === "PUT") {
      const next = { ...current, overlay: obj(payload), draftVersion: current.draftVersion + 1 };
      state.appBrandings[appId] = next;
      return {
        appId, overlay: next.overlay,
        resolved: mergeOverlay(state.branding, next.overlay),
        draftVersion: next.draftVersion, publishedAt: next.publishedAt,
        verifiedDomains: ["cdn.example.com"],
      };
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/apps\/([^/]+)\/branding\/publish$/)) && method === "POST") {
    const appId = match[1];
    const current = state.appBrandings[appId] ?? { overlay: {}, publishedOverlay: {}, draftVersion: 0, publishedAt: null };
    const next = { ...current, publishedOverlay: { ...current.overlay }, publishedAt: new Date().toISOString() };
    state.appBrandings[appId] = next;
    return {
      appId, overlay: next.overlay,
      resolved: {
        ...stripBrandingMeta(state.branding),
        ...(str(next.overlay.productName) ? { productName: next.overlay.productName } : {}),
        ...(str(next.overlay.primaryColor) ? { primaryColor: next.overlay.primaryColor } : {}),
        ...(str(next.overlay.logoUrl) ? { logoUrl: next.overlay.logoUrl } : {}),
        ...(str(next.overlay.faviconUrl) ? { faviconUrl: next.overlay.faviconUrl } : {}),
      },
      draftVersion: next.draftVersion, publishedAt: next.publishedAt,
      verifiedDomains: ["cdn.example.com"],
    };
  }
  if ((match = pathname.match(/^\/api\/v1\/apps\/([^/]+)$/))) {
    if (method === "PATCH") {
      const app = state.apps.find((item) => item.id === match![1]);
      if (app) {
        for (const key of [
          "name", "status", "redirect_uris", "post_logout_redirect_uris",
          "back_channel_logout_uri", "back_channel_logout_session_required",
          "grant_types", "scopes", "resource_audiences", "allowed_origins",
        ]) {
          if (key in payload) app[key] = payload[key];
        }
      }
      return {};
    }
    if (method === "DELETE") {
      state.apps = state.apps.filter((app) => app.id !== match![1]);
      return {};
    }
  }

  if (pathname === "/api/v1/abac-policies") {
    if (method === "GET") {
      const q = searchTerm(params);
      return page(state.abacPolicies.filter((policy) => matchesQuery(policy, q, ["name", "resource", "action", "effect"])), params);
    }
    if (method === "POST") {
      const policy: Row = {
        id: `abac-${state.abacPolicies.length + 1}`,
        name: str(payload.name), effect: str(payload.effect) || "allow",
        resource: str(payload.resource), action: str(payload.action),
        conditions: obj(payload.conditions), priority: Number(payload.priority) || 0,
        enabled: payload.enabled !== false,
      };
      state.abacPolicies.push(policy);
      return policy;
    }
  }
  if ((match = pathname.match(/^\/api\/v1\/abac-policies\/([^/]+)$/))) {
    const policy = state.abacPolicies.find((item) => item.id === match![1]);
    if (method === "PUT" && policy) {
      Object.assign(policy, {
        name: str(payload.name), effect: str(payload.effect), resource: str(payload.resource),
        action: str(payload.action), conditions: obj(payload.conditions),
        priority: Number(payload.priority) || 0, enabled: payload.enabled !== false,
      });
      return policy;
    }
    if (method === "DELETE") {
      state.abacPolicies = state.abacPolicies.filter((item) => item.id !== match![1]);
      return {};
    }
  }

  if (pathname === "/api/v1/tenants/me/config") {
    if (method === "GET") return state.tenantConfig;
    if (method === "PUT") {
      state.tenantConfig = obj(payload);
      return state.tenantConfig;
    }
  }

  if (pathname === "/api/v1/tenants/me/branding") {
    if (method === "GET") return state.branding;
    if (method === "PUT") {
      state.branding = {
        ...state.branding, ...payload,
        draftVersion: Number(state.branding.draftVersion ?? 0) + 1,
      };
      return state.branding;
    }
  }
  if (method === "POST" && pathname === "/api/v1/tenants/me/branding/publish") {
    state.publishedBranding = stripBrandingMeta(state.branding);
    state.branding = { ...state.branding, publishedAt: new Date().toISOString() };
    return state.branding;
  }

  if (method === "GET" && pathname === "/api/v1/audit-logs") {
    const limit = Math.max(1, Number(params?.get("limit") ?? 100) || 100);
    const cursor = Number(params?.get("cursor") ?? 0) || 0;
    const actorLike = params?.get("actor_like") ?? "";
    const from = params?.get("from") ?? "";
    const to = params?.get("to") ?? "";
    // 用行号模拟后端数值 id，使游标分页行为与真实仓库一致。
    let rows: Row[] = state.auditLogs.map((row, index) => ({
      ...row, id: typeof row.id === "number" ? row.id : index + 1,
    }));
    if (actorLike) rows = rows.filter((row) => String(row.actor_id ?? "").includes(actorLike));
    if (from) rows = rows.filter((row) => String(row.created_at ?? "") >= from);
    if (to) rows = rows.filter((row) => String(row.created_at ?? "") <= to);
    if (cursor > 0) rows = rows.filter((row) => Number(row.id) < cursor);
    rows.sort((a, b) => Number(b.id) - Number(a.id));
    const page = rows.slice(0, limit);
    return {
      items: page,
      next_cursor: page.length && rows.length > page.length ? Number(page[page.length - 1].id) : 0,
      count: page.length,
    };
  }
  if (method === "GET" && pathname === "/api/v1/analytics/overview") return state.analytics;
  if (method === "GET" && pathname === "/api/v1/analytics/pending") {
    return { items: state.pendingItems, count: state.pendingItems.length };
  }
  return {};
}

/** 注入会话与后端替身；返回的 mock 可查看请求、注入失败或清理失败。 */
export async function mockConsole(page: Page, options: MockOptions = {}): Promise<ConsoleMock> {
  const state = options.state ?? seedState();
  for (const user of state.users) { user.email_verified_at = null; user.locked_until = null; }
  const requests: RecordedRequest[] = [];
  const failures = new Set(options.fail ?? []);
  const mock: ConsoleMock = {
    state,
    requests,
    fail: (path) => { failures.add(path); },
    clearFail: (path) => { failures.delete(path); },
  };
  const authenticated = options.authenticated ?? true;

  await page.addInitScript(({ authenticated: signedIn, preserveSession }) => {
    const initialized = "iam_e2e_session_initialized";
    if (preserveSession && sessionStorage.getItem(initialized)) return;
    localStorage.clear();
    sessionStorage.clear();
    if (signedIn) {
      // 会话凭据只存 sessionStorage（FE-09）：标签页级、关闭即清，不落 localStorage。
      sessionStorage.setItem("iam_console_access_token", "e2e-access-token");
      sessionStorage.setItem("iam_console_refresh_token", "e2e-refresh-token");
      // 长过期时间：避免 TokenSession 主动刷新，测试中不应出现 token 端点请求。
      sessionStorage.setItem("iam_console_expires_at", String(Date.now() + 3_600_000));
    }
    if (preserveSession) sessionStorage.setItem(initialized, "1");
  }, { authenticated, preserveSession: options.preserveSession ?? false });

  await page.route("**/config.json", (route) => {
    const origin = new URL(route.request().url()).origin;
    return route.fulfill({
      json: {
        tenant: "t-bootstrap",
        clientID: "console",
        loginBase: `${origin}/mock-login`,
        authBase: "",
        redirectURI: `${origin}/`,
      },
    });
  });
  await page.route("**/mock-login/**", (route) => route.fulfill({
    contentType: "text/html", body: "<h1>mock login</h1>",
  }));
  // 会话入口校验与退出撤销走认证端点；夹具直接给成功响应，避免打到不存在的本地代理。
  await page.route("**/oauth2/userinfo", (route) => route.fulfill({
    json: { sub: "e2e-admin", tid: "t-bootstrap" },
  }));
  await page.route("**/oauth2/end_session", (route) => route.fulfill({
    json: { message: "logged out" },
  }));

  await page.route("**/api/v1/**", async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = url.pathname;
    let body: unknown;
    const raw = request.postData();
    if (raw) {
      try { body = JSON.parse(raw); } catch { body = raw; }
    }
    requests.push({
      method: request.method(), path: pathname,
      ...(url.search ? { query: url.search } : {}),
      ...(body === undefined ? {} : { body }),
    });

    if (failures.has(pathname)) {
      return route.fulfill({
        status: 500,
        contentType: "application/json",
        json: { success: false, error: { code: "INJECTED_FAILURE", message: "注入失败" } },
      });
    }
    return route.fulfill({ json: { success: true, data: respond(state, request.method(), pathname, body, url.searchParams) } });
  });

  return mock;
}

/** 已登录场景常用入口：打开页面并等待主导航出现。 */
export async function gotoConsole(page: Page, hash = ""): Promise<void> {
  await page.goto(`/${hash}`);
  await page.locator(".console-nav").waitFor();
}
