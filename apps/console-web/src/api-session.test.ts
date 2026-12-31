import { resetTokenSession } from "./oidc.ts";
// node --test：验证 console API 请求真正接上 SDK TokenSession（401 自动刷新重试）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
// @ts-ignore
import { webcrypto } from "node:crypto";
import { api, readConnection } from "./api.ts";
import { storageKeys, tokenStore, logout, validateSession } from "./oidc.ts";
import { loadConsoleRuntimeConfig } from "./runtime-config.ts";
import { TokenSession } from "@iam/sdk-js";

function withBrowser(fn: () => Promise<void>): Promise<void> {
  const g = globalThis as any;
  const prev = {
    window: g.window, localStorage: g.localStorage, sessionStorage: g.sessionStorage,
    cryptoDesc: Object.getOwnPropertyDescriptor(g, "crypto"), fetch: g.fetch,
  };
  const ls = new Map<string, string>();
  const storage = (map: Map<string, string>) => ({
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => { map.set(k, v); },
    removeItem: (k: string) => { map.delete(k); },
  });
  g.window = {
    location: { search: "", origin: "https://console.example.com", assign: () => {} },
    history: { replaceState: () => {} },
  };
  g.localStorage = storage(ls);
  g.sessionStorage = storage(new Map());
  Object.defineProperty(g, "crypto", { value: webcrypto, configurable: true, writable: true });
  resetTokenSession();
  return fn().finally(() => {
    g.window = prev.window; g.localStorage = prev.localStorage; g.sessionStorage = prev.sessionStorage;
    g.fetch = prev.fetch;
    if (prev.cryptoDesc) Object.defineProperty(g, "crypto", prev.cryptoDesc); else delete g.crypto;
    resetTokenSession();
  });
}

test("FE-21/30: pagination sends org selection and binding joins index reference rows once", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3600_000 });
    const urls: URL[] = [];
    globalThis.fetch = async input => {
      urls.push(new URL(String(input), "https://console.example.com"));
      return new Response(JSON.stringify({ success: true, data: { items: [{ id: "b", user_id: "u", org_id: "o" }, { id: "missing", user_id: "missing", org_id: "missing" }], total: 123, offset: 50, limit: 50 } }));
    };
    const users = await api.loadUsersPage({ orgId: "o", offset: 50 });
    assert.equal(urls[0].pathname, "/api/v1/orgs/o/users"); assert.equal(users.total, 123);
    await api.loadRolesPage([], [], { orgId: "o", offset: 50 });
    assert.equal(urls[1].searchParams.get("org_id"), "o");
    let userReads = 0, orgReads = 0;
    const references = [{ id: "u", get name() { userReads++; return "User"; } }] as any;
    const organizations = [{ id: "o", get name() { orgReads++; return "Org"; } }] as any;
    const bindings = await api.loadBindingsPage(references, organizations);
    assert.equal(bindings.items[0].userName, "User"); assert.equal(bindings.items[1].userName, "missing");
    assert.equal(bindings.items[0].org?.name, "Org"); assert.equal(bindings.items[1].org?.name, "missing");
    assert.deepEqual([userReads, orgReads], [1, 1]);
    await api.loadBindings(references, organizations);
    assert.deepEqual([userReads, orgReads], [2, 2]);
  });
});

test("FE-26: logout retires the API session so a late refresh cannot restore credentials", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "old", refreshToken: "rt", expiresAt: 1 });
    let resolve!: (response: Response) => void;
    let began!: () => void;
    const started = new Promise<void>(yes => { began = yes; });
    globalThis.fetch = async input => {
      if (String(input).endsWith("/oauth2/token")) {
        began(); return new Promise<Response>(yes => { resolve = yes; });
      }
      return new Response("{}");
    };
    const pending = api.loadUsers().then(() => null, error => error);
    await started;
    await logout();
    resolve(new Response(JSON.stringify({ access_token: "late", refresh_token: "late-rt", expires_in: 900, token_type: "Bearer" })));
    assert.equal((await pending)?.code, "UNAUTHORIZED");
    assert.equal(tokenStore().read(), null);
  });
});

test("FE-26: repeated expiry notifications start only one login redirect", async (ctx) => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "old", refreshToken: "rt", expiresAt: 1 });
    const spy = ctx.mock.method(TokenSession.prototype, "expire");
    let assigned!: () => void;
    const redirected = new Promise<void>(yes => { assigned = yes; });
    let redirects = 0;
    (globalThis as any).window.location.assign = () => { redirects++; assigned(); };
    globalThis.fetch = async () => new Response(JSON.stringify({ access_token: "new", expires_in: 900, token_type: "Bearer" }));
    await assert.rejects(() => api.loadUsers());
    await redirected;
    const session = spy.mock.calls[0].this as TokenSession;
    session.expire();
    assert.equal(redirects, 1);
  });
});

test("login validation and management reads share one in-flight refresh", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "old", refreshToken: "rt", expiresAt: 1 });
    let resolve!: (response: Response) => void;
    let began!: () => void;
    const started = new Promise<void>(yes => { began = yes; });
    let refreshes = 0;
    globalThis.fetch = async (input, init) => {
      if (String(input).endsWith("/oauth2/token")) {
        refreshes++;
        began();
        return new Promise<Response>(yes => { resolve = yes; });
      }
      assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer new");
      return new Response(JSON.stringify(String(input).endsWith("/oauth2/userinfo")
        ? { sub: "u1" } : { success: true, data: [] }));
    };
    const validation = validateSession();
    await started;
    const users = api.loadUsers();
    resolve(new Response(JSON.stringify({ access_token: "new", refresh_token: "new-rt", expires_in: 900 })));
    assert.deepEqual(await Promise.all([validation, users]), [true, []]);
    assert.equal(refreshes, 1);
    assert.equal(tokenStore().read()?.refreshToken, "new-rt");
  });
});

test("a definite userinfo rejection retires a concurrent management refresh", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "old", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    let check!: (response: Response) => void;
    let refresh!: (response: Response) => void;
    let began!: () => void;
    const started = new Promise<void>(yes => { began = yes; });
    globalThis.fetch = async input => {
      if (String(input).endsWith("/oauth2/userinfo")) return new Promise<Response>(yes => { check = yes; });
      if (String(input).endsWith("/oauth2/token")) {
        began();
        return new Promise<Response>(yes => { refresh = yes; });
      }
      return new Response(JSON.stringify({ error: { code: "UNAUTHORIZED" } }), { status: 401 });
    };
    const validation = validateSession();
    const users = api.loadUsers().then(() => null, error => error);
    await started;
    check(new Response(JSON.stringify({ error: { code: "FORBIDDEN" } }), { status: 403 }));
    assert.equal(await validation, false);
    refresh(new Response(JSON.stringify({ access_token: "late", refresh_token: "late-rt", expires_in: 900 })));
    assert.equal((await users)?.code, "UNAUTHORIZED");
    assert.equal(tokenStore().read(), null);
  });
});

test("401 → 刷新 → 重试成功：loadUsers 拿到真实数据且新 token 写回", async () => {
  await withBrowser(async () => {
    tokenStore().write({
      accessToken: "at_old", refreshToken: "rt_old",
      expiresAt: Date.now() + 600_000, // 未临期：强制其走 401 路径而非预刷新
    });
    const calls: string[] = [];
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string, init: RequestInit) => {
      calls.push(String(url));
      if (String(url).includes("/oauth2/token")) {
        return { ok: true, status: 200, json: async () => ({
          access_token: "at_new", refresh_token: "rt_new", expires_in: 900,
        }) };
      }
      const headers = new Headers(init.headers);
      if (headers.get("Authorization") === "Bearer at_old") {
        return { ok: true, status: 401, json: async () => ({
          success: false, error: { code: "UNAUTHORIZED", message: "expired" },
        }) };
      }
      return { ok: true, status: 200, json: async () => ({
        success: true, data: [{ id: "u1", username: "alice", display_name: "Alice", status: "active" }],
      }) };
    };
    try {
      const users = await api.loadUsers();
      assert.equal(users.length, 1);
      assert.equal(users[0].username, "alice");
      assert.ok(calls.some((u) => u.includes("/oauth2/token")), "must refresh on 401");
      const usersCalls = calls.filter((u) => u.includes("/api/v1/users"));
      assert.equal(usersCalls.length, 2, "original + one retry");
      assert.equal(sessionStorage.getItem(storageKeys.access), "at_new", "rotated token persisted");
      assert.equal(sessionStorage.getItem(storageKeys.refresh), "rt_new");
      assert.equal(localStorage.getItem(storageKeys.access), null, "token 不得落入 localStorage");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("loadRoles: listRoles 内嵌 permission_ids，不再逐角色发起权限请求", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const calls: string[] = [];
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string) => {
      calls.push(String(url));
      return {
        ok: true, status: 200, json: async () => ({
          success: true, data: {
            items: [
              { id: "r1", code: "admin", name: "Admin", scope_type: "tenant", permission_ids: ["p1", "p2"] },
              { id: "r2", code: "viewer", name: "Viewer", scope_type: "organization", permission_ids: [] },
            ],
            total: 2, offset: 0, limit: 200,
          },
        }),
      };
    };
    try {
      const roles = await api.loadRoles(
        [
          { id: "p1", code: "users:read", resource: "users", action: "read", description: "", roleCount: 0 },
          { id: "p2", code: "users:write", resource: "users", action: "write", description: "", roleCount: 0 },
        ],
        [],
      );
      assert.equal(calls.length, 1, "只有一次 listRoles 请求，不得按角色扇出");
      assert.ok(!calls.some((url) => /\/roles\/[^/]+\/permissions/.test(url)));
      assert.deepEqual(roles[0].permissionIds, ["p1", "p2"]);
      assert.deepEqual(roles[0].permissions, ["users:read", "users:write"]);
      assert.deepEqual(roles[1].permissionIds, []);
      assert.deepEqual(roles[1].permissions, []);
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("loadRolesPage: 分页角色同样使用内嵌 permission_ids", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const calls: string[] = [];
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string) => {
      calls.push(String(url));
      return {
        ok: true, status: 200, json: async () => ({
          success: true, data: {
            items: [{ id: "r1", code: "admin", name: "Admin", scope_type: "tenant", permission_ids: ["p1"] }],
            total: 1, offset: 0, limit: 50,
          },
        }),
      };
    };
    try {
      const page = await api.loadRolesPage(
        [{ id: "p1", code: "users:read", resource: "users", action: "read", description: "", roleCount: 0 }],
        [],
        { offset: 0, limit: 50 },
      );
      assert.equal(calls.length, 1);
      assert.ok(!calls.some((url) => /\/roles\/[^/]+\/permissions/.test(url)));
      assert.deepEqual(page.items[0].permissionIds, ["p1"]);
      assert.deepEqual(page.items[0].permissions, ["users:read"]);
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("无需刷新时直接带 token 请求，一次成功", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const calls: string[] = [];
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string, init: RequestInit) => {
      calls.push(String(url));
      assert.equal(new Headers(init.headers).get("Authorization"), "Bearer at_fresh");
      return { ok: true, status: 200, json: async () => ({ success: true, data: [] }) };
    };
    try {
      const users = await api.loadUsers();
      assert.equal(users.length, 0);
      assert.equal(calls.length, 1);
      assert.ok(!calls.some((u) => u.includes("/oauth2/token")), "no refresh when token valid");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("loadAuditEvents: 保留原始 action，accepted / committed 按成功展示", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string) => {
      assert.ok(String(url).includes("/api/v1/audit-logs"));
      return {
        ok: true, status: 200, json: async () => ({
          success: true, data: {
            items: [
              {
                event_id: "a1", created_at: "2026-12-06T12:17:29.005Z",
                action: "account.verification_requested", actor_id: "u-bootstrap-admin",
                ip: "127.0.0.1", metadata: '{"outcome":"accepted"}',
              },
              {
                event_id: "a2", created_at: "2026-12-06T12:12:00.863Z",
                action: "account.verification_no_channel", actor_id: "",
                ip: "", metadata: '{"outcome":"failure"}',
              },
              {
                event_id: "a3", created_at: "2026-12-17T13:18:00.000Z",
                action: "branding.publish", actor_id: "u-bootstrap-admin",
                ip: "127.0.0.1", metadata: '{"outcome":"committed"}',
              },
            ],
          },
        }),
      };
    };
    try {
      const page = await api.loadAuditEvents();
      assert.equal(page.items.length, 3);
      assert.equal(page.nextCursor, null);
      assert.equal(page.items[0].event, "account");
      assert.equal(page.items[0].action, "account.verification_requested");
      assert.equal(page.items[0].result, "success", "accepted 是请求已受理，不是失败");
      assert.equal(page.items[1].event, "account");
      assert.equal(page.items[1].result, "failure");
      assert.equal(page.items[2].event, "branding");
      assert.equal(page.items[2].result, "success", "committed 是事务已提交，不是失败");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("loadAuditEvents: 游标与过滤条件下推，next_cursor 原样返回", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const original = globalThis.fetch;
    let requested = "";
    (globalThis as any).fetch = async (url: string) => {
      requested = String(url);
      return {
        ok: true, status: 200, json: async () => ({
          success: true, data: { items: [], next_cursor: 0 },
        }),
      };
    };
    try {
      const page = await api.loadAuditEvents({
        cursor: 42, limit: 2, actorLike: "u-boot",
        from: "2026-12-07T00:00:00.000Z", to: "2026-12-07T23:59:59.999Z",
      });
      assert.equal(page.items.length, 0);
      assert.equal(page.nextCursor, null);
      const url = new URL(requested, "https://console.example.com");
      assert.equal(url.pathname, "/api/v1/audit-logs");
      assert.equal(url.searchParams.get("cursor"), "42");
      assert.equal(url.searchParams.get("limit"), "2");
      assert.equal(url.searchParams.get("actor_like"), "u-boot");
      assert.equal(url.searchParams.get("from"), "2026-12-07T00:00:00.000Z");
      assert.equal(url.searchParams.get("to"), "2026-12-07T23:59:59.999Z");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("loadAuditEvents: next_cursor 大于 0 时暴露给调用方翻页", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const original = globalThis.fetch;
    (globalThis as any).fetch = async () => ({
      ok: true, status: 200, json: async () => ({
        success: true, data: { items: [], next_cursor: 17 },
      }),
    });
    try {
      const page = await api.loadAuditEvents();
      assert.equal(page.nextCursor, 17);
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("连接配置只取运行时配置，忽略浏览器中的旧覆盖", async () => {
  await withBrowser(async () => {
    localStorage.setItem("iam_console_tenant", "t-spoofed");
    localStorage.setItem("iam_console_base", "http://spoofed.invalid");
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string) => {
      assert.equal(String(url), "/config.json");
      return { ok: true, json: async () => ({
        tenant: "t-runtime", adminBase: "", clientID: "console",
        loginBase: "https://pages.example", authBase: "", redirectURI: "https://console.example/",
      }) };
    };
    try {
      await loadConsoleRuntimeConfig();
      const connection = readConnection();
      assert.equal(connection.tenant, "t-runtime");
      assert.equal(connection.base, "");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("exportAuditLogs: 导出走原始响应通道，401 后刷新重试并保留服务端过滤与文件名", async () => {
  await withBrowser(async () => {
    tokenStore().write({
      accessToken: "at_old", refreshToken: "rt_old",
      expiresAt: Date.now() + 600_000, // 未临期：强制走 401 刷新而非预刷新
    });
    const csv = "id,sequence,event_id\n1,1,e-1\n";
    const calls: string[] = [];
    let tenantHeader = "";
    const original = globalThis.fetch;
    (globalThis as any).fetch = async (url: string, init: RequestInit) => {
      calls.push(String(url));
      if (String(url).includes("/oauth2/token")) {
        return { ok: true, status: 200, json: async () => ({
          access_token: "at_new", refresh_token: "rt_new", expires_in: 900,
        }) };
      }
      const headers = new Headers(init.headers);
      tenantHeader = headers.get("X-Tenant-ID") ?? "";
      if (headers.get("Authorization") === "Bearer at_old") {
        return { ok: false, status: 401, json: async () => ({
          success: false, error: { code: "UNAUTHORIZED", message: "expired" },
        }) };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "Content-Disposition": 'attachment; filename="audit-logs.csv"' }),
        blob: async () => new Blob([csv]),
      };
    };
    try {
      const file = await api.exportAuditLogs({ actorLike: "alice", from: "2026-12-06T00:00:00.000Z" });
      assert.equal(file.filename, "audit-logs.csv");
      assert.equal(await file.blob.text(), csv);

      const exportCalls = calls.filter((u) => u.includes("/api/v1/audit-logs/export"));
      assert.equal(exportCalls.length, 2, "original + one retry after refresh");
      const query = new URL(exportCalls[1], "https://console.example.com").searchParams;
      assert.equal(query.get("actor_like"), "alice");
      assert.equal(query.get("from"), "2026-12-06T00:00:00.000Z");
      assert.equal(tenantHeader, readConnection().tenant, "导出与列表同一租户头");
      assert.equal(sessionStorage.getItem(storageKeys.access), "at_new", "rotated token persisted");
      assert.equal(localStorage.getItem(storageKeys.access), null, "token 不得落入 localStorage");
    } finally {
      globalThis.fetch = original;
    }
  });
});

test("exportAuditLogs: 服务端拒绝时抛 Envelope 错误而不是产出空文件", async () => {
  await withBrowser(async () => {
    tokenStore().write({ accessToken: "at_fresh", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const original = globalThis.fetch;
    (globalThis as any).fetch = async () => ({
      ok: false, status: 422,
      json: async () => ({
        success: false,
        error: { code: "VALIDATION_ERROR", message: "audit export exceeds 10000 rows, narrow the filter" },
      }),
    });
    try {
      await assert.rejects(
        () => api.exportAuditLogs(),
        (err: any) => err.code === "VALIDATION_ERROR" && /exceeds 10000 rows/.test(err.message),
      );
    } finally {
      globalThis.fetch = original;
    }
  });
});
