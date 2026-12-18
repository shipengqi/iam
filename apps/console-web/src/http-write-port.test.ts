// HTTP 写 adapter 单元测试：通过单一 HttpTransport seam 直接断言真实 HTTP 方法、
// 生成的契约路径与 wire JSON 负载（不再经由 47 方法假 api 桩）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { INTENTS, ROUTES } from "./admin-contract.generated.ts";
import { createHttpWritePort, type HttpTransport } from "./http-write-port.ts";
import { organizationScope, tenantScope } from "./scope.ts";
import type { LiveWriteSpec, WriteSpec } from "./write-ports.ts";

interface HttpCall {
  method: string;
  endpoint: string;
  body: unknown;
}

function fakeTransport(calls: HttpCall[]): HttpTransport {
  return async <T = unknown>(endpoint: string, init?: RequestInit): Promise<T> => {
    const raw = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", endpoint, body: raw });
    return { ok: true } as T;
  };
}

function ws(intent: WriteSpec["intent"], params: unknown): WriteSpec {
  return { intent, label: intent, params, refresh: "server", localOnly: false } as unknown as WriteSpec;
}

test("HTTP 写端口把改密、RBAC 与 IdP 意图序列化成精确路由与 wire JSON", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));

  await port.perform(ws("USER_PASSWORD_RESET", { id: "u1", newPassword: "NewPassw0rd!" }));
  await port.perform(ws("ROLE_CREATE", { name: "审计员", scope: tenantScope }));
  await port.perform(ws("ROLE_PERMISSIONS_SET", { id: "r1", current: [], permissions: ["p2", "p1"] }));
  await port.perform(ws("ROLE_BINDING_ADD", {
    roleId: "r1",
    binding: { userId: "u1", userName: "张三", org: { id: "o1", name: "研发中心" }, inherit: true },
  }));
  await port.perform(ws("ROLE_BINDING_REMOVE", { roleId: "r1", bindingId: "b1" }));
  await port.perform(ws("PERMISSION_CREATE", { input: { code: "users:read", resource: "users", action: "read", description: "读取用户" } }));
  await port.perform(ws("PERMISSION_DELETE", { id: "p1" }));
  await port.perform(ws("IDP_CREATE", { key: "corp", name: "企业 IdP", type: "oidc", callback: "https://app.example.com/cb" }));

  assert.deepEqual(calls, [
    { method: "POST", endpoint: "/api/v1/users/u1/reset-password", body: { new_password: "NewPassw0rd!" } },
    { method: "POST", endpoint: "/api/v1/roles", body: { code: "审计员", name: "审计员", scope_type: "tenant" } },
    { method: "PUT", endpoint: "/api/v1/roles/r1/permissions", body: { current_permission_ids: [], permission_ids: ["p2", "p1"] } },
    { method: "POST", endpoint: "/api/v1/role-bindings", body: { role_id: "r1", user_id: "u1", org_id: "o1", inherit: true } },
    { method: "DELETE", endpoint: "/api/v1/role-bindings/b1", body: undefined },
    { method: "POST", endpoint: "/api/v1/permissions", body: { code: "users:read", resource: "users", action: "read", description: "读取用户" } },
    { method: "DELETE", endpoint: "/api/v1/permissions/p1", body: undefined },
    { method: "POST", endpoint: "/api/v1/identity-providers", body: { key: "corp", name: "企业 IdP", type: "oidc", config: { callback_url: "https://app.example.com/cb" } } },
  ]);
});

test("Webhook 写意图把事件数组直传，并把 disabled 翻译为 inactive", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));

  await port.perform(ws("WEBHOOK_CREATE", {
    url: "https://hooks.example.com/iam",
    events: ["user.changed", "webhook.deliver"],
    secret: "s3cret",
    status: "active",
  }));
  await port.perform(ws("WEBHOOK_TOGGLE", { id: "wh-1", status: "disabled" }));

  assert.deepEqual(calls, [
    {
      method: "POST",
      endpoint: "/api/v1/webhooks",
      body: {
        url: "https://hooks.example.com/iam",
        events: ["user.changed", "webhook.deliver"],
        secret: "s3cret",
        status: "active",
      },
    },
    { method: "PUT", endpoint: "/api/v1/webhooks/wh-1", body: { status: "inactive" } },
  ]);
});

test("互斥角色与组绑定写意图直连对应契约路由与 wire 键名", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("ROLE_EXCLUSION_CREATE", { roleAId: "r1", roleBId: "r2" }));
  await port.perform(ws("ROLE_EXCLUSION_DELETE", { id: "x1" }));
  await port.perform(ws("GROUP_BINDING_ADD", { groupId: "g1", roleId: "r1" }));
  await port.perform(ws("GROUP_BINDING_REMOVE", { id: "gb1" }));

  assert.deepEqual(calls, [
    { method: "POST", endpoint: "/api/v1/role-exclusions", body: { role_a_id: "r1", role_b_id: "r2" } },
    { method: "DELETE", endpoint: "/api/v1/role-exclusions/x1", body: undefined },
    { method: "POST", endpoint: "/api/v1/group-bindings", body: { group_id: "g1", role_id: "r1" } },
    { method: "DELETE", endpoint: "/api/v1/group-bindings/gb1", body: undefined },
  ]);
});

test("POLICY_SAVE 与 BRANDING_SAVE 发送完整 wire 负载并剥离品牌管理端元数据", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  const config = {
    auth: { sso_enabled: false },
    password: { min_length: 12, max_length: 64, require_upper: true, require_lower: true, require_digit: true, require_symbol: false, check_leaked: false },
    login: { max_failures: 7 },
  };
  await port.perform(ws("POLICY_SAVE", { config }));
  await port.perform(ws("BRANDING_SAVE", {
    config: {
      tenantId: "t1", productName: "Acme", organizationName: "Acme", copyright: "©",
      primaryColor: "#4F46E5", draftVersion: 3, publishedAt: "2026-12-18T00:00:00Z",
    },
  }));

  assert.deepEqual(calls, [
    { method: "PUT", endpoint: "/api/v1/tenants/me/config", body: config },
    {
      method: "PUT",
      endpoint: "/api/v1/tenants/me/branding",
      body: { tenantId: "t1", productName: "Acme", organizationName: "Acme", copyright: "©", primaryColor: "#4F46E5" },
    },
  ]);
});

test("ROLE_UPDATE 原样回传 code/parent_id/scope_type 并绑定 updateRole 路由", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("ROLE_UPDATE", {
    id: "r1", code: "admin", name: "新名称", description: "角色说明", parentId: "parent-1", scope: organizationScope("o1"),
  }));
  assert.deepEqual(calls, [{
    method: "PATCH",
    endpoint: "/api/v1/roles/r1",
    body: { code: "admin", name: "新名称", description: "角色说明", parent_id: "parent-1", scope_type: "organization" },
  }]);
  assert.deepEqual(INTENTS.ROLE_UPDATE.routeIDs, ["updateRole"]);
});

test("角色集合保存失败只发一个请求并保留失败", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(async (endpoint, init) => {
    calls.push({ method: init?.method ?? "GET", endpoint, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    throw new Error("conflict");
  });
  await assert.rejects(port.perform(ws("ROLE_PERMISSIONS_SET", { id: "r1", current: ["a"], permissions: ["b"] })), /conflict/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].endpoint, "/api/v1/roles/r1/permissions");
});

test("用户资料写意图映射到 PATCH /users/:id、/phone、/email", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("USER_UPDATE", { id: "u1", patch: { displayName: "新姓名", avatarUrl: "" } }));
  await port.perform(ws("USER_PHONE_UPDATE", { id: "u1", phone: "13800000000" }));
  await port.perform(ws("USER_EMAIL_UPDATE", { id: "u1", email: "new@example.com" }));
  assert.deepEqual(calls, [
    { method: "PATCH", endpoint: "/api/v1/users/u1", body: { display_name: "新姓名", avatar_url: "" } },
    { method: "PATCH", endpoint: "/api/v1/users/u1/phone", body: { phone: "13800000000" } },
    { method: "PATCH", endpoint: "/api/v1/users/u1/email", body: { email: "new@example.com" } },
  ]);
});

test("生成的 routeID / routeIDs 与 HTTP adapter 的路由绑定逐项一致", () => {
  for (const [intent, decl] of Object.entries(INTENTS)) {
    if (decl.routeIDs.length) assert.equal(decl.routeIDs[0], decl.routeID, intent);
    if (decl.localOnly) {
      assert.equal(decl.routeID, null, intent);
      assert.deepEqual(decl.routeIDs, [], intent);
    } else {
      assert.ok(decl.routeID, intent);
      for (const routeID of decl.routeIDs) assert.ok(routeID in ROUTES, `${intent}: ${routeID}`);
    }
  }
  assert.deepEqual(INTENTS.ROLE_PERMISSIONS_SET.routeIDs, ["setRolePermissions"]);
});

test("生成契约在类型层把 localOnly 意图排除在 HTTP 端口之外", () => {
  const intent = "IDP_TEST" as const;
  assert.equal(INTENTS[intent].localOnly, true);
  assert.equal(INTENTS[intent].routeID, null);
  // @ts-expect-error localOnly 意图不属于 LiveWriteSpec，HTTP 端口不再需要 default:throw
  const forbidden: LiveWriteSpec = { intent, label: "测试连接", params: {}, refresh: "none", localOnly: true };
  assert.equal(forbidden.intent, intent);
});
