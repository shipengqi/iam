// HTTP 写 adapter 单元测试：验证新增的 7 个 live 意图调用正确的 admin API 原语，
// 且参数按后端请求结构映射（role_id/user_id/org_id/permission_id 等）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { INTENTS, ROUTES } from "./admin-contract.generated.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import type { AdminHttpApi } from "./http-write-port.ts";
import type { LiveWriteSpec, WriteSpec } from "./write-ports.ts";

interface Call {
  method: string;
  args: unknown[];
}

function fakeApi(calls: Call[]): AdminHttpApi {
  const record = (method: string) => (...args: unknown[]) => {
    calls.push({ method, args });
    return Promise.resolve({ ok: true });
  };
  return {
    createOrg: record("createOrg"),
    createWebhook: record("createWebhook"), loadWebhooks: record("loadWebhooks"),
    updateWebhook: record("updateWebhook"), deleteWebhook: record("deleteWebhook"), testWebhook: record("testWebhook"),
    saveOrgMFAPolicy: record("saveOrgMFAPolicy"),
    deleteOrg: record("deleteOrg"),
    unlockUser: record("unlockUser"), resendUserEmailVerification: record("resendUserEmailVerification"), markUserEmailVerified: record("markUserEmailVerified"),
    createUser: record("createUser"),
    updateUser: record("updateUser"), bindUserPhone: record("bindUserPhone"), bindUserEmail: record("bindUserEmail"),
    setUserStatus: record("setUserStatus"),
    deleteUser: record("deleteUser"),
    setUserOrgs: record("setUserOrgs"),
    resetUserPassword: record("resetUserPassword"),
    createRole: record("createRole"),
    updateRole: record("updateRole"),
    setRolePermissions: record("setRolePermissions"),
    createBinding: record("createBinding"),
    deleteBinding: record("deleteBinding"),
    createRoleExclusion: record("createRoleExclusion"),
    deleteRoleExclusion: record("deleteRoleExclusion"),
    createGroupBinding: record("createGroupBinding"),
    deleteGroupBinding: record("deleteGroupBinding"),
    createPermission: record("createPermission"),
    deletePermission: record("deletePermission"),
    createIdP: record("createIdP"),
    updateProvider: record("updateProvider"),
    deleteProvider: record("deleteProvider"),
    createScimToken: async (name: string) => {
      calls.push({ method: "createScimToken", args: [name] });
      return { token: "t_scim" };
    },
    revokeScimToken: record("revokeScimToken"),
    createIdentityMapping: record("createIdentityMapping"),
    logoutAll: record("logoutAll"),
    createApp: record("createApp"),
    updateApp: record("updateApp"),
    deleteApp: record("deleteApp"),
    saveOwnTenantConfig: record("saveOwnTenantConfig"),
    saveBranding: record("saveBranding"),
    publishBranding: record("publishBranding"),
    saveAppBrandingDraft: record("saveAppBrandingDraft"), publishAppBranding: record("publishAppBranding"),
    createABACPolicy: record("createABACPolicy"),
    saveABACPolicy: record("saveABACPolicy"),
    deleteABACPolicy: record("deleteABACPolicy"),
  };
}

function ws(intent: WriteSpec["intent"], params: unknown): WriteSpec {
  return { intent, label: intent, params, refresh: "server", localOnly: false } as unknown as WriteSpec;
}

test("HTTP 写端口把改密、RBAC 与 IdP 意图映射到对应 API 原语", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));

  await port.perform(ws("USER_PASSWORD_RESET", { id: "u1", newPassword: "NewPassw0rd!" }));
  await port.perform(ws("ROLE_CREATE", { name: "审计员", scope: "租户级" }));
  await port.perform(ws("ROLE_PERMISSIONS_SET", { id: "r1", current: [], permissions: ["users:write", "users:read"] }));
  await port.perform(ws("ROLE_BINDING_ADD", {
    roleId: "r1",
    binding: { userId: "u1", userName: "张三", org: { id: "o1", name: "研发中心" }, inherit: true },
  }));
  await port.perform(ws("ROLE_BINDING_REMOVE", { roleId: "r1", bindingId: "b1" }));
  await port.perform(ws("PERMISSION_CREATE", { input: { code: "users:read", resource: "users", action: "read", description: "读取用户" } }));
  await port.perform(ws("PERMISSION_DELETE", { id: "p1" }));
  await port.perform(ws("IDP_CREATE", { key: "corp", name: "企业 IdP", type: "oidc", callback: "https://app.example.com/cb" }));

  assert.deepEqual(calls.map((call) => call.method), [
    "resetUserPassword",
    "createRole",
    "setRolePermissions",
    "createBinding",
    "deleteBinding",
    "createPermission",
    "deletePermission",
    "createIdP",
  ]);

  assert.deepEqual(calls[0].args, ["u1", "NewPassw0rd!"]);
  assert.deepEqual(calls[1].args, [{ name: "审计员", scope: "租户级" }]);
  assert.deepEqual(calls[2].args, ["r1", [], ["users:write", "users:read"]]);
  assert.deepEqual(calls[3].args, [{
    roleId: "r1", userId: "u1", orgId: "o1", inherit: true,
  }]);
  assert.deepEqual(calls[4].args, ["b1"]);
  assert.deepEqual(calls[5].args, [{ code: "users:read", resource: "users", action: "read", description: "读取用户" }]);
  assert.deepEqual(calls[6].args, ["p1"]);
  assert.deepEqual(calls[7].args, [{ key: "corp", name: "企业 IdP", type: "oidc", callback: "https://app.example.com/cb" }]);
});

test("Webhook 写意图把事件数组直传，并把 disabled 翻译为 inactive", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));

  await port.perform(ws("WEBHOOK_CREATE", {
    url: "https://hooks.example.com/iam",
    events: ["user.changed", "webhook.deliver"],
    secret: "s3cret",
    status: "active",
  }));
  await port.perform(ws("WEBHOOK_TOGGLE", { id: "wh-1", status: "disabled" }));

  assert.deepEqual(calls.map((call) => call.method), ["createWebhook", "updateWebhook"]);
  assert.deepEqual(calls[0].args, [{
    url: "https://hooks.example.com/iam",
    events: ["user.changed", "webhook.deliver"],
    secret: "s3cret",
    status: "active",
  }]);
  assert.deepEqual(calls[1].args, ["wh-1", { status: "inactive" }]);
});

test("互斥角色写意图调用对应 API 原语", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("ROLE_EXCLUSION_CREATE", { roleAId: "r1", roleBId: "r2" }));
  await port.perform(ws("ROLE_EXCLUSION_DELETE", { id: "x1" }));
  assert.deepEqual(calls.map((call) => call.method), ["createRoleExclusion", "deleteRoleExclusion"]);
  assert.deepEqual(calls[0].args, [{ roleAId: "r1", roleBId: "r2" }]);
  assert.deepEqual(calls[1].args, ["x1"]);
});

test("POLICY_SAVE 用完整配置调用租户自助配置端点", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  const config = {
    auth: { sso_enabled: false },
    password: { min_length: 12, max_length: 64, require_upper: true, require_lower: true, require_digit: true, require_symbol: false, check_leaked: false },
    login: { max_failures: 7 },
  };
  await port.perform(ws("POLICY_SAVE", { config }));

  assert.deepEqual(calls.map((call) => call.method), ["saveOwnTenantConfig"]);
  assert.deepEqual(calls[0].args, [config]);
});

test("ROLE_UPDATE 原样回传 code 与 parentId，并绑定 updateRole 路由", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("ROLE_UPDATE", {
    id: "r1", code: "admin", name: "新名称", description: "角色说明", parentId: "parent-1", scope: "organization",
  }));
  assert.deepEqual(calls.map((call) => call.method), ["updateRole"]);
  assert.deepEqual(calls[0].args, ["r1", {
    code: "admin", name: "新名称", description: "角色说明", parentId: "parent-1", scope: "organization",
  }]);
  assert.deepEqual(INTENTS.ROLE_UPDATE.routeIDs, ["updateRole"]);
});

test("ROLE_PERMISSIONS_SET 一次提交基准与目标，并把 code 解析为 ID", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls), (code) => ({
    "users:read": "perm-uuid-1", "users:write": "perm-uuid-2", "audit:read": "perm-uuid-3",
  })[code]);
  await port.perform(ws("ROLE_PERMISSIONS_SET", { id: "role-uuid", current: ["users:read", "audit:read"], permissions: ["users:write", "users:read"] }));
  assert.deepEqual(calls, [{ method: "setRolePermissions", args: ["role-uuid", ["perm-uuid-1", "perm-uuid-3"], ["perm-uuid-2", "perm-uuid-1"]] }]);
});

test("角色集合保存失败只发一个请求并保留失败", async () => {
  const calls: Call[] = [];
  const api = fakeApi(calls);
  api.setRolePermissions = async (...args) => { calls.push({ method: "setRolePermissions", args }); throw new Error("conflict"); };
  const port = createHttpWritePort(api);
  await assert.rejects(port.perform(ws("ROLE_PERMISSIONS_SET", { id: "r1", current: ["a"], permissions: ["b"] })), /conflict/);
  assert.equal(calls.length, 1);
});

test("组绑定意图映射到声明的 group-bindings 路由", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));

  await port.perform(ws("GROUP_BINDING_ADD", { groupId: "g1", roleId: "r1" }));
  await port.perform(ws("GROUP_BINDING_REMOVE", { id: "gb1" }));

  assert.deepEqual(calls, [
    { method: "createGroupBinding", args: [{ groupId: "g1", roleId: "r1" }] },
    { method: "deleteGroupBinding", args: ["gb1"] },
  ]);
  assert.equal(ROUTES.createGroupBinding.path, "/api/v1/group-bindings");
  assert.equal(ROUTES.deleteGroupBinding.path, "/api/v1/group-bindings/{id}");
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

test("用户资料写意图映射到 PATCH /users/:id、/phone、/email", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("USER_UPDATE", { id: "u1", patch: { displayName: "新姓名", avatarUrl: "" } }));
  await port.perform(ws("USER_PHONE_UPDATE", { id: "u1", phone: "13800000000" }));
  await port.perform(ws("USER_EMAIL_UPDATE", { id: "u1", email: "new@example.com" }));
  assert.deepEqual(calls, [
    { method: "updateUser", args: ["u1", { displayName: "新姓名", avatarUrl: "" }] },
    { method: "bindUserPhone", args: ["u1", "13800000000"] },
    { method: "bindUserEmail", args: ["u1", "new@example.com"] },
  ]);
  assert.equal(ROUTES.updateUser.path, "/api/v1/users/{id}");
  assert.equal(ROUTES.bindUserPhone.path, "/api/v1/users/{id}/phone");
  assert.equal(ROUTES.bindUserEmail.path, "/api/v1/users/{id}/email");
});
