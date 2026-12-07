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
    setUserStatus: record("setUserStatus"),
    deleteUser: record("deleteUser"),
    setUserOrgs: record("setUserOrgs"),
    resetUserPassword: record("resetUserPassword"),
    createRole: record("createRole"),
    grantPermission: record("grantPermission"),
    revokePermission: record("revokePermission"),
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
    "grantPermission", "grantPermission",
    "createBinding",
    "deleteBinding",
    "createPermission",
    "deletePermission",
    "createIdP",
  ]);

  assert.deepEqual(calls[0].args, ["u1", "NewPassw0rd!"]);
  assert.deepEqual(calls[1].args, [{ name: "审计员", scope: "租户级" }]);
  // grantPermission 一次只接一个 permission_id，不能把数组塞进单个请求。
  assert.deepEqual(calls[2].args, ["r1", "users:read"]);
  assert.deepEqual(calls[3].args, ["r1", "users:write"]);
  assert.deepEqual(calls[4].args, [{
    roleId: "r1", userId: "u1", orgId: "o1", inherit: true,
  }]);
  assert.deepEqual(calls[5].args, ["b1"]);
  assert.deepEqual(calls[6].args, [{ code: "users:read", resource: "users", action: "read", description: "读取用户" }]);
  assert.deepEqual(calls[7].args, ["p1"]);
  assert.deepEqual(calls[8].args, [{ key: "corp", name: "企业 IdP", type: "oidc", callback: "https://app.example.com/cb" }]);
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

test("ROLE_PERMISSIONS_SET 先授予后撤销、稳定排序并把 code 解析成 permission_id", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls), (code) => ({
    "users:read": "perm-uuid-1", "users:write": "perm-uuid-2", "audit:read": "perm-uuid-3",
  })[code]);
  const result = await port.perform(ws("ROLE_PERMISSIONS_SET", {
    id: "role-uuid",
    current: ["users:read", "audit:read"],
    permissions: ["users:write", "users:read"],
  }));
  assert.deepEqual(result, ["users:write", "users:read"]);
  assert.deepEqual(calls, [
    { method: "grantPermission", args: ["role-uuid", "perm-uuid-2"] },
    { method: "revokePermission", args: ["role-uuid", "perm-uuid-3"] },
  ]);
});

test("ROLE_PERMISSIONS_SET 部分失败返回显式结果，不继续执行后续提交", async () => {
  const calls: Call[] = [];
  const api = fakeApi(calls);
  api.grantPermission = async (roleID: string, permissionID: string) => {
    calls.push({ method: "grantPermission", args: [roleID, permissionID] });
    if (permissionID === "perm-b") throw new Error("boom");
    return { ok: true };
  };
  const port = createHttpWritePort(api, (code) => ({ "perm-a": "perm-a", "perm-b": "perm-b", "perm-c": "perm-c" })[code]);
  const result = await port.perform(ws("ROLE_PERMISSIONS_SET", {
    id: "r1", current: ["perm-c"], permissions: ["perm-a", "perm-b"],
  }));
  assert.ok(result && typeof result === "object" && "partial" in result);
  const partial = result as unknown as { applied: string[]; pending: string[]; failed: { operation: string; code: string } };
  assert.deepEqual(partial.applied, ["grant:perm-a"]);
  assert.deepEqual(partial.pending, ["grant:perm-b", "revoke:perm-c"]);
  assert.equal(partial.failed.operation, "grant");
  assert.deepEqual(calls.map((c) => c.method), ["grantPermission", "grantPermission"]);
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
  assert.deepEqual(INTENTS.ROLE_PERMISSIONS_SET.routeIDs, ["grantPermission", "revokePermission"]);
});

test("生成契约在类型层把 localOnly 意图排除在 HTTP 端口之外", () => {
  const intent = "AUDIT_EXPORT" as const;
  assert.equal(INTENTS[intent].localOnly, true);
  assert.equal(INTENTS[intent].routeID, null);
  // @ts-expect-error localOnly 意图不属于 LiveWriteSpec，HTTP 端口不再需要 default:throw
  const forbidden: LiveWriteSpec = { intent, label: "导出审计", params: {}, refresh: "none", localOnly: true };
  assert.equal(forbidden.intent, intent);
});
