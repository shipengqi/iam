// E1 前端契约：UI 的 disabled 必须在 HTTP adapter 映射为后端 suspended；
// 应用注册/状态/删除必须走真实 admin API，而不是 localOnly 演示状态。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createHttpWritePort } from "./http-write-port.ts";
import type { AdminHttpApi } from "./http-write-port.ts";
import type { WriteSpec } from "./write-ports.ts";

interface Call { method: string; args: unknown[] }

function fakeApi(calls: Call[]): AdminHttpApi {
  const record = (method: string) => (...args: unknown[]) => {
    calls.push({ method, args });
    return Promise.resolve({ ok: true });
  };
  return {
    createOrg: record("createOrg"), createWebhook: record("createWebhook"), loadWebhooks: record("loadWebhooks"), updateWebhook: record("updateWebhook"), deleteWebhook: record("deleteWebhook"), testWebhook: record("testWebhook"), saveOrgMFAPolicy: record("saveOrgMFAPolicy"), deleteOrg: record("deleteOrg"),
    unlockUser: record("unlockUser"), resendUserEmailVerification: record("resendUserEmailVerification"), markUserEmailVerified: record("markUserEmailVerified"),
    createUser: record("createUser"), updateUser: record("updateUser"), bindUserPhone: record("bindUserPhone"), bindUserEmail: record("bindUserEmail"), setUserStatus: record("setUserStatus"),
    deleteUser: record("deleteUser"), setUserOrgs: record("setUserOrgs"),
    resetUserPassword: record("resetUserPassword"), createRole: record("createRole"), updateRole: record("updateRole"),
    setRolePermissions: record("setRolePermissions"),
    createBinding: record("createBinding"),
    deleteBinding: record("deleteBinding"),
    createRoleExclusion: record("createRoleExclusion"),
    deleteRoleExclusion: record("deleteRoleExclusion"),
    createGroupBinding: record("createGroupBinding"), deleteGroupBinding: record("deleteGroupBinding"),
    createPermission: record("createPermission"),
    deletePermission: record("deletePermission"), createIdP: record("createIdP"),
    updateProvider: record("updateProvider"), deleteProvider: record("deleteProvider"),
    createScimToken: async (name: string) => { calls.push({ method: "createScimToken", args: [name] }); return { token: "t" }; },
    revokeScimToken: record("revokeScimToken"),
    createIdentityMapping: record("createIdentityMapping"),
    createApp: record("createApp"),
    updateApp: record("updateApp"), deleteApp: record("deleteApp"),
    saveOwnTenantConfig: record("saveOwnTenantConfig"),
    saveBranding: record("saveBranding"),
    publishBranding: record("publishBranding"),
    saveAppBrandingDraft: record("saveAppBrandingDraft"), publishAppBranding: record("publishAppBranding"),
    createABACPolicy: record("createABACPolicy"),
    saveABACPolicy: record("saveABACPolicy"),
    deleteABACPolicy: record("deleteABACPolicy"),
    logoutAll: record("logoutAll"),
  };
}

function ws(intent: WriteSpec["intent"], params: unknown): WriteSpec {
  return { intent, label: intent, params, refresh: "server", localOnly: false } as unknown as WriteSpec;
}

/** 跑一次 APP_CREATE，取回 adapter 交给 admin API 的创建负载。 */
async function appCreatePayload(input: Record<string, unknown>): Promise<Record<string, unknown>> {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("APP_CREATE", {
    name: "rp", protocol: "OIDC", clientId: "rp-1", callback: "https://rp.example.com/cb", status: "active",
    ...input,
  }));
  assert.equal(calls[0].method, "createApp");
  return calls[0].args[0] as Record<string, unknown>;
}

test("TestE1StatusVocabularyAdapter: 界面 disabled 映射为后端 suspended", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("USER_STATUS", { id: "u1", status: "active" }));
  await port.perform(ws("USER_STATUS", { id: "u1", status: "disabled" }));
  assert.deepEqual(calls.map((call) => call.args[1]), ["active", "suspended"]);
});

test("TestE1AppActionsUseHttpPort: 应用写意图调用真实 CRUD", async () => {
  const calls: Call[] = [];
  const port = createHttpWritePort(fakeApi(calls));
  await port.perform(ws("APP_CREATE", {
    name: "new rp", protocol: "OIDC", clientId: "rp-e1", callback: "http://localhost:9000/cb", status: "active",
  }));
  await port.perform(ws("APP_TOGGLE", { id: "app1", status: "disabled" }));
  await port.perform(ws("APP_DELETE", { id: "app1" }));
  assert.deepEqual(calls.map((call) => call.method), ["createApp", "updateApp", "deleteApp"]);
  assert.deepEqual(calls[0].args[0], {
    name: "new rp", clientID: "rp-e1", clientType: "public", tokenEndpointAuthMethod: "none",
    redirectURIs: ["http://localhost:9000/cb"], status: "active",
  });
  assert.deepEqual(calls[1].args, ["app1", { status: "disabled" }]);
  assert.deepEqual(calls[2].args, ["app1"]);
});

test("TestE1AppCreateConfidentialAuthMethod: confidential 应用默认提交 client_secret_basic", async () => {
  // 服务端校验要求 client_type 与 token_endpoint_auth_method 配对：
  // confidential 配 none 会被 ValidateAppPolicy 直接拒绝。
  const payload = await appCreatePayload({ clientType: "confidential", clientId: "rp-billing" });
  assert.deepEqual(payload, {
    name: "rp", clientID: "rp-billing", clientType: "confidential",
    tokenEndpointAuthMethod: "client_secret_basic",
    redirectURIs: ["https://rp.example.com/cb"], status: "active",
  });
});

test("TestE1AppCreatePublicAuthMethod: public 与省略 clientType 都提交 none", async () => {
  const explicitPublic = await appCreatePayload({ clientType: "public" });
  assert.equal(explicitPublic.clientType, "public");
  assert.equal(explicitPublic.tokenEndpointAuthMethod, "none");

  const omitted = await appCreatePayload({});
  assert.equal(omitted.clientType, "public");
  assert.equal(omitted.tokenEndpointAuthMethod, "none");
});
