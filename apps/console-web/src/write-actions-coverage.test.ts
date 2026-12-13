// 管理端写 action 的路由全覆盖：逐个调用全部 action，断言产出的 spec intent
// 与生成的 INTENTS 一致，并按生成契约的 localOnly 路由到对应 port。
// 期望集合从 INTENTS 派生，不再手工维护 31/32 的计数。

import assert from "node:assert/strict";
import { test } from "node:test";
import { INTENTS } from "./admin-contract.generated.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createAdminActions } from "./write-actions.ts";
import { ACTION_META } from "./write-actions.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";
import { tenantScope } from "./scope.ts";
import { fixtureData, tenantConfigFixture } from "./test-fixtures/data.ts";
import type { AdminWriteActions } from "./write-actions.ts";
import type { WriteIntent } from "./write-ports.ts";

type Invoke = (actions: AdminWriteActions) => void;

const abacInput = () => ({
  name: "p", effect: "allow" as const, resource: "/r", action: "get",
  conditions: {}, priority: 0, enabled: true,
});

/** 每个 action 的调用方式 + 期望 intent；覆盖集合由生成的 INTENTS 校验。 */
const CASES: Array<{ name: keyof AdminWriteActions; intent: WriteIntent; invoke: Invoke }> = [
  { name: "addOrg", intent: "ORG_CREATE", invoke: (a) => a.addOrg({ name: "n", code: "c" }) },
  { name: "saveOrgMfaPolicy", intent: "ORG_MFA_SAVE", invoke: (a) => { void a.saveOrgMfaPolicy("o1", { require_mfa: true, allowed_factors: ["totp"] }); } },
  { name: "removeOrg", intent: "ORG_DELETE", invoke: (a) => a.removeOrg("o1") },
  { name: "addUser", intent: "USER_CREATE", invoke: (a) => a.addUser({ name: "n", username: "u", password: "p", email: "e@x.com", orgIds: [] }) },
  { name: "saveUserProfile", intent: "USER_UPDATE", invoke: (a) => a.saveUserProfile("u1", { displayName: "新姓名" }) },
  { name: "updateUserPhone", intent: "USER_PHONE_UPDATE", invoke: (a) => a.updateUserPhone("u1", "13800000000") },
  { name: "updateUserEmail", intent: "USER_EMAIL_UPDATE", invoke: (a) => a.updateUserEmail("u1", "new@example.com") },
  { name: "toggleUserStatus", intent: "USER_STATUS", invoke: (a) => a.toggleUserStatus("u1", "disabled") },
  { name: "removeUser", intent: "USER_DELETE", invoke: (a) => a.removeUser("u1") },
  { name: "unlockUser", intent: "USER_UNLOCK", invoke: (a) => a.unlockUser("u1") },
  { name: "resendUserEmailVerification", intent: "USER_EMAIL_RESEND", invoke: (a) => a.resendUserEmailVerification("u1") },
  { name: "markUserEmailVerified", intent: "USER_EMAIL_VERIFY", invoke: (a) => a.markUserEmailVerified("u1", "a@example.com") },
  { name: "resetPassword", intent: "USER_PASSWORD_RESET", invoke: (a) => a.resetPassword("u1") },
  { name: "forceLogout", intent: "USER_FORCE_LOGOUT", invoke: (a) => a.forceLogout("u1") },
  { name: "assignUserOrgs", intent: "USER_ORGS_UPDATE", invoke: (a) => a.assignUserOrgs("u1", ["o1"]) },
  { name: "addRole", intent: "ROLE_CREATE", invoke: (a) => a.addRole("r", tenantScope) },
  { name: "updateRole", intent: "ROLE_UPDATE", invoke: (a) => { void a.updateRole({ id: "r1", code: "admin", name: "新名称", description: "", parentId: "", scope: tenantScope }); } },
  {
    name: "setRolePermissions", intent: "ROLE_PERMISSIONS_SET",
    invoke: (a) => { void a.setRolePermissions("r1", [], ["users:read"]); },
  },
  { name: "addRoleBinding", intent: "ROLE_BINDING_ADD", invoke: (a) => a.addRoleBinding("r1", { principalType: "user", principalId: "u1" } as never) },
  { name: "removeRoleBinding", intent: "ROLE_BINDING_REMOVE", invoke: (a) => a.removeRoleBinding("r1", "b1") },
  { name: "addRoleExclusion", intent: "ROLE_EXCLUSION_CREATE", invoke: (a) => a.addRoleExclusion("r1", "r2") },
  { name: "removeRoleExclusion", intent: "ROLE_EXCLUSION_DELETE", invoke: (a) => a.removeRoleExclusion("x1") },
  { name: "addGroupBinding", intent: "GROUP_BINDING_ADD", invoke: (a) => a.addGroupBinding("g1", "r1") },
  { name: "removeGroupBinding", intent: "GROUP_BINDING_REMOVE", invoke: (a) => a.removeGroupBinding("gb1") },
  { name: "setRoleDataScope", intent: "ROLE_DATA_SCOPE", invoke: (a) => a.setRoleDataScope("r1", "ALL") },
  { name: "addPermission", intent: "PERMISSION_CREATE", invoke: (a) => a.addPermission({ code: "p", name: "p", resource: "r", action: "a" } as never) },
  { name: "removePermission", intent: "PERMISSION_DELETE", invoke: (a) => a.removePermission("p1") },
  { name: "addProvider", intent: "IDP_CREATE", invoke: (a) => a.addProvider({ key: "k", name: "n", type: "oidc", callback: "" } as never) },
  { name: "saveProvider", intent: "IDP_SAVE", invoke: (a) => a.saveProvider("k", { name: "n2" }) },
  { name: "removeProvider", intent: "IDP_DELETE", invoke: (a) => a.removeProvider("k") },
  { name: "testProvider", intent: "IDP_TEST", invoke: (a) => a.testProvider("k") },
  { name: "prebindIdentity", intent: "IDENTITY_MAPPING_PREBIND", invoke: (a) => a.prebindIdentity({ userId: "u1", providerKey: "corp", subject: "s-1" }) },
  { name: "addScimToken", intent: "SCIM_TOKEN_CREATE", invoke: (a) => a.addScimToken("hr") },
  { name: "removeScimToken", intent: "SCIM_TOKEN_REVOKE", invoke: (a) => a.removeScimToken("t1") },
  { name: "addWebhook", intent: "WEBHOOK_CREATE", invoke: (a) => a.addWebhook({ name: "w", url: "https://x", events: [] } as never) },
  { name: "toggleWebhook", intent: "WEBHOOK_TOGGLE", invoke: (a) => a.toggleWebhook("w1") },
  { name: "removeWebhook", intent: "WEBHOOK_DELETE", invoke: (a) => a.removeWebhook("w1") },
  { name: "testWebhook", intent: "WEBHOOK_TEST", invoke: (a) => a.testWebhook("w1") },
  { name: "addApp", intent: "APP_CREATE", invoke: (a) => a.addApp({ name: "app", callback: "https://x" } as never) },
  { name: "toggleApp", intent: "APP_TOGGLE", invoke: (a) => a.toggleApp("a1") },
  { name: "removeApp", intent: "APP_DELETE", invoke: (a) => a.removeApp("a1") },
  { name: "createABAC", intent: "ABAC_CREATE", invoke: (a) => { void a.createABAC(abacInput()); } },
  { name: "saveABAC", intent: "ABAC_SAVE", invoke: (a) => { void a.saveABAC("abac1", abacInput()); } },
  { name: "removeABAC", intent: "ABAC_DELETE", invoke: (a) => { void a.removeABAC("abac1"); } },
  {
    name: "updateBranding", intent: "BRANDING_SAVE",
    invoke: (a) => a.updateBranding({
      tenantId: "t1", productName: "新", organizationName: "Acme", copyright: "© Acme",
      primaryColor: "#FFE3D6", draftVersion: 0, publishedAt: "",
    }),
  },
  { name: "publishBranding", intent: "BRANDING_PUBLISH", invoke: (a) => a.publishBranding() },
  { name: "saveAppBranding", intent: "APP_BRANDING_SAVE", invoke: (a) => { void a.saveAppBranding("a1", { productName: "Acme" }); } },
  { name: "publishAppBranding", intent: "APP_BRANDING_PUBLISH", invoke: (a) => { void a.publishAppBranding("a1"); } },
  { name: "savePolicies", intent: "POLICY_SAVE", invoke: (a) => { void a.savePolicies(tenantConfigFixture()); } },
];

test("TestAllActionsRouteToCorrectPort: 所有 action 的 intent 与 localOnly 路由全覆盖", async () => {
  const declared = Object.keys(INTENTS).sort();
  assert.deepEqual(CASES.map((tc) => tc.intent).sort(), declared, "CASES 必须覆盖生成的每个写意图");
  assert.deepEqual(Object.keys(ACTION_META).sort(), declared, "ACTION_META 必须覆盖生成的每个写意图");

  for (const tc of CASES) {
    const effects = createMemoryEffects();
    const http = createRecordingHttpPort();
    const write = createAdminWriteModule({ isConnected: () => true, effects, http });
    const actions = createAdminActions({ write, data: fixtureData() });

    tc.invoke(actions);
    await new Promise((resolve) => setTimeout(resolve, 0));

    const localOnly = INTENTS[tc.intent].localOnly;
    assert.deepEqual(http.intents, localOnly ? [] : [tc.intent], tc.name);
    assert.equal(effects.notices[0].code, localOnly ? "FEATURE_UNAVAILABLE" : tc.intent + ".OK");
    assert.equal(effects.notices[0].tone, localOnly ? "error" : "success");
  }
});

test("saveApp 复用 APP_TOGGLE 更新意图并透传策略 patch", async () => {
  const effects = createMemoryEffects();
  const http = createRecordingHttpPort();
  const write = createAdminWriteModule({ isConnected: () => true, effects, http });
  const actions = createAdminActions({ write, data: fixtureData() });

  const result = await actions.saveApp("app-1", { scopes: ["openid", "email"] });

  assert.equal(result.ok, true);
  assert.deepEqual(http.intents, ["APP_TOGGLE"]);
  assert.equal(effects.notices[0].code, "APP_TOGGLE.OK");
});
