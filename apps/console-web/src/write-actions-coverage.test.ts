// 31 个管理端写 action 的路由全覆盖：此前只有 3 个 action（ORG_CREATE /
// ROLE_CREATE / SCIM_TOKEN_CREATE）有断言，其余 28 个的 intent 拼错或
// localOnly 标反都不会被发现。这里逐个调用全部 action，断言产出的 spec
// intent 正确，且按 ACTION_META.localOnly 路由到 HttpWritePort / LocalWritePort。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createAdminActions } from "./write-actions.ts";
import { ACTION_META } from "./write-actions.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort, createRecordingLocalPort } from "./memory-write-ports.ts";
import { tenantScope } from "./scope.ts";
import { demoData } from "./data.ts";
import type { AdminWriteActions } from "./write-actions.ts";
import type { WriteIntent } from "./write-ports.ts";

type Invoke = (actions: AdminWriteActions) => void;

/** 每个 action 的调用方式 + 期望 intent。共 31 条，与 AdminWriteActions 一一对应。 */
const CASES: Array<{ name: keyof AdminWriteActions; intent: WriteIntent; invoke: Invoke }> = [
  { name: "addOrg", intent: "ORG_CREATE", invoke: (a) => a.addOrg({ name: "n", code: "c" }) },
  { name: "removeOrg", intent: "ORG_DELETE", invoke: (a) => a.removeOrg("o1") },
  { name: "addUser", intent: "USER_CREATE", invoke: (a) => a.addUser({ name: "n", username: "u", password: "p", email: "e@x.com", orgIds: [] }) },
  { name: "toggleUserStatus", intent: "USER_STATUS", invoke: (a) => a.toggleUserStatus("u1") },
  { name: "removeUser", intent: "USER_DELETE", invoke: (a) => a.removeUser("u1") },
  { name: "resetPassword", intent: "USER_PASSWORD_RESET", invoke: (a) => a.resetPassword("u1") },
  { name: "forceLogout", intent: "USER_FORCE_LOGOUT", invoke: (a) => a.forceLogout("u1") },
  { name: "assignUserOrgs", intent: "USER_ORGS_UPDATE", invoke: (a) => a.assignUserOrgs("u1", ["o1"]) },
  { name: "addRole", intent: "ROLE_CREATE", invoke: (a) => a.addRole("r", tenantScope) },
  { name: "saveRolePermissions", intent: "ROLE_PERMISSIONS_SAVE", invoke: (a) => a.saveRolePermissions("r1", ["users:read"]) },
  { name: "addRoleBinding", intent: "ROLE_BINDING_ADD", invoke: (a) => a.addRoleBinding("r1", { principalType: "user", principalId: "u1" } as never) },
  { name: "removeRoleBinding", intent: "ROLE_BINDING_REMOVE", invoke: (a) => a.removeRoleBinding("r1", "b1") },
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
  { name: "addApp", intent: "APP_CREATE", invoke: (a) => a.addApp({ name: "app", callback: "https://x" } as never) },
  { name: "toggleApp", intent: "APP_TOGGLE", invoke: (a) => a.toggleApp("a1") },
  { name: "removeApp", intent: "APP_DELETE", invoke: (a) => a.removeApp("a1") },
  { name: "updateBranding", intent: "BRANDING_SAVE", invoke: (a) => a.updateBranding({ productName: "新" }) },
  { name: "publishBranding", intent: "BRANDING_PUBLISH", invoke: (a) => a.publishBranding() },
  { name: "savePolicies", intent: "POLICY_SAVE", invoke: (a) => a.savePolicies({ login: { sessionPolicy: "multi", maxSessions: 5, idleMinutes: 30, captcha: "off" } }) },
  { name: "exportAudit", intent: "AUDIT_EXPORT", invoke: (a) => a.exportAudit() },
];

test("TestAllActionsRouteToCorrectPort: 31 个 action 的 intent 与 localOnly 路由全覆盖", async () => {
  assert.equal(CASES.length, 32, "必须与 32 个写 action 一一对应");
  assert.equal(Object.keys(ACTION_META).length, 32, "ACTION_META 必须覆盖全部 intent");

  for (const tc of CASES) {
    const effects = createMemoryEffects(true);
    const http = createRecordingHttpPort();
    const local = createRecordingLocalPort();
    const write = createAdminWriteModule({ mode: effects, effects, http, local });
    const actions = createAdminActions({ write, data: demoData() });

    tc.invoke(actions);
    await new Promise((resolve) => setTimeout(resolve, 0));

    const meta = ACTION_META[tc.intent];
    const expected = meta.localOnly ? local.intents : http.intents;
    const unexpected = meta.localOnly ? http.intents : local.intents;

    assert.deepEqual(expected, [tc.intent], `${tc.name}: 应路由到 ${meta.localOnly ? "local" : "http"} 且 intent=${tc.intent}`);
    assert.deepEqual(unexpected, [], `${tc.name}: 不应触达 ${meta.localOnly ? "http" : "local"} 端口`);
  }
});
