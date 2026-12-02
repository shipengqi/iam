// C18 行为测试：module 在 demo 模式调 LocalWritePort、live 模式调 HttpWritePort，
// 两条路径都产生 notice 与正确的机器码；不再断言源码里的字符串/出现次数。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createAdminActions } from "./write-actions.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort, createRecordingLocalPort } from "./memory-write-ports.ts";
import { demoData } from "./data.ts";
import type { OneTimeCredential, WriteSpec } from "./write-ports.ts";
import { tenantScope } from "./scope.ts";

function codeError(code: string, message: string): Error & { code: string } {
  const error = new Error(message) as Error & { code: string };
  error.code = code;
  return error;
}

function harness(connected: boolean) {
  const effects = createMemoryEffects(connected);
  const http = createRecordingHttpPort();
  const local = createRecordingLocalPort();
  const write = createAdminWriteModule({ mode: effects, effects, http, local });
  return { effects, http, local, write };
}

/** 代表 action 1：有 live 端点（ORG_CREATE）。 */
function orgCreateSpec(refresh: "server" | "none" = "server"): WriteSpec {
  return { intent: "ORG_CREATE", label: "创建组织", params: { name: "研发", code: "rd" }, refresh, localOnly: false };
}

/** 代表 action 2：local-only 意图（fixture 显式声明 localOnly，与 ACTION_META 解耦）。 */
function roleCreateSpec(): WriteSpec {
  return { intent: "ROLE_CREATE", label: "创建角色", params: { name: "审计员", scope: tenantScope }, refresh: "none", localOnly: true };
}

/** 代表 action 3：带一次性凭据（SCIM_TOKEN_CREATE）。 */
function scimCreateSpec(credential: OneTimeCredential | null): WriteSpec {
  return {
    intent: "SCIM_TOKEN_CREATE",
    label: "创建 Token",
    params: { name: "hr-sync" },
    refresh: "server",
    localOnly: false,
    onCredential: (value) => {
      if (!value || typeof value !== "object" || !("token" in value)) return null;
      return typeof (value as { token?: unknown }).token === "string" ? credential : null;
    },
  };
}

test("TestDemoModeUsesLocalPort: 未连接时走 local adapter 且 code=DEMO_OK", async () => {
  const { effects, http, local, write } = harness(false);
  const result = await write.execute(orgCreateSpec());

  assert.equal(result.ok, true);
  assert.equal(result.mode, "demo");
  assert.equal(result.code, "ORG_CREATE.DEMO_OK");
  assert.deepEqual(local.intents, ["ORG_CREATE"]);
  assert.deepEqual(http.intents, []);
  assert.equal(effects.notices.length, 1);
  assert.equal(effects.notices[0].tone, "success");
  assert.equal(effects.invalidations, 0);
});

test("TestLiveModeUsesHttpPort: 已连接时走 http adapter 且保留返回值与 code=OK", async () => {
  const { effects, http, local, write } = harness(true);
  http.respondWith(() => ({ id: "o9" }));

  const result = await write.execute(orgCreateSpec());

  assert.equal(result.ok, true);
  assert.equal(result.mode, "live");
  assert.equal(result.code, "ORG_CREATE.OK");
  assert.deepEqual(http.intents, ["ORG_CREATE"]);
  assert.deepEqual(local.intents, []);
  assert.deepEqual(result.value, { id: "o9" });
  assert.equal(effects.notices[0].text, "创建组织成功");
  assert.equal(effects.invalidations, 1);
});

test("TestLocalOnlyNeverCallsHttp: local-only 在已连接时是 local-gap，未连接时是 demo", async () => {
  const live = harness(true);
  const liveResult = await live.write.execute(roleCreateSpec());

  assert.equal(liveResult.ok, true);
  assert.equal(liveResult.mode, "local-gap");
  assert.equal(liveResult.code, "ROLE_CREATE.LOCAL_GAP");
  assert.deepEqual(live.local.intents, ["ROLE_CREATE"]);
  assert.deepEqual(live.http.intents, []);
  assert.equal(liveResult.message, "创建角色：后端尚未提供该接口，已更新本地视图");
  assert.equal(live.effects.notices[0].tone, "info");
  assert.equal(live.effects.invalidations, 0);

  const demo = harness(false);
  const demoResult = await demo.write.execute(roleCreateSpec());

  assert.equal(demoResult.mode, "demo");
  assert.equal(demoResult.code, "ROLE_CREATE.DEMO_OK");
  assert.deepEqual(demo.local.intents, ["ROLE_CREATE"]);
  assert.deepEqual(demo.http.intents, []);
  assert.equal(demo.effects.notices[0].tone, "success");
  assert.equal(demo.effects.invalidations, 0);
});

test("TestCredentialOnlyFromHttp: 一次性明文只从 http 返回值提取并弹一次", async () => {
  const credential: OneTimeCredential = {
    label: "SCIM Token",
    value: "scim_plain_xxx",
    hint: "仅创建时返回一次，请立即复制",
  };

  const live = harness(true);
  live.http.respondWith(() => ({ token: "scim_plain_xxx" }));
  const liveResult = await live.write.execute(scimCreateSpec(credential));
  assert.equal(liveResult.code, "SCIM_TOKEN_CREATE.OK");
  assert.deepEqual(liveResult.credential, credential);
  assert.equal(live.effects.revealed.length, 1);
  assert.deepEqual(live.local.intents, []);

  const demo = harness(false);
  const demoResult = await demo.write.execute(scimCreateSpec(credential));
  assert.equal(demoResult.mode, "demo");
  assert.equal(demoResult.code, "SCIM_TOKEN_CREATE.DEMO_OK");
  assert.equal(demoResult.credential, null);
  assert.equal(demo.effects.revealed.length, 0);
  assert.deepEqual(demo.local.intents, ["SCIM_TOKEN_CREATE"]);
  assert.deepEqual(demo.http.intents, []);
});

test("TestIAMErrorCodePreserved: http 异常保留机器码，不抛到调用方", async () => {
  const { effects, http, write } = harness(true);
  http.respondWith(() => { throw codeError("ORG_CODE_CONFLICT", "组织编码重复"); });

  const result = await write.execute(orgCreateSpec());

  assert.equal(result.ok, false);
  assert.equal(result.code, "ORG_CODE_CONFLICT");
  assert.equal(result.message, "组织编码重复");
  assert.equal(effects.notices.length, 1);
  assert.equal(effects.notices[0].code, "ORG_CODE_CONFLICT");
  assert.equal(effects.notices[0].tone, "error");
});

test("TestGapMessageOverride: local-only 可使用自定义缺口文案", async () => {
  const { http, write } = harness(true);
  const result = await write.execute({
    intent: "IDP_TEST",
    label: "测试连接",
    params: { key: "corp" },
    refresh: "none",
    localOnly: true,
    gapMessage: "演示模式：未发起真实连接测试",
  });
  assert.equal(result.mode, "local-gap");
  assert.equal(result.code, "IDP_TEST.LOCAL_GAP");
  assert.equal(result.message, "演示模式：未发起真实连接测试");
  assert.deepEqual(http.intents, [], "未发起真实连接测试时不应触碰 HTTP");
});

test("TestIdpTestNeverClaimsSentRequest: testProvider 的缺口文案不说谎", async () => {
  const { effects, http, write } = harness(true);
  const actions = createAdminActions({ write, data: demoData() });

  actions.testProvider("corp");
  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.equal(effects.notices[0].text, "演示模式：未发起真实连接测试");
  assert.deepEqual(http.intents, [], "测试连接不该调用 HTTP");
});

test("TestRefreshNoneSkipsInvalidation: refresh=none 不触发服务端重载", async () => {
  const { effects, write } = harness(true);
  await write.execute(orgCreateSpec("none"));
  assert.equal(effects.invalidations, 0);
});

test("TestModeSwitch: 同一 module 随连接状态切换 adapter", async () => {
  const { effects, http, local, write } = harness(false);
  const spec = orgCreateSpec();

  assert.equal((await write.execute(spec)).mode, "demo");
  effects.setConnected(true);
  assert.equal((await write.execute(spec)).mode, "live");

  assert.deepEqual(local.intents, ["ORG_CREATE"]);
  assert.deepEqual(http.intents, ["ORG_CREATE"]);
});

test("TestResetPasswordRevealsOneTimeCredential: 重置走 live 且明文只展示一次", async () => {
  const { effects, http, local, write } = harness(true);
  const actions = createAdminActions({ write, data: demoData() });

  actions.resetPassword("u1");
  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.deepEqual(http.intents, ["USER_PASSWORD_RESET"]);
  assert.deepEqual(local.intents, []);
  assert.equal(effects.invalidations, 1);
  assert.equal(effects.revealed.length, 1);
  const credential = effects.revealed[0];
  assert.equal(credential.label, "重置后的密码");
  assert.ok(credential.value.length >= 8, `password too short: ${credential.value}`);
  assert.ok(/[A-Z]/.test(credential.value), "missing uppercase");
  assert.ok(/[a-z]/.test(credential.value), "missing lowercase");
  assert.ok(/\d/.test(credential.value), "missing digit");
  assert.ok(/[^A-Za-z0-9]/.test(credential.value), "missing symbol");
});

test("TestActionsRouteToPorts: 真实 action 按 localOnly 路由到正确端口", async () => {
  const { effects, http, local, write } = harness(true);
  http.respondWith((spec) => (spec.intent === "SCIM_TOKEN_CREATE" ? { token: "scim_real" } : { ok: true }));
  const actions = createAdminActions({ write, data: demoData() });

  actions.addOrg({ name: "新部门", code: "new" });
  actions.addRole("审计员", tenantScope);
  actions.addScimToken("hr-sync");

  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.deepEqual(http.intents, ["ORG_CREATE", "ROLE_CREATE", "SCIM_TOKEN_CREATE"]);
  assert.deepEqual(local.intents, []);
  assert.equal(effects.revealed.length, 1);
  assert.equal(effects.revealed[0].value, "scim_real");
});
