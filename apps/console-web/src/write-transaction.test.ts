// C5 删除测试：node --test（Node 22 原生 TS 类型剥离，零新依赖）。
// 运行：pnpm --filter @iam/console-web test

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import type { OneTimeCredential, WriteSpec } from "./write-ports.ts";

function codeError(code: string, message: string): Error & { code: string } {
  const error = new Error(message) as Error & { code: string };
  error.code = code;
  return error;
}

function spec<T>(overrides: Partial<WriteSpec<T>> = {}): WriteSpec<T> {
  return {
    intent: "ORG_CREATE",
    label: "创建组织",
    live: null,
    applyLocal: (() => undefined) as () => T,
    refresh: "server",
    ...overrides,
  };
}

test("TestLiveResultPreserved: live 返回值不被吞", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  const value = { id: "o1", name: "研发" };
  const result = await write.execute(spec({ live: async () => value }));
  assert.equal(result.ok, true);
  assert.equal(result.mode, "live");
  if (result.ok) assert.equal(result.value, value);
  assert.equal(result.code, "ORG_CREATE.OK");
});

test("TestIAMErrorCodePreserved: 机器码贯通 Result 与 Notice，不抛异常", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  const result = await write.execute(spec({
    live: async () => { throw codeError("ORG_CODE_CONFLICT", "组织编码重复"); },
  }));
  assert.equal(result.ok, false);
  assert.equal(result.code, "ORG_CODE_CONFLICT");
  assert.equal(result.message, "组织编码重复");
  assert.equal(effects.notices.length, 1);
  assert.equal(effects.notices[0].code, "ORG_CODE_CONFLICT");
  assert.equal(effects.notices[0].tone, "error");
});

test("TestNoticeCarriesCode: 成功通知带意图码", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  await write.execute(spec({ live: async () => "ok" }));
  assert.equal(effects.notices[0].code, "ORG_CREATE.OK");
  assert.equal(effects.notices[0].text, "创建组织成功");
});

test("TestScimTokenRevealedOnce: 明文只从 live 返回值提取并弹一次", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  const credential: OneTimeCredential = {
    label: "SCIM Token",
    value: "scim_plain_xxx",
    hint: "仅创建时返回一次，请立即复制",
  };
  const result = await write.execute(spec<{ token: string }>({
    intent: "SCIM_TOKEN_CREATE",
    label: "创建 Token",
    refresh: "server",
    live: async () => ({ token: "scim_plain_xxx" }),
    onCredential: (value) => value.token ? credential : null,
  }));
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.credential, credential);
  assert.equal(effects.revealed.length, 1);
  assert.equal(effects.revealed[0].value, "scim_plain_xxx");
});

test("TestNoFakeCredentialInGapAndDemo: 缺口与演示分支不伪造明文", async () => {
  for (const connected of [true, false]) {
    const effects = createMemoryEffects(connected);
    const write = createAdminWriteModule(effects, effects);
    const local = { token: "", prefix: "scim_…" };
    const result = await write.execute(spec({
      intent: "SCIM_TOKEN_CREATE",
      live: connected ? null : async () => ({ token: "real" }),
      applyLocal: () => local,
      onCredential: () => ({ label: "SCIM Token", value: "fake", hint: "fake" }),
    }));
    assert.equal(result.ok, true);
    assert.equal(result.mode, connected ? "local-gap" : "demo");
    if (result.ok) assert.equal(result.credential, null);
    assert.equal(effects.revealed.length, 0);
    assert.equal(effects.invalidations, 0);
  }
});

test("TestLocalGapDisclosed: 缺口文案逐字沿用 HANDOFF §364-366", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  const result = await write.execute(spec({ live: null, applyLocal: () => 1 }));
  assert.equal(result.ok, true);
  assert.equal(result.mode, "local-gap");
  assert.equal(result.code, "ORG_CREATE.LOCAL_GAP");
  assert.equal(result.message, "创建组织：后端尚未提供该接口，已更新本地视图");
  assert.equal(effects.notices[0].text, result.message);
  assert.equal(effects.notices[0].tone, "info");
  assert.equal(effects.invalidations, 0);
});

test("TestLiveInvalidatesOnce: live + refresh=server 只失效一次", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  await write.execute(spec({ live: async () => 1, refresh: "server" }));
  assert.equal(effects.invalidations, 1);
});

test("TestPureUIActionDoesNotInvalidate: refresh=none 不触发服务端重载", async () => {
  const effects = createMemoryEffects(true);
  const write = createAdminWriteModule(effects, effects);
  const result = await write.execute(spec({
    intent: "AUDIT_EXPORT",
    label: "导出审计",
    live: async () => 1,
    refresh: "none",
  }));
  assert.equal(result.ok, true);
  assert.equal(effects.invalidations, 0);
});

test("TestDemoModeSuccess: 未连接时走 demo 且保留本地结果", async () => {
  const effects = createMemoryEffects(false);
  const write = createAdminWriteModule(effects, effects);
  const result = await write.execute(spec<string>({ live: async () => "live", applyLocal: () => "local" }));
  assert.equal(result.ok, true);
  assert.equal(result.mode, "demo");
  assert.equal(result.code, "ORG_CREATE.DEMO_OK");
  if (result.ok) assert.equal(result.value, "local");
  assert.equal(effects.notices[0].tone, "success");
});

test("TestModeSourceSwitch: 同一 module 随连接状态切换模式", async () => {
  const effects = createMemoryEffects(false);
  const write = createAdminWriteModule(effects, effects);
  const liveSpec = spec({ live: async () => "live" });
  assert.equal((await write.execute(liveSpec)).mode, "demo");
  effects.setConnected(true);
  assert.equal((await write.execute(liveSpec)).mode, "live");
});

test("TestActionsOnlyDeclareSpecs: 31 个写 action 全部走 execute", () => {
  const actions = readFileSync(new URL("./write-actions.ts", import.meta.url), "utf8");
  const store = readFileSync(new URL("./store.tsx", import.meta.url), "utf8");
  const calls = actions.match(/write\.execute/g) ?? [];
  assert.equal(calls.length, 31, `应有 31 个 execute 调用, got ${calls.length}`);
  for (const forbidden of ["connected ?", "mutate(", "setNotice("]) {
    assert.ok(!actions.includes(forbidden), `action 不得内联模式/通知分支: ${forbidden}`);
  }
  assert.ok(!store.includes("mutate"), "store.tsx 不得残留 mutate");
  assert.ok(actions.includes('onCredential: (value)'), "SCIM 明文提取器应留在 spec 中");
});
