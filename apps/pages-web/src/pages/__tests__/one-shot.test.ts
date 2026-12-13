// FE-11（后）：一次性 token 只提交一次 —— StrictMode 双跑 effect 不得二次消费 token。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { test } from "node:test";
import { createOneShotGate } from "../../one-shot.ts";

test("TestSameTokenClaimedOnceAcrossStrictModeRerun", () => {
  const gate = createOneShotGate();
  // 模拟 StrictMode：挂载跑一次 effect、清理后立刻再跑一次，闸门实例不变。
  assert.equal(gate.claim("tk_verify"), true, "首次挂载放行");
  assert.equal(gate.claim("tk_verify"), false, "再次挂载必须丢弃");
  assert.equal(gate.claim("tk_verify"), false, "多次重渲染依旧丢弃");
});

test("TestNewTokenGetsFreshClaim", () => {
  const gate = createOneShotGate();
  assert.equal(gate.claim("tk_a"), true);
  assert.equal(gate.claim("tk_b"), true, "换 token 表示换了一次性动作");
});

test("TestEmptyTokenNeverClaims", () => {
  const gate = createOneShotGate();
  assert.equal(gate.claim(""), false, "空 token 不是可执行的一次性动作");
  assert.equal(gate.claim(""), false);
  assert.equal(gate.claim("tk_a"), true, "空 token 不占用闸门");
});

test("TestGateOnlyRemembersLatestToken", () => {
  const gate = createOneShotGate();
  assert.equal(gate.claim("tk_a"), true);
  assert.equal(gate.claim("tk_b"), true);
  // 只记最近一个 key：内存有界；回到旧 token 交给服务端一次性校验兜底。
  assert.equal(gate.claim("tk_a"), true);
});

test("TestGatesAreIndependent", () => {
  assert.equal(createOneShotGate().claim("tk_verify"), true);
  assert.equal(createOneShotGate().claim("tk_verify"), true, "每次挂载独立闸门");
});
