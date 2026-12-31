// node --test（Node 22 原生 TS 类型剥离，零新依赖）。
// 运行：pnpm --filter @iam/sdk-js test

// 本 workspace 未安装 @types/node，TS 7 的 bundler 解析不识别 node: 前缀；
// 这两个 import 由 Node 22 运行时原生支持，测试仍以 node --test 执行。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMError, requestEnvelope, requestRawResponse } from "./envelope.ts";

/** 用可编程响应替换全局 fetch，测试结束恢复。 */
function stubFetch(status: number, body: unknown): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => ({
    status,
    ok: status >= 200 && status < 300,
    json: async () => body,
  })) as unknown as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

/** 显式捕获 IAMError（不依赖 assert.rejects 的类型定义）。 */
async function expectIAMError(promise: Promise<unknown>): Promise<IAMError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof IAMError) return error;
    throw error;
  }
  throw new Error("expected IAMError, but promise resolved");
}

test("IAMError 携带 code 与 details", () => {
  const details = { mfa_token: "tk_1", expires_in: 300 };
  const error = new IAMError("MFA verification required", "NEEDS_MFA", details);
  assert.equal(error.name, "IAMError");
  assert.equal(error.message, "MFA verification required");
  assert.equal(error.code, "NEEDS_MFA");
  assert.deepEqual(error.details, details);
});

test("requestEnvelope 非 ok 时原样透传 error.details", async () => {
  const details = { mfa_token: "tk_2", expires_in: 300 };
  const restore = stubFetch(401, {
    success: false,
    error: { code: "NEEDS_MFA", message: "MFA verification required", details },
  });
  try {
    const error = await expectIAMError(requestEnvelope({ url: "/api/v1/auth/login" }));
    assert.equal(error.code, "NEEDS_MFA");
    assert.equal(error.message, "MFA verification required");
    assert.deepEqual(error.details, details);
  } finally {
    restore();
  }
});

test("204 返回 undefined 且不解析 JSON", async () => {
  const restore = stubFetch(204, undefined);
  try {
    const result = await requestEnvelope<void>({ url: "/api/v1/no-content" });
    assert.equal(result, undefined);
  } finally {
    restore();
  }
});

test("非 ok 但无 error 体时抛 REQUEST_FAILED", async () => {
  const restore = stubFetch(500, { success: false });
  try {
    const error = await expectIAMError(requestEnvelope({ url: "/api/v1/broken" }));
    assert.equal(error.code, "REQUEST_FAILED");
    assert.equal(error.details, undefined);
  } finally {
    restore();
  }
});

test("网络异常统一成 IAMError 且不泄漏底层原文", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => { throw new Error("ECONNRESET secret"); }) as unknown as typeof fetch;
  try {
    const error = await expectIAMError(requestEnvelope({ url: "/api/v1/offline" }));
    assert.equal(error.code, "REQUEST_FAILED");
    assert.equal(error.message, "网络请求失败，请稍后重试");
    assert.ok(!error.message.includes("secret"), "网络异常原文只能进入 details");
  } finally {
    globalThis.fetch = original;
  }
});

test("raw protocol 401 supports refresh while explicit challenge semantics survive", async () => {
  for (const body of [{}, { error: "invalid_token" }, { error: { code: "NEEDS_MFA" } }]) {
    const restore = stubFetch(401, body);
    try {
      const error = await expectIAMError(requestRawResponse({ url: "/oauth2/userinfo" }));
      assert.equal(error.code, typeof body.error === "object" ? "NEEDS_MFA" : "UNAUTHORIZED");
      assert.equal(error.status, 401);
    } finally { restore(); }
  }
});
