// node --test：归一化层不 import @iam/sdk-js，可直接运行。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { errorCode, errorDetails, normalizeLogin, readChallenge } from "./challenge-normalizer.ts";

type CodedError = Error & { code: string; details?: unknown };

function codedError(code: string, details?: unknown): CodedError {
  const error = new Error("mfa required") as CodedError;
  error.code = code;
  if (details !== undefined) error.details = details;
  return error;
}

test("读取 details.mfa_token", () => {
  assert.deepEqual(
    readChallenge({ needs_mfa: { mfa_token: "tk_1", expires_in: 300 } }),
    { needsMfa: { token: "tk_1" } },
  );
  assert.deepEqual(
    readChallenge({ needsMfa: { mfa_token: "tk_2" } }),
    { needsMfa: { token: "tk_2" } },
  );
});

test("忽略旧别名 challenge_token / token / challengeToken", () => {
  assert.equal(readChallenge({ needs_mfa: { challenge_token: "old" } }), undefined);
  assert.equal(readChallenge({ needs_mfa: { token: "old" } }), undefined);
  assert.equal(readChallenge({ needs_mfa: { challengeToken: "old" } }), undefined);
});

test("忽略 expires_in 与 expires_at（相对秒数不当绝对时间透传）", () => {
  assert.deepEqual(
    readChallenge({ needs_mfa: { mfa_token: "tk_3", expires_in: 300, expires_at: 1_800_000_000 } }),
    { needsMfa: { token: "tk_3" } },
  );
});

test("非对象输入防御", () => {
  for (const value of [null, undefined, 42, "token", [], { needs_mfa: null }, { needs_mfa: "x" }]) {
    assert.equal(readChallenge(value), undefined);
  }
});

test("errorCode 只认 NEEDS_MFA", () => {
  assert.equal(errorCode(codedError("NEEDS_MFA")), "NEEDS_MFA");
  assert.equal(errorCode(codedError("AUTH_NEEDS_MFA")), "");
  assert.equal(errorCode(new Error("plain")), "");
  assert.equal(errorCode(null), "");
});

test("errorDetails 非对象返回 null", () => {
  assert.deepEqual(errorDetails(codedError("NEEDS_MFA", { mfa_token: "tk" })), { mfa_token: "tk" });
  assert.equal(errorDetails(codedError("NEEDS_MFA", "bad")), null);
  assert.equal(errorDetails(new Error("plain")), null);
});

test("normalizeLogin 从 IAMError.details.mfa_token 产出挑战", async () => {
  const result = await normalizeLogin(async () => {
    throw codedError("NEEDS_MFA", { mfa_token: "tk_4", expires_in: 300 });
  });
  assert.deepEqual(result, { needsMfa: { token: "tk_4" } });
});

test("normalizeLogin 保留 resolve 形态", async () => {
  const result = await normalizeLogin(async () => ({ needs_mfa: { mfa_token: "tk_5" } }));
  assert.deepEqual(result, { needsMfa: { token: "tk_5" } });
});

/** 显式捕获原抛出的对象（不依赖 assert.rejects 的类型定义）。 */
async function expectThrown(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected rejection, but promise resolved");
}

test("normalizeLogin 忽略旧别名与旧错误码，原样抛出", async () => {
  const oldField = codedError("NEEDS_MFA", { challenge_token: "old" });
  assert.equal(await expectThrown(normalizeLogin(async () => { throw oldField; })), oldField);
  const oldCode = codedError("AUTH_NEEDS_MFA", { mfa_token: "tk" });
  assert.equal(await expectThrown(normalizeLogin(async () => { throw oldCode; })), oldCode);
});
