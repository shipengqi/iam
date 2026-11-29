// MFA 续试协议测试：验证码错误时后端重签 mfa_token，SDK 必须把它交还状态机。
import assert from "node:assert/strict";
import { test } from "node:test";
import type { IAMClient } from "@iam/sdk-js";
import { createSdkOperations } from "./sdk-operations.ts";

function codedError(code: string, details?: unknown): Error {
  const error = new Error("verify failed") as Error & { code: string; details?: unknown };
  error.code = code;
  error.details = details;
  return error;
}

function clientWithVerify(verifyMfa: (code: string, token?: string) => Promise<unknown>): IAMClient {
  return { verifyMfa } as unknown as IAMClient;
}

test("TestVerifyMfaSuccessReturnsOk", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => ({ verified: true })));
  assert.deepEqual(await ops.verifyMfa("123456", "tk_1"), { ok: true });
});

test("TestVerifyMfaInvalidCodeReturnsRetryToken", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("VALIDATION_ERROR", { mfa_token: "tk_retry", attempts_left: 3 });
  }));
  assert.deepEqual(await ops.verifyMfa("000000", "tk_1"), { ok: false, retryToken: "tk_retry" });
});

test("TestVerifyMfaExhaustedReturnsFailureWithoutToken", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("INVALID_MFA_CHALLENGE");
  }));
  assert.deepEqual(await ops.verifyMfa("000000", "tk_1"), { ok: false });
});

test("TestVerifyMfaSystemErrorStillThrows", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("STATE_UNAVAILABLE", { reason: "redis down" });
  }));
  let thrown: unknown;
  try {
    await ops.verifyMfa("000000", "tk_1");
  } catch (error) {
    thrown = error;
  }
  assert.ok(thrown instanceof Error, "系统错误必须继续上抛，不得当作可续试失败");
  assert.ok((thrown as Error).message.includes("verify failed"));
});
