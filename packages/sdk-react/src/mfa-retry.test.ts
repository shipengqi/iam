// MFA 续试协议测试：验证结果由归一化器收口，状态机只消费 MfaChallenge。
import assert from "node:assert/strict";
import { test } from "node:test";
import type { IAMClient } from "@iam/sdk-js";
import { createSdkOperations } from "./sdk-operations.ts";
import type { MfaChallenge } from "./ports.ts";

function codedError(code: string, details?: unknown): Error {
  const error = new Error("verify failed") as Error & { code: string; details?: unknown };
  error.code = code;
  error.details = details;
  return error;
}

function clientWithVerify(verifyMfa: (code: string, token?: string) => Promise<unknown>): IAMClient {
  return { verifyMfa } as unknown as IAMClient;
}

const current: MfaChallenge = { token: "tk_1", origin: "login", purpose: "login", availableFactors: [] };

test("TestVerifyMfaSuccessReturnsOk", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => ({ verified: true })));
  assert.deepEqual(await ops.verifyMfa("123456", current), { ok: true });
});

test("TestVerifyMfaInvalidCodeReturnsRetryChallenge", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("VALIDATION_ERROR", { mfa_token: "tk_retry", attempts_left: 3 });
  }));
  assert.deepEqual(await ops.verifyMfa("000000", current), {
    ok: false,
    challenge: { token: "tk_retry", origin: "login", purpose: "login", availableFactors: [] },
  });
});

test("TestVerifyMfaRecoveryCodeReturnsRestrictedChallenge", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("MFA_RECOVERY_REQUIRED", {
      mfa_token: "tk_rebind", purpose: "enroll", available_factors: ["totp", "webauthn"],
    });
  }));
  assert.deepEqual(await ops.verifyMfa("AAAA-BBBB", current), {
    ok: false,
    challenge: {
      token: "tk_rebind", origin: "login", purpose: "enroll", availableFactors: ["totp", "webauthn"],
    },
  });
});

test("TestVerifyMfaExhaustedReturnsFailureWithoutChallenge", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("INVALID_MFA_CHALLENGE");
  }));
  assert.deepEqual(await ops.verifyMfa("000000", current), { ok: false });
});

test("TestVerifyMfaSystemErrorStillThrows", async () => {
  const ops = createSdkOperations(clientWithVerify(async () => {
    throw codedError("STATE_UNAVAILABLE", { reason: "redis down" });
  }));
  let thrown: unknown;
  try {
    await ops.verifyMfa("000000", current);
  } catch (error) {
    thrown = error;
  }
  assert.ok(thrown instanceof Error, "系统错误必须继续上抛，不得当作可续试失败");
  assert.ok((thrown as Error).message.includes("verify failed"));
});
