// MFA 续试协议测试：验证 normalizeVerification 把服务端四态收敛成 MfaVerifyResult。
import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeVerification } from "./challenge-normalizer.ts";
import type { MfaChallenge } from "./ports.ts";

function codedError(code: string, details?: unknown): Error {
  const error = new Error("verify failed") as Error & { code: string; details?: unknown };
  error.code = code;
  error.details = details;
  return error;
}

const current: MfaChallenge = { token: "tk_1", origin: "login", purpose: "login", availableFactors: [] };

test("TestVerifyMfaSuccessReturnsOk", async () => {
  assert.deepEqual(await normalizeVerification(async () => ({ verified: true }), current), { ok: true });
});

test("TestVerifyMfaInvalidCodeReturnsRetryChallenge", async () => {
  const res = await normalizeVerification(async () => {
    throw codedError("VALIDATION_ERROR", { mfa_token: "tk_retry", attempts_left: 3 });
  }, current);
  assert.deepEqual(res, {
    ok: false, code: "VALIDATION_ERROR",
    challenge: { token: "tk_retry", origin: "login", purpose: "login", availableFactors: [] },
  });
});

test("TestVerifyMfaRecoveryCodeReturnsRestrictedChallenge", async () => {
  const res = await normalizeVerification(async () => {
    throw codedError("MFA_RECOVERY_REQUIRED", {
      mfa_token: "tk_rebind", purpose: "enroll", available_factors: ["totp", "webauthn"],
    });
  }, current);
  assert.deepEqual(res, {
    ok: false, code: "MFA_RECOVERY_REQUIRED",
    challenge: {
      token: "tk_rebind", origin: "login", purpose: "enroll", availableFactors: ["totp", "webauthn"],
    },
  });
});

test("TestVerifyMfaExhaustedReturnsFailureWithoutChallenge", async () => {
  const res = await normalizeVerification(async () => {
    throw codedError("INVALID_MFA_CHALLENGE");
  }, current);
  assert.deepEqual(res, { ok: false, code: "INVALID_MFA_CHALLENGE" });
});

test("TestVerifyMfaSystemErrorStillThrows", async () => {
  let thrown: unknown;
  try {
    await normalizeVerification(async () => {
      throw codedError("STATE_UNAVAILABLE", { reason: "redis down" });
    }, current);
  } catch (error) {
    thrown = error;
  }
  assert.ok(thrown instanceof Error, "系统错误必须继续上抛，不得当作可续试失败");
  assert.ok((thrown as Error).message.includes("verify failed"));
});
