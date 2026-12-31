// node --test：归一化层不依赖 DOM / React，可直接运行。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeLogin, normalizeVerification, readChallenge } from "./challenge-normalizer.ts";
import type { MfaChallenge } from "./ports.ts";

type CodedError = Error & { code: string; details?: unknown };

function codedError(code: string, details?: unknown): CodedError {
  const error = new Error("mfa required") as CodedError;
  error.code = code;
  if (details !== undefined) error.details = details;
  return error;
}

function challenge(token = "tk_1", purpose: MfaChallenge["purpose"] = "login"): MfaChallenge {
  return { token, origin: "login", purpose, availableFactors: [] };
}

test("readChallenge 直接产出页面消费的 MfaChallenge", () => {
  assert.deepEqual(
    readChallenge({ needs_mfa: { mfa_token: "tk_1", expires_in: 300 } }, "ssoLogin"),
    { token: "tk_1", origin: "ssoLogin", purpose: "login", availableFactors: [] },
  );
  assert.deepEqual(
    readChallenge({ needsMfa: { mfa_token: "tk_2", purpose: "enroll", available_factors: ["webauthn"] } }, "login"),
    { token: "tk_2", origin: "login", purpose: "enroll", availableFactors: ["webauthn"] },
  );
});

test("忽略旧别名 challenge_token / token / challengeToken", () => {
  for (const field of ["challenge_token", "token", "challengeToken"]) {
    assert.equal(readChallenge({ needs_mfa: { [field]: "old" } }, "login"), null);
  }
});

test("expires_in 与 expires_at 不进入 MfaChallenge（TTL 服务端权威）", () => {
  const result = readChallenge(
    { needs_mfa: { mfa_token: "tk_3", expires_in: 300, expires_at: 1_800_000_000 } },
    "login",
  );
  assert.deepEqual(result, { token: "tk_3", origin: "login", purpose: "login", availableFactors: [] });
  assert.ok(!result || !("expiresAt" in result));
  assert.ok(!result || !("expiresIn" in result));
});

test("续试挑战继承受限 purpose 与因子列表", () => {
  const base: MfaChallenge = {
    token: "tk_old", origin: "ssoLogin", purpose: "enroll", availableFactors: ["totp", "webauthn"],
  };
  assert.deepEqual(
    readChallenge({ needs_mfa: { mfa_token: "tk_new" } }, base.origin, base),
    { token: "tk_new", origin: "ssoLogin", purpose: "enroll", availableFactors: ["totp", "webauthn"] },
  );
});

test("非对象输入防御", () => {
  for (const value of [null, undefined, 42, "token", [], { needs_mfa: null }, { needs_mfa: "x" }]) {
    assert.equal(readChallenge(value, "login"), null);
  }
});

test("normalizeLogin 从 IAMError.details.mfa_token 产出 MfaChallenge", async () => {
  const result = await normalizeLogin(async () => {
    throw codedError("NEEDS_MFA", { mfa_token: "tk_4", expires_in: 300 });
  }, "login");
  assert.deepEqual(result, { challenge: challenge("tk_4") });
});

test("normalizeLogin 保留 resolve 形态与授权 URL", async () => {
  assert.deepEqual(
    await normalizeLogin(async () => ({ needs_mfa: { mfa_token: "tk_5" } }), "login"),
    { challenge: challenge("tk_5") },
  );
  const url = "https://id.test/authorize?txn=1";
  assert.deepEqual(
    await normalizeLogin(async () => ({ authorization_url: url }), "ssoLogin"),
    { challenge: null, authorizationURL: url },
  );
});

test("normalizeLogin 忽略旧别名与旧错误码，原样抛出", async () => {
  const oldField = codedError("NEEDS_MFA", { challenge_token: "old" });
  assert.equal(await expectThrown(normalizeLogin(async () => { throw oldField; }, "login")), oldField);
  const oldCode = codedError("AUTH_NEEDS_MFA", { mfa_token: "tk" });
  assert.equal(await expectThrown(normalizeLogin(async () => { throw oldCode; }, "login")), oldCode);
});

test("恢复码被接受：MFA_RECOVERY_REQUIRED 归一为受限重绑挑战", async () => {
  const result = await normalizeVerification(async () => {
    throw codedError("MFA_RECOVERY_REQUIRED", {
      mfa_token: "tk_rebind", expires_in: 300, purpose: "enroll", available_factors: ["totp"],
    });
  }, challenge());
  assert.deepEqual(result, {
    ok: false, code: "MFA_RECOVERY_REQUIRED",
    challenge: { token: "tk_rebind", origin: "login", purpose: "enroll", availableFactors: ["totp"] },
  });
});

test("验证码错误只换 token；挑战作废清挑战；系统错误原样抛出", async () => {
  assert.deepEqual(
    await normalizeVerification(async () => {
      throw codedError("VALIDATION_ERROR", { mfa_token: "tk_retry", attempts_left: 3 });
    }, { ...challenge(), purpose: "enroll", availableFactors: ["totp"] }),
    {
      ok: false, code: "VALIDATION_ERROR",
      challenge: { token: "tk_retry", origin: "login", purpose: "enroll", availableFactors: ["totp"] },
    },
  );
  assert.deepEqual(
    await normalizeVerification(async () => { throw codedError("INVALID_MFA_CHALLENGE"); }, challenge()),
    { ok: false, code: "INVALID_MFA_CHALLENGE" },
  );
  const system = codedError("STATE_UNAVAILABLE", { reason: "redis down" });
  assert.equal(await expectThrown(normalizeVerification(async () => { throw system; }, challenge())), system);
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
