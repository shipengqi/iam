// E1 前端契约：C2 服务端一次性授权 URL 与受限绑定/恢复码机器码必须被
// 状态机消费，而不是显示成普通登录错误或重新生成一套 PKCE 参数。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { normalizeLogin } from "./challenge-normalizer.ts";
import type { LoginOutcome, MfaChallenge } from "./ports.ts";

type Assert<T extends true> = T;
type HasKey<T, K extends PropertyKey> = K extends keyof T ? true : false;
// 相对有效期由服务端权威执行：MfaChallenge 不得重新携带 expiresAt/expires_in 副本。
type ChallengeContract = [
  Assert<HasKey<MfaChallenge, "expiresAt"> extends true ? false : true>,
  Assert<HasKey<MfaChallenge, "expires_in"> extends true ? false : true>,
];

test("MfaChallenge 不携带服务端有效期副本", () => {
  const contract: ChallengeContract = [true, true];
  assert.deepEqual(contract, [true, true]);
});

const login = { kind: "login" as const, identifier: "user@e1.test", password: "Passw0rd!", sso: false };

test("TestE1AuthorizationURLIsReused: SSO 关闭时沿用服务端授权事务 URL", async () => {
  const url = "https://id.example.test/t/t1/oauth2/authorize?txn=one-time";
  const ops = createMemoryOperations({ login: { challenge: null, authorizationURL: url } satisfies LoginOutcome });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);

  const result = await tx.submit(login);
  assert.equal(result.status, "success");
  assert.deepEqual(effects.assigns, [url]);
  assert.ok(!ops.calls.some((call) => call.startsWith("authorizeURL")), "must not mint a second PKCE authorization");
});

test("TestE1EnrollmentChallengeDrivesRestrictedBinding", async () => {
  const ops = createMemoryOperations({
    login: {
      challenge: {
        token: "tk_enroll", origin: "login", purpose: "enroll",
        availableFactors: ["password", "webauthn"],
      },
    } satisfies LoginOutcome,
  });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);

  const challenge = await tx.submit(login);
  assert.equal(challenge.status, "mfa-required");
  if (challenge.status !== "mfa-required") return;
  assert.equal(challenge.challenge.purpose, "enroll");
  assert.deepEqual(challenge.challenge.availableFactors, ["password", "webauthn"]);

  await tx.submit({ kind: "mfaEnroll" });
  assert.ok(ops.calls.includes("mfaEnroll|tk_enroll"));
  assert.equal(tx.state.enrollment?.secret, "JBSWY3DPEHPK3PXP");

  const done = await tx.submit({ kind: "mfaConfirm", code: "123456" });
  assert.equal(done.status, "success");
  assert.ok(ops.calls.includes("mfaConfirm|123456|tk_enroll"));
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.enrollment, null);
});

test("TestE1RecoveryChallengeUsesRestrictedPurpose", async () => {
  const ops = createMemoryOperations({
    login: {
      challenge: { token: "tk_recovery", origin: "login", purpose: "enroll", availableFactors: [] },
    } satisfies LoginOutcome,
  });
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit(login);
  assert.equal(result.status, "mfa-required");
  if (result.status !== "mfa-required") return;
  assert.equal(result.challenge.purpose, "enroll");
  assert.equal(result.challenge.token, "tk_recovery");
});

test("TestE1ServerChallengeCodesNormalizedToEnroll", async () => {
  for (const code of ["MFA_ENROLLMENT_REQUIRED", "MFA_RECOVERY_REQUIRED"]) {
    const result = await normalizeLogin(async () => {
      throw { code, details: { mfa_token: "tk_" + code } };
    }, "login");
    assert.equal(result.challenge?.token, "tk_" + code);
    assert.equal(result.challenge?.purpose, "enroll");
    assert.equal(result.challenge?.origin, "login");
  }
});

test("TestE1NormalizerKeepsServerAuthorizationURL", async () => {
  const url = "https://id.example.test/t/t1/oauth2/authorize?txn=one-time";
  const result = await normalizeLogin(async () => ({ user_id: "u1", authorization_url: url }), "login");
  assert.equal(result.authorizationURL, url);
  assert.equal(result.challenge, null);
});
