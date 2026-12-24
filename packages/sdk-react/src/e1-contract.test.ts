// E1 前端契约：C2 服务端一次性授权 URL 与受限绑定/恢复码机器码必须被
// 状态机消费，而不是显示成普通登录错误或重新生成一套 PKCE 参数。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { normalizeLogin } from "./challenge-normalizer.ts";
import { createFetchClient, jsonError, jsonOK } from "./test-fetch-client.ts";
import type { MfaChallenge } from "./ports.ts";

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

test("TestE1AuthorizationURLIsReused: SSO 关闭时沿用服务端授权事务 URL", async (t) => {
  const url = "https://id.example.test/t/t1/oauth2/authorize?txn=one-time";
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonOK({ user_id: "u1", authorization_url: url }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);

  const result = await tx.submit(login);
  assert.equal(result.status, "success");
  assert.deepEqual(effects.assigns, [url]);
  assert.ok(!env.calls.some((call) => call.path.endsWith("/oauth2/par")), "must not mint a second PKCE authorization");
});

test("TestE1EnrollmentChallengeDrivesRestrictedBinding", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("MFA_ENROLLMENT_REQUIRED", "enroll", {
      mfa_token: "tk_enroll", available_factors: ["password", "webauthn"],
    }, 401),
    "/api/v1/auth/mfa/confirm": () => jsonOK({ confirmed: true }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);

  const challenge = await tx.submit(login);
  assert.equal(challenge.status, "mfa-required");
  if (challenge.status !== "mfa-required") return;
  assert.equal(challenge.challenge.purpose, "enroll");
  assert.deepEqual(challenge.challenge.availableFactors, ["password", "webauthn"]);

  await tx.submit({ kind: "mfaEnroll" });
  const enrollCall = env.calls.find((c) => c.path === "/api/v1/auth/mfa/enroll");
  assert.deepEqual(enrollCall?.body, { mfa_token: "tk_enroll" });
  assert.equal(tx.state.enrollment?.secret, "JBSWY3DPEHPK3PXP");

  const done = await tx.submit({ kind: "mfaConfirm", code: "123456" });
  assert.equal(done.status, "success");
  const confirmCall = env.calls.find((c) => c.path === "/api/v1/auth/mfa/confirm");
  assert.deepEqual(confirmCall?.body, { code: "123456", mfa_token: "tk_enroll" });
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.enrollment, null);
});

test("TestE1RecoveryChallengeUsesRestrictedPurpose", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("MFA_RECOVERY_REQUIRED", "recovery", { mfa_token: "tk_recovery" }, 401),
  });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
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
