// E1 前端契约：C2 服务端一次性授权 URL 与受限绑定/恢复码机器码必须被
// 状态机消费，而不是显示成普通登录错误或重新生成一套 PKCE 参数。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { normalizeLogin } from "./challenge-normalizer.ts";

const login = { kind: "login" as const, identifier: "user@e1.test", password: "Passw0rd!", sso: false };

test("TestE1AuthorizationURLIsReused: SSO 关闭时沿用服务端授权事务 URL", async () => {
  const url = "https://id.example.test/t/t1/oauth2/authorize?txn=one-time";
  const ops = createMemoryOperations({ login: async () => ({ authorizationURL: url }) });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);

  const result = await tx.submit(login);
  assert.equal(result.status, "success");
  assert.deepEqual(effects.assigns, [url]);
  assert.ok(!ops.calls.some((call) => call.startsWith("authorizeURL")), "must not mint a second PKCE authorization");
});

test("TestE1EnrollmentChallengeDrivesRestrictedBinding", async () => {
  const ops = createMemoryOperations({
    login: async () => ({
      needsMfa: { token: "tk_enroll", purpose: "enroll" as const, availableFactors: ["password", "webauthn"] },
    }),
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
    login: async () => ({ needsMfa: { token: "tk_recovery", purpose: "enroll" as const } }),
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
    });
    if (!result || typeof result !== "object" || !result.needsMfa) {
      throw new Error("enroll challenge normalized to void");
    }
    assert.equal(result.needsMfa.token, "tk_" + code);
    assert.equal(result.needsMfa.purpose, "enroll");
  }
});

test("TestE1NormalizerKeepsServerAuthorizationURL", async () => {
  const url = "https://id.example.test/t/t1/oauth2/authorize?txn=one-time";
  const result = await normalizeLogin(async () => ({ user_id: "u1", authorization_url: url }));
  assert.ok(result);
  assert.equal((result as { authorizationURL?: string }).authorizationURL, url);
});
