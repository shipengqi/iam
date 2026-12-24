import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createFetchClient, jsonError, jsonOK } from "./test-fetch-client.ts";

const mfaIntent = { kind: "mfa" as const, code: "000000" };

test("TestMfaInvalidCodeReplacesChallengeTokenAndNeverAuthorizes", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonError("VALIDATION_ERROR", "invalid", { mfa_token: "challenge_2", attempts_left: 4 }, 400),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "failed");
  assert.equal(tx.state.challenge?.token, "challenge_2", "必须用后端重签的 token 续试");
  assert.equal(effects.assigns.length, 0, "验证码错误绝不跳转授权页");
  const verifyCall = env.calls.find((c) => c.path === "/api/v1/auth/mfa/verify");
  assert.deepEqual(verifyCall?.body, { code: "000000", mfa_token: "challenge_1" });
});

test("TestMfaExhaustedClearsChallenge", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonError("INVALID_MFA_CHALLENGE", "expired", undefined, 401),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "failed");
  assert.equal(tx.state.challenge, null, "挑战作废后必须清空，要求重新输密码");
  assert.equal(effects.assigns.length, 0);
});

test("TestRecoveryCodeEntersRestrictedRebind", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonError("MFA_RECOVERY_REQUIRED", "rebind", {
      mfa_token: "challenge_recovery", purpose: "enroll",
    }, 401),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit({ kind: "mfa", code: "AAAA-BBBB" });
  assert.equal(result.status, "mfa-required", "有效恢复码应平滑进入受限重绑，既不报错也不交付凭据");
  assert.equal(tx.state.error, null, "有效恢复码不应展示红色错误横幅");
  assert.equal(tx.state.challenge?.purpose, "enroll");
  assert.equal(tx.state.challenge?.token, "challenge_recovery");
  assert.equal(tx.state.enrollment, null, "进入新一轮重绑必须清掉旧绑定视图");
  assert.deepEqual(effects.navigations, ["mfa", "mfa"]);
  assert.equal(effects.assigns.length, 0, "恢复码不能直接升级为完整会话");
});

test("TestMfaSuccessClearsChallengeAndAuthorizes", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonOK({ verified: true }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const result = await tx.submit(mfaIntent);
  assert.equal(result.status, "success");
  assert.equal(tx.state.challenge, null);
  assert.equal(effects.assigns.length, 1);
});

test("TestMfaConfirmReplacesChallengeTokenOnRetryAndSucceeds", async (t) => {
  const seenTokens: string[] = [];
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("MFA_ENROLLMENT_REQUIRED", "enroll", {
      mfa_token: "enroll-1", available_factors: ["totp"],
    }, 401),
    "/api/v1/auth/mfa/confirm": (req) => {
      const body = req.body as { code?: string; mfa_token?: string };
      seenTokens.push(body.mfa_token ?? "");
      if (body.code !== "654321") {
        return jsonError("MFA_INVALID_CODE", "wrong", { mfa_token: "enroll-2" }, 400);
      }
      return jsonOK({ authorization_url: "https://auth.example.com/t/t1/oauth2/authorize?txn=ok" });
    },
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit({ kind: "login", identifier: "alice", password: "pw", sso: false });

  const first = await tx.submit({ kind: "mfaConfirm", code: "000000" });
  assert.equal(first.status, "failed");
  assert.equal(tx.state.challenge?.token, "enroll-2");

  const second = await tx.submit({ kind: "mfaConfirm", code: "654321" });
  assert.equal(second.status, "success");
  assert.deepEqual(seenTokens, ["enroll-1", "enroll-2"]);
  assert.deepEqual(effects.assigns, ["https://auth.example.com/t/t1/oauth2/authorize?txn=ok"]);
});
