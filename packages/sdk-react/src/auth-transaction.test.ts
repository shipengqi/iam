// C4 认证提交深模块测试：直接穿过真实 IAMClient + stubbed fetch seam。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createFetchClient, jsonError, jsonOK } from "./test-fetch-client.ts";
import type { AuthIntent, AuthResult } from "./ports.ts";

const loginIntent = (overrides: Partial<Extract<AuthIntent, { kind: "login" }>> = {}): AuthIntent => ({
  kind: "login",
  identifier: "alice",
  password: "pw-123",
  sso: false,
  ...overrides,
});

function successful(result: AuthResult): void {
  assert.equal(result.status, "success", `期望 success，实际 ${JSON.stringify(result)}`);
}

test("TestLoginRedirectsOnce: 普通登录只 assign 一次且携带 PAR authorizeURL", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.submit(loginIntent());
  successful(result);
  assert.equal(effects.assigns.length, 1);
  assert.ok(effects.assigns[0].includes("/t/t1/oauth2/authorize?"));
  assert.equal(tx.state.busy, false);
  assert.equal(tx.state.error, null);
});

test("TestLdapLoginFlowsThroughAuthTransaction: LDAP 登录复用完成链路与 MFA/授权跳转", async (t) => {
  const env = createFetchClient({
    "/api/v1/federation/corp-ldap/login": () => jsonOK({ user_id: "u_ldap" }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.submit({ kind: "ldapLogin", providerKey: "corp-ldap", username: " alice ", password: "pw" });
  successful(result);
  const ldapCall = env.calls.find((c) => c.path === "/api/v1/federation/corp-ldap/login");
  assert.deepEqual(ldapCall?.body, { username: "alice", password: "pw" });
  assert.equal(effects.assigns.length, 1);
});

test("TestLoginNeedsMfaDoesNotRedirect: needs_mfa 存挑战 + navigate(mfa) + 绝不 assign", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.submit(loginIntent());
  assert.equal(result.status, "mfa-required");
  if (result.status !== "mfa-required") return;
  assert.equal(result.challenge.token, "challenge_1");
  assert.equal(result.challenge.origin, "login");
  assert.deepEqual(effects.navigations, ["mfa"]);
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.challenge?.token, "challenge_1");
  assert.equal(tx.state.busy, false);
});

test("TestSsoNeedsMfaKeepsOrigin: sso 挑战 origin 为 ssoLogin", async (t) => {
  const env = createFetchClient({
    "/api/v1/sso/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_sso" }, 401),
  });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const result = await tx.submit(loginIntent({ sso: true }));
  assert.equal(result.status, "mfa-required");
  if (result.status === "mfa-required") assert.equal(result.challenge.origin, "ssoLogin");
  assert.ok(env.calls.some((call) => call.path === "/api/v1/sso/login"));
  assert.ok(!env.calls.some((call) => call.path === "/api/v1/auth/login"));
});

test("CAPTCHA_REQUIRED 是服务端指令：不落失败文案，交由页面按 kinds 弹窗", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("CAPTCHA_REQUIRED", "captcha required", { kinds: ["behavior"] }, 400),
  });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const result = await tx.submit(loginIntent());
  assert.equal(result.status, "captcha-required");
  if (result.status !== "captcha-required") return;
  assert.deepEqual(result.kinds, ["behavior"]);
  assert.equal(tx.state.error, null);
});

test("TestSsoLoginPassesCaptcha: SSO 分支透传风控验证码与发现租户头", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  const result = await tx.submit(loginIntent({
    sso: true,
    tenantID: "t_discovered",
    captcha: { id: "cap-sso", text: "A7B9" },
  }));
  successful(result);
  const ssoCall = env.calls.find((c) => c.path === "/api/v1/sso/login");
  assert.equal(ssoCall?.tenantID, "t_discovered");
  assert.equal((ssoCall?.body as Record<string, unknown>)?.captcha_id, "cap-sso");
  assert.equal((ssoCall?.body as Record<string, unknown>)?.captcha_answer, "A7B9");
});

test("TestMfaResumesWithChallengeToken: 页面不读 challenge，module 用持有 token 调 verifyMfa", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonOK({ verified: true }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "123456" });
  successful(result);
  const verifyCall = env.calls.find((c) => c.path === "/api/v1/auth/mfa/verify");
  assert.deepEqual(verifyCall?.body, { code: "123456", mfa_token: "challenge_1" });
  assert.equal(tx.state.challenge, null);
  assert.equal(effects.assigns.length, 1);
});

test("TestMfaFailureNeverAuthorizes: verifyMfa 系统错误时绝不跳转并保留挑战", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa required", { mfa_token: "challenge_1" }, 401),
    "/api/v1/auth/mfa/verify": () => jsonError("STATE_UNAVAILABLE", "down", undefined, 503),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "123456" });
  assert.equal(result.status, "failed");
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.challenge !== null, true);
});

test("TestValidationCoversAllRequiredKinds: 各意图校验失败均不触碰网络 IO", async () => {
  const cases: Array<{ intent: AuthIntent; code?: string; key?: string }> = [
    { intent: { kind: "login", identifier: "", password: "pw", sso: false }, code: "VALIDATION_CREDENTIALS_REQUIRED", key: "login.credentialsRequired" },
    { intent: { kind: "ldapLogin", providerKey: "corp", username: "  ", password: "pw" }, code: "VALIDATION_CREDENTIALS_REQUIRED", key: "login.credentialsRequired" },
    { intent: { kind: "resetPassword", token: "tk", password: "a", confirm: "b" }, code: "VALIDATION_MISMATCH", key: "reset.mismatch" },
    { intent: { kind: "resetPassword", token: "", password: "pw", confirm: "pw" } },
    { intent: { kind: "mfa", code: "" } },
    { intent: { kind: "passkeyLogin", identifier: "  " } },
    { intent: { kind: "forgotPassword", identifier: "   " }, code: "VALIDATION_IDENTIFIER_REQUIRED", key: "common.identifierRequired" },
    { intent: { kind: "register", password: "pw-123" }, code: "VALIDATION_IDENTIFIER_REQUIRED", key: "common.identifierRequired" },
    { intent: { kind: "register", email: "alice@example.com", password: "" }, code: "VALIDATION_PASSWORD_REQUIRED", key: "reset.passwordRequired" },
  ];
  for (const tc of cases) {
    const env = createFetchClient();
    try {
      const effects = createMemoryEffects();
      const tx = createAuthTransaction(env.client, effects);
      const result = await tx.submit(tc.intent);
      assert.equal(result.status, "failed", tc.intent.kind);
      if (result.status === "failed") {
        if (tc.code) assert.equal(result.error.code, tc.code);
        if (tc.key) assert.equal(result.error.key, tc.key);
        assert.deepEqual(tx.state.error, result.error);
      }
      assert.equal(env.calls.length, 0, `${tc.intent.kind} 不应产生 IO`);
      assert.deepEqual(effects.assigns, []);
      assert.equal(tx.state.busy, false);
    } finally {
      env.restore();
    }
  }
});

test("TestBusyClearedOnError: 异常路径 finally 清 busy 并保留机器码", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("LOGIN_LOCKED", "账号已锁定", undefined, 423),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.submit(loginIntent());
  assert.equal(result.status, "failed");
  if (result.status === "failed") {
    assert.equal(result.error.code, "LOGIN_LOCKED");
    assert.equal(result.error.key, "login.failed");
  }
  assert.equal(tx.state.busy, false);
  assert.equal(tx.state.error?.code, "LOGIN_LOCKED");
  assert.deepEqual(effects.assigns, []);
});

test("TestScreenDestination: forgot/reset/register/verifyEmail 由 module 写成功屏", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);

  await tx.submit({ kind: "forgotPassword", identifier: "alice" });
  assert.equal(tx.state.screen, "sent");
  tx.reset();
  assert.equal(tx.state.screen, null);

  await tx.submit({ kind: "resetPassword", token: "tk", password: "pw", confirm: "pw" });
  assert.equal(tx.state.screen, "done");
  tx.reset();

  await tx.submit({ kind: "register", email: "alice@example.com", password: "pw" });
  assert.equal(tx.state.screen, "done");
  tx.reset();

  await tx.submit({ kind: "verifyEmail", token: "verify_1" });
  assert.equal(tx.state.screen, "done");
  assert.deepEqual(effects.navigations, []);
  assert.deepEqual(effects.assigns, []);
});

test("TestPasskeyLoginRegisterAndRemove: 经 AuthEffects.passkey 走真实 WebAuthn 端点并刷新凭据", async (t) => {
  const loginOptions = { challenge: "challenge_login", allowCredentials: [{ id: "cred-1", type: "public-key" }] };
  const registerOptions = { challenge: "challenge_register", user: { id: "u_1", name: "alice" }, rp: { name: "IAM" } };
  const env = createFetchClient({
    "/api/v1/webauthn/login/begin": () => jsonOK({ session_id: "s_login", options: loginOptions }),
    "/api/v1/webauthn/register/begin": () => jsonOK({ session_id: "s_register", options: registerOptions }),
    "/api/v1/webauthn/credentials": () => jsonOK({ credentials: [{ credential_id: "c1", sign_count: 0 }] }),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);

  const loginRes = await tx.submit({ kind: "passkeyLogin", identifier: " alice " });
  successful(loginRes);
  assert.equal(effects.passkeyCalls[0].kind, "get");
  assert.deepEqual(effects.passkeyCalls[0].options, loginOptions);
  assert.deepEqual(env.calls.find((c) => c.path === "/api/v1/webauthn/login/begin")?.body, { identifier: "alice" });
  assert.equal(effects.assigns.length, 1);

  const regRes = await tx.submit({ kind: "passkeyRegister" });
  successful(regRes);
  assert.equal(effects.passkeyCalls[1].kind, "create");
  assert.deepEqual(effects.passkeyCalls[1].options, registerOptions);
  assert.equal(tx.state.credentials.length, 1);

  const delRes = await tx.submit({ kind: "passkeyRemove", credentialID: "c1" });
  successful(delRes);
  assert.ok(env.calls.some((c) => c.method === "DELETE" && c.path === "/api/v1/webauthn/credentials/c1"));
});

test("TestResetClearsChallengeAndRefreshCredentialsFailureIsVisible", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("NEEDS_MFA", "mfa", { mfa_token: "challenge_1" }, 401),
    "/api/v1/webauthn/credentials": () => jsonOK({ credentials: [{ credential_id: "c1", sign_count: 1 }] }),
  });
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  await tx.submit(loginIntent());
  await tx.refreshCredentials();
  tx.reset();
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.credentials.length, 1);

  env.on("/api/v1/webauthn/credentials", () => jsonError("STATE_UNAVAILABLE", "offline", undefined, 503));
  await tx.refreshCredentials();
  assert.equal(tx.state.error?.code, "STATE_UNAVAILABLE");
  assert.equal(tx.state.error?.key, "passkey.credentialsFailed");

  const regUnavailable = await tx.submit({ kind: "passkeyRegister" });
  assert.equal(regUnavailable.status, "failed");
  if (regUnavailable.status === "failed") assert.equal(regUnavailable.error.key, "login.error.serviceUnavailable");

  env.on("/api/v1/webauthn/credentials", () => jsonError("VALIDATION_ERROR", "rejected", undefined, 400));
  const regFail = await tx.submit({ kind: "passkeyRegister" });
  assert.equal(regFail.status, "failed");
  if (regFail.status === "failed") assert.equal(regFail.error.key, "passkey.registerFailed");
  assert.equal(tx.state.error?.key, "passkey.registerFailed");
});

test("TestEmailVerificationRequiredNavigatesAndMissingChallengeBlocked", async (t) => {
  const env = createFetchClient({
    "/api/v1/auth/login": () => jsonError("EMAIL_VERIFICATION_REQUIRED", "verify first", undefined, 403),
  });
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const res = await tx.submit(loginIntent());
  successful(res);
  assert.deepEqual(effects.navigations, ["verify-email"]);
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.error, null);

  for (const intent of [
    { kind: "mfa", code: "123456" },
    { kind: "mfaEnroll" },
    { kind: "mfaConfirm", code: "123456" },
  ] as AuthIntent[]) {
    const missing = await tx.submit(intent);
    assert.equal(missing.status, "failed");
    assert.equal(tx.state.error?.code, "VALIDATION_CHALLENGE_MISSING");
  }
});

test("TestSubmitClearsPreviousErrorOnSuccess", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const tx = createAuthTransaction(env.client, createMemoryEffects());
  await tx.submit(loginIntent({ password: "" }));
  assert.ok(tx.state.error !== null);
  const result = await tx.submit(loginIntent());
  successful(result);
  assert.equal(tx.state.error, null);
});

test("TestContinueAuthorizationResumesOidcAfterFederationCallback", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.continueAuthorization();
  successful(result);
  assert.equal(effects.assigns.length, 1);
  assert.ok(effects.assigns[0].includes("/t/t1/oauth2/authorize?"));
  assert.ok(env.calls.some((call) => call.path.endsWith("/oauth2/par")));
  assert.equal(tx.state.busy, false);
  assert.equal(tx.state.error, null);
});

test("TestContinueAuthorizationFailureDoesNotRedirect", async (t) => {
  const env = createFetchClient();
  t.after(() => env.restore());
  env.on("/t/t1/oauth2/par", () => new Response(JSON.stringify({ error: "invalid_request" }), {
    status: 400,
    headers: { "Content-Type": "application/json" },
  }));
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(env.client, effects);
  const result = await tx.continueAuthorization();
  assert.equal(result.status, "failed");
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.busy, false);
  assert.ok(tx.state.error !== null);
});
