// C4 删除测试：node --test（Node 22 原生 TS 类型剥离，零新依赖）。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import type { AuthIntent, AuthResult, LoginOutcome } from "./ports.ts";

const loginIntent = (overrides: Partial<Extract<AuthIntent, { kind: "login" }>> = {}): AuthIntent => ({
  kind: "login",
  identifier: "alice",
  password: "pw-123",
  sso: false,
  ...overrides,
});

const needsMfa: LoginOutcome = {
  challenge: { token: "challenge_1", origin: "login", purpose: "login", availableFactors: [] },
};

function codeError(code: string, message: string): Error & { code: string } {
  const error = new Error(message) as Error & { code: string };
  error.code = code;
  return error;
}

function successful(result: AuthResult): void {
  assert.equal(result.status, "success", `期望 success，实际 ${JSON.stringify(result)}`);
}

test("TestLoginRedirectsOnce: 普通登录只 assign 一次且携带 authorizeURL", async () => {
  const ops = createMemoryOperations();
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit(loginIntent());
  successful(result);
  assert.equal(effects.assigns.length, 1);
  assert.equal(effects.assigns[0], "https://id.test/oauth2/authorize?pkce=1");
  assert.equal(tx.state.busy, false);
  assert.equal(tx.state.error, null);
});

test("TestLoginNeedsMfaDoesNotRedirect: needs_mfa 存挑战 + navigate(mfa) + 绝不 assign", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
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

test("TestSsoNeedsMfaKeepsOrigin: sso 挑战 origin 为 ssoLogin", async () => {
  const ops = createMemoryOperations({
    ssoLogin: { ...needsMfa, challenge: { ...needsMfa.challenge!, origin: "ssoLogin" } },
  });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit(loginIntent({ sso: true }));
  assert.equal(result.status, "mfa-required");
  if (result.status === "mfa-required") assert.equal(result.challenge.origin, "ssoLogin");
  assert.ok(ops.calls.some((call) => call.startsWith("ssoLogin|")));
  assert.ok(!ops.calls.some((call) => call.startsWith("login|")));
});

test("CAPTCHA_REQUIRED 是服务端指令：不落失败文案，交由页面按 kinds 弹窗", async () => {
  const err = codeError("CAPTCHA_REQUIRED", "captcha verification required") as Error & {
    code: string; details: unknown;
  };
  err.details = { kinds: ["behavior"] };
  const ops = createMemoryOperations({ login: err });
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit(loginIntent());
  assert.equal(result.status, "captcha-required");
  if (result.status !== "captcha-required") return;
  assert.deepEqual(result.kinds, ["behavior"]);
  assert.equal(tx.state.error, null);
});

test("TestSsoLoginPassesCaptcha: SSO 分支不再丢弃风控验证码", async () => {
  const ops = createMemoryOperations();
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit(loginIntent({
    sso: true,
    captcha: { id: "cap-sso", text: "A7B9" },
  }));
  successful(result);
  assert.ok(
    ops.calls.includes("ssoLogin|alice|pw-123|cap-sso"),
    `SSO 分支必须透传 captcha，实际调用：${ops.calls.join("\n")}`,
  );
  assert.ok(!ops.calls.some((call) => call.startsWith("login|")));
});

test("TestMfaResumesWithChallengeToken: 页面不读 challenge，module 用持有 token 调 verifyMfa", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "123456" });
  successful(result);
  assert.ok(ops.calls.includes("verifyMfa|123456|challenge_1"), ops.calls.join("\n"));
  assert.equal(tx.state.challenge, null);
  assert.deepEqual(effects.assigns, ["https://id.test/oauth2/authorize?pkce=1"]);
});

test("TestMfaFailureNeverAuthorizes: verifyMfa 失败时绝不跳转（D12 顺序守护）", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  ops.setNext("verifyMfa", new Error("bad code"));
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "123456" });
  assert.equal(result.status, "failed");
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.challenge !== null, true, "失败时挑战态应保留以便重试");
});

test("TestResetMismatchBlockedBeforeIO: 校验失败零 IO", async () => {
  const ops = createMemoryOperations();
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit({ kind: "resetPassword", token: "tk", password: "a", confirm: "b" });
  assert.equal(result.status, "failed");
  if (result.status === "failed") assert.equal(result.error.code, "VALIDATION_MISMATCH");
  assert.equal(ops.calls.length, 0);
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.busy, false);
});

test("TestValidationCoversAllRequiredKinds: 各意图校验失败均不触碰 IO", async () => {
  const cases: AuthIntent[] = [
    { kind: "login", identifier: "", password: "pw", sso: false },
    { kind: "resetPassword", token: "", password: "pw", confirm: "pw" },
    { kind: "mfa", code: "" },
    { kind: "passkeyLogin", identifier: "  " },
  ];
  for (const intent of cases) {
    const ops = createMemoryOperations();
    const tx = createAuthTransaction(ops, createMemoryEffects());
    const result = await tx.submit(intent);
    assert.equal(result.status, "failed", intent.kind);
    assert.equal(ops.calls.length, 0, `${intent.kind} 不应产生 IO`);
  }
});

test("TestRegisterForgotEmptyFormBlockedBeforeIO: 空表单零 IO 且显示校验专用文案", async () => {
  const cases: Array<{ intent: AuthIntent; code: string; key: string; message: string }> = [
    { intent: { kind: "forgotPassword", identifier: "   " }, code: "VALIDATION_IDENTIFIER_REQUIRED", key: "common.identifierRequired", message: "请输入账号" },
    { intent: { kind: "register", password: "pw-123" }, code: "VALIDATION_IDENTIFIER_REQUIRED", key: "common.identifierRequired", message: "请输入手机号或邮箱" },
    { intent: { kind: "register", email: "alice@example.com", password: "" }, code: "VALIDATION_PASSWORD_REQUIRED", key: "reset.passwordRequired", message: "请输入密码" },
  ];
  for (const tc of cases) {
    const ops = createMemoryOperations();
    const effects = createMemoryEffects();
    const tx = createAuthTransaction(ops, effects);
    const result = await tx.submit(tc.intent);
    assert.equal(result.status, "failed", tc.intent.kind);
    if (result.status === "failed") {
      assert.equal(result.error.code, tc.code);
      assert.equal(result.error.key, tc.key);
      assert.ok(!("message" in result.error), "失败对象不得携带服务端原文");
    }
    assert.equal(ops.calls.length, 0, `${tc.intent.kind} 不应产生 IO`);
    assert.deepEqual(effects.assigns, []);
    assert.equal(tx.state.busy, false);
  }
});

test("TestBusyClearedOnError: 异常路径 finally 清 busy 并保留机器码", async () => {
  const ops = createMemoryOperations({ login: codeError("LOGIN_LOCKED", "账号已锁定") });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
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

test("TestErrorCodePreserved: 无 code 的错误落 AUTH_FAILED", async () => {
  const ops = createMemoryOperations({ forgotPassword: new Error("网络异常") });
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit({ kind: "forgotPassword", identifier: "alice" });
  assert.equal(result.status, "failed");
  if (result.status === "failed") assert.equal(result.error.code, "AUTH_FAILED");
  assert.equal(tx.state.busy, false);
});

test("TestScreenDestination:  forgot/reset/register 由 module 写成功屏", async () => {
  const tx = createAuthTransaction(createMemoryOperations(), createMemoryEffects());
  await tx.submit({ kind: "forgotPassword", identifier: "alice" });
  assert.equal(tx.state.screen, "sent");
  tx.reset();
  assert.equal(tx.state.screen, null);
  await tx.submit({ kind: "resetPassword", token: "tk", password: "pw", confirm: "pw" });
  assert.equal(tx.state.screen, "done");
  tx.reset();
  await tx.submit({ kind: "register", email: "alice@example.com", password: "pw" });
  assert.equal(tx.state.screen, "done");
});

test("TestPasskeyLoginRedirectsOnce: 登录 ceremony 走 getPasskey 且只 assign 一次", async () => {
  const loginOptions = { challenge: "challenge_login", allowCredentials: [{ id: "cred-1", type: "public-key" }] };
  const ops = createMemoryOperations({ webAuthnLoginBegin: { session_id: "s_login", options: loginOptions } });
  const seen: { options?: Record<string, unknown>; kind?: string } = {};
  const passthrough = ops.passkey.bind(ops);
  ops.passkey = (options, kind) => {
    seen.options = options;
    seen.kind = kind;
    return passthrough(options, kind);
  };
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit({ kind: "passkeyLogin", identifier: " alice " });
  successful(result);
  assert.equal(seen.kind, "get");
  assert.deepEqual(seen.options, loginOptions, "passkey 应收到 webAuthnLoginBegin 的原始 options");
  assert.ok(ops.calls.includes("webAuthnLoginBegin|alice"), ops.calls.join("\n"));
  assert.deepEqual(effects.assigns, ["https://id.test/oauth2/authorize?pkce=1"]);
});

test("TestPasskeyRegisterAndRemoveRefreshCredentials: 注册/删除后凭据列表刷新", async () => {
  const registerOptions = { challenge: "challenge_register", user: { id: "u_1", name: "alice" }, rp: { name: "IAM" } };
  const fresh = { credentials: [{ credential_id: "c1", sign_count: 0 }] };
  const ops = createMemoryOperations({
    webAuthnRegisterBegin: { session_id: "s_register", options: registerOptions },
    webAuthnCredentials: fresh,
    passkey: { id: "credential-1" },
  });
  const seen: { options?: Record<string, unknown>; kind?: string } = {};
  const passthrough = ops.passkey.bind(ops);
  ops.passkey = (options, kind) => {
    seen.options = options;
    seen.kind = kind;
    return passthrough(options, kind);
  };
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const registered = await tx.submit({ kind: "passkeyRegister" });
  successful(registered);
  assert.equal(seen.kind, "create");
  assert.deepEqual(seen.options, registerOptions, "passkey 应收到 webAuthnRegisterBegin 的原始 options");
  assert.equal(tx.state.credentials.length, 1);
  assert.deepEqual(effects.assigns, []);
  const removed = await tx.submit({ kind: "passkeyRemove", credentialID: "c1" });
  successful(removed);
  assert.ok(ops.calls.some((call) => call.startsWith("webAuthnDeleteCredential|c1")));
});

test("TestValidationKeyDiffersFromAuthFailureKey: 输入缺失与服务端拒绝使用不同 i18n key", async () => {
  const tx = createAuthTransaction(createMemoryOperations(), createMemoryEffects());
  const invalid = await tx.submit(loginIntent({ identifier: "   " }));
  assert.equal(invalid.status, "failed");
  if (invalid.status === "failed") assert.equal(invalid.error.key, "login.credentialsRequired");

  const failing = createAuthTransaction(
    createMemoryOperations({ login: codeError("LOGIN_LOCKED", "账号已锁定") }),
    createMemoryEffects(),
  );
  const rejected = await failing.submit(loginIntent());
  assert.equal(rejected.status, "failed");
  if (rejected.status === "failed") assert.equal(rejected.error.key, "login.failed");
});

test("TestResetClearsChallenge: reset 同时清挑战，不影响凭据", async () => {
  const ops = createMemoryOperations({ login: needsMfa, webAuthnCredentials: { credentials: [{ credential_id: "c1", sign_count: 1 }] } });
  const tx = createAuthTransaction(ops, createMemoryEffects());
  await tx.submit(loginIntent());
  await tx.refreshCredentials();
  tx.reset();
  assert.equal(tx.state.challenge, null);
  assert.equal(tx.state.credentials.length, 1);
});

test("TestRefreshCredentialsFailureIsVisibleAndDoesNotReject", async () => {
  const ops = createMemoryOperations();
  ops.setNext("webAuthnCredentials", new Error("offline"));
  const tx = createAuthTransaction(ops, createMemoryEffects());
  let rejected = false;
  try {
    await tx.refreshCredentials();
  } catch {
    rejected = true;
  }
  assert.equal(rejected, false, "后台刷新失败必须转成可见错误态，不再向页面抛未处理拒绝");
  assert.equal(tx.state.error?.code, "CREDENTIAL_REFRESH_FAILED");
  assert.equal(tx.state.error?.key, "passkey.credentialsFailed");
});

test("TestPasskeyRegisterRefreshFailureUsesSubmitFailure", async () => {
  const ops = createMemoryOperations({ passkey: { id: "credential-1" } });
  ops.setNext("webAuthnCredentials", new Error("offline"));
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit({ kind: "passkeyRegister" });
  assert.equal(result.status, "failed");
  if (result.status === "failed") assert.equal(result.error.key, "passkey.registerFailed");
  assert.equal(tx.state.error?.key, "passkey.registerFailed");
});

test("TestEmailVerificationIntent: 验证令牌后落 done 屏且不跳转", async () => {
  const ops = createMemoryOperations();
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit({ kind: "verifyEmail", token: "verify_1" });
  successful(result);
  assert.equal(tx.state.screen, "done");
  assert.deepEqual(effects.navigations, []);
  assert.deepEqual(effects.assigns, []);
});

test("TestEmailVerificationRequiredNavigates: 登录被拦时导航验证页且不交付凭据", async () => {
  const ops = createMemoryOperations({ login: codeError("EMAIL_VERIFICATION_REQUIRED", "verify first") });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  const result = await tx.submit(loginIntent());
  successful(result);
  assert.deepEqual(effects.navigations, ["verify-email"]);
  assert.deepEqual(effects.assigns, []);
  assert.equal(tx.state.error, null);
});

// FE-01 回归：页面只渲染 state.error，所有 failed(...) 分支都必须写入该状态。
test("TestValidationFailureWritesStateError: 输入校验失败必须落 state.error", async () => {
  const ops = createMemoryOperations();
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit(loginIntent({ identifier: "   " }));
  assert.equal(result.status, "failed");
  if (result.status !== "failed") return;
  assert.deepEqual(tx.state.error, result.error, "返回结果与 state.error 必须是同一份失败投影");
  assert.equal(result.error.code, "VALIDATION_CREDENTIALS_REQUIRED");
  assert.equal(result.error.key, "login.credentialsRequired");
  assert.equal(tx.state.error?.code, "VALIDATION_CREDENTIALS_REQUIRED");
  assert.equal(tx.state.error?.key, "login.credentialsRequired");
  assert.equal(ops.calls.length, 0);
});

test("TestMfaRejectionWritesStateError: 验证码错误必须落 state.error 且不跳转", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  ops.setNext("verifyMfa", { ok: false, challenge: needsMfa.challenge });
  const effects = createMemoryEffects();
  const tx = createAuthTransaction(ops, effects);
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "000000" });
  assert.equal(result.status, "failed");
  assert.equal(tx.state.error?.code, "MFA_FAILED");
  assert.equal(tx.state.error?.key, "mfa.failed");
  assert.equal(tx.state.challenge?.token, "challenge_1", "挑战保留以便重试");
  assert.deepEqual(effects.assigns, []);
});

test("TestMfaThrownErrorWritesStateError: 验证码接口异常时落归一化错误码", async () => {
  const ops = createMemoryOperations({ login: needsMfa });
  ops.setNext("verifyMfa", codeError("MFA_ATTEMPTS_EXCEEDED", "次数用尽"));
  const tx = createAuthTransaction(ops, createMemoryEffects());
  await tx.submit(loginIntent());
  const result = await tx.submit({ kind: "mfa", code: "000000" });
  assert.equal(result.status, "failed");
  assert.equal(tx.state.error?.code, "MFA_ATTEMPTS_EXCEEDED");
  assert.equal(tx.state.error?.key, "mfa.failed");
  assert.equal(tx.state.busy, false);
});

test("TestMissingChallengeWritesStateError: 缺挑战的受限动作必须落 state.error", async () => {
  const cases: AuthIntent[] = [
    { kind: "mfa", code: "123456" },
    { kind: "mfaEnroll" },
    { kind: "mfaConfirm", code: "123456" },
  ];
  for (const intent of cases) {
    const ops = createMemoryOperations();
    const tx = createAuthTransaction(ops, createMemoryEffects());
    const result = await tx.submit(intent);
    assert.equal(result.status, "failed", intent.kind);
    assert.equal(tx.state.error?.code, "VALIDATION_CHALLENGE_MISSING", intent.kind);
    assert.equal(tx.state.error?.key, "mfa.challengeMissing", intent.kind);
    assert.equal(ops.calls.length, 0, `${intent.kind} 缺挑战时不应产生 IO`);
  }
});

test("TestSubmitClearsPreviousErrorOnSuccess: 重新提交成功后清掉旧错误", async () => {
  const ops = createMemoryOperations();
  const tx = createAuthTransaction(ops, createMemoryEffects());
  await tx.submit(loginIntent({ password: "" }));
  assert.ok(tx.state.error !== null, "先失败一次写入错误态");
  const result = await tx.submit(loginIntent());
  successful(result);
  assert.equal(tx.state.error, null, "成功后旧错误不得残留");
});
