// adapter 层测试：验证 SDK 归一化接入、参数映射与 mfa_token 透传（D7 / D9 删除测试守护）。
// passkey 分支依赖浏览器认证器，这里只覆盖不触发该分支的 adapter 方法；
// passkey 的 kind/options 行为在
// auth-transaction.test.ts 通过内存 adapter 断言。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { IAMClient } from "@iam/sdk-js";
import { createSdkOperations } from "./sdk-operations.ts";

interface Call {
  method: string;
  args: unknown[];
}

function needsMFAError(): Error & { code: string; details: unknown } {
  const error = new Error("MFA verification required") as Error & { code: string; details: unknown };
  error.code = "NEEDS_MFA";
  error.details = { mfa_token: "tk_ops", expires_in: 300 };
  return error;
}

/** 记录调用参数的假 client；只实现被测试的 adapter 路径。 */
function fakeClient(calls: Call[]): IAMClient {
  const client = {
    login: async (input: unknown) => {
      calls.push({ method: "login", args: [input] });
      throw needsMFAError();
    },
    ssoLogin: async (input: unknown) => {
      calls.push({ method: "ssoLogin", args: [input] });
      return { user_id: "u1" };
    },
    verifyMfa: async (code: string, token?: string) => {
      calls.push({ method: "verifyMfa", args: [code, token] });
      return { verified: true };
    },
    register: async (input: unknown) => {
      calls.push({ method: "register", args: [input] });
      return { user_id: "u2" };
    },
    forgotPassword: async (input: { identifier: string; captcha?: { id: string } }) => {
      calls.push({ method: "forgotPassword", args: [input] });
      return { message: "sent" };
    },
    resetPassword: async (token: string, password: string) => {
      calls.push({ method: "resetPassword", args: [token, password] });
      return { message: "reset" };
    },
    webAuthnCredentials: async () => {
      calls.push({ method: "webAuthnCredentials", args: [] });
      return { credentials: [] };
    },
  };
  return client as unknown as IAMClient;
}

test("login 把 NEEDS_MFA 的 details.mfa_token 归一为挑战", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  const result = await ops.login({ identifier: "alice", password: "pw" });
  assert.deepEqual(result, {
    challenge: { token: "tk_ops", origin: "login", purpose: "login", availableFactors: [] },
  });
});

test("login 把 captcha 映射为 sdk-js 的 snake_case 字段", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.login({
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-1", x: 12, y: 34 },
  });
  const login = calls.find((call) => call.method === "login");
  assert.deepEqual(login?.args[0], {
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-1", x: 12, y: 34 },
  });
});

test("ssoLogin 把 captcha 映射为 sdk-js 的入参", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.ssoLogin({
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-9", text: "A7B9" },
  });
  const sso = calls.find((call) => call.method === "ssoLogin");
  assert.deepEqual(sso?.args[0], {
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-9", text: "A7B9" },
  });
});

test("verifyMfa 把归一化挑战的 token 作为第二参数传给 sdk-js", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.verifyMfa("123456", {
    token: "challenge_1", origin: "login", purpose: "login", availableFactors: [],
  });
  assert.deepEqual(calls.find((call) => call.method === "verifyMfa")?.args, ["123456", "challenge_1"]);
});

test("register 把 displayName 映射为 display_name 且省略空字段", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.register({ email: "alice@example.com", displayName: "Alice", password: "pw-123" });
  assert.deepEqual(calls.find((call) => call.method === "register")?.args[0], {
    email: "alice@example.com",
    display_name: "Alice",
    password: "pw-123",
  });
});

test("forgotPassword 透传 identifier 与验证码答案", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  const captcha = { id: "cap1", text: "ABCD" };
  await ops.forgotPassword("alice@example.com", captcha);
  assert.deepEqual(calls.find((call) => call.method === "forgotPassword")?.args, [
    { identifier: "alice@example.com", captcha },
  ]);
});

test("resetPassword 透传 token 与 password", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.resetPassword("reset-token", "new-pw");
  assert.deepEqual(calls.find((call) => call.method === "resetPassword")?.args, ["reset-token", "new-pw"]);
});

test("client 解析函数每次操作都取最新 client", async () => {
  const firstCalls: Call[] = [];
  const secondCalls: Call[] = [];
  let current = fakeClient(firstCalls);
  const ops = createSdkOperations(() => current);
  await ops.register({ phone: "13800000001", password: "pw-123" });
  current = fakeClient(secondCalls);
  await ops.forgotPassword("alice@example.com");
  assert.equal(firstCalls.length, 1);
  assert.deepEqual(secondCalls, [{ method: "forgotPassword", args: [{ identifier: "alice@example.com" }] }]);
});

test("captchaOf 透传 rotate 角度，缺省时不产生 angle 字段", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.login({
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-rotate", angle: 217 },
  });
  const login = calls.find((call) => call.method === "login");
  assert.deepEqual(login?.args[0], {
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-rotate", angle: 217 },
  });

  calls.length = 0;
  await ops.login({
    identifier: "alice",
    password: "pw",
    captcha: { id: "cap-click", x: 12, y: 34 },
  });
  const click = calls.find((call) => call.method === "login");
  assert.deepEqual((click?.args[0] as { captcha: Record<string, unknown> }).captcha, {
    id: "cap-click", x: 12, y: 34,
  });
});

test("captchaOf 不丢 points：点选多目标答案必须传到 sdk-js", async () => {
  const calls: Call[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  const points = [{ x: 11, y: 22 }, { x: 33, y: 44 }];
  await ops.login({ identifier: "alice", password: "pw", captcha: { id: "cap-multi", points } });
  const login = calls.find((call) => call.method === "login");
  assert.deepEqual((login?.args[0] as { captcha: { points: unknown } }).captcha.points, points);
});
