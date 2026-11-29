// adapter 层测试：验证 SDK 归一化接入与 mfa_token 透传（D7 / D9 删除测试守护）。
// 不调用 passkey 分支，因此不会解析 @iam/sdk-js 的 workspace 别名。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { IAMClient } from "@iam/sdk-js";
import { createSdkOperations } from "./sdk-operations.ts";

function needsMFAError(): Error & { code: string; details: unknown } {
  const error = new Error("MFA verification required") as Error & { code: string; details: unknown };
  error.code = "NEEDS_MFA";
  error.details = { mfa_token: "tk_ops", expires_in: 300 };
  return error;
}

function fakeClient(calls: string[]): IAMClient {
  const client = {
    login: async () => {
      calls.push("login");
      throw needsMFAError();
    },
    ssoLogin: async () => {
      calls.push("ssoLogin");
      return { user_id: "u1" };
    },
    verifyMfa: async (code: string, token?: string) => {
      calls.push(`verifyMfa|${code}|${token ?? ""}`);
      return { verified: true };
    },
  };
  return client as unknown as IAMClient;
}

test("login 把 NEEDS_MFA 的 details.mfa_token 归一为挑战", async () => {
  const calls: string[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  const result = await ops.login({ identifier: "alice", password: "pw" });
  assert.deepEqual(result, { needsMfa: { token: "tk_ops" } });
});

test("verifyMfa 把 challengeToken 作为第二参数传给 sdk-js", async () => {
  const calls: string[] = [];
  const ops = createSdkOperations(fakeClient(calls));
  await ops.verifyMfa("123456", "challenge_1");
  assert.ok(calls.includes("verifyMfa|123456|challenge_1"), calls.join("\n"));
});
