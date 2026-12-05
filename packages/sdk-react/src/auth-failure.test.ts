// 未认证失败投影：7 个入口共用同一份安全文案规则。
// 运行：pnpm --filter @iam/sdk-react test

import assert from "node:assert/strict";
import { test } from "node:test";
import { failureKeyOf } from "./auth-failure.ts";
import { createAuthTransaction } from "./auth-transaction.ts";
import { AUTH_MESSAGE_KEYS, MESSAGE_KEYS } from "./messages.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createMemoryOperations } from "./memory-operations.ts";
import type { AuthIntent } from "./ports.ts";

/** 覆盖 7 个未认证页面用到的全部意图。 */
const INTENTS: readonly AuthIntent[] = [
  { kind: "login", identifier: "alice", password: "pw", sso: false },
  { kind: "forgotPassword", identifier: "alice" },
  { kind: "resetPassword", token: "tk", password: "pw", confirm: "pw" },
  { kind: "verifyEmail", token: "tk" },
  { kind: "resendVerification", identifier: "alice" },
  { kind: "register", email: "alice@example.com", password: "pw" },
  { kind: "mfa", code: "123456", recovery: false },
  { kind: "mfaEnroll" },
  { kind: "mfaConfirm", code: "123456" },
  { kind: "passkeyLogin", identifier: "alice" },
  { kind: "passkeyRegister" },
  { kind: "passkeyRemove", credentialID: "cred-1" },
];

/** 账号存在 / 不存在 / 停用 / 无恢复渠道在服务端可能落到的不同 code。 */
const ACCOUNT_STATE_CODES = [
  "UNAUTHORIZED", "INVALID_GRANT", "USER_DISABLED", "TENANT_DISABLED",
  "TENANT_DELETED", "TOKEN_INVALID", "FORBIDDEN", "NOT_FOUND",
  "CONFLICT", "VALIDATION_ERROR", "UNKNOWN", "unregistered_code",
];

function serverError(code: string, message: string): Error & { code: string } {
  const error = new Error(message) as Error & { code: string };
  error.code = code;
  return error;
}

test("每个入口在不同账号状态下公开文案完全一致", () => {
  for (const intent of INTENTS) {
    const keys = ACCOUNT_STATE_CODES.map((code) => failureKeyOf(code, intent.kind));
    assert.equal(new Set(keys).size, 1, `${intent.kind} 的账号状态差异进入了公开文案`);
  }
});

test("锁定/限流/不可用跨入口共用同一份安全文案", () => {
  for (const intent of INTENTS) {
    assert.equal(failureKeyOf("ACCOUNT_LOCKED", intent.kind), MESSAGE_KEYS.accountLocked);
    assert.equal(failureKeyOf("TOO_MANY_REQUESTS", intent.kind), MESSAGE_KEYS.rateLimited);
    assert.equal(failureKeyOf("AUTH_UNAVAILABLE", intent.kind), MESSAGE_KEYS.unavailable);
    assert.equal(failureKeyOf("STATE_UNAVAILABLE", intent.kind), MESSAGE_KEYS.unavailable);
  }
});

test("投影结果只落在 module 声明的文案 key 集合内", () => {
  const declared = new Set<string>(AUTH_MESSAGE_KEYS);
  for (const intent of INTENTS) {
    for (const code of [...ACCOUNT_STATE_CODES, "ACCOUNT_LOCKED", "TOO_MANY_REQUESTS", "AUTH_UNAVAILABLE"]) {
      assert.ok(declared.has(failureKeyOf(code, intent.kind)), `${code} 投影出未登记 key`);
    }
  }
});

test("失败对象只有机器码与安全 key，不含服务端原文", async () => {
  const serverText = "alice exists but is DISABLED and has no recovery channel";
  const ops = createMemoryOperations({
    forgotPassword: serverError("VALIDATION_ERROR", serverText),
  });
  const tx = createAuthTransaction(ops, createMemoryEffects());
  const result = await tx.submit({ kind: "forgotPassword", identifier: "alice" });
  assert.equal(result.status, "failed");
  if (result.status === "failed") {
    assert.deepEqual(Object.keys(result.error).sort(), ["code", "key"]);
    assert.ok(!JSON.stringify(result.error).includes(serverText));
    // 账号无关的验证码错误仍可反馈（走意图通用文案），不暴露账号状态。
    assert.equal(result.error.key, MESSAGE_KEYS.forgotFailed);
  }
});

test("同一 code 下不同账号状态的错误响应逐字相同", async () => {
  const seen: string[] = [];
  for (const message of ["account not found", "account disabled", "no recovery channel"]) {
    const ops = createMemoryOperations({
      resendEmailVerification: serverError("VALIDATION_ERROR", message),
    });
    const tx = createAuthTransaction(ops, createMemoryEffects());
    const result = await tx.submit({ kind: "resendVerification", identifier: "alice" });
    assert.equal(result.status, "failed");
    if (result.status === "failed") seen.push(JSON.stringify(result.error));
  }
  assert.equal(new Set(seen).size, 1, `公开响应随账号状态变化：${seen.join(" / ")}`);
});
