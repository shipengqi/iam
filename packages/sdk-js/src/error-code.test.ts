// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import {
  IAM_ERROR_CODES, errorClassOf, isAuthenticationFailure,
  isCredentialFailure, publicTextClass,
} from "./error-code.ts";
import { IAMError } from "./envelope.ts";
import { requestOAuth } from "./oauth.ts";

test("词汇表：每个登记 code 都有显式语义（UNKNOWN 是刻意落 other 的哨兵）", () => {
  for (const code of IAM_ERROR_CODES) {
    if (code === "UNKNOWN") continue;
    assert.notEqual(errorClassOf(code), "other", `${code} 应有显式语义`);
  }
  assert.equal(errorClassOf("UNKNOWN"), "other");
});

test("未知与派生 code 显式落 other，不隐式当认证失败", () => {
  assert.equal(errorClassOf("BRAND_NEW_CODE"), "other");
  assert.equal(errorClassOf("USER_CREATE.FAILED"), "other");
  assert.equal(errorClassOf("ORGS.LOAD_FAILED"), "other");
  assert.equal(isAuthenticationFailure({ code: "BRAND_NEW_CODE" }), false);
});

test("INVALID_GRANT 经 OAuth 映射为 UNAUTHORIZED 后仍被凭证失效判定命中", async () => {
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(
      JSON.stringify({ error: "invalid_grant", error_description: "expired" }),
      { status: 400 },
    );
    let thrown: unknown;
    try { await requestOAuth("https://auth.example/token"); } catch (err) { thrown = err; }
    if (!(thrown instanceof IAMError)) throw new Error("expected IAMError");
    assert.equal(thrown.code, "UNAUTHORIZED", "OAuth 已把 invalid_grant 映射为 UNAUTHORIZED");
    const mapped = { code: thrown.code, status: thrown.status };
    assert.equal(isCredentialFailure(mapped), true, "映射后的 code 必须仍判为凭证失效");
    assert.equal(isCredentialFailure({ code: "INVALID_GRANT" }), true, "未映射的码同样命中");
  } finally {
    globalThis.fetch = original;
  }
});

test("401 带非标准 code 仍触发 refresh-and-retry 判定", () => {
  // 服务端新增变体：语义未登记，但 HTTP 401 是权威信号。
  assert.equal(isAuthenticationFailure({ code: "TOKEN_STALE", status: 401 }), true);
  // 同码带 403 / 无 status 不触发，避免越权或普通失败误刷新。
  assert.equal(isAuthenticationFailure({ code: "TOKEN_STALE", status: 403 }), false);
  assert.equal(isAuthenticationFailure({ code: "TOKEN_STALE" }), false);
});

test("认证未完成与越权即使带 401 也不刷新，避免误伤挑战流程", () => {
  assert.equal(isAuthenticationFailure({ code: "NEEDS_MFA", status: 401 }), false);
  assert.equal(isAuthenticationFailure({ code: "EMAIL_VERIFICATION_REQUIRED", status: 401 }), false);
  assert.equal(isAuthenticationFailure({ code: "FORBIDDEN", status: 401 }), false);
  assert.equal(isAuthenticationFailure({ code: "STATE_UNAVAILABLE", status: 503 }), false);
});

test("凭证彻底失效判定不把服务故障与可恢复的 token 过期算进来", () => {
  assert.equal(isCredentialFailure({ code: "UNAUTHORIZED", status: 401 }), true);
  assert.equal(isCredentialFailure({ code: "STATE_UNAVAILABLE", status: 503 }), false);
  assert.equal(isCredentialFailure({ code: "TOKEN_EXPIRED", status: 401 }), false);
});

test("未认证文案按语义分流，服务端原文永不进入", () => {
  assert.equal(publicTextClass("ACCOUNT_LOCKED"), "accountLocked");
  assert.equal(publicTextClass("TOO_MANY_REQUESTS"), "rateLimited");
  assert.equal(publicTextClass("STATE_UNAVAILABLE"), "unavailable");
  for (const code of ["FORBIDDEN", "VALIDATION_ERROR", "UNAUTHORIZED", "UNKNOWN", "foo"]) {
    assert.equal(publicTextClass(code), "generic", `${code} 一律通用文案`);
  }
});
