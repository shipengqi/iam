// 路由解析：未知地址返回 null，交给显式错误态；绝不静默回落 login。
import assert from "node:assert/strict";
import { test } from "node:test";
import { resolvePage } from "../../page-route.ts";

test("路径优先于 query", () => {
  assert.equal(resolvePage("/error", "?error=rate_limited"), "error");
  assert.equal(resolvePage("/mfa", "?page=login"), "mfa");
  assert.equal(resolvePage("forgot-password", ""), "forgot-password");
});

test("query 仅接受已知页面键", () => {
  assert.equal(resolvePage("/", "?page=passkey"), "passkey");
  assert.equal(resolvePage("/", "?page=login"), "login");
});

test("未知路径与未知 query 都返回 null（不是 login）", () => {
  assert.equal(resolvePage("/nope", ""), null);
  assert.equal(resolvePage("/", "?page=../../admin"), null);
  assert.equal(resolvePage("/forgot-password/extra", ""), "forgot-password");
});
