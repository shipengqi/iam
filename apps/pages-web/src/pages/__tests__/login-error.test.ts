// 登录错误文案：页面与测试共用 loginErrorKey 这一个分流 seam。
// 运行：node --test src/pages/__tests__/*.test.ts

import assert from "node:assert/strict";
import { test } from "node:test";
import { loginErrorKey, LOGIN_ERROR_KEYS } from "../../login-error.ts";
import { enUS, zhCN } from "../../i18n/messages.ts";

test("锁定/限流/不可用按 code 分流", () => {
  assert.equal(loginErrorKey("ACCOUNT_LOCKED"), LOGIN_ERROR_KEYS.accountLocked);
  assert.equal(loginErrorKey("TOO_MANY_REQUESTS"), LOGIN_ERROR_KEYS.rateLimited);
  assert.equal(loginErrorKey("STATE_UNAVAILABLE"), LOGIN_ERROR_KEYS.unavailable);
});

test("其余错误一律落到通用文案，不展示服务端 message", () => {
  for (const code of ["FORBIDDEN", "VALIDATION_ERROR", "UNAUTHORIZED", "UNKNOWN", "foo"]) {
    assert.equal(loginErrorKey(code), LOGIN_ERROR_KEYS.generic);
  }
});

test("每个分流 key 在中英字典中各有一份非空文案", () => {
  for (const key of Object.values(LOGIN_ERROR_KEYS)) {
    assert.ok(zhCN[key]?.trim(), `zhCN 缺少 ${key}`);
    assert.ok(enUS[key]?.trim(), `enUS 缺少 ${key}`);
  }
});
