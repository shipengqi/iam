// i18n 契约：与 pages-web 一致 —— zhCN 是 key 真相源，enUS 必须一一对应。
import assert from "node:assert/strict";
import { test } from "node:test";
import { sharedZhCN } from "../../../../packages/ui/src/messages.ts";
import { enUS, zhCN } from "./messages.ts";

test("TestEveryKeyHasBothTranslations", () => {
  assert.deepEqual(Object.keys(enUS).sort(), Object.keys(zhCN).sort());
  for (const [key, value] of Object.entries(enUS)) {
    assert.ok(value.trim(), `enUS 缺少译文: ${key}`);
  }
});

test("TestErrorBoundaryKeysAreCovered", () => {
  const keys: (keyof typeof zhCN)[] = ["error.unexpected.title", "error.unexpected.detail", "error.retry"];
  for (const key of keys) {
    assert.ok(zhCN[key]?.trim(), `zhCN 缺少 ${key}`);
    assert.ok(enUS[key]?.trim(), `enUS 缺少 ${key}`);
  }
});

test("TestSharedViewKeysAreCovered", () => {
  for (const key of Object.keys(sharedZhCN)) {
    assert.ok(key in zhCN, `zhCN 缺少共享视图 key: ${key}`);
    assert.ok(key in enUS, `enUS 缺少共享视图 key: ${key}`);
  }
});
