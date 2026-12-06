// 错误态文案的唯一 seam：各 kind 的标题/说明/动作都从一个纯模块产出。
import assert from "node:assert/strict";
import { test } from "node:test";
import { errorStateText, ERROR_STATE_KEYS } from "../../error-state.ts";
import { enUS, zhCN } from "../../i18n/messages.ts";

const t = (key: keyof typeof zhCN) => zhCN[key];

test("每种错误态都有标题与说明", () => {
  for (const kind of ["config", "branding", "unknown-page", "unexpected"] as const) {
    const text = errorStateText(kind, t);
    assert.ok(text.title.trim(), `${kind} 缺标题`);
    assert.ok(text.detail.trim(), `${kind} 缺说明`);
  }
});

test("每种错误态给出对应的下一步动作", () => {
  assert.equal(errorStateText("config", t).retry, t(ERROR_STATE_KEYS.configRetry));
  assert.equal(errorStateText("branding", t).retry, t(ERROR_STATE_KEYS.retry));
  assert.equal(errorStateText("unknown-page", t).retry, t(ERROR_STATE_KEYS.backToLogin));
  assert.equal(errorStateText("unexpected", t).retry, t(ERROR_STATE_KEYS.retry));
});

test("新增 key 在中英字典中各有一份", () => {
  for (const key of Object.values(ERROR_STATE_KEYS)) {
    assert.ok(zhCN[key]?.trim(), `zhCN 缺少 ${key}`);
    assert.ok(enUS[key]?.trim(), `enUS 缺少 ${key}`);
  }
});
