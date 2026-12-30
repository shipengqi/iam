import assert from "node:assert/strict";
import { test } from "node:test";
import { enUS, zhCN } from "./i18n/messages.ts";
import { DEFAULT_WEBHOOK_EVENTS, WEBHOOK_EVENTS } from "./webhook-events.ts";

test("Webhook 订阅选项只包含 Worker 实际可投递的事件", () => {
  assert.deepEqual(
    WEBHOOK_EVENTS.map((option) => option.value),
    ["*", "audit.logged", "domain.changed", "webhook.deliver"],
  );
  for (const unsupported of ["user.changed", "policy.changed", "branding.changed", "jwks.rotated", "notification.send"]) {
    assert.ok(!WEBHOOK_EVENTS.some((option) => option.value === unsupported), `${unsupported} must not be offered`);
  }
  assert.deepEqual([...DEFAULT_WEBHOOK_EVENTS], ["audit.logged"]);
});

test("Webhook 事件标签互不重复且中英文文案齐全", () => {
  const labels = WEBHOOK_EVENTS.map((option) => option.label);
  assert.equal(new Set(labels).size, labels.length);
  for (const option of WEBHOOK_EVENTS) {
    assert.ok(zhCN[option.label as keyof typeof zhCN]?.trim(), `zhCN 缺少 ${option.label}`);
    assert.ok(enUS[option.label as keyof typeof enUS]?.trim(), `enUS 缺少 ${option.label}`);
  }
});
