// 写 action 的取值来源：需要「当前状态」的动作（用户、应用、Webhook）全部只认
// 调用方按行带入的值，写 action 层完全不依赖全局快照（FE-08）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { t } from "./i18n/index.ts";
import { createAdminActions } from "./write-actions.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";
import type { AccountStatus } from "./status.ts";
import type { AdminWriteActions } from "./write-actions.ts";

function harness(): {
  actions: AdminWriteActions;
  statuses: AccountStatus[];
  labels: string[];
} {
  const effects = createMemoryEffects();
  const statuses: AccountStatus[] = [];
  const labels: string[] = [];
  const http = createRecordingHttpPort((spec) => {
    if (spec.intent === "USER_STATUS" || spec.intent === "APP_TOGGLE" || spec.intent === "WEBHOOK_TOGGLE") {
      if (spec.params.status) statuses.push(spec.params.status);
      labels.push(spec.label);
    }
    return undefined;
  });
  const write = createAdminWriteModule({ isConnected: () => true, effects, http });
  return { actions: createAdminActions({ write }), statuses, labels };
}

test("toggleUserStatus 以调用方带入的当前状态为准，翻转两次回到原状", async () => {
  const { actions, statuses, labels } = harness();

  await actions.toggleUserStatus("u_8f2a", "active");
  await actions.toggleUserStatus("u_8f2a", "disabled");

  assert.deepEqual(statuses, ["disabled", "active"]);
  assert.deepEqual(labels, [t("users.disableAccount"), t("users.enableAccount")]);
});

test("toggleApp 与 toggleWebhook 同样以调用方按行带入的当前状态为准", async () => {
  const { actions, statuses } = harness();

  await actions.toggleApp("app_1", "active");
  await actions.toggleApp("app_1", "disabled");
  await actions.toggleWebhook("wh_1", "active");
  await actions.toggleWebhook("wh_1", "disabled");

  assert.deepEqual(statuses, ["disabled", "active", "disabled", "active"]);
});
