// 写 action 的取值来源：需要「当前状态」的动作只认调用方按行带入的值。
// 用户列表按页读取，全局 data.users 只保留前若干条，不能当作状态真值（FE-08）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { t } from "./i18n/index.ts";
import { createAdminActions } from "./write-actions.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";
import { fixtureData } from "./test-fixtures/data.ts";
import type { AccountStatus } from "./status.ts";
import type { ConsoleData } from "./data.ts";
import type { AdminWriteActions } from "./write-actions.ts";

/** 只搭一条 live 写链路：HTTP port 记录下发给服务端的 status，其余副作用忽略。 */
function harness(data: ConsoleData = fixtureData()): {
  actions: AdminWriteActions;
  statuses: AccountStatus[];
  labels: string[];
} {
  const effects = createMemoryEffects();
  const statuses: AccountStatus[] = [];
  const labels: string[] = [];
  const http = createRecordingHttpPort((spec) => {
    if (spec.intent !== "USER_STATUS") return undefined;
    statuses.push(spec.params.status);
    labels.push(spec.label);
    return undefined;
  });
  const write = createAdminWriteModule({ isConnected: () => true, effects, http });
  return { actions: createAdminActions({ write, data }), statuses, labels };
}

test("toggleUserStatus 以调用方带入的当前状态为准，翻转两次回到原状", async () => {
  const { actions, statuses } = harness();

  await actions.toggleUserStatus("u_8f2a", "active");
  await actions.toggleUserStatus("u_8f2a", "disabled");

  assert.deepEqual(statuses, ["disabled", "active"]);
});

test("toggleUserStatus 不依赖全局快照：第 200 条之后的用户同样能停用", async () => {
  // 全局 users 里没有这个人，正是分页越界的真实形态。
  const data = fixtureData();
  data.users = data.users.filter((user) => user.id !== "u_71bd");
  const { actions, statuses, labels } = harness(data);

  const result = await actions.toggleUserStatus("u_71bd", "active");

  assert.equal(result.ok, true);
  assert.deepEqual(statuses, ["disabled"]);
  assert.equal(labels[0], t("users.disableAccount"));
});

test("toggleUserStatus 忽略全局快照里的相反状态，不把启用写成停用", async () => {
  // 快照滞后（仍写 active）而页面已经显示 disabled：必须按页面状态启用。
  const data = fixtureData();
  const { actions, statuses } = harness(data);
  assert.equal(data.users.find((user) => user.id === "u_8f2a")?.status, "active");

  await actions.toggleUserStatus("u_8f2a", "disabled");

  assert.deepEqual(statuses, ["active"], "启用与否只由调用方传入的 disabled 决定");
});
