// 状态词汇：一个领域概念一个联合类型；wire 歧义只在 adapter 收口一次。
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  accountStatusFromWire, accountStatusToWire, clientStatusFromWire, clientStatusToWire,
  nextStatus, statusPresentation, type AccountStatus, type MembershipStatus,
} from "./status.ts";

test("E1: wire suspended 绝不读作 active，未知值同样 fail closed", () => {
  assert.equal(accountStatusFromWire("active"), "active");
  assert.equal(accountStatusFromWire("suspended"), "disabled");
  assert.equal(accountStatusFromWire("disabled"), "disabled");
  assert.equal(accountStatusFromWire("something-new"), "disabled");
  assert.equal(accountStatusFromWire(undefined), "disabled");
});

test("客户端 wire 与账号 wire 各自翻译，互不串用", () => {
  assert.equal(clientStatusFromWire("active"), "active");
  assert.equal(clientStatusFromWire("disabled"), "disabled");
  assert.equal(clientStatusFromWire("suspended"), "disabled");
  assert.equal(accountStatusToWire("disabled"), "suspended");
  assert.equal(clientStatusToWire("disabled"), "disabled");
});

test("成员暂停是独立领域事实，不复用账号状态词汇", () => {
  const membership: MembershipStatus = "suspended";
  // @ts-expect-error AccountStatus 不接受 suspended
  const account: AccountStatus = membership;
  assert.equal(account, "suspended"); // 运行时值不变；类型隔离由上面的 @ts-expect-error 保证
});

test("nextStatus 只翻转双态词汇", () => {
  assert.equal(nextStatus("active"), "disabled");
  assert.equal(nextStatus("disabled"), "active");
});

test("页面展示文案与圆点样式由一处给出", () => {
  assert.deepEqual(statusPresentation("active"), { tone: "active", label: "正常" });
  assert.deepEqual(statusPresentation("disabled"), { tone: "disabled", label: "已停用" });
  assert.deepEqual(statusPresentation("success"), { tone: "active", label: "成功" });
  assert.deepEqual(statusPresentation("failure"), { tone: "failure", label: "失败" });
});
