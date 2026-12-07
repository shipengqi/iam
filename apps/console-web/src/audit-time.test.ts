// C8 收尾：audit-time 是审计时间事实的唯一拥有者。表驱动锁定三件事：
// 服务端时间归一化成 ISO instant、展示串绝不参与过滤、导出保留完整 instant 精度。

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AUDIT_FILTER_CODES, auditEventKey, auditHeaders, auditRangeQuery, auditTypeFromAction, filterAuditEvents,
  formatAuditCsv, formatInstant, inRange, isInstant, toInstant,
} from "./audit-time.ts";
import { type AuditEvent } from "./data.ts";

const INSTANT = "2026-12-02T09:41:23.456Z";

/** node-test-shims 只声明最小 assert，这里用局部 helper 断言「抛错」而不新增依赖。 */
function throws(fn: () => unknown): boolean {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}

test("toInstant: string / number / Date 三种来源产出同形 ISO instant", () => {
  const cases = [
    { source: "string", value: INSTANT, expected: INSTANT },
    { source: "number", value: Date.UTC(2026, 11, 2, 9, 41, 23, 456), expected: INSTANT },
    { source: "Date", value: new Date(INSTANT), expected: INSTANT },
    { source: "date-only string", value: "2026-12-02", expected: "2026-12-02T00:00:00.000Z" },
  ] as const;
  for (const { source, value, expected } of cases) {
    const actual = toInstant(value);
    assert.equal(actual, expected, `${source} 应归一成 UTC instant`);
    assert.ok(isInstant(actual), `${source} 必须同形: ${actual}`);
    assert.equal(toInstant(actual), actual, `${source} 归一化需幂等`);
  }
});

test("toInstant: 非法输入显式抛错，不静默编造时刻", () => {
  const cases = [
    { source: "empty string", value: "" },
    { source: "garbage string", value: "not-a-date" },
    { source: "NaN", value: NaN },
    { source: "Infinity", value: Infinity },
    { source: "Invalid Date", value: new Date("nope") },
  ] as const;
  for (const { source, value } of cases) {
    assert.ok(throws(() => toInstant(value)), `${source} 应抛错`);
  }
});

test("formatInstant: 只产 YYYY-MM-DD HH:mm 展示串，不能回流成 instant", () => {
  const cases = [
    { instant: INSTANT, display: "2026-12-02 09:41" },
    { instant: "2026-12-31T23:59:59.999Z", display: "2026-12-31 23:59" },
    { instant: "2026-01-01T00:00:00.000Z", display: "2026-01-01 00:00" },
  ] as const;
  for (const { instant, display } of cases) {
    const shown = formatInstant(instant);
    assert.equal(shown, display);
    assert.ok(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/.test(shown), `${shown} 应是纯展示形状`);
    assert.ok(!isInstant(shown), "展示串不是 instant，不能作为过滤事实");
    assert.ok(!shown.includes("今天") && !shown.includes("昨天"), "展示串不含旧的过滤文案");
  }
});

test("formatInstant 不参与过滤：live 行按 instant 命中，不按展示串命中", () => {
  const now = new Date("2026-12-02T12:00:00.000Z");
  // 同一时刻 "2026-12-02 09:41" 的展示串不决定结果；决定权只在 occurredAt。
  const cases = [
    { instant: "2026-12-02T09:41:00.000Z", range: "today" as const, expected: true },
    { instant: "2026-12-02T09:41:00.000Z", range: "older" as const, expected: false },
    { instant: "2026-12-01T09:41:00.000Z", range: "today" as const, expected: false },
    { instant: "2026-12-01T09:41:00.000Z", range: "older" as const, expected: true },
  ];
  for (const { instant, range, expected } of cases) {
    assert.equal(inRange(instant, range, now), expected, `${instant} / ${range}`);
    assert.equal(formatInstant(instant).slice(11), "09:41", "同一时刻展示串相同但过滤结果不同");
  }
});

test("inRange: 注入 now 按 UTC 日历日命中 today / older / all，含跨日边界", () => {
  const now = new Date("2026-12-02T12:00:00.000Z");
  const cases = [
    { at: "2026-12-02T00:00:00.000Z", range: "today" as const, expected: true, note: "当天零点" },
    { at: "2026-12-02T23:59:59.999Z", range: "today" as const, expected: true, note: "当天末尾（晚于 now 仍属今天）" },
    { at: "2026-12-01T23:59:59.999Z", range: "today" as const, expected: false, note: "跨日前一毫秒" },
    { at: "2026-12-01T23:59:59.999Z", range: "older" as const, expected: true, note: "跨日前一毫秒" },
    { at: "2026-12-02T00:00:00.000Z", range: "older" as const, expected: false, note: "跨日零点" },
    { at: "2026-12-03T00:00:00.000Z", range: "today" as const, expected: false, note: "跨日后一天" },
    { at: "2026-12-03T00:00:00.000Z", range: "older" as const, expected: true, note: "跨日后一天" },
    { at: "2026-11-24T09:00:00.000Z", range: "older" as const, expected: true, note: "更早日期" },
    { at: "2026-11-24T09:00:00.000Z", range: "all" as const, expected: true, note: "all 恒真" },
    { at: "2026-12-02T09:41:00.000Z", range: "all" as const, expected: true, note: "all 恒真" },
  ];
  for (const { at, range, expected, note } of cases) {
    assert.equal(inRange(at, range, now), expected, `${at} / ${range} / ${note}`);
  }
});

test("formatAuditCsv: 列头与 auditHeaders() 一致，时间列保留完整 instant", () => {
  const events: AuditEvent[] = [
    { id: "e1", occurredAt: INSTANT, event: "login", actor: "林知远", ip: "10.0.2.31", result: "success" },
    { id: "e2", occurredAt: "2026-12-01T16:40:00.123Z", event: "role", actor: "陈舒", ip: "10.0.2.44", result: "failure" },
  ];
  const lines = formatAuditCsv(events).split("\n");
  assert.equal(lines.length, events.length + 1);
  assert.equal(lines[0], auditHeaders().join(","));
  assert.equal(lines[0], "时间,事件,操作者,来源 IP,结果");

  for (let i = 0; i < events.length; i++) {
    const cells = lines[i + 1].split(",");
    assert.equal(cells.length, auditHeaders().length, `第 ${i + 1} 行列数`);
    assert.equal(cells[0], events[i].occurredAt, "CSV 不得用展示串替换 instant");
    assert.ok(isInstant(cells[0]), "CSV 时间列必须是 ISO instant");
    assert.ok(!cells[0].includes(" "), "CSV 时间列不得是 YYYY-MM-DD HH:mm");
  }
  assert.ok(lines[1].includes(INSTANT), "秒 / 毫秒 / Z 不得丢失");
  assert.ok(lines[2].includes("2026-12-01T16:40:00.123Z"), "第二行同样保留精度");
});

test("formatAuditCsv: result 映射成中文，空集合只输出列头", () => {
  const base: AuditEvent = {
    id: "e", occurredAt: INSTANT, event: "login", actor: "林知远", ip: "10.0.2.31", result: "success",
  };
  const cases = [
    { result: "success" as const, label: "成功" },
    { result: "failure" as const, label: "失败" },
  ];
  for (const { result, label } of cases) {
    const row = formatAuditCsv([{ ...base, result }]).split("\n")[1].split(",");
    assert.equal(row[4], label, `${result} 映射`);
    assert.equal(row.length, auditHeaders().length);
  }
  assert.equal(formatAuditCsv([]), auditHeaders().join(","), "空集合无数据行");
});

test("filterAuditEvents: 类型按稳定 code 过滤，翻译后的文案不参与匹配", () => {
  const events: AuditEvent[] = [
    { id: "login", occurredAt: "2026-12-02T09:00:00.000Z", event: "login", actor: "alice", ip: "10.0.0.1", result: "success" },
    { id: "role", occurredAt: "2026-12-02T10:00:00.000Z", event: "role", actor: "bob", ip: "10.0.0.2", result: "success" },
    { id: "password", occurredAt: "2026-12-01T10:00:00.000Z", event: "password", actor: "alice", ip: "10.0.0.3", result: "failure" },
  ];
  const now = new Date("2026-12-02T12:00:00.000Z");
  assert.deepEqual(
    filterAuditEvents(events, { actor: "", eventType: "login", range: "all" }, now).map((e) => e.id),
    ["login"],
  );
  assert.deepEqual(
    filterAuditEvents(events, { actor: "alice", eventType: "all", range: "today" }, now).map((e) => e.id),
    ["login"],
  );
  assert.deepEqual(
    filterAuditEvents(events, { actor: "", eventType: "all", range: "older" }, now).map((e) => e.id),
    ["password"],
  );
  // 每个下拉 code 都有自己的展示 key，且能过滤同 code 的事件；文案变化不影响匹配。
  for (const code of AUDIT_FILTER_CODES) {
    assert.ok(auditEventKey(code), `${code} 必须有展示 key`);
    const one: AuditEvent = { ...events[0], id: code, event: code };
    assert.deepEqual(
      filterAuditEvents([one], { actor: "", eventType: code, range: "all" }, now).map((e) => e.id),
      [code],
    );
  }
});

test("formatAuditCsv: 事件类型列展示翻译文案而非内部 code", () => {
  const event: AuditEvent = {
    id: "e", occurredAt: INSTANT, event: "login", actor: "alice", ip: "10.0.0.1", result: "success",
  };
  const row = formatAuditCsv([event]).split("\n")[1].split(",");
  assert.equal(row[1], "登录");
  assert.ok(!row.includes("login"), "内部 code 不进入导出文案");
});

test("auditRangeQuery: UTC 日边界与 inRange 语义一致", () => {
  const now = new Date("2026-12-07T09:25:00.000Z");
  assert.deepEqual(auditRangeQuery("all", now), {});
  assert.deepEqual(auditRangeQuery("today", now), { from: "2026-12-07T00:00:00.000Z" });
  assert.deepEqual(auditRangeQuery("older", now), { to: "2026-12-06T23:59:59.999Z" });
  assert.ok(inRange("2026-12-06T23:59:59.999Z", "older", now), "昨日末毫秒属于 older");
  assert.ok(!inRange("2026-12-07T00:00:00.000Z", "older", now), "今日零点不属于 older");
});

test("auditTypeFromAction: account.* 归入账号事件，其他分类优先级不变", () => {
  const cases: [string, string][] = [
    ["login", "login"],
    ["login.failure", "login"],
    ["auth.login", "login"],
    ["role.bind", "role"],
    ["group.role_binding", "role"],
    ["branding.publish", "branding"],
    ["user.password_changed", "password"],
    ["account.password_reset", "password"],
    ["account.verification_requested", "account"],
    ["account.verification_sent", "account"],
    ["account.email_verified_by_admin", "account"],
    ["user.create", "other"],
    ["terms.accepted", "other"],
  ];
  for (const [action, expected] of cases) {
    assert.equal(auditTypeFromAction(action), expected, `${action} 应归入 ${expected}`);
  }
});
