// 概览「最近活动」的视图模型契约：只从真实审计事件派生，不合成、不猜语义。
// tone 必须只反映审计结果；text 必须保留后端 action code，缺字段才回落到类型标签。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuditEvent } from "./data.ts";
import { activityFromAuditEvent, recentActivities, RECENT_ACTIVITY_LIMIT } from "./recent-activity.ts";
import { auditEventKey } from "./audit-time.ts";
import { t } from "./i18n/index.ts";

function event(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    id: "e1",
    occurredAt: "2026-12-06T12:20:00.000Z",
    event: "login",
    action: "login",
    actor: "u-1",
    ip: "10.0.0.1",
    result: "success",
    ...overrides,
  };
}

test("TestActivityToneFollowsAuditResult: 成功=ok、失败=off，不按事件类型猜", () => {
  assert.equal(activityFromAuditEvent(event({ result: "success" })).tone, "ok");
  assert.equal(activityFromAuditEvent(event({ result: "failure" })).tone, "off");
  // 同一事件类型、不同结果，tone 必须跟着结果走。
  assert.equal(activityFromAuditEvent(event({ event: "account", action: "account.update", result: "failure" })).tone, "off");
});

test("TestActivityKeepsActionCodeAndInstant: 文本用后端 action code，时间原样透传", () => {
  const source = event({ action: "role.permission_granted", occurredAt: "2026-12-06T12:17:29.005Z" });
  const activity = activityFromAuditEvent(source);
  assert.equal(activity.text, "role.permission_granted");
  assert.equal(activity.occurredAt, "2026-12-06T12:17:29.005Z");
  assert.equal(activity.id, "e1");
});

test("TestActivityFallsBackToLocalizedType: 缺 action 时用事件类型标签，不编造动作", () => {
  const activity = activityFromAuditEvent(event({ action: "", event: "password" }));
  assert.equal(activity.text, t(auditEventKey("password")));
  assert.notEqual(activity.text, "");
});

test("TestRecentActivitiesSliceKeepsServerOrder: 只截取前 N 条，不重排不填充", () => {
  const events = Array.from({ length: RECENT_ACTIVITY_LIMIT + 4 }, (_, index) => event({
    id: `e${index}`, action: `action.${index}`, occurredAt: `2026-12-0${(index % 9) + 1}T00:00:00.000Z`,
  }));
  const activities = recentActivities(events);
  assert.equal(activities.length, RECENT_ACTIVITY_LIMIT);
  assert.deepEqual(activities.map((item) => item.id), events.slice(0, RECENT_ACTIVITY_LIMIT).map((item) => item.id));
  assert.deepEqual(recentActivities(events, 2).map((item) => item.id), ["e0", "e1"]);
  assert.deepEqual(recentActivities([], 3), []);
  assert.deepEqual(recentActivities(events, 0), []);
});
