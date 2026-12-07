import { t } from "./i18n/index.ts";
// 概览「最近活动」的唯一视图模型：只由真实审计事件派生，绝不合成事件。
//
// 三个字段各有唯一事实来源：text 用后端 action code（缺失时才回落到事件类型的
// 本地化标签），occurredAt 透传审计 instant，tone 只表达审计结果——不按事件类型
// 猜业务语义，否则「请求已受理」会被渲染成「审批通过」。

import type { Activity, AuditEvent } from "./data.ts";
import { auditEventKey } from "./audit-time.ts";

/** 概览面板的展示条数：够看出最近动向，又不至于变成第二张审计表。 */
export const RECENT_ACTIVITY_LIMIT = 6;

export function activityFromAuditEvent(event: AuditEvent): Activity {
  return {
    id: event.id,
    text: event.action?.trim() || t(auditEventKey(event.event)),
    occurredAt: event.occurredAt,
    tone: event.result === "success" ? "ok" : "off",
  };
}

/** 审计事件已按 id 降序（最新在前）；这里只截取前 limit 条，不重排、不填充。 */
export function recentActivities(
  events: readonly AuditEvent[],
  limit: number = RECENT_ACTIVITY_LIMIT,
): Activity[] {
  return events.slice(0, Math.max(0, limit)).map(activityFromAuditEvent);
}
