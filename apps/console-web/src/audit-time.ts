// 审计事件 view-model 的唯一时间事实（C8）。
//
// 此前三个 adapter 各自把「服务端计算的时间」表述成互不相同的展示串：
//   - wire adapter：text(...).slice(0,16).replace("T"," ") → "2026-12-02 09:41"
//   - demo adapter："今天 09:14" / "昨天 16:40" / "11月24日"
//   - local-write adapter：new Date().toLocaleString("zh-CN", {hour12:false})
// 页面又拿展示文案里的「今天」当过滤依据，live 行永远匹配不上。
//
// 本 module 是「一个 instant 的一切消费方式」的唯一拥有者：
//   - toInstant：wire / demo / local-write 三个 adapter 把各自的时间来源归一化成同形 ISO instant；
//   - formatInstant：instant → 表格展示串（纯函数，绝不参与过滤/比较）；
//   - inRange：today / older / all 谓词，只比较 instant 的日历日，与展示文案无关；
//   - AUDIT_HEADERS + formatAuditCsv：表格列定义与导出，导出用完整 instant，格式化不丢精度。
// 视图模型只存 occurredAt；at 已删除，不再有「事实字段 + 展示串字段」双轨。
//
// 时区契约：occurredAt 是 UTC ISO instant；today 按 UTC 日历日比较。纯字符串运算，
// 不依赖运行环境本地时区，便于表驱动测试跨日边界。

import type { AuditEvent } from "./data.ts";

/** 规范化 ISO instant：Date.prototype.toISOString() 的形状（UTC、毫秒精度、Z 结尾）。 */
export type Instant = string;

const INSTANT_SHAPE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/**
 * 唯一归一化 seam：三个 adapter 都经此把各自的时间来源（wire 串 / demo 时刻 /
 * 本地时钟）产出同形 instant。无效值显式失败，绝不静默编造一个时刻。
 */
export function toInstant(value: string | number | Date): Instant {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`不是有效的时间事实: ${String(value)}`);
  }
  return date.toISOString();
}

/** 校验 instant 形状（供测试断言三 adapter 产出同形）。 */
export function isInstant(value: string): boolean {
  return INSTANT_SHAPE.test(value);
}

/** instant → 表格展示串。纯函数，只用于展示，绝不作为过滤/比较依据。 */
export function formatInstant(instant: Instant): string {
  return `${instant.slice(0, 10)} ${instant.slice(11, 16)}`;
}

export type AuditRange = "today" | "older" | "all";

/**
 * 时间范围谓词：只比较 instant 的 UTC 日历日，与展示串（"今天" 等）无关。
 * now 可注入以便表驱动测试跨日边界；默认取系统时钟。older = 不是今天（与旧筛选语义一致）。
 */
export function inRange(instant: Instant, range: AuditRange, now: Date = new Date()): boolean {
  if (range === "all") return true;
  const isToday = instant.slice(0, 10) === now.toISOString().slice(0, 10);
  return range === "today" ? isToday : !isToday;
}

/** 审计表格列标题：表格表头与 CSV 导出共用同一定义，避免两处各自决定「哪些字段」。 */
export const AUDIT_HEADERS = ["时间", "事件", "操作者", "来源 IP", "结果"] as const;

/**
 * 导出用完整 occurredAt（含秒 / 毫秒 / Z），不经过 formatInstant 截断，
 * 保证「格式化不丢失时间精度」。列顺序与 AUDIT_HEADERS 一一对应。
 */
export function formatAuditCsv(events: readonly AuditEvent[]): string {
  return [
    AUDIT_HEADERS.join(","),
    ...events.map((event) => [
      event.occurredAt,
      event.event,
      event.actor,
      event.ip,
      event.result === "success" ? "成功" : "失败",
    ].join(",")),
  ].join("\n");
}
