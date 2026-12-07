import { t } from "./i18n/index.ts";
// 审计事件 view-model 的唯一时间事实（C8）。
//
// 时间归一、展示、筛选与 CSV 导出共用 UTC ISO instant。
// 展示串不能参与过滤或比较；导出保留完整的秒与毫秒精度。
//
// 时区契约：occurredAt 是 UTC ISO instant；today 按 UTC 日历日比较。纯字符串运算，
// 不依赖运行环境本地时区，便于表驱动测试跨日边界。

import type { AuditEvent, AuditEventType } from "./data.ts";
import type { MessageKey } from "./i18n/messages.ts";

/** 规范化 ISO instant：Date.prototype.toISOString() 的形状（UTC、毫秒精度、Z 结尾）。 */
export type Instant = string;

const INSTANT_SHAPE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/**
 * 时间来源（服务端字符串、数字、Date）统一产出 ISO instant。无效值显式失败，绝不静默编造一个时刻。
 */
export function toInstant(value: string | number | Date): Instant {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(t("error.invalidInstant", { value: String(value) }));
  }
  return date.toISOString();
}

/** 校验 instant 形状（供调用方验证时间格式）。 */
export function isInstant(value: string): boolean {
  return INSTANT_SHAPE.test(value);
}

/** instant → 表格展示串。纯函数，只用于展示，绝不作为过滤/比较依据。 */
export function formatInstant(instant: Instant): string {
  return `${instant.slice(0, 10)} ${instant.slice(11, 16)}`;
}

export type AuditRange = "today" | "older" | "all";

/**
 * 时间范围谓词：只比较 instant 的 UTC 日历日，与展示串（今天等文案）无关。
 * now 可注入以便表驱动测试跨日边界；默认取系统时钟。older = 不是今天（与旧筛选语义一致）。
 */
export function inRange(instant: Instant, range: AuditRange, now: Date = new Date()): boolean {
  if (range === "all") return true;
  const isToday = instant.slice(0, 10) === now.toISOString().slice(0, 10);
  return range === "today" ? isToday : !isToday;
}

/**
 * AuditRange → 后端 UTC 时间边界，供列表查询下推使用。
 * today 从今日 00:00:00.000Z 起；older 截止到昨日 23:59:59.999Z，
 * 与 inRange 的 UTC 日历日语义一致（不把今日 00:00 算进 older）。
 */
export function auditRangeQuery(range: AuditRange, now: Date = new Date()): { from?: string; to?: string } {
  if (range === "all") return {};
  const dayStart = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  if (range === "today") return { from: new Date(dayStart).toISOString() };
  return { to: new Date(dayStart - 1).toISOString() };
}

/**
 * 后端 action code → 前端展示类型的唯一映射。
 * 审计行只带稳定的 action code；分类规则在这里定义一次，wire adapter 与页面共用。
 * 未知 code 一律落到 other，绝不猜测业务含义。
 */
export function auditTypeFromAction(action: string): AuditEventType {
  const code = action.toLowerCase();
  if (code === "login" || code.startsWith("login.") || code.endsWith(".login") || code.includes("auth.login")) return "login";
  if (code.startsWith("role.") || code.startsWith("group.") || code.includes(".role") || code.includes("binding")) return "role";
  if (code.startsWith("branding.") || code.includes(".branding")) return "branding";
  if (code.startsWith("password.") || code.includes(".password") || code.includes("account.password")) return "password";
  if (code.startsWith("account.") || code.includes(".account")) return "account";
  return "other";
}

/** 类型 code → i18n key 的唯一映射。code 用于过滤，文案只在渲染期派生。 */
const AUDIT_EVENT_LABELS = {
  login: "audit.loginEvent",
  role: "nav.roles",
  branding: "branding.publish",
  password: "users.password",
  account: "audit.accountEvent",
  other: "audit.eventOther",
} as const satisfies Record<AuditEventType, MessageKey>;

/** 过滤器只暴露有真实事件来源的类型；other 仅用于展示未知事件。 */
export const AUDIT_FILTER_CODES = ["login", "role", "branding", "password", "account"] as const satisfies readonly AuditEventType[];

export function auditEventKey(type: AuditEventType): MessageKey {
  return AUDIT_EVENT_LABELS[type];
}

export interface AuditFilter {
  actor: string;
  eventType: AuditEventType | "all";
  range: AuditRange;
}

/** 审计页唯一的事件过滤规则：类型按稳定 code 比较，时间只按 instant。 */
export function filterAuditEvents(
  events: readonly AuditEvent[],
  filter: AuditFilter,
  now: Date = new Date(),
): AuditEvent[] {
  return events.filter((event) => {
    if (filter.actor && !event.actor.includes(filter.actor)) return false;
    if (filter.eventType !== "all" && event.event !== filter.eventType) return false;
    return inRange(event.occurredAt, filter.range, now);
  });
}

/** 审计表格列标题：表格表头与 CSV 导出共用同一定义，避免两处各自决定「哪些字段」。 */
export function auditHeaders(): string[] {
  return [t("audit.time"), t("audit.event"), t("audit.actor"), t("audit.sourceIp"), t("audit.result")];
}

/**
 * 导出用完整 occurredAt（含秒 / 毫秒 / Z），不经过 formatInstant 截断，
 * 保证「格式化不丢失时间精度」。列顺序与 AUDIT_HEADERS 一一对应。
 */
export function formatAuditCsv(events: readonly AuditEvent[]): string {
  return [
    auditHeaders().join(","),
    ...events.map((event) => [
      event.occurredAt,
      t(AUDIT_EVENT_LABELS[event.event]),
      event.actor,
      event.ip,
      event.result === "success" ? t("audit.success") : t("audit.failed"),
    ].join(",")),
  ].join("\n");
}
