import { t } from "./i18n/index.ts";
// 概览「待处理」的唯一视图模型：后端只给稳定 kind + 真实条数 + 最早时刻，
// 文案、动作与目标页在这里派生。未知的 kind 不猜文案、不编数据，直接丢弃；
// 词表是前后端共享的契约，新增类别必须同时在此登记。

import type { PageKey, PendingItem } from "./data.ts";
import { toInstant } from "./audit-time.ts";
import type { MessageKey } from "./i18n/messages.ts";

export const PENDING_KINDS = {
  deletionRequests: "deletion_requests",
  unconfirmedAuthenticators: "unconfirmed_authenticators",
} as const;

type PendingKind = (typeof PENDING_KINDS)[keyof typeof PENDING_KINDS];

/** kind → 文案与目标页。两个类别都落在用户页：那里有对应实体的列表。 */
const KIND_VIEWS: Record<PendingKind, { textKey: MessageKey; page: PageKey }> = {
  [PENDING_KINDS.deletionRequests]: { textKey: "overview.pendingDeletions", page: "users" },
  [PENDING_KINDS.unconfirmedAuthenticators]: { textKey: "overview.pendingAuthenticators", page: "users" },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

/** wire → 待办视图模型。空列表是真实答案（当前没有待办），不是「读不到」。 */
export function pendingItemsFromWire(raw: unknown): PendingItem[] {
  const rows = Array.isArray(raw) ? raw : [];
  const items: PendingItem[] = [];
  for (const row of rows) {
    if (!isRecord(row)) continue;
    const kind = String(row.kind ?? "");
    const view = KIND_VIEWS[kind as PendingKind];
    if (!view) continue;
    const count = Number(row.count ?? 0);
    // 条数必须是正整数；时刻必须可解析。任何一项不成立都不渲染这一行，
    // 免得把畸形事实包装成一条看似可信的待办。
    if (!Number.isFinite(count) || count <= 0) continue;
    const occurredAt = toInstant(String(row.earliest_at ?? ""));
    items.push({
      id: kind,
      text: t(view.textKey, { count }),
      occurredAt,
      action: t("overview.pendingView"),
      count,
      page: view.page,
    });
  }
  return items;
}
