// 集合来源判定与概览卡片视图模型。
// store 用 resolveOrigins 记录每个集合真实来源；页面按 overviewMetrics 逐卡标识，
// 不让页脚一句「演示数据」替四张卡片背书。

import type { ConsoleData, DataCollection, DataOrigin, DataOrigins } from "./data.ts";

/** 与 store 里 Promise.allSettled 的四个可落地集合一一对应。 */
export interface OriginLoadResults {
  orgs: PromiseSettledResult<unknown>;
  users: PromiseSettledResult<unknown>;
  providers: PromiseSettledResult<unknown>;
  scimTokens: PromiseSettledResult<unknown>;
}

/** 只有真正拿到服务端数据的集合才标 live；失败时保留上一次来源（首次即 demo）。 */
export function resolveOrigins(current: DataOrigins, results: OriginLoadResults): DataOrigins {
  return {
    ...current,
    orgs: results.orgs.status === "fulfilled" ? "live" : current.orgs,
    users: results.users.status === "fulfilled" ? "live" : current.users,
    providers: results.providers.status === "fulfilled" ? "live" : current.providers,
    scimTokens: results.scimTokens.status === "fulfilled" ? "live" : current.scimTokens,
  };
}

export interface OverviewMetric {
  label: string;
  value: number;
  origin: DataOrigin;
  collection: DataCollection;
}

/** 四张概览卡片各自的来源，直接取自对应集合的 origins。 */
export function overviewMetrics(data: ConsoleData, origins: DataOrigins): OverviewMetric[] {
  return [
    { label: "用户", value: data.users.length, origin: origins.users, collection: "users" },
    { label: "组织", value: data.orgs.length, origin: origins.orgs, collection: "orgs" },
    { label: "应用", value: data.apps.length, origin: origins.apps, collection: "apps" },
    { label: "待处理", value: data.pending.length, origin: origins.pending, collection: "pending" },
  ];
}

/** OriginBadge 的唯一文案来源：live 不标，demo 显著标「演示数据」。 */
export function originLabel(origin: DataOrigin): string | null {
  return origin === "live" ? null : "演示数据";
}
