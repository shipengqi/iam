import { t } from "./i18n/index.ts";
// 集合来源判定与概览卡片视图模型。
// store 用 resolveOrigins 记录每个集合真实来源；页面按 overviewMetrics 逐卡标识，
// 加载失败时保留来源事实。

import type { ConsoleData, DataCollection, DataOrigin, DataOrigins } from "./data.ts";
import { toConsoleError } from "./console-error.ts";
import type { ConsoleError } from "./console-error.ts";

/** 一次加载真正涉及的集合。错误按集合归属，而不是全局第一个失败。 */
export type LoadedCollection =
  | "orgs" | "users" | "permissions" | "providers" | "scimTokens" | "webhooks" | "roles" | "apps" | "branding" | "audit" | "activities" | "pending"
  // 草稿集合：由 draft-collection module 装载，错误与来源仍按集合归属。
  | "policies" | "abac" | "orgMfa";
export type LoadErrors = Partial<Record<LoadedCollection, ConsoleError>>;

/** 每个失败集合保留自己的错误；成功集合不携带别人的错误。 */
export function resolveLoadErrors(results: OriginLoadResults): LoadErrors {
  const errors: LoadErrors = {};
  const add = (collection: LoadedCollection, result?: PromiseSettledResult<unknown>) => {
    if (result?.status === "rejected") {
      errors[collection] = toConsoleError(result.reason, `${collection.toUpperCase()}.LOAD_FAILED`);
    }
  };
  add("orgs", results.orgs);
  add("users", results.users);
  add("permissions", results.permissions);
  add("providers", results.providers);
  add("scimTokens", results.scimTokens);
  add("webhooks", results.webhooks);
  add("roles", results.roles);
  add("apps", results.apps);
  add("branding", results.branding);
  add("audit", results.audit);
  add("activities", results.activities);
  add("pending", results.pending);
  add("policies", results.policies);
  add("abac", results.abac);
  add("orgMfa", results.orgMfa);
  return errors;
}

/** 与 store 里各加载集合一一对应（RBAC roles/permissions 也已接后端）。 */
export interface OriginLoadResults {
  /** 每个字段可选：定向重试只带回目标集合的结算结果。 */
  orgs?: PromiseSettledResult<unknown>;
  users?: PromiseSettledResult<unknown>;
  providers?: PromiseSettledResult<unknown>;
  scimTokens?: PromiseSettledResult<unknown>;
  webhooks?: PromiseSettledResult<unknown>;
  permissions?: PromiseSettledResult<unknown>;
  roles?: PromiseSettledResult<unknown>;
  apps?: PromiseSettledResult<unknown>;
  branding?: PromiseSettledResult<unknown>;
  audit?: PromiseSettledResult<unknown>;
  activities?: PromiseSettledResult<unknown>;
  pending?: PromiseSettledResult<unknown>;
  policies?: PromiseSettledResult<unknown>;
  abac?: PromiseSettledResult<unknown>;
  orgMfa?: PromiseSettledResult<unknown>;
}

/** 只有真正拿到服务端数据的集合才标 live；失败时保留上一次来源（首次即 unavailable）。 */
export function resolveOrigins(current: DataOrigins, results: OriginLoadResults): DataOrigins {
  return {
    ...current,
    orgs: results.orgs?.status === "fulfilled" ? "live" : current.orgs,
    users: results.users?.status === "fulfilled" ? "live" : current.users,
    providers: results.providers?.status === "fulfilled" ? "live" : current.providers,
    scimTokens: results.scimTokens?.status === "fulfilled" ? "live" : current.scimTokens,
    webhooks: results.webhooks?.status === "fulfilled" ? "live" : current.webhooks,
    permissions: results.permissions?.status === "fulfilled" ? "live" : current.permissions,
    roles: results.roles?.status === "fulfilled" ? "live" : current.roles,
    audit: results.audit?.status === "fulfilled" ? "live" : current.audit,
    activities: results.activities?.status === "fulfilled" ? "live" : current.activities,
    pending: results.pending?.status === "fulfilled" ? "live" : current.pending,
    apps: results.apps?.status === "fulfilled" ? "live" : current.apps,
    branding: results.branding?.status === "fulfilled" ? "live" : current.branding,
    policies: results.policies?.status === "fulfilled" ? "live" : current.policies,
    abac: results.abac?.status === "fulfilled" ? "live" : current.abac,
    orgMfa: results.orgMfa?.status === "fulfilled" ? "live" : current.orgMfa,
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
    { label: t("nav.users"), value: data.users.length, origin: origins.users, collection: "users" },
    { label: t("nav.orgs"), value: data.orgs.length, origin: origins.orgs, collection: "orgs" },
    { label: t("nav.apps"), value: data.apps.length, origin: origins.apps, collection: "apps" },
    // 待办按真实条数求和，不是类别数；单条演示数据没有 count 时按一条计。
    { label: t("overview.pending"), value: data.pending.reduce((sum, item) => sum + (item.count ?? 1), 0), origin: origins.pending, collection: "pending" },
  ];
}

/** OriginBadge 的唯一文案来源：live 不标，unavailable 标「暂无数据」。 */
export function originLabel(origin: DataOrigin): string | null {
  return origin === "live" ? null : t("common.noData");
}
