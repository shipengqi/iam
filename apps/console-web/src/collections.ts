import { t } from "./i18n/index.ts";
// 页面数据依赖的纯 seam：页面只声明要哪些集合，错误按集合归属，重试一次覆盖全部声明。
// 不持有 React 状态，也不读全局 error；store 是唯一的 adapter。

import type { ConsoleError } from "./console-error.ts";
import type { LoadErrors, LoadedCollection } from "./origins.ts";

/** 页面可见的错误视图：只含自己声明的集合，每个集合保留自己的错误。 */
export type CollectionErrors = Partial<Record<LoadedCollection, ConsoleError>>;

/** 全部集合的单一声明：顺序即全量加载顺序，新增成员由 Record 强制补齐文案。 */
const COLLECTION_LABELS: Record<LoadedCollection, string> = {
  orgs: "nav.orgs", users: "nav.users", permissions: "nav.permissions",
  providers: "nav.identity", scimTokens: "SCIM Token", webhooks: "integrations.webhook", apps: "nav.apps", branding: "nav.branding", audit: "nav.audit", activities: "overview.recentActivity", pending: "overview.pending", roles: "nav.roles",
  policies: "nav.policies", abac: "abac.title", orgMfa: "orgs.mfaTitle",
};

export function declaredErrors(errors: LoadErrors, collections: readonly LoadedCollection[]): CollectionErrors {
  const view: CollectionErrors = {};
  for (const collection of collections) {
    const error = errors[collection];
    if (error) view[collection] = error;
  }
  return view;
}

/** ErrorState 用的集合展示名；翻译在调用时完成，语言切换后即时生效。 */
export function collectionLabel(collection: LoadedCollection): string {
  const key = COLLECTION_LABELS[collection];
  return key === "SCIM Token" ? key : t(key);
}
