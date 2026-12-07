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
  providers: "nav.identity", scimTokens: "SCIM Token", webhooks: "integrations.webhook", apps: "nav.apps", branding: "nav.branding", audit: "nav.audit", roles: "nav.roles",
  policies: "nav.policies", abac: "abac.title", orgMfa: "orgs.mfaTitle",
};

/** 有加载器的全部集合；重试计划为空时表示写路径触发的全量重载。 */
export const ALL_COLLECTIONS: readonly LoadedCollection[] = Object.keys(COLLECTION_LABELS) as LoadedCollection[];

export function declaredErrors(errors: LoadErrors, collections: readonly LoadedCollection[]): CollectionErrors {
  const view: CollectionErrors = {};
  for (const collection of collections) {
    const error = errors[collection];
    if (error) view[collection] = error;
  }
  return view;
}

export interface RetryState {
  /** 每次 retry / invalidate 只递增一次；一次加载内部不再重复触发 effect。 */
  attempt: number;
  /** 待重试集合；空 = 全量。多次声明合并，不互相覆盖。 */
  targets: readonly LoadedCollection[];
}

export type RetryAction =
  | { kind: "retry"; collections: readonly LoadedCollection[] }
  | { kind: "load" }
  | { kind: "invalidate" };

export const initialRetryState: RetryState = { attempt: 0, targets: [] };

export function retryReducer(state: RetryState, action: RetryAction): RetryState {
  switch (action.kind) {
    case "retry": {
      const targets = [...new Set([...state.targets, ...action.collections])];
      return { attempt: state.attempt + 1, targets };
    }
    case "load":
      return { ...state, targets: [] };
    case "invalidate":
      return { attempt: state.attempt + 1, targets: [] };
  }
}

/** 本次加载真正要覆盖的集合。声明 N 个就得到 N 个目标，而不是最后一个。 */
export function loadPlan(state: RetryState): readonly LoadedCollection[] {
  return state.targets.length ? state.targets : ALL_COLLECTIONS;
}

/** ErrorState 用的集合展示名；翻译在调用时完成，语言切换后即时生效。 */
export function collectionLabel(collection: LoadedCollection): string {
  const key = COLLECTION_LABELS[collection];
  return key === "SCIM Token" ? key : t(key);
}
