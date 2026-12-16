// ABAC 策略 React 适配：领域规则留在 abac-policy，
// 读取 / 草稿 / 写 / 错误 / 来源 / 重试由 useDraftCollection 拥有。

import { useCallback, useRef } from "react";
import { api, type CollectionQuery } from "./api.ts";
import { emptyPage, pageQueryKey } from "./page-read.ts";
import { useConsoleActions } from "./store.tsx";
import type { ABACPolicy, ABACPolicyInput } from "./data.ts";
import type { WriteResult } from "./write-ports.ts";
import { useDraftCollection } from "./use-draft-collection.ts";

type Change =
  | { op: "create"; input: ABACPolicyInput }
  | { op: "save"; id: string; input: ABACPolicyInput }
  | { op: "remove"; id: string };

export interface ABACView {
  policies: ABACPolicy[];
  total: number;
  loading: boolean;
  error: string | null;
  reload: () => Promise<void>;
  create: (input: ABACPolicyInput) => Promise<boolean>;
  save: (id: string, input: ABACPolicyInput) => Promise<boolean>;
  remove: (id: string) => Promise<boolean>;
}

export function useABACPolicies(query: CollectionQuery = {}): ABACView {
  const { createABAC, saveABAC, removeABAC } = useConsoleActions();
  const actions = useRef({ createABAC, saveABAC, removeABAC });
  actions.current = { createABAC, saveABAC, removeABAC };
  const queryKey = pageQueryKey(query);

  const view = useDraftCollection<Awaited<ReturnType<typeof api.loadABACPoliciesPage>>, Awaited<ReturnType<typeof api.loadABACPoliciesPage>>>({
    collection: "abac",
    load: () => api.loadABACPoliciesPage({ ...query, limit: 50 }),
    project: (page) => page,
    initialForSave: (operation) => (operation as Change)?.op === "create"
      ? { draft: emptyPage<ABACPolicy>(query), server: emptyPage<ABACPolicy>(query) } : null,
    // 列表本身不是本地草稿：服务端是权威，command 只作为 write 的参数载体。
    patch: (policies) => policies,
    write: async (_policies, _server, operation) => {
      const change = operation as Change;
      const { createABAC: create, saveABAC: save, removeABAC: remove } = actions.current;
      let result: WriteResult;
      if (change.op === "create") result = await create(change.input);
      else if (change.op === "save") result = await save(change.id, change.input);
      else result = await remove(change.id);
      if (result.ok) return result;
      throw result;
    },
  }, queryKey);

  return {
    policies: view.draft?.items ?? [],
    total: view.draft?.total ?? 0,
    loading: view.loading,
    error: view.error,
    reload: view.reload,
    create: useCallback((input) => view.save({ op: "create", input }), [view]),
    save: useCallback((id, input) => view.save({ op: "save", id, input }), [view]),
    remove: useCallback((id) => view.save({ op: "remove", id }), [view]),
  };
}
