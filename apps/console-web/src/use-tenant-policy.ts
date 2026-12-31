// 策略页 React 适配：领域规则留在 tenant-policy 深模块，
// 读取 / 草稿 / 写 / 错误 / 来源 / 重试由 useDraftCollection 拥有。

import { useCallback, useRef } from "react";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import { policyDraftOf, policyConfigOf, validate, type AdvancedPolicyDraft, type PolicyDraft } from "./tenant-policy.ts";
import type { AuthPolicyDraft, LoginPolicyDraft, PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";
import { useDraftCollection } from "./use-draft-collection.ts";

type PolicyChange =
  | { section: "password"; patch: Partial<PasswordPolicyDraft> }
  | { section: "auth"; patch: Partial<AuthPolicyDraft> }
  | { section: "login"; patch: Partial<LoginPolicyDraft> }
  | { section: "advanced"; patch: Partial<AdvancedPolicyDraft> };

export interface TenantPolicyView {
  draft: PolicyDraft | null;
  loading: boolean;
  saving: boolean;
  error: string | null;
  updatePassword: (patch: Partial<PasswordPolicyDraft>) => void;
  updateAuth: (patch: Partial<AuthPolicyDraft>) => void;
  updateLogin: (patch: Partial<LoginPolicyDraft>) => void;
  updateAdvanced: (patch: Partial<AdvancedPolicyDraft>) => void;
  reload: () => Promise<void>;
  save: () => Promise<boolean>;
}

export function useTenantPolicy(): TenantPolicyView {
  const { write } = useConsole();
  const writeRef = useRef(write);
  writeRef.current = write;
  const view = useDraftCollection<PolicyDraft, TenantConfig, PolicyChange>({
    collection: "policies",
    load: () => api.loadOwnTenantConfig(),
    project: policyDraftOf,
    patch: (draft, change) => {
      const { section, patch } = change as PolicyChange;
      return { ...draft, [section]: { ...draft[section], ...patch } } as PolicyDraft;
    },
    validate,
    write: async (draft, server) => {
      const result = await writeRef.current("POLICY_SAVE", { config: policyConfigOf(server, draft) });
      return result.ok ? { ...result, value: result.value as TenantConfig } : result;
    },
  });

  return {
    draft: view.draft,
    loading: view.loading,
    saving: view.saving,
    error: view.error,
    updatePassword: useCallback((patch) => view.update({ section: "password", patch }), [view]),
    updateAuth: useCallback((patch) => view.update({ section: "auth", patch }), [view]),
    updateLogin: useCallback((patch) => view.update({ section: "login", patch }), [view]),
    updateAdvanced: useCallback((patch) => view.update({ section: "advanced", patch }), [view]),
    reload: view.reload,
    save: view.save,
  };
}
