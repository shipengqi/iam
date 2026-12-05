// 策略页 React 适配：领域规则留在 tenant-policy 深模块，
// 读取 / 草稿 / 写 / 错误 / 来源 / 重试由 useDraftCollection 拥有。

import { useCallback, useMemo, useRef } from "react";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import { createTenantPolicyModule, validate, type AdvancedPolicyDraft, type PolicyDraft } from "./tenant-policy.ts";
import type { AuthPolicyDraft, LoginPolicyDraft, PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";
import { useDraftCollection } from "./use-draft-collection.ts";

type PolicyChange =
  | { section: "password"; patch: Partial<PasswordPolicyDraft> }
  | { section: "auth"; patch: Partial<AuthPolicyDraft> }
  | { section: "login"; patch: Partial<LoginPolicyDraft> }
  | { section: "advanced"; patch: Partial<AdvancedPolicyDraft> };

const okResult = (value: unknown) => ({
  ok: true as const, mode: "live" as const, code: "POLICY_SAVE.OK",
  message: "", value, credential: null,
});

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
  const { savePolicies } = useConsole();
  const saveRef = useRef(savePolicies);
  saveRef.current = savePolicies;
  const editor = useMemo(() => createTenantPolicyModule({
    load: () => api.loadOwnTenantConfig(),
    save: async (config) => {
      const result = await saveRef.current(config);
      if (result.ok) return result.value as TenantConfig;
      throw result;
    },
  }), []);

  const view = useDraftCollection<PolicyDraft, PolicyDraft>({
    collection: "policies",
    load: () => editor.load(),
    project: (draft) => draft,
    patch: (draft, change) => {
      const { section, patch } = change as PolicyChange;
      return { ...draft, [section]: { ...draft[section], ...patch } } as PolicyDraft;
    },
    validate,
    write: async (draft) => okResult(await editor.save(draft)),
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
