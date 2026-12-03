// 策略页的 React 适配：把 tenant-policy 深模块接到 console context。
// 组件只拿到草稿、加载/保存状态与三个动作，不接触 wire 形状或写意图。

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import { createTenantPolicyModule, type TenantPolicyEditor } from "./tenant-policy.ts";
import type { PasswordPolicyDraft, TenantConfig } from "./tenant-config.ts";

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export interface TenantPolicyView {
  draft: PasswordPolicyDraft | null;
  loading: boolean;
  saving: boolean;
  error: string | null;
  update: (patch: Partial<PasswordPolicyDraft>) => void;
  reload: () => Promise<void>;
  save: () => Promise<boolean>;
}

export function useTenantPolicy(): TenantPolicyView {
  const { savePolicies } = useConsole();

  // store 的动作身份随数据快照变化；用 ref 固定 editor 的生命周期，
  // 否则任意 notice / reload 都会重建 editor 并冲掉正在编辑的草稿。
  const saveRef = useRef(savePolicies);
  saveRef.current = savePolicies;

  const editor = useMemo<TenantPolicyEditor>(() => createTenantPolicyModule({
    load: () => api.loadOwnTenantConfig(),
    save: async (config: TenantConfig) => {
      const result = await saveRef.current(config);
      if (!result.ok) throw new Error(result.message);
      return result.value as TenantConfig;
    },
  }), []);

  const [draft, setDraft] = useState<PasswordPolicyDraft | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setDraft(await editor.loadPassword());
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setLoading(false);
    }
  }, [editor]);

  useEffect(() => { void reload(); }, [reload]);

  const update = useCallback((patch: Partial<PasswordPolicyDraft>) => {
    setDraft((current) => (current ? { ...current, ...patch } : current));
  }, []);

  const save = useCallback(async () => {
    if (!draft || saving) return false;
    setSaving(true);
    setError(null);
    try {
      setDraft(await editor.savePassword(draft));
      return true;
    } catch (reason) {
      setError(messageOf(reason));
      return false;
    } finally {
      setSaving(false);
    }
  }, [draft, editor, saving]);

  return { draft, loading, saving, error, update, reload, save };
}
