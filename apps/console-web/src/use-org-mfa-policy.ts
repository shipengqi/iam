// 组织 MFA 策略的 React 适配：读取由 admin API 提供，写入走写意图。
// 页面只看到草稿与 loading/error，wire 形状收在此模块。

import { useCallback, useEffect, useState } from "react";
import { t } from "./i18n/index.ts";
import { api, type OrgMFAPolicy } from "./api.ts";
import { MFA_FACTORS, type MfaFactor } from "./tenant-config.ts";
import { useConsole } from "./store.tsx";

export interface OrgMfaView {
  draft: OrgMFAPolicy | null;
  loading: boolean;
  saving: boolean;
  error: string | null;
  reload: () => Promise<void>;
  save: () => Promise<boolean>;
  update: (patch: Partial<OrgMFAPolicy>) => void;
  toggleFactor: (factor: MfaFactor) => void;
}

function normalize(raw: OrgMFAPolicy): OrgMFAPolicy {
  const factors = MFA_FACTORS.filter((factor) => raw.allowed_factors?.includes(factor));
  return {
    require_mfa: raw.require_mfa === true,
    allowed_factors: factors.length ? factors : [...MFA_FACTORS],
  };
}

export function useOrgMfaPolicy(orgID: string | null): OrgMfaView {
  const { saveOrgMfaPolicy, notify } = useConsole();
  const [draft, setDraft] = useState<OrgMFAPolicy | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    if (!orgID) {
      setDraft(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setDraft(normalize(await api.loadOrgMFAPolicy(orgID)));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setLoading(false);
    }
  }, [orgID]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const update = useCallback((patch: Partial<OrgMFAPolicy>) => {
    setDraft((current) => (current ? { ...current, ...patch } : current));
  }, []);

  const toggleFactor = useCallback((factor: MfaFactor) => {
    setDraft((current) => {
      if (!current) return current;
      const set = new Set(current.allowed_factors);
      if (set.has(factor)) set.delete(factor);
      else set.add(factor);
      const factors = MFA_FACTORS.filter((item) => set.has(item));
      if (!factors.length) return current;
      return { ...current, allowed_factors: factors };
    });
  }, []);

  const save = useCallback(async () => {
    if (!orgID || !draft) return false;
    if (!draft.allowed_factors.length) {
      setError(t("policies.error.mfaMethodsEmpty"));
      return false;
    }
    setSaving(true);
    setError(null);
    try {
      const result = await saveOrgMfaPolicy(orgID, draft);
      if (!result.ok) {
        setError(result.message);
        return false;
      }
      notify(t("orgs.mfaSaved"), "success");
      return true;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      return false;
    } finally {
      setSaving(false);
    }
  }, [orgID, draft, saveOrgMfaPolicy, notify]);

  return { draft, loading, saving, error, reload, save, update, toggleFactor };
}
