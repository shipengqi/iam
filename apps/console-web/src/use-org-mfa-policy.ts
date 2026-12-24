// 组织 MFA 策略 React 适配：归一、因子切换与校验都在 spec 里，
// 读取 / 草稿 / 写 / 错误 / 来源 / 重试由 useDraftCollection 拥有。

import { useCallback, useRef } from "react";
import { t } from "./i18n/index.ts";
import { api, type OrgMFAPolicy } from "./api.ts";
import type { DataOrigin } from "./data.ts";
import { MFA_FACTORS, type MfaFactor } from "./tenant-config.ts";
import { useConsole } from "./store.tsx";
import type { WriteResult } from "./write-ports.ts";
import { useDraftCollection } from "./use-draft-collection.ts";
import type { CollectionErrors } from "./collections.ts";

type FactorChange = { kind: "patch"; patch: Partial<OrgMFAPolicy> } | { kind: "toggle"; factor: MfaFactor };

function normalize(raw: OrgMFAPolicy): OrgMFAPolicy {
  const factors = MFA_FACTORS.filter((factor) => raw.allowed_factors?.includes(factor));
  return {
    require_mfa: raw.require_mfa === true,
    allowed_factors: factors.length ? factors : [...MFA_FACTORS],
  };
}

export interface OrgMfaView {
  draft: OrgMFAPolicy | null;
  /** 只有真正读到当前组织的策略才是 live；其余状态不允许保存。 */
  origin: DataOrigin;
  loading: boolean;
  saving: boolean;
  error: string | null;
  /** 与全局集合同形状的按集合错误，供页面用 CollectionErrors 统一展示。 */
  errors: CollectionErrors;
  retry: () => void;
  reload: () => Promise<void>;
  save: () => Promise<boolean>;
  update: (patch: Partial<OrgMFAPolicy>) => void;
  toggleFactor: (factor: MfaFactor) => void;
}

export function useOrgMfaPolicy(orgID: string | null): OrgMfaView {
  const { write } = useConsole();
  const writeRef = useRef(write);
  writeRef.current = write;

  const view = useDraftCollection<OrgMFAPolicy, OrgMFAPolicy>({
    collection: "orgMfa",
    load: () => (orgID ? api.loadOrgMFAPolicy(orgID) : Promise.resolve(null)),
    project: normalize,
    patch: (draft, change) => {
      const input = change as FactorChange;
      if (input.kind === "patch") return { ...draft, ...input.patch };
      const set = new Set(draft.allowed_factors);
      if (set.has(input.factor)) set.delete(input.factor);
      else set.add(input.factor);
      const factors = MFA_FACTORS.filter((item) => set.has(item));
      return factors.length ? { ...draft, allowed_factors: factors } : draft;
    },
    validate: (draft) => draft.allowed_factors.length ? null : t("policies.error.mfaMethodsEmpty"),
    write: async (draft) => {
      if (!orgID) throw new Error("no org selected");
      const result: WriteResult = await writeRef.current("ORG_MFA_SAVE", { id: orgID, policy: draft });
      if (result.ok) return result;
      throw result;
    },
  }, orgID);

  return {
    draft: view.draft,
    origin: view.origin,
    loading: view.loading,
    saving: view.saving,
    error: view.error,
    errors: view.errors,
    retry: view.retry,
    reload: view.reload,
    save: view.save,
    update: useCallback((patch) => view.update({ kind: "patch", patch }), [view]),
    toggleFactor: useCallback((factor) => view.update({ kind: "toggle", factor }), [view]),
  };
}
