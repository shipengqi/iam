import { t } from "./i18n/index.ts";
// 品牌页 React 适配：字段白名单、校验与 dirty 判定留在 branding-editor 深模块，
// 读取 / 草稿 / 写 / 发布 / 错误 / 来源 / 重试由 useDraftCollection 拥有。

import { useCallback, useMemo, useRef } from "react";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import { createBrandingEditor, type BrandingFields } from "./branding-editor.ts";
import type { Branding } from "./data.ts";
import type { WriteResult } from "./write-ports.ts";
import { useDraftCollection } from "./use-draft-collection.ts";

const accepted = (value: unknown): WriteResult => ({
  ok: true, code: "BRANDING.OK", message: "", value, credential: null,
});

export interface BrandingEditorView {
  draft: Branding | null;
  dirty: boolean;
  loading: boolean;
  saving: boolean;
  publishing: boolean;
  error: string | null;
  update: (patch: Partial<BrandingFields>) => void;
  save: () => Promise<boolean>;
  publish: () => Promise<boolean>;
  reload: () => void;
}

export function useBranding(): BrandingEditorView {
  const { updateBranding, publishBranding } = useConsole();
  const editor = useMemo(() => createBrandingEditor(), []);
  const saveRef = useRef(updateBranding);
  saveRef.current = updateBranding;
  const publishRef = useRef(publishBranding);
  publishRef.current = publishBranding;

  const view = useDraftCollection<Branding, Branding>({
    collection: "branding",
    // 品牌草稿与已发布配置同源于 admin API；公开登录页只读已发布列，草稿不泄露。
    load: () => api.loadBranding(),
    project: (server) => editor.normalize(server),
    patch: (draft, change) => editor.update(draft, change as Partial<BrandingFields>),
    validate: (draft) => editor.validate(draft),
    write: async (draft) => {
      const result = await saveRef.current(draft);
      if (result.ok) return accepted(result.value);
      throw result;
    },
    publish: async () => {
      const result = await publishRef.current();
      if (result.ok) return accepted(result.value);
      throw result;
    },
    publishGuard: (draft, baseline) => editor.dirty(draft, baseline) ? t("branding.publishBlocked") : null,
    dirty: (draft, baseline) => editor.dirty(draft, baseline),
  });

  return {
    draft: view.draft,
    dirty: view.dirty,
    loading: view.loading,
    saving: view.saving,
    publishing: view.publishing,
    error: view.error,
    update: useCallback((patch) => view.update(patch), [view]),
    save: view.save,
    publish: view.publish,
    reload: () => { void view.reload(); },
  };
}
