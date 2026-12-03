import { t } from "./i18n/index.ts";
// 品牌页的 React 适配：只把服务端快照、草稿状态与两个写动作接起来。
// 字段规则与 dirty 判定属于 branding-editor；这里不重复实现任何品牌领域知识。

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useConsole } from "./store.tsx";
import { createBrandingEditor, type BrandingFields } from "./branding-editor.ts";
import type { Branding } from "./data.ts";
import type { WriteResult } from "./write-ports.ts";

function messageOf(result: WriteResult): string {
  return result.ok ? "" : result.message;
}

export interface BrandingEditorView {
  draft: Branding | null;
  dirty: boolean;
  saving: boolean;
  publishing: boolean;
  error: string | null;
  update: (patch: Partial<BrandingFields>) => void;
  save: () => Promise<boolean>;
  publish: () => Promise<boolean>;
  reload: () => void;
}

export function useBranding(): BrandingEditorView {
  const { data, retryCollections, updateBranding, publishBranding } = useConsole();
  const editor = useMemo(() => createBrandingEditor(), []);
  const saveRef = useRef(updateBranding);
  saveRef.current = updateBranding;
  const publishRef = useRef(publishBranding);
  publishRef.current = publishBranding;

  const [draft, setDraft] = useState<Branding | null>(null);
  const [baseline, setBaseline] = useState<Branding | null>(null);
  const [saving, setSaving] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // 服务端快照是唯一的基线；保存/发布成功后写模块触发的 reload 会回到这里。
  const serverBrand = data.branding;
  useEffect(() => {
    const next = editor.normalize(serverBrand);
    setDraft(next);
    setBaseline(next);
    setError(null);
  }, [serverBrand, editor]);

  const update = useCallback((patch: Partial<BrandingFields>) => {
    setDraft((current) => (current ? editor.update(current, patch) : current));
  }, [editor]);

  const save = useCallback(async () => {
    if (!draft || saving) return false;
    const problem = editor.validate(draft);
    if (problem) {
      setError(problem);
      return false;
    }
    setSaving(true);
    setError(null);
    try {
      const result = await saveRef.current(draft);
      if (!result.ok) {
        setError(messageOf(result));
        return false;
      }
      const next = editor.normalize(result.value as Branding);
      setDraft(next);
      setBaseline(next);
      return true;
    } finally {
      setSaving(false);
    }
  }, [draft, editor, saving]);

  const publish = useCallback(async () => {
    if (!draft || publishing) return false;
    if (editor.dirty(draft, baseline ?? draft)) {
      setError(t("branding.publishBlocked"));
      return false;
    }
    setPublishing(true);
    setError(null);
    try {
      const result = await publishRef.current();
      if (!result.ok) {
        setError(messageOf(result));
        return false;
      }
      const next = editor.normalize(result.value as Branding);
      setDraft(next);
      setBaseline(next);
      return true;
    } finally {
      setPublishing(false);
    }
  }, [draft, baseline, editor, publishing]);

  const reload = useCallback(() => {
    retryCollections(["branding"]);
  }, [retryCollections]);

  return {
    draft,
    dirty: draft && baseline ? editor.dirty(draft, baseline) : false,
    saving,
    publishing,
    error,
    update,
    save,
    publish,
    reload,
  };
}
