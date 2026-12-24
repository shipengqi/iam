// 应用品牌编辑：只有这一份预览实现，复用 @iam/ui/branding-view。
// 合并后的完整配置由服务端返回，组件不自行叠加租户与应用设置。

import { useEffect, useMemo, useState } from "react";
import { t } from "./i18n/index.ts";
import { BrandingView } from "@iam/ui/branding-view";
import { DEFAULT_LOCALE } from "@iam/ui";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import { useWritePending } from "./write-pending.ts";
import { ConfirmDialog, LoadingRows, Modal, PendingButton } from "./components.tsx";
import { createAppBrandingEditor, DESC_MAX, HEADLINE_MAX } from "./app-branding-editor.ts";
import type { AppBrandingOverlay, AppBrandingView, AppItem } from "./data.ts";

const editor = createAppBrandingEditor();

function assetHost(url: string | undefined): string {
  if (!url || !url.startsWith("https://")) return "";
  try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
}

function hasOwnAppearance(overlay: AppBrandingOverlay): boolean {
  return Boolean(overlay.productName || overlay.logoUrl || overlay.faviconUrl || overlay.primaryColor ||
    Object.values(overlay.login?.copy ?? {}).some((entry) => entry.headline || entry.desc));
}

export function AppBrandingModal({ app, onClose }: { app: AppItem; onClose: () => void }) {
  const { write } = useConsole();
  const [view, setView] = useState<AppBrandingView | null>(null);
  const [draft, setDraft] = useState<AppBrandingOverlay>({});
  const [baseline, setBaseline] = useState<AppBrandingOverlay>({});
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const saving = useWritePending("APP_BRANDING_SAVE");
  const publishing = useWritePending("APP_BRANDING_PUBLISH");

  useEffect(() => {
    let active = true;
    void api.loadAppBranding(app.id).then((loaded) => {
      if (!active) return;
      setView(loaded);
      const normalized = editor.normalize(loaded);
      setDraft(normalized);
      setBaseline(normalized);
    }).catch((err: unknown) => {
      if (active) setError(err instanceof Error ? err.message : String(err));
    });
    return () => { active = false; };
  }, [app.id]);

  const locales = useMemo(
    () => editor.copyLocales(draft, view?.resolved.locale ?? [DEFAULT_LOCALE]),
    [draft, view],
  );
  const dirty = editor.dirty(draft, baseline);
  const assetDomains = [assetHost(draft.logoUrl), assetHost(draft.faviconUrl)].filter(Boolean);
  const verified = assetDomains.some((host) => (view?.verifiedDomains ?? []).includes(host));
  const update = (patch: Partial<AppBrandingOverlay>) => setDraft((current) => editor.update(current, patch));

  async function save(): Promise<boolean> {
    const invalid = editor.validate(draft);
    if (invalid) { setError(invalid); return false; }
    setError(null);
    const result = await write("APP_BRANDING_SAVE", { id: app.id, overlay: editor.overlayOf(draft) });
    if (!result.ok) { setError(result.message); return false; }
    const loaded = result.value as AppBrandingView;
    setView(loaded);
    const normalized = editor.normalize(loaded);
    setDraft(normalized);
    setBaseline(normalized);
    return true;
  }

  async function publish(): Promise<void> {
    setConfirming(false);
    setError(null);
    const result = await write("APP_BRANDING_PUBLISH", { id: app.id });
    if (!result.ok) { setError(result.message); return; }
    const loaded = result.value as AppBrandingView;
    setView(loaded);
    const normalized = editor.normalize(loaded);
    setDraft(normalized);
    setBaseline(normalized);
  }

  return (
    <Modal
      title={`${t("appBranding.edit")} · ${app.name}`}
      onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>{t("common.close")}</button>
        <PendingButton className="btn" pending={saving} busyLabel={t("common.saving")}
          disabled={!view || publishing || !dirty} onClick={() => void save()}>
          {t("appBranding.save")}
        </PendingButton>
        <PendingButton className="btn primary" pending={publishing} busyLabel={t("common.saving")}
          disabled={!view || saving || dirty} onClick={() => setConfirming(true)}>
          {t("appBranding.publish")}
        </PendingButton>
      </>}
    >
      <p className="small">{t("appBranding.hint")}</p>
      {error ? <p className="policy-error" role="alert">{error}</p> : null}
      {!view ? <LoadingRows columns={2} /> : (
        <>
          <p className="small">
            {t("appBranding.source")}：{hasOwnAppearance(view.overlay) ? t("appBranding.sourceApp") : t("appBranding.sourceTenant")}
            {" · "}{view.publishedAt ? t("appBranding.published") : t("appBranding.notPublished")}
            {verified ? <span className="pill">{t("appBranding.verifiedDomain")}</span> : null}
          </p>
          <div className="form-grid">
            <label><span>{t("branding.productName")}</span>
              <input value={draft.productName ?? ""} onChange={(event) => update({ productName: event.target.value })} />
            </label>
            <label><span>{t("branding.primaryColor")}</span>
              <input value={draft.primaryColor ?? ""} onChange={(event) => update({ primaryColor: event.target.value })} />
            </label>
            <label><span>{t("branding.logoUrl")}</span>
              <input value={draft.logoUrl ?? ""} onChange={(event) => update({ logoUrl: event.target.value })} />
            </label>
            <label><span>{t("branding.faviconUrl")}</span>
              <input value={draft.faviconUrl ?? ""} onChange={(event) => update({ faviconUrl: event.target.value })} />
            </label>
            <div className="full copy-editor">
              <div className="subtle">{t("branding.copyTitle")}</div>
              {locales.map((tag) => (
                <div className="copy-group" key={tag}>
                  <span className="copy-locale">{tag}</span>
                  <label><span>{t("branding.copyHeadline")}</span>
                    <textarea rows={2} maxLength={HEADLINE_MAX}
                      value={draft.login?.copy?.[tag]?.headline ?? ""}
                      onChange={(event) => setDraft((current) => editor.setCopy(current, tag, { headline: event.target.value }))}
                    />
                  </label>
                  <label><span>{t("branding.copyDesc")}</span>
                    <textarea rows={2} maxLength={DESC_MAX}
                      value={draft.login?.copy?.[tag]?.desc ?? ""}
                      onChange={(event) => setDraft((current) => editor.setCopy(current, tag, { desc: event.target.value }))}
                    />
                  </label>
                </div>
              ))}
            </div>
          </div>
          <p className="small">{t("appBranding.saveHint")}</p>
          <div className="subtle">{t("branding.previewLabel")}</div>
          <p className="small">{t("appBranding.previewHint")}</p>
          <div className="branding-preview-frame">
            <BrandingView brand={view.resolved} preview />
          </div>
        </>
      )}
      {confirming ? (
        <ConfirmDialog title={t("appBranding.publish")} description={t("appBranding.confirmPublish")}
          onClose={() => setConfirming(false)} onConfirm={() => void publish()} />
      ) : null}
    </Modal>
  );
}
