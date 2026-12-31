// 应用品牌编辑：只有这一份预览实现，复用 @iam/ui/branding-view。
// 合并后的完整配置由服务端返回，组件不自行叠加租户与应用设置。

import { useMemo, useState } from "react";
import { t } from "./i18n/index.ts";
import { BrandingView } from "@iam/ui/branding-view";
import { DEFAULT_LOCALE } from "@iam/ui";
import { useAppBranding } from "./use-app-branding.ts";
import { ConfirmDialog, LoadingRows, Modal, PendingButton } from "./components.tsx";
import { createAppBrandingEditor, DESC_MAX, HEADLINE_MAX } from "./app-branding-editor.ts";
import type { AppBrandingOverlay, AppItem } from "./data.ts";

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
  const state = useAppBranding(app.id);
  const { view, error, saving, publishing, dirty, update, save } = state;
  const draft = state.draft ?? {};
  const [confirming, setConfirming] = useState(false);

  const locales = useMemo(
    () => editor.copyLocales(draft, view?.resolved.locale ?? [DEFAULT_LOCALE]),
    [draft, view],
  );
  const assetDomains = [assetHost(draft.logoUrl), assetHost(draft.faviconUrl)].filter(Boolean);
  const verified = assetDomains.some((host) => (view?.verifiedDomains ?? []).includes(host));
  async function publish(): Promise<void> {
    setConfirming(false);
    await state.publish();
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
      {state.loading ? <LoadingRows columns={2} /> : view ? (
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
                      onChange={(event) => update(editor.setCopy(draft, tag, { headline: event.target.value }))}
                    />
                  </label>
                  <label><span>{t("branding.copyDesc")}</span>
                    <textarea rows={2} maxLength={DESC_MAX}
                      value={draft.login?.copy?.[tag]?.desc ?? ""}
                      onChange={(event) => update(editor.setCopy(draft, tag, { desc: event.target.value }))}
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
      ) : null}
      {confirming ? (
        <ConfirmDialog title={t("appBranding.publish")} description={t("appBranding.confirmPublish")}
          onClose={() => setConfirming(false)} onConfirm={() => void publish()} />
      ) : null}
    </Modal>
  );
}
