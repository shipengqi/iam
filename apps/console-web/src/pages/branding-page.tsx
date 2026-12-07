import { t } from "../i18n/index.ts";
// 品牌编辑与已发布登录页预览
import { useMemo, useState } from "react";
import { type ResolvedTheme } from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
import { LOGIN_PAGE_ERROR_KEYS, resolveLoginPage } from "../login-page-url.ts";
import { ConfirmDialog, LoadingRows, PageHead, Panel, PendingButton, RefreshHint } from "../components";
import { useConsole } from "../store";
import { createBrandingEditor } from "../branding-editor.ts";
import { useBranding } from "../use-branding.ts";

const brandEditor = createBrandingEditor();

type PreviewDevice = "desktop" | "mobile";

export function BrandingPage() {
  const { origins } = useConsole();
  const { draft, dirty, loading, saving, publishing, error, update, save, publish, reload } = useBranding();
  const locales = draft?.locale?.join(", ") ?? "";
  const [previewTheme, setPreviewTheme] = useState<ResolvedTheme>("light");
  const [previewDevice, setPreviewDevice] = useState<PreviewDevice>("desktop");
  const [confirming, setConfirming] = useState(false);
  // 部署期配置在挂载前已加载完成，一次解析即可；与 OIDC 登录共用 loginBase。
  const loginPage = useMemo(() => resolveLoginPage(), []);
  const openDisabledReason = !draft?.publishedAt
    ? t("branding.notPublishedHint")
    : dirty
      ? t("branding.openBlockedByDraft")
      : loginPage.ok ? "" : t(LOGIN_PAGE_ERROR_KEYS[loginPage.code]);

  return (
    <>
      <PageHead
        title={t("nav.branding")}
        subtitle={draft ? `草稿 v${draft.draftVersion} · ${draft.publishedAt ? `上次发布 ${draft.publishedAt.slice(0, 10)}` : t("branding.notPublished")}` : t("common.loading")}
        origin={origins.branding}
        actions={<>
          <RefreshHint visible={loading} />
          <button className="btn" onClick={reload} disabled={saving || publishing}>{t("common.reload")}</button>
          <PendingButton className="btn" onClick={() => void save()} pending={saving} busyLabel={t("common.saving")} disabled={!draft || publishing || !dirty}>{t("branding.saveDraft")}</PendingButton>
          <button className="btn primary" onClick={() => setConfirming(true)} disabled={!draft || saving || publishing || dirty}>{t("branding.publish")}</button>
        </>}
      />
      {error ? <p className="policy-error" role="alert">{error}</p> : null}
      <Panel title={t("branding.fields")} subtitle={t("branding.fieldsHint")}>
        <div className="panel-body">
          {!draft ? <LoadingRows columns={2} /> : (
            <div className="form-grid">
              <label><span>{t("branding.productName")}</span><input value={draft.productName} onChange={(event) => update({ productName: event.target.value })} /></label>
              <label><span>{t("orgs.name")}</span><input value={draft.organizationName ?? ""} onChange={(event) => update({ organizationName: event.target.value })} /></label>
              <label className="full"><span>{t("branding.copyright")}</span><input value={draft.copyright} onChange={(event) => update({ copyright: event.target.value })} /></label>
              <label><span>{t("branding.primaryColor")}</span><input value={draft.primaryColor} onChange={(event) => update({ primaryColor: event.target.value })} /></label>
              <div className="field-row" style={{ alignItems: "end" }}>
                <span className="login-mark" style={{ marginBottom: 0, background: draft.primaryColor }} />
              </div>
              <label><span>{t("branding.logoUrl")}</span><input value={draft.logoUrl ?? ""} placeholder="/logo.svg" onChange={(event) => update({ logoUrl: event.target.value })} /></label>
              <label><span>{t("branding.faviconUrl")}</span><input value={draft.faviconUrl ?? ""} placeholder="/favicon.ico" onChange={(event) => update({ faviconUrl: event.target.value })} /></label>
              <p className="small full">{t("branding.assetUrlHint")}</p>
              <label className="full"><span>{t("branding.locales")}</span><input value={locales} placeholder="zh-CN, en-US" onChange={(event) => update({ locale: brandEditor.parseLocales(event.target.value) })} /></label>
              <div className="full policy-flags">
                <label><input type="checkbox" checked={draft.login?.showRegister !== false} onChange={(event) => update({ login: { ...draft.login, showRegister: event.target.checked } })} /><span>{t("branding.showRegister")}</span></label>
                <label><input type="checkbox" checked={draft.login?.showForgotPassword !== false} onChange={(event) => update({ login: { ...draft.login, showForgotPassword: event.target.checked } })} /><span>{t("branding.showForgot")}</span></label>
              </div>
            </div>
          )}
        </div>
      </Panel>
      <section className="preview-section">
        <div className="preview-head">
          <div>
            <div className="subtle">{t("branding.previewLabel")}</div>
            <p className="small">{t("branding.previewHint")}</p>
          </div>
          <div className="preview-actions">
            <div className="segmented" role="group" aria-label={t("branding.previewLabel")}>
              <button type="button" className={previewDevice === "desktop" ? "active" : ""} onClick={() => setPreviewDevice("desktop")}>{t("branding.previewDesktop")}</button>
              <button type="button" className={previewDevice === "mobile" ? "active" : ""} onClick={() => setPreviewDevice("mobile")}>{t("branding.previewMobile")}</button>
            </div>
            {loginPage.ok && !openDisabledReason && !saving && !publishing ? (
              <a
                className="btn"
                href={loginPage.target.url}
                target="_blank"
                rel="noopener noreferrer"
                title={`打开 ${loginPage.target.host} 上当前租户的已发布登录页`}
              >{t("branding.openLoginPage")}</a>
            ) : (
              <button
                className="btn"
                disabled
                title={openDisabledReason || t("branding.savingOrPublishing")}
              >{t("branding.openLoginPage")}</button>
            )}
          </div>
        </div>
        <div className={`branding-preview-frame${previewDevice === "mobile" ? " mobile" : ""}`}>
          {draft ? (
            <BrandingView
              brand={draft}
              theme={previewTheme}
              preview
              onToggleTheme={() => setPreviewTheme((current) => current === "light" ? "dark" : "light")}
            />
          ) : <div style={{ padding: 16 }}><LoadingRows columns={3} /></div>}
        </div>
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t("branding.publish")}
          description={t("branding.confirmPublish")}
          onClose={() => setConfirming(false)}
          onConfirm={() => publish()}
        />
      ) : null}
      <p className="hint">{t("branding.draftHint")}</p>
    </>
  );
}
