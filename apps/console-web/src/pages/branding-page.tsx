import { t } from "../i18n/index.ts";
// 品牌编辑与已发布登录页预览
import { useMemo, useState } from "react";
import { DEFAULT_LOCALE, LOCALE_LABELS, LOCALES, sharedMessage, type Locale, type ResolvedTheme } from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
import { hostedPageURL } from "@iam/sdk-js";
import { oidcConfig } from "../oidc.ts";
import { authenticationErrorKey } from "../console-error.ts";
import { ConfirmDialog, LoadingRows, PageHead, Panel, PendingButton, RefreshHint } from "../components";
import { useConsole } from "../store";
import { createBrandingEditor, DESC_MAX, HEADLINE_MAX } from "../branding-editor.ts";
import { useBranding } from "../use-branding.ts";

const brandEditor = createBrandingEditor();

type PreviewDevice = "desktop" | "mobile";

/** 占位文案展示默认标语；换行在输入框里没法预览，用空格代替。 */
function defaultCopy(locale: string, key: "brand.headline" | "brand.desc"): string {
  return sharedMessage(locale, key).replace(/\n/g, " ");
}

export function BrandingPage() {
  const { origins } = useConsole();
  const { draft, dirty, loading, saving, publishing, error, update, save, publish, reload } = useBranding();
  const [previewTheme, setPreviewTheme] = useState<ResolvedTheme>("light");
  const [previewDevice, setPreviewDevice] = useState<PreviewDevice>("desktop");
  const [previewLocale, setPreviewLocale] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  // 支持语言与默认语言是两个控件，但 wire 上仍是 locale 数组、首项为主语言。
  const supported = useMemo(() => (draft ? brandEditor.supportedLocales(draft) : []), [draft]);
  const primary = supported[0] ?? DEFAULT_LOCALE;
  const writeSupported = (tags: Locale[]) => {
    if (!draft) return;
    update({ locale: brandEditor.setSupported(draft, tags).locale });
  };
  const writePrimary = (tag: Locale) => {
    if (!draft) return;
    update({ locale: brandEditor.setPrimary(draft, tag).locale });
  };
  // 预览语言跟随主语言；用户手动切换后保持，直到该语言被移除。
  const copyLocales = useMemo(() => (draft ? brandEditor.copyLocales(draft) : []), [draft]);
  const activeLocale = previewLocale && copyLocales.includes(previewLocale) ? previewLocale : copyLocales[0] ?? DEFAULT_LOCALE;
  // 标语是 login 的一个子字段：草稿仍由 branding-editor 组装，页面只提交新的 login。
  const writeCopy = (tag: string, patch: { headline?: string; desc?: string }) => {
    if (!draft) return;
    update({ login: brandEditor.setCopy(draft, tag, patch).login });
  };
  // 部署期配置在挂载前已加载完成，一次解析即可；与 OIDC 登录共用 loginBase。
  const loginPage = useMemo(() => {
    const config = oidcConfig();
    try {
      const url = hostedPageURL({ loginBase: config.loginBase, tenantID: config.tenant }, "/login");
      return { url, host: new URL(url).host, error: null };
    } catch (error) {
      return { url: "", host: "", error: authenticationErrorKey(error) };
    }
  }, []);
  const openDisabledReason = !draft?.publishedAt
    ? t("branding.notPublishedHint")
    : dirty
      ? t("branding.openBlockedByDraft")
      : loginPage.error ? t(loginPage.error) : "";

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
              <div className="full locale-field">
                <div className="subtle">{t("branding.locales")}</div>
                <p className="small">{t("branding.localesHint")}</p>
                <div className="policy-flags">
                  {LOCALES.map((tag) => (
                    <label key={tag}>
                      <input
                        type="checkbox"
                        checked={supported.includes(tag)}
                        disabled={supported.length === 1 && supported.includes(tag)}
                        onChange={(event) => writeSupported(
                          event.target.checked ? [...supported, tag] : supported.filter((item) => item !== tag),
                        )}
                      />
                      <span>{LOCALE_LABELS[tag]}</span>
                    </label>
                  ))}
                </div>
                <label className="locale-default">
                  <span>{t("branding.defaultLocale")}</span>
                  <select value={primary} onChange={(event) => writePrimary(event.target.value as Locale)}>
                    {supported.map((tag) => <option key={tag} value={tag}>{LOCALE_LABELS[tag]}</option>)}
                  </select>
                </label>
              </div>
              <div className="full policy-flags">
                <label><input type="checkbox" checked={draft.login?.showRegister !== false} onChange={(event) => update({ login: { ...draft.login, showRegister: event.target.checked } })} /><span>{t("branding.showRegister")}</span></label>
                <label><input type="checkbox" checked={draft.login?.showForgotPassword !== false} onChange={(event) => update({ login: { ...draft.login, showForgotPassword: event.target.checked } })} /><span>{t("branding.showForgot")}</span></label>
              </div>
              <div className="full copy-editor">
                <div className="subtle">{t("branding.copyTitle")}</div>
                <p className="small">{t("branding.copyHint")}</p>
                {copyLocales.map((tag) => (
                  <div className="copy-group" key={tag}>
                    <span className="copy-locale">{tag}</span>
                    <label>
                      <span>{t("branding.copyHeadline")}</span>
                      <textarea
                        rows={2} maxLength={HEADLINE_MAX}
                        value={draft.login?.copy?.[tag]?.headline ?? ""}
                        placeholder={defaultCopy(tag, "brand.headline")}
                        onChange={(event) => writeCopy(tag, { headline: event.target.value })}
                      />
                    </label>
                    <label>
                      <span>{t("branding.copyDesc")}</span>
                      <textarea
                        rows={2} maxLength={DESC_MAX}
                        value={draft.login?.copy?.[tag]?.desc ?? ""}
                        placeholder={defaultCopy(tag, "brand.desc")}
                        onChange={(event) => writeCopy(tag, { desc: event.target.value })}
                      />
                    </label>
                  </div>
                ))}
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
            {copyLocales.length > 1 ? (
              <div className="segmented" role="group" aria-label={t("branding.previewLocale")}>
                {copyLocales.map((tag) => (
                  <button
                    key={tag} type="button" className={activeLocale === tag ? "active" : ""}
                    onClick={() => setPreviewLocale(tag)}
                  >{tag}</button>
                ))}
              </div>
            ) : null}
            <div className="segmented" role="group" aria-label={t("branding.previewLabel")}>
              <button type="button" className={previewDevice === "desktop" ? "active" : ""} onClick={() => setPreviewDevice("desktop")}>{t("branding.previewDesktop")}</button>
              <button type="button" className={previewDevice === "mobile" ? "active" : ""} onClick={() => setPreviewDevice("mobile")}>{t("branding.previewMobile")}</button>
            </div>
            {loginPage.url && !openDisabledReason && !saving && !publishing ? (
              <a
                className="btn"
                href={loginPage.url}
                target="_blank"
                rel="noopener noreferrer"
                title={`打开 ${loginPage.host} 上当前租户的已发布登录页`}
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
              locale={activeLocale}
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
