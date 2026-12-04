import { t } from "./i18n/index.ts";
// 应用 / 品牌 / 策略 / 审计

import { useMemo, useState } from "react";
import { type ResolvedTheme } from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
import { resolveLoginPage } from "./login-page-url.ts";
import { EmptyState, Modal, PageHead, Panel, Status } from "./components";
import { useConsole } from "./store";
import { useTenantPolicy } from "./use-tenant-policy.ts";
import { CAPTCHA_MODE_OPTIONS } from "./tenant-policy.ts";
import { MFA_FACTORS, type CaptchaMode, type MfaFactor } from "./tenant-config.ts";
import { createBrandingEditor } from "./branding-editor.ts";
import { useBranding } from "./use-branding.ts";
import { draftOf as appDraftOf, toPatch as appPolicyPatch, validateDraft as validateAppPolicy, type AppPolicyDraft } from "./app-policy.ts";
import { abacDraftOf, abacInputOf, validateABACDraft, type ABACDraft } from "./abac-policy.ts";
import { useABACPolicies } from "./use-abac-policies.ts";
import { auditHeaders, formatInstant, inRange, type AuditRange } from "./audit-time.ts";

export function AppsPage() {
  const { data, origins, addApp, toggleApp, removeApp, saveApp } = useConsole();
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [policy, setPolicy] = useState<AppPolicyDraft | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [policySaving, setPolicySaving] = useState(false);
  const [form, setForm] = useState({ name: "", protocol: "OIDC", clientId: "", callback: "", clientType: "public" as "public" | "confidential" });

  const editedApp = data.apps.find((app) => app.id === editing) ?? null;

  async function savePolicy() {
    if (!editedApp || !policy || policySaving) return;
    const invalid = validateAppPolicy(policy);
    if (invalid) { setPolicyError(invalid); return; }
    setPolicySaving(true);
    setPolicyError(null);
    try {
      const result = await saveApp(editedApp.id, appPolicyPatch(policy));
      if (result.ok) { setEditing(null); setPolicy(null); }
      else setPolicyError(result.message);
    } finally {
      setPolicySaving(false);
    }
  }

  return (
    <>
      <PageHead
        title={t("nav.apps")}
        subtitle={t("apps.desc")}
        origin={origins.apps}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>{t("apps.create")}</button>}
      />
      <Panel>
        <div className="row c5a head"><span>{t("nav.apps")}</span><span>{t("apps.protocol")}</span><span>Client ID</span><span>{t("apps.callbackUrl")}</span><span>{t("common.status")}</span></div>
        {data.apps.map((app) => (
          <div className="row c5a" key={app.id}>
            <span>{app.name}</span><span>{app.protocol}</span><span className="mono small">{app.clientId}</span>
            <span className="small">{app.callback}</span>
            <span className="head-actions"><Status value={app.status} /><button className="btn ghost small" onClick={() => { setEditing(app.id); setPolicy(appDraftOf(app)); setPolicyError(null); }}>{t("apps.policy")}</button><button className="btn ghost small" onClick={() => toggleApp(app.id)}>{app.status === "active" ? t("common.disable") : t("common.enable")}</button><button className="btn ghost small" onClick={() => removeApp(app.id)}>{t("common.delete")}</button></span>
          </div>
        ))}
        {!data.apps.length ? (
          <EmptyState title={t("apps.empty")} description={t("apps.emptyDesc")} action={<button className="btn primary" onClick={() => setCreating(true)}>{t("apps.create")}</button>} />
        ) : null}
      </Panel>
      <p className="hint">{t("apps.createHint")}</p>

      {creating ? (
        <Modal title={t("apps.create")} onClose={() => setCreating(false)} footer={<button className="btn primary" form="app-form" disabled={!form.name.trim() || !form.clientId.trim()}>{t("apps.register")}</button>}>
          <form id="app-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.clientId.trim()) return;
            addApp({
              name: form.name.trim(), protocol: form.protocol as "OIDC" | "SAML",
              clientId: form.clientId.trim(), callback: form.callback.trim(),
              clientType: form.clientType, status: "active",
            });
            setForm({ name: "", protocol: "OIDC", clientId: "", callback: "", clientType: "public" }); setCreating(false);
          }}>
            <label><span>{t("apps.name")}</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} autoFocus /></label>
            <label><span>{t("apps.protocol")}</span><select value={form.protocol} onChange={(event) => setForm({ ...form, protocol: event.target.value })}><option>OIDC</option></select></label>
            <label><span>{t("apps.clientType")}</span><select value={form.clientType} onChange={(event) => setForm({ ...form, clientType: event.target.value as "public" | "confidential" })}><option value="public">public（PKCE）</option><option value="confidential">confidential（Client Secret）</option></select></label>
            <label><span>Client ID</span><input value={form.clientId} onChange={(event) => setForm({ ...form, clientId: event.target.value })} /></label>
            <label className="full"><span>{t("apps.callbackUrl")}</span><input value={form.callback} onChange={(event) => setForm({ ...form, callback: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}

      {editedApp && policy ? (
        <Modal
          title={`${t("apps.policy")} · ${editedApp.name}`}
          onClose={() => { setEditing(null); setPolicy(null); setPolicyError(null); }}
          footer={<button className="btn primary" onClick={() => void savePolicy()} disabled={policySaving}>{policySaving ? t("common.saving") : t("apps.savePolicy")}</button>}
        >
          <p className="hint">{t("apps.policyHint")}</p>
          <div className="form-grid">
            <label><span>{t("apps.name")}</span><input aria-label={t("apps.name")} value={policy.name} onChange={(event) => setPolicy({ ...policy, name: event.target.value })} /></label>
            <label><span>{t("apps.clientType")}</span><input aria-label={t("apps.clientType")} value={editedApp.clientType ?? ""} readOnly /></label>
            <label><span>{t("apps.tokenEndpointAuth")}</span><input aria-label={t("apps.tokenEndpointAuth")} value={editedApp.tokenEndpointAuthMethod ?? ""} readOnly /></label>
            <label className="full"><span>{t("apps.redirects")}</span><textarea aria-label={t("apps.redirects")} rows={3} value={policy.redirectURIs} onChange={(event) => setPolicy({ ...policy, redirectURIs: event.target.value })} /></label>
            <label className="full"><span>{t("apps.postLogout")}</span><textarea aria-label={t("apps.postLogout")} rows={3} value={policy.postLogoutRedirectURIs} onChange={(event) => setPolicy({ ...policy, postLogoutRedirectURIs: event.target.value })} /></label>
            <label className="full"><span>{t("apps.backChannel")}</span><input aria-label={t("apps.backChannel")} value={policy.backChannelLogoutURI} onChange={(event) => setPolicy({ ...policy, backChannelLogoutURI: event.target.value })} /></label>
            <label className="full policy-flags"><input type="checkbox" aria-label={t("apps.backChannelRequired")} checked={policy.backChannelLogoutSessionRequired} onChange={(event) => setPolicy({ ...policy, backChannelLogoutSessionRequired: event.target.checked })} /><span>{t("apps.backChannelRequired")}</span></label>
            <label className="full"><span>{t("apps.grants")}</span><textarea aria-label={t("apps.grants")} rows={2} value={policy.grantTypes} onChange={(event) => setPolicy({ ...policy, grantTypes: event.target.value })} /></label>
            <label className="full"><span>{t("apps.scopes")}</span><textarea aria-label={t("apps.scopes")} rows={2} value={policy.scopes} onChange={(event) => setPolicy({ ...policy, scopes: event.target.value })} /></label>
            <label className="full"><span>{t("apps.audiences")}</span><textarea aria-label={t("apps.audiences")} rows={2} value={policy.resourceAudiences} onChange={(event) => setPolicy({ ...policy, resourceAudiences: event.target.value })} /></label>
            <label className="full"><span>{t("apps.allowedOrigins")}</span><textarea aria-label={t("apps.allowedOrigins")} rows={2} value={policy.allowedOrigins} onChange={(event) => setPolicy({ ...policy, allowedOrigins: event.target.value })} /></label>
            {policyError ? <p className="policy-error full" role="alert">{policyError}</p> : null}
          </div>
        </Modal>
      ) : null}
    </>
  );
}

const brandEditor = createBrandingEditor();

export function BrandingPage() {
  const { origins } = useConsole();
  const { draft, dirty, saving, publishing, error, update, save, publish, reload } = useBranding();
  const locales = draft?.locale?.join(", ") ?? "";
  const [previewTheme, setPreviewTheme] = useState<ResolvedTheme>("light");
  // 部署期配置在挂载前已加载完成，一次解析即可；与 OIDC 登录共用 loginBase。
  const loginPage = useMemo(() => resolveLoginPage(), []);
  const openDisabledReason = !draft?.publishedAt
    ? t("branding.notPublishedHint")
    : dirty
      ? t("branding.openBlockedByDraft")
      : loginPage.ok ? "" : loginPage.reason;

  return (
    <>
      <PageHead
        title={t("nav.branding")}
        subtitle={draft ? `草稿 v${draft.draftVersion} · ${draft.publishedAt ? `上次发布 ${draft.publishedAt.slice(0, 10)}` : t("branding.notPublished")}` : t("common.loading")}
        origin={origins.branding}
        actions={<>
          <button className="btn" onClick={reload} disabled={saving || publishing}>{t("common.reload")}</button>
          <button className="btn" onClick={() => void save()} disabled={!draft || saving || publishing || !dirty}>{t("branding.saveDraft")}</button>
          <button className="btn primary" onClick={() => void publish()} disabled={!draft || saving || publishing || dirty}>{t("branding.publish")}</button>
        </>}
      />
      {error ? <p className="policy-error" role="alert">{error}</p> : null}
      <div className="preview-wrap">
        <div className="preview-pane">
          <div className="subtle" style={{ marginBottom: 12 }}>{t("branding.previewLabel")}</div>
          <div className="branding-preview-frame">
            {draft ? (
              <BrandingView
                brand={draft}
                theme={previewTheme}
                preview
                onToggleTheme={() => setPreviewTheme((current) => current === "light" ? "dark" : "light")}
              />
            ) : <div className="small" style={{ padding: 16 }}>{t("common.loading")}</div>}
          </div>
          <p className="small" style={{ marginTop: 12 }}>{t("branding.previewHint")}</p>
          <div style={{ marginTop: 12 }}>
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
        <Panel title={t("branding.fields")} subtitle={t("branding.fieldsHint")}>
          <div className="panel-body">
            {!draft ? <p className="small">{t("common.loading")}</p> : (
              <div className="form-grid">
                <label><span>{t("branding.productName")}</span><input value={draft.productName} onChange={(event) => update({ productName: event.target.value })} /></label>
                <label><span>{t("orgs.name")}</span><input value={draft.organizationName ?? ""} onChange={(event) => update({ organizationName: event.target.value })} /></label>
                <label className="full"><span>{t("branding.copyright")}</span><input value={draft.copyright} onChange={(event) => update({ copyright: event.target.value })} /></label>
                <label><span>{t("branding.primaryColor")}</span><input value={draft.primaryColor} onChange={(event) => update({ primaryColor: event.target.value })} /></label>
                <div className="field-row" style={{ alignItems: "end" }}>
                  <span className="login-mark" style={{ marginBottom: 0, background: draft.primaryColor }} />
                </div>
                <label><span>{t("branding.logoUrl")}</span><input value={draft.logoUrl ?? ""} placeholder="/logo.svg" onChange={(event) => update({ logoUrl: event.target.value })} /></label>
                <label><span>{t("branding.faviconUrl")}</span><input value={draft.faviconUrl ?? ""} placeholder="https://…/favicon.ico" onChange={(event) => update({ faviconUrl: event.target.value })} /></label>
                <label className="full"><span>{t("branding.locales")}</span><input value={locales} placeholder="zh-CN, en-US" onChange={(event) => update({ locale: brandEditor.parseLocales(event.target.value) })} /></label>
                <div className="full policy-flags">
                  <label><input type="checkbox" checked={draft.login?.showRegister !== false} onChange={(event) => update({ login: { ...draft.login, showRegister: event.target.checked } })} /><span>{t("branding.showRegister")}</span></label>
                  <label><input type="checkbox" checked={draft.login?.showForgotPassword !== false} onChange={(event) => update({ login: { ...draft.login, showForgotPassword: event.target.checked } })} /><span>{t("branding.showForgot")}</span></label>
                </div>
              </div>
            )}
          </div>
        </Panel>
      </div>
      <p className="hint">{t("branding.draftHint")}</p>
    </>
  );
}

export function PoliciesPage() {
  const { draft, loading, saving, error, updatePassword, updateAuth, updateLogin, updateAdvanced, reload, save } = useTenantPolicy();
  const numeric = (value: string) => (value === "" ? 0 : Number(value));

  return (
    <>
      <PageHead
        title={t("nav.policies")}
        subtitle={t("policies.desc")}
        actions={<>
          <button className="btn" onClick={() => void reload()} disabled={loading}>{t("common.reload")}</button>
          <button className="btn primary" onClick={() => void save()} disabled={!draft || loading || saving}>
            {saving ? t("common.saving") : t("policies.save")}
          </button>
        </>}
      />
      <Panel title={t("policies.password")} subtitle={t("policies.saveHint")}>
        <div className="panel-body">
          {loading ? <p className="small">{t("common.loading")}</p> : null}
          {error ? <p className="policy-error" role="alert">{error}</p> : null}
          {draft ? (
            <div className="form-grid">
              <label>
                <span>{t("policies.minLengthHint")}</span>
                <input type="number" aria-label={t("policies.minLength")} min={4} max={64} value={draft.password.minLength}
                  onChange={(event) => updatePassword({ minLength: numeric(event.target.value) })} />
              </label>
              <label>
                <span>{t("policies.maxLengthHint")}</span>
                <input type="number" aria-label={t("policies.maxLength")} min={4} max={256} value={draft.password.maxLength}
                  onChange={(event) => updatePassword({ maxLength: numeric(event.target.value) })} />
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label={t("policies.requireUpper")} checked={draft.password.requireUpper}
                  onChange={(event) => updatePassword({ requireUpper: event.target.checked })} /><span>{t("policies.requireUpper")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireLower")} checked={draft.password.requireLower}
                  onChange={(event) => updatePassword({ requireLower: event.target.checked })} /><span>{t("policies.requireLower")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireDigit")} checked={draft.password.requireDigit}
                  onChange={(event) => updatePassword({ requireDigit: event.target.checked })} /><span>{t("policies.requireDigit")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.requireSymbol")} checked={draft.password.requireSymbol}
                  onChange={(event) => updatePassword({ requireSymbol: event.target.checked })} /><span>{t("policies.requireSymbol")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.checkWeak")} checked={draft.password.checkLeaked}
                  onChange={(event) => updatePassword({ checkLeaked: event.target.checked })} /><span>{t("policies.checkWeak")}</span></label>
              </div>
              <label className="full">
                <span>{t("policies.resetTokenTtlHint")}</span>
                <input type="number" aria-label={t("policies.resetTokenTtl")} min={5} max={1440}
                  value={draft.password.resetTokenTtlMinutes}
                  onChange={(event) => updatePassword({ resetTokenTtlMinutes: numeric(event.target.value) })} />
              </label>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.loginProtection")} subtitle={t("policies.loginProtectionHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <div className="full policy-group">
                <h4>{t("policies.captchaAndMfa")}</h4>
                <p className="full small subtle">{t("policies.allowedMfaMethodsHint")}</p>
                <div className="form-grid">
                  <label>
                    <span>{t("policies.captchaMode")}</span>
                    <select aria-label={t("policies.captchaMode")} value={draft.auth.captchaMode}
                      onChange={(event) => updateAuth({ captchaMode: event.target.value as CaptchaMode })}>
                      {CAPTCHA_MODE_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                  </label>
                  <div className="policy-flags">
                    <label><input type="checkbox" aria-label={t("policies.requireMfa")} checked={draft.auth.requireMfa}
                      onChange={(event) => updateAuth({ requireMfa: event.target.checked })} /><span>{t("policies.requireMfa")}</span></label>
                    <label><input type="checkbox" aria-label={t("policies.requireVerifiedEmail")} checked={draft.auth.requireVerifiedEmail}
                      onChange={(event) => updateAuth({ requireVerifiedEmail: event.target.checked })} /><span>{t("policies.requireVerifiedEmail")}</span></label>
                  </div>
                </div>
                <div className="full policy-flags" aria-label={t("policies.allowedMfaMethods")}>
                  {MFA_FACTORS.map((factor) => (
                    <label key={factor}>
                      <input
                        type="checkbox"
                        aria-label={t(`policies.mfaFactor.${factor}`)}
                        checked={draft.auth.allowedMfaMethods.includes(factor)}
                        onChange={(event) => {
                          const next = event.target.checked
                            ? [...draft.auth.allowedMfaMethods, factor]
                            : draft.auth.allowedMfaMethods.filter((item) => item !== factor);
                          updateAuth({ allowedMfaMethods: next.filter((item): item is MfaFactor => MFA_FACTORS.includes(item)) });
                        }}
                      />
                      <span>{t(`policies.mfaFactor.${factor}`)}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="full policy-group">
                <h4>{t("policies.failureProtection")}</h4>
                <div className="form-grid">
                  <label>
                    <span>{t("policies.captchaAfterHint")}</span>
                    <input type="number" aria-label={t("policies.captchaAfter")} min={0} max={20}
                      value={draft.login.captchaAfter}
                      onChange={(event) => updateLogin({ captchaAfter: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.maxFailuresHint")}</span>
                    <input type="number" aria-label={t("policies.maxFailures")} min={1} max={50}
                      value={draft.login.maxFailures}
                      onChange={(event) => updateLogin({ maxFailures: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.lockMinutesHint")}</span>
                    <input type="number" aria-label={t("policies.lockMinutes")} min={1} max={1440}
                      value={draft.login.lockMinutes}
                      onChange={(event) => updateLogin({ lockMinutes: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.backoffFactorHint")}</span>
                    <input type="number" aria-label={t("policies.backoffFactor")} min={1} max={10}
                      value={draft.login.backoffFactor}
                      onChange={(event) => updateLogin({ backoffFactor: numeric(event.target.value) })} />
                  </label>
                </div>
              </div>

              <div className="full policy-group">
                <h4>{t("policies.mfaChallenge")}</h4>
                <div className="form-grid">
                  <label>
                    <span>{t("policies.mfaChallengeTtlHint")}</span>
                    <input type="number" aria-label={t("policies.mfaChallengeTtl")} min={60} max={1800}
                      value={draft.login.mfaChallengeTtlSeconds}
                      onChange={(event) => updateLogin({ mfaChallengeTtlSeconds: numeric(event.target.value) })} />
                  </label>
                  <label>
                    <span>{t("policies.mfaChallengeMaxAttemptsHint")}</span>
                    <input type="number" aria-label={t("policies.mfaChallengeMaxAttempts")} min={1} max={10}
                      value={draft.login.mfaChallengeMaxAttempts}
                      onChange={(event) => updateLogin({ mfaChallengeMaxAttempts: numeric(event.target.value) })} />
                  </label>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.identitySession")} subtitle={t("policies.identitySessionHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <label className="full">
                <span>{t("policies.ssoSessionTtlHint")}</span>
                <input type="number" aria-label={t("policies.ssoSessionTtl")} min={300} max={604800}
                  value={draft.auth.ssoSessionTtl}
                  onChange={(event) => updateAuth({ ssoSessionTtl: numeric(event.target.value) })} />
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label={t("policies.ssoEnabled")} checked={draft.auth.ssoEnabled}
                  onChange={(event) => updateAuth({ ssoEnabled: event.target.checked })} /><span>{t("policies.ssoEnabled")}</span></label>
                <label><input type="checkbox" aria-label={t("policies.allowRegister")} checked={draft.auth.allowRegister}
                  onChange={(event) => updateAuth({ allowRegister: event.target.checked })} /><span>{t("policies.allowRegister")}</span></label>
              </div>
              <p className="full small subtle">{t("policies.passwordGrantReserved")}</p>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title={t("policies.advanced")} subtitle={t("policies.advancedHint")}>
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <label className="full">
                <span>{t("policies.features")}</span>
                <small className="small subtle">{t("policies.featuresHint")}</small>
                <textarea
                  aria-label={t("policies.features")}
                  rows={5}
                  value={draft.advanced.featuresJSON}
                  onChange={(event) => updateAdvanced({ featuresJSON: event.target.value })}
                />
              </label>
              <label className="full">
                <span>{t("policies.customClaims")}</span>
                <small className="small subtle">{t("policies.customClaimsHint")}</small>
                <textarea
                  aria-label={t("policies.customClaims")}
                  rows={5}
                  value={draft.advanced.customClaimsJSON}
                  onChange={(event) => updateAdvanced({ customClaimsJSON: event.target.value })}
                />
              </label>
            </div>
          ) : null}
        </div>
      </Panel>
      <p className="hint">{t("policies.adminHint")}</p>
    </>
  );
}

export function ABACPage() {
  const { policies, loading, error, reload, create, save, remove } = useABACPolicies();
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState<ABACDraft | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const current = policies.find((policy) => policy.id === editing) ?? null;

  async function submit() {
    if (!draft || busy) return;
    const invalid = validateABACDraft(draft);
    if (invalid) { setDraftError(invalid); return; }
    setBusy(true);
    setDraftError(null);
    try {
      const input = abacInputOf(draft);
      const ok = editing && current ? await save(editing, input) : await create(input);
      if (ok) { setEditing(null); setDraft(null); }
    } finally {
      setBusy(false);
    }
  }

  async function toggle(policy: typeof policies[number]) {
    if (busy) return;
    setBusy(true);
    try {
      await save(policy.id, {
        name: policy.name, effect: policy.effect, resource: policy.resource,
        action: policy.action, conditions: policy.conditions, priority: policy.priority,
        enabled: !policy.enabled,
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHead
        title={t("abac.title")}
        subtitle={t("abac.desc")}
        actions={<>
          <button className="btn" onClick={() => void reload()} disabled={loading}>{t("common.reload")}</button>
          <button className="btn primary" onClick={() => { setEditing(null); setDraft(abacDraftOf()); setDraftError(null); }}>{t("abac.create")}</button>
        </>}
      />
      <Panel>
        <div className="row c5a head"><span>{t("abac.effect")}</span><span>{t("abac.resource")}</span><span>{t("abac.action")}</span><span>{t("abac.priority")}</span><span>{t("common.status")}</span></div>
        {policies.map((policy) => (
          <div className="row c5a" key={policy.id}>
            <span>{policy.name} · {policy.effect}</span><span className="small">{policy.resource}</span><span className="small">{policy.action}</span><span>{policy.priority}</span>
            <span className="head-actions"><Status value={policy.enabled ? "active" : "disabled"} />
              <button className="btn ghost small" onClick={() => { setEditing(policy.id); setDraft(abacDraftOf(policy)); setDraftError(null); }}>{t("common.edit")}</button>
              <button className="btn ghost small" disabled={busy} onClick={() => void toggle(policy)}>{policy.enabled ? t("abac.disable") : t("abac.enable")}</button>
              <button className="btn ghost small" disabled={busy} onClick={() => void remove(policy.id)}>{t("abac.delete")}</button>
            </span>
          </div>
        ))}
        {!policies.length ? <EmptyState title={t("abac.empty")} description={t("abac.emptyDesc")} action={<button className="btn primary" onClick={() => setDraft(abacDraftOf())}>{t("abac.create")}</button>} /> : null}
        {error ? <p className="policy-error" role="alert">{error}</p> : null}
      </Panel>

      {draft ? (
        <Modal
          title={current ? `${t("common.edit")} · ${current.name}` : t("abac.create")}
          onClose={() => { setEditing(null); setDraft(null); setDraftError(null); }}
          footer={<button className="btn primary" onClick={() => void submit()} disabled={busy}>{busy ? t("common.saving") : t("abac.save")}</button>}
        >
          <p className="hint">{t("abac.desc")}</p>
          <div className="form-grid">
            <label><span>{t("abac.name")}</span><input aria-label={t("abac.name")} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} autoFocus /></label>
            <label><span>{t("abac.effect")}</span><select aria-label={t("abac.effect")} value={draft.effect} onChange={(event) => setDraft({ ...draft, effect: event.target.value as ABACDraft["effect"] })}><option value="allow">allow</option><option value="deny">deny</option></select></label>
            <label><span>{t("abac.resource")}</span><input aria-label={t("abac.resource")} value={draft.resource} onChange={(event) => setDraft({ ...draft, resource: event.target.value })} /></label>
            <label><span>{t("abac.action")}</span><input aria-label={t("abac.action")} value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value })} /></label>
            <label><span>{t("abac.priority")}</span><input type="number" aria-label={t("abac.priority")} value={draft.priority} onChange={(event) => setDraft({ ...draft, priority: event.target.value })} /></label>
            <label className="full policy-flags"><input type="checkbox" aria-label={t("abac.enabled")} checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /><span>{t("abac.enabled")}</span></label>
            <label className="full"><span>{t("abac.conditions")}</span><small className="small subtle">{t("abac.conditionsHint")} {t("abac.emptyConditionHint")}</small>
              <textarea aria-label={t("abac.conditions")} rows={8} value={draft.conditionsText} onChange={(event) => setDraft({ ...draft, conditionsText: event.target.value })} />
            </label>
            {draftError ? <p className="policy-error full" role="alert">{draftError}</p> : null}
          </div>
        </Modal>
      ) : null}
    </>
  );
}

export function AuditPage() {
  const { data, origins } = useConsole();
  const [actor, setActor] = useState("");
  const [eventType, setEventType] = useState("all");
  const [range, setRange] = useState<AuditRange>("all");
  const [applied, setApplied] = useState<{ actor: string; eventType: string; range: AuditRange }>({ actor: "", eventType: "all", range: "all" });
  const filtered = useMemo(() => {
    const now = new Date();
    return data.audit.filter((event) => {
      const matchesActor = !applied.actor || event.actor.includes(applied.actor);
      const matchesType = applied.eventType === "all" || event.event.includes(applied.eventType);
      // 时间范围只由唯一 instant 事实判定，与展示串无关。
      const matchesRange = inRange(event.occurredAt, applied.range, now);
      return matchesActor && matchesType && matchesRange;
    });
  }, [data.audit, applied]);

  return (
    <>
      <PageHead title={t("nav.audit")} subtitle={t("audit.desc")} origin={origins.audit} actions={<button className="btn" disabled title={t("common.unavailable")}>{t("audit.exportUnavailable")}</button>} />
      <div className="toolbar" style={{ border: "1px solid var(--iam-line)", borderRadius: "var(--iam-radius)", background: "var(--iam-surface)", marginBottom: 12 }}>
        <select value={eventType} onChange={(event) => setEventType(event.target.value)} aria-label={t("audit.eventType")}>
          <option value="all">{t("audit.allEvents")}</option><option value={t("audit.loginEvent")}>{t("audit.loginEvent")}</option><option value={t("nav.roles")}>{t("nav.roles")}</option><option value={t("branding.publish")}>{t("branding.publish")}</option><option value={t("users.password")}>{t("users.password")}</option>
        </select>
        <select value={range} onChange={(event) => setRange(event.target.value as AuditRange)} aria-label={t("audit.timeRange")}>
          <option value="all">{t("audit.allTime")}</option><option value="today">{t("audit.today")}</option><option value="older">{t("audit.older")}</option>
        </select>
        <input type="search" value={actor} onChange={(event) => setActor(event.target.value)} placeholder={t("audit.actor")} aria-label={t("audit.actor")} />
        <button className="btn" onClick={() => setApplied({ actor, eventType, range })}>{t("audit.filter")}</button>
      </div>
      <Panel>
        <div className="row c5d head">{auditHeaders().map((label) => <span key={label}>{label}</span>)}</div>
        {filtered.map((event) => (
          <div className="row c5d" key={event.id}>
            <span className="mono">{formatInstant(event.occurredAt)}</span><span>{event.event}</span><span>{event.actor}</span>
            <span className="mono small">{event.ip}</span><span><Status value={event.result} /></span>
          </div>
        ))}
        {!filtered.length ? <EmptyState title={t("audit.noMatch")} description={t("audit.noMatchDesc")} /> : null}
      </Panel>
      <p className="hint">{t("audit.limitedHint")}</p>
    </>
  );
}
