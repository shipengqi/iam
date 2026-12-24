import { t } from "../i18n/index.ts";
// 应用注册与策略配置
import { useMemo, useState } from "react";
import { Callout, CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, Status } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { useCollections, useConsole } from "../store";
import { useWritePending } from "../write-pending.ts";
import { api } from "../api.ts";
import { AppBrandingModal } from "../app-branding-modal.tsx";
import type { AppItem } from "../data.ts";
import { draftOf as appDraftOf, toPatch as appPolicyPatch, validateDraft as validateAppPolicy, type AppPolicyDraft } from "../app-policy.ts";

export function AppsPage() {
  const { data, origins, addApp, toggleApp, removeApp, saveApp, notify } = useConsole();
  const { loading, errors, retry } = useCollections(["apps"]);
  const creatingPending = useWritePending("APP_CREATE");
  const [creating, setCreating] = useState(false);
  const [confirm, setConfirm] = useState<{ id: string; name: string; kind: "delete" | "disable" | "rotate" } | null>(null);
  const [rotatedSecret, setRotatedSecret] = useState<{ clientId: string; secret: string } | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [policy, setPolicy] = useState<AppPolicyDraft | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [brandingApp, setBrandingApp] = useState<AppItem | null>(null);
  const [policySaving, setPolicySaving] = useState(false);
  const [form, setForm] = useState({ name: "", protocol: "OIDC", clientId: "", callback: "", clientType: "public" as "public" | "confidential" });
  const [search, setSearch] = useState("");

  const query = search.trim().toLocaleLowerCase();
  const filteredApps = useMemo(() => {
    if (!query) return data.apps;
    return data.apps.filter((app) => [app.name, app.protocol, app.clientId, app.callback]
      .some((value) => value.toLocaleLowerCase().includes(query)));
  }, [data.apps, query]);

  const editedApp = data.apps.find((app) => app.id === editing) ?? null;

  async function savePolicy() {
    if (!editedApp || !policy || policySaving) return;
    const invalid = validateAppPolicy(policy, { allowAdminAudience: editedApp.builtin });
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
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={() => setCreating(true)}>{t("apps.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <Panel>
        <ListToolbar query={search} onQuery={setSearch} placeholder={t("apps.searchPlaceholder")} />
        {query && !loading ? (
          <ListHint>{t("list.loaded", { start: filteredApps.length ? 1 : 0, end: filteredApps.length, total: data.apps.length })}</ListHint>
        ) : null}
        <div className="row c5a head"><span>{t("nav.apps")}</span><span>{t("apps.protocol")}</span><span>Client ID</span><span>{t("apps.callbackUrl")}</span><span>{t("common.status")}</span></div>
        {loading ? <LoadingRows columns={5} /> : null}
        {!loading && filteredApps.length ? (
          <div className="list-scroll">
            {filteredApps.map((app) => (
              <div className="row c5a" key={app.id}>
                <span className="with-pill">{app.name}{app.builtin ? <span className="pill" title={t("apps.builtinHint")}>{t("apps.builtin")}</span> : null}</span><span>{app.protocol}</span><span className="mono small">{app.clientId}</span>
                <span className="small">{app.callback}</span>
                <PendingRegion target={app.id} className="head-actions"><Status value={app.status} /><button className="btn ghost small" onClick={() => setBrandingApp(app)}>{t("appBranding.edit")}</button><button className="btn ghost small" onClick={() => { setEditing(app.id); setPolicy(appDraftOf(app)); setPolicyError(null); }}>{t("apps.editPolicy")}</button>{app.clientType === "confidential" ? <button className="btn ghost small" onClick={() => setConfirm({ id: app.id, name: app.name, kind: "rotate" })}>轮换 Secret</button> : null}<button className="btn ghost small" disabled={app.builtin && app.status === "active"} title={app.builtin && app.status === "active" ? t("apps.builtinHint") : undefined} onClick={() => { if (app.status === "active") setConfirm({ id: app.id, name: app.name, kind: "disable" }); else void toggleApp(app.id, app.status); }}>{app.status === "active" ? t("common.disable") : t("common.enable")}</button><button className="btn ghost small" disabled={app.builtin} title={app.builtin ? t("apps.builtinHint") : undefined} onClick={() => setConfirm({ id: app.id, name: app.name, kind: "delete" })}>{t("common.delete")}</button></PendingRegion>
              </div>
            ))}
          </div>
        ) : null}
        {!loading && !data.apps.length ? (
          <EmptyState title={t("apps.empty")} description={t("apps.emptyDesc")} action={<button className="btn primary" onClick={() => setCreating(true)}>{t("apps.create")}</button>} />
        ) : null}
        {!loading && data.apps.length && !filteredApps.length ? (
          <EmptyState title={t("list.noMatch")} description={t("list.noMatchDesc")} />
        ) : null}
      </Panel>
      <p className="hint">{t("apps.createHint")}</p>

      {confirm ? (
        <ConfirmDialog
          title={confirm.kind === "delete" ? `${t("common.delete")} · ${confirm.name}` : confirm.kind === "rotate" ? `轮换 Secret · ${confirm.name}` : `${t("common.disable")} · ${confirm.name}`}
          description={confirm.kind === "delete" ? t("apps.confirmDelete", { name: confirm.name }) : confirm.kind === "rotate" ? `轮换 ${confirm.name} 的 Client Secret 后旧密钥将立即失效，确认继续？` : t("apps.confirmDisable", { name: confirm.name })}
          onClose={() => setConfirm(null)}
          onConfirm={async () => {
            if (confirm.kind === "delete") return removeApp(confirm.id);
            if (confirm.kind === "rotate") {
              try {
                const res = await api.rotateAppSecret(confirm.id);
                setRotatedSecret({ clientId: res.client_id, secret: res.client_secret });
                notify("Client Secret 已轮换，请立即保存新密钥。", "info");
                return { ok: true };
              } catch (err) {
                const msg = err instanceof Error ? err.message : "轮换失败";
                notify(msg, "error");
                return { ok: false, message: msg };
              }
            }
            return toggleApp(confirm.id, "active");
          }}
        />
      ) : null}
      {rotatedSecret ? (
        <Modal title={`新 Client Secret · ${rotatedSecret.clientId}`} onClose={() => setRotatedSecret(null)} footer={<button className="btn primary" onClick={() => setRotatedSecret(null)}>{t("common.close")}</button>}>
          <Callout tone="warning">该密钥仅展示一次，关闭弹窗后无法再次查看。</Callout>
          <pre className="mono small" style={{ marginTop: 10, padding: 10, borderRadius: 6, background: "var(--iam-surface-muted, #f8fafc)", overflowX: "auto" }}>{rotatedSecret.secret}</pre>
        </Modal>
      ) : null}

      {creating ? (
        <Modal title={t("apps.create")} onClose={() => setCreating(false)} footer={<PendingButton className="btn primary" form="app-form" pending={creatingPending} disabled={!form.name.trim() || !form.clientId.trim()}>{t("apps.register")}</PendingButton>}>
          <form id="app-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.clientId.trim()) return;
            const result = await addApp({
              name: form.name.trim(), protocol: form.protocol as "OIDC" | "SAML",
              clientId: form.clientId.trim(), callback: form.callback.trim(),
              clientType: form.clientType, status: "active",
            });
            if (!result.ok) return;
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

      {brandingApp ? (
    <AppBrandingModal
      app={brandingApp}
      onClose={() => setBrandingApp(null)}
    />
  ) : null}

  {editedApp && policy ? (
        <Modal
          title={`${t("apps.policy")} · ${editedApp.name}`}
          onClose={() => { setEditing(null); setPolicy(null); setPolicyError(null); }}
          footer={<button className="btn primary" onClick={() => void savePolicy()} disabled={policySaving}>{policySaving ? t("common.saving") : t("apps.savePolicy")}</button>}
        >
          <Callout tone="warning">{t("apps.policyHint")}</Callout>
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
