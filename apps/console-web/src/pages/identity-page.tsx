import { t } from "../i18n/index.ts";
// 身份来源与外部主体预绑定
import { useMemo, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, Status } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { useCollections, useConsole } from "../store";
import { useWritePending } from "../write-pending.ts";

const IDP_TYPES = ["oidc", "saml", "cas", "ldap", "wechat_mp", "wechat_web", "alipay", "github"] as const;

type NewProviderForm = {
  key: string;
  name: string;
  type: string;
  callback: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  metadataXml: string;
  baseDn: string;
  alipayPublicKey: string;
};

const EMPTY_PROVIDER_FORM: NewProviderForm = {
  key: "", name: "", type: "oidc", callback: "",
  issuer: "", clientId: "", clientSecret: "", metadataXml: "", baseDn: "", alipayPublicKey: "",
};

function buildIdPConfig(form: NewProviderForm): Record<string, unknown> {
  switch (form.type) {
    case "oidc":
      return { oidc: { issuer: form.issuer.trim(), client_id: form.clientId.trim(), ...(form.clientSecret ? { client_secret: form.clientSecret } : {}) } };
    case "github":
      return { github: { client_id: form.clientId.trim(), ...(form.clientSecret ? { client_secret: form.clientSecret } : {}), ...(form.issuer.trim() ? { api_url: form.issuer.trim() } : {}) } };
    case "saml":
      return { saml: { metadata_xml: form.metadataXml.trim(), ...(form.issuer.trim() ? { entity_id: form.issuer.trim() } : {}), ...(form.callback.trim() ? { base_url: form.callback.trim() } : {}) } };
    case "cas":
      return { cas: { base_url: form.issuer.trim(), ...(form.callback.trim() ? { service_url: form.callback.trim() } : {}) } };
    case "ldap":
      return { ldap: { url: form.issuer.trim(), base_dn: form.baseDn.trim(), ...(form.clientId.trim() ? { bind_dn: form.clientId.trim() } : {}), ...(form.clientSecret ? { bind_password: form.clientSecret } : {}) } };
    case "wechat_mp":
      return { wechat_mp: { app_id: form.clientId.trim(), app_secret: form.clientSecret } };
    case "wechat_web":
      return { wechat_web: { app_id: form.clientId.trim(), app_secret: form.clientSecret } };
    case "alipay":
      return { alipay: { app_id: form.clientId.trim(), private_key: form.clientSecret, alipay_public_key: form.alipayPublicKey.trim() } };
    default:
      return { callback_url: form.callback.trim() };
  }
}

export function IdentityPage() {
  const { data, origins, write } = useConsole();
  const { loading, errors, retry } = useCollections(["providers", "scimTokens"]);
  const creatingPending = useWritePending("IDP_CREATE");
  const [selectedKey, setSelectedKey] = useState("corp");
  const [creating, setCreating] = useState(false);
  const [mapping, setMapping] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "disable" | "prebind" | null>(null);
  const [form, setForm] = useState<NewProviderForm>(EMPTY_PROVIDER_FORM);
  const [editDraft, setEditDraft] = useState<{ key: string; name: string; configJson: string }>({ key: "", name: "", configJson: "" });
  const [editError, setEditError] = useState<string | null>(null);
  const [mappingForm, setMappingForm] = useState({ userId: "", providerKey: "corp", subject: "", email: "" });
  const [search, setSearch] = useState("");
  const query = search.trim().toLocaleLowerCase();
  const filteredProviders = useMemo(() => {
    if (!query) return data.providers;
    return data.providers.filter((provider) => [provider.name, provider.type, provider.key]
      .some((value) => value.toLocaleLowerCase().includes(query)));
  }, [data.providers, query]);
  const selected = data.providers.find((provider) => provider.key === selectedKey) || data.providers[0] || null;
  const activeDraft = selected && editDraft.key === selected.key
    ? editDraft
    : {
      key: selected?.key ?? "",
      name: selected?.name ?? "",
      configJson: selected?.rawConfig ? JSON.stringify(selected.rawConfig, null, 2) : "{}",
    };

  return (
    <>
      <PageHead
        title={t("nav.identity")}
        subtitle={t("identity.desc")}
        origin={origins.providers}
        actions={<>
          <RefreshHint visible={loading} />
          <button className="btn" onClick={() => setMapping(true)}>{t("identity.presetExternal")}</button>
          <button className="btn primary" onClick={() => setCreating(true)}>{t("identity.add")}</button>
        </>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <Panel>
        <ListToolbar query={search} onQuery={setSearch} placeholder={t("identity.searchPlaceholder")} />
        {query && !loading ? (
          <ListHint>{t("list.loaded", { start: filteredProviders.length ? 1 : 0, end: filteredProviders.length, total: data.providers.length })}</ListHint>
        ) : null}
        {loading ? <LoadingRows columns={5} /> : null}
        {!loading ? <>
          <div className="row c5 head"><span>{t("common.name")}</span><span>{t("common.type")}</span><span>{t("common.status")}</span><span>{t("apps.callbackUrl")}</span><span>{t("integrations.lastUsed")}</span></div>
          {filteredProviders.length ? (
            <div className="list-scroll">
              {filteredProviders.map((provider) => (
                <PendingRegion key={provider.key} target={provider.key} className={`row c5 clickable ${selected?.key === provider.key ? "selected" : ""}`} onClick={() => setSelectedKey(provider.key)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") setSelectedKey(provider.key); }}>
                  <span>{provider.name}</span><span>{provider.type}</span><span><Status value={provider.status} /></span>
                  <span className="small">{provider.callback || "—"}</span><span className="mono small">{provider.lastUsed || "—"}</span>
                </PendingRegion>
              ))}
            </div>
          ) : null}
          {!data.providers.length ? <EmptyState title={t("identity.empty")} description={t("identity.emptyDesc")} /> : null}
          {data.providers.length && !filteredProviders.length ? <EmptyState title={t("list.noMatch")} description={t("list.noMatchDesc")} /> : null}
        </> : null}
      </Panel>

      {selected ? (
        <Panel title={t("integrations.configTitle", { name: selected.name })} subtitle={t("identity.configHint")}
          actions={<PendingRegion target={selected.key} className="head-actions">
            <button className="btn" disabled title={t("common.unavailable")}>{t("integrations.testUnavailable")}</button>
            <button className="btn primary" onClick={() => {
              setEditError(null);
              let parsedConfig: Record<string, unknown> | undefined;
              if (activeDraft.configJson.trim()) {
                try {
                  const parsed = JSON.parse(activeDraft.configJson);
                  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                    setEditError("Config must be a JSON object");
                    return;
                  }
                  parsedConfig = parsed as Record<string, unknown>;
                } catch {
                  setEditError("Invalid JSON");
                  return;
                }
              }
              void write("IDP_SAVE", {
                key: selected.key,
                patch: {
                  name: activeDraft.name.trim() || selected.name,
                  ...(parsedConfig ? { config: parsedConfig } : {}),
                },
              });
            }}>{t("integrations.saveConfig")}</button>
          </PendingRegion>}>
          <div className="panel-body">
            <div className="field-row"><span>{t("common.name")}</span><input value={activeDraft.name} onChange={(event) => setEditDraft({ ...activeDraft, key: selected.key, name: event.target.value })} /></div>
            <div className="field-row"><span>Client ID / App ID</span><span className="mono">{selected.clientId || "—"}</span></div>
            <div className="field-row"><span>Client Secret</span><span className="mono">••••••••••••</span></div>
            <div className="field-row"><span>Issuer / Endpoint</span><span className="small">{selected.issuer || "—"}</span></div>
            <div className="field-row"><span>{t("identity.claimMapping")}</span><span className="subtle">{selected.claims || "—"}</span></div>
            <div className="field-row"><span>{t("common.status")}</span><button className="btn small" onClick={() => { if (selected.status === "active") setConfirm("disable"); else void write("IDP_SAVE", { key: selected.key, patch: { status: "active" } }); }}>{selected.status === "active" ? t("common.disable") : t("common.enable")}</button></div>
            <div className="field-row"><span>{t("apps.callbackUrl")}</span><span className="small">{selected.callback || "—"}</span></div>
            <label className="full" style={{ display: "grid", gap: 6, marginTop: 10 }}>
              <span className="small subtle">Config JSON</span>
              <textarea className="mono small" rows={6} value={activeDraft.configJson} onChange={(event) => setEditDraft({ ...activeDraft, key: selected.key, configJson: event.target.value })} />
            </label>
            {editError ? <p className="subtle" role="alert">{editError}</p> : null}
          </div>
          <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
            <button className="btn danger" onClick={() => setConfirm("delete")}>{t("identity.delete")}</button>
          </div>
        </Panel>
      ) : null}
      <p className="hint">{t("identity.testDisabled")}</p>

      {confirm ? (
        <ConfirmDialog
          title={confirm === "delete" ? t("identity.delete")
            : confirm === "disable" ? `${t("common.disable")} · ${selected?.name ?? ""}`
            : t("identity.presetExternal")}
          description={confirm === "delete" ? t("identity.confirmDelete", { name: selected?.name ?? "" })
            : confirm === "disable" ? t("identity.confirmDisable", { name: selected?.name ?? "" })
            : t("identity.confirmPrebind", { name: mappingForm.userId.trim(), subject: mappingForm.subject.trim() })}
          requireText={confirm === "delete" ? selected?.name : undefined}
          onClose={() => setConfirm(null)}
          onConfirm={() => {
            if (confirm === "delete" && selected) {
              return write("IDP_DELETE", { key: selected.key }).then((result) => { if (result.ok) setSelectedKey(""); });
            }
            if (confirm === "disable" && selected) return write("IDP_SAVE", { key: selected.key, patch: { status: "disabled" } });
            if (confirm === "prebind") {
              return write("IDENTITY_MAPPING_PREBIND", {
                userId: mappingForm.userId.trim(),
                providerKey: mappingForm.providerKey.trim(),
                subject: mappingForm.subject.trim(),
                ...(mappingForm.email.trim() ? { email: mappingForm.email.trim() } : {}),
              }).then((result) => { if (result.ok) setMappingForm({ userId: "", providerKey: "corp", subject: "", email: "" }); });
            }
            return undefined;
          }}
        />
      ) : null}

      {creating ? (
        <Modal title={t("identity.add")} onClose={() => setCreating(false)} footer={<PendingButton className="btn primary" form="provider-form" pending={creatingPending} disabled={!form.key.trim() || !form.name.trim()}>{t("common.add")}</PendingButton>}>
          <form id="provider-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!form.key.trim() || !form.name.trim()) return;
            const result = await write("IDP_CREATE", {
              key: form.key.trim(), name: form.name.trim(), type: form.type,
              callback: form.callback.trim(), config: buildIdPConfig(form),
            });
            if (!result.ok) return;
            setSelectedKey(form.key.trim());
            setForm(EMPTY_PROVIDER_FORM); setCreating(false);
          }}>
            <label><span>Key</span><input value={form.key} onChange={(event) => setForm({ ...form, key: event.target.value })} placeholder="corp_sso" /></label>
            <label><span>{t("common.name")}</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
            <label><span>{t("common.type")}</span><select value={form.type} onChange={(event) => setForm({ ...form, type: event.target.value })}>
              {IDP_TYPES.map((type) => <option value={type} key={type}>
                {type === "wechat_mp" ? `${t("identity.wechat")} (MP)`
                  : type === "wechat_web" ? `${t("identity.wechat")} (Web)`
                  : type === "alipay" ? t("identity.alipay")
                  : type.toUpperCase()}
              </option>)}
            </select></label>
            {(form.type === "oidc" || form.type === "cas" || form.type === "ldap" || form.type === "github" || form.type === "saml") ? (
              <label><span>{form.type === "ldap" ? "LDAPS URL" : form.type === "cas" ? "CAS Base URL" : form.type === "saml" ? "Entity ID" : form.type === "github" ? "API URL" : "Issuer"}</span><input value={form.issuer} onChange={(event) => setForm({ ...form, issuer: event.target.value })} placeholder={form.type === "ldap" ? "ldaps://ldap.example.com:636" : "https://idp.example.com"} /></label>
            ) : null}
            {form.type === "ldap" ? (
              <label><span>Base DN</span><input value={form.baseDn} onChange={(event) => setForm({ ...form, baseDn: event.target.value })} placeholder="dc=example,dc=com" /></label>
            ) : null}
            {(form.type === "oidc" || form.type === "github" || form.type === "wechat_mp" || form.type === "wechat_web" || form.type === "alipay" || form.type === "ldap") ? (
              <label><span>{form.type === "ldap" ? "Bind DN" : (form.type === "wechat_mp" || form.type === "wechat_web" || form.type === "alipay") ? "App ID" : "Client ID"}</span><input value={form.clientId} onChange={(event) => setForm({ ...form, clientId: event.target.value })} /></label>
            ) : null}
            {(form.type === "oidc" || form.type === "github" || form.type === "wechat_mp" || form.type === "wechat_web" || form.type === "alipay" || form.type === "ldap") ? (
              <label><span>{form.type === "ldap" ? "Bind Password" : form.type === "alipay" ? "Private Key" : "Client / App Secret"}</span><input type="password" value={form.clientSecret} onChange={(event) => setForm({ ...form, clientSecret: event.target.value })} /></label>
            ) : null}
            {form.type === "alipay" ? (
              <label className="full"><span>Alipay Public Key</span><textarea rows={3} value={form.alipayPublicKey} onChange={(event) => setForm({ ...form, alipayPublicKey: event.target.value })} /></label>
            ) : null}
            {form.type === "saml" ? (
              <label className="full"><span>Metadata XML</span><textarea rows={4} value={form.metadataXml} onChange={(event) => setForm({ ...form, metadataXml: event.target.value })} /></label>
            ) : null}
            {(form.type === "saml" || form.type === "cas") ? (
              <label><span>{t("apps.callbackUrl")}</span><input value={form.callback} onChange={(event) => setForm({ ...form, callback: event.target.value })} /></label>
            ) : null}
          </form>
        </Modal>
      ) : null}

      {mapping ? (
        <Modal title={t("identity.presetBinding")} onClose={() => setMapping(false)} footer={<button className="btn primary" form="identity-mapping-form" disabled={!mappingForm.userId.trim() || !mappingForm.providerKey.trim() || !mappingForm.subject.trim()}>{t("identity.preset")}</button>}>
          <form id="identity-mapping-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!mappingForm.userId.trim() || !mappingForm.providerKey.trim() || !mappingForm.subject.trim()) return;
            // 邮箱只是资料，不参与主体归属；真正授权由后端可信 actor + 稳定 subject 决定。
            // 预置绑定是安全敏感写入，先走二次确认，表单值保留到确认完成。
            setMapping(false);
            setConfirm("prebind");
          }}>
            <label><span>{t("users.targetUserId")}</span><input value={mappingForm.userId} onChange={(event) => setMappingForm({ ...mappingForm, userId: event.target.value })} /></label>
            <label><span>{t("identity.key")}</span><input value={mappingForm.providerKey} onChange={(event) => setMappingForm({ ...mappingForm, providerKey: event.target.value })} /></label>
            <label className="full"><span>{t("identity.stableSubject")}</span><input value={mappingForm.subject} onChange={(event) => setMappingForm({ ...mappingForm, subject: event.target.value })} /></label>
            <label className="full"><span>{t("users.emailProfileOnly")}</span><input value={mappingForm.email} onChange={(event) => setMappingForm({ ...mappingForm, email: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
