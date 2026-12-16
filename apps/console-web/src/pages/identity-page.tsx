import { t } from "../i18n/index.ts";
// 身份来源与外部主体预绑定
import { useMemo, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, Status } from "../components";
import { ListHint, ListToolbar } from "../list-controls.tsx";
import { useCollections, useConsole } from "../store";
import { useWritePending } from "../write-pending.ts";

export function IdentityPage() {
  const { data, origins, addProvider, saveProvider, removeProvider, prebindIdentity } = useConsole();
  const { loading, errors, retry } = useCollections(["providers", "scimTokens"]);
  const creatingPending = useWritePending("IDP_CREATE");
  const [selectedKey, setSelectedKey] = useState("corp");
  const [creating, setCreating] = useState(false);
  const [mapping, setMapping] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "disable" | "prebind" | null>(null);
  const [form, setForm] = useState({ key: "", name: "", type: "oidc", callback: "" });
  const [mappingForm, setMappingForm] = useState({ userId: "", providerKey: "corp", subject: "", email: "" });
  const [search, setSearch] = useState("");
  const query = search.trim().toLocaleLowerCase();
  const filteredProviders = useMemo(() => {
    if (!query) return data.providers;
    return data.providers.filter((provider) => [provider.name, provider.type, provider.key]
      .some((value) => value.toLocaleLowerCase().includes(query)));
  }, [data.providers, query]);
  const selected = data.providers.find((provider) => provider.key === selectedKey) || data.providers[0] || null;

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
            <button className="btn primary" onClick={() => void saveProvider(selected.key, { name: selected.name })}>{t("integrations.saveConfig")}</button>
          </PendingRegion>}>
          <div className="panel-body">
            <div className="field-row"><span>Client ID</span><span className="mono">{selected.clientId || "—"}</span></div>
            <div className="field-row"><span>Client Secret</span><span className="mono">••••••••••••</span></div>
            <div className="field-row"><span>Issuer</span><span className="small">{selected.issuer || "—"}</span></div>
            <div className="field-row"><span>{t("identity.claimMapping")}</span><span className="subtle">{selected.claims || "—"}</span></div>
            <div className="field-row"><span>{t("common.status")}</span><button className="btn small" onClick={() => { if (selected.status === "active") setConfirm("disable"); else saveProvider(selected.key, { status: "active" }); }}>{selected.status === "active" ? t("common.disable") : t("common.enable")}</button></div>
            <div className="field-row"><span>{t("apps.callbackUrl")}</span><span className="small">{selected.callback || "—"}</span></div>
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
              return removeProvider(selected.key).then((result) => { if (result.ok) setSelectedKey(""); });
            }
            if (confirm === "disable" && selected) return saveProvider(selected.key, { status: "disabled" });
            if (confirm === "prebind") {
              return prebindIdentity({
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
            const result = await addProvider({ key: form.key.trim(), name: form.name.trim(), type: form.type, callback: form.callback.trim() });
            if (!result.ok) return;
            setSelectedKey(form.key.trim());
            setForm({ key: "", name: "", type: "oidc", callback: "" }); setCreating(false);
          }}>
            <label><span>Key</span><input value={form.key} onChange={(event) => setForm({ ...form, key: event.target.value })} placeholder="corp_sso" /></label>
            <label><span>{t("common.name")}</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
            <label><span>{t("common.type")}</span><select value={form.type} onChange={(event) => setForm({ ...form, type: event.target.value })}>
              {["oidc", "saml", "cas", "ldap", "wechat", "alipay", "github"].map((type) => <option value={type} key={type}>{type === "wechat" || type === "alipay" ? t(`identity.${type}`) : type.toUpperCase()}</option>)}
            </select></label>
            <label><span>{t("apps.callbackUrl")}</span><input value={form.callback} onChange={(event) => setForm({ ...form, callback: event.target.value })} /></label>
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
