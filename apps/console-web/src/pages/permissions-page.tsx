import { t } from "../i18n/index.ts";
// 权限目录
import { useState } from "react";
import { Callout, CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, RefreshHint } from "../components";
import { ListFooter, ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import { itemInPage } from "../page-read.ts";
import { useCollections, useConsole, useConsolePage } from "../store";
import { useWritePending } from "../write-pending.ts";

export function PermissionsPage() {
  const { origins, write, notify } = useConsole();
  const { loading, errors, retry } = useCollections(["permissions"]);
  const creatingPending = useWritePending("PERMISSION_CREATE");
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const permissionsPage = useConsolePage((pageQuery) => api.loadPermissionsPage(pageQuery), { q: query, offset, limit: 50 }, [], "permissions");
  const [creating, setCreating] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [form, setForm] = useState({ resource: "", action: "", effect: "allow" as "allow" | "deny", description: "" });
  // 删除确认只认当前页的条目；权限目录按页读取，全局快照截断后 200 条之外的条目会查空。
  const confirming = itemInPage(permissionsPage, confirm);

  return (
    <>
      <PageHead
        title={t("nav.permissions")}
        subtitle={t("permissions.desc")}
        origin={origins.permissions}
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={() => setCreating(true)}>{t("permissions.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <Callout tone="warning">{t("permissions.immutableHint")}</Callout>
      <Panel>
        <ListToolbar query={search} onQuery={setSearch} placeholder={t("list.search")}>
          <button className="btn" onClick={() => { setQuery(search.trim()); setOffset(0); }}>{t("audit.filter")}</button>
        </ListToolbar>
        <div className="row c5 head"><span>{t("nav.permissions")}</span><span>{t("permissions.resource")}</span><span>{t("permissions.action")}</span><span>{t("permissions.description")}</span><span className="right">{t("permissions.roleCount")}</span></div>
        <div className="list-scroll">
          {permissionsPage.loading ? <LoadingRows columns={5} /> : null}
          {permissionsPage.error ? <ListHint>{permissionsPage.error}</ListHint> : null}
          {!permissionsPage.loading && !permissionsPage.error ? permissionsPage.items.map((permission) => (
            <div className="row c5" key={permission.id}>
              <span className="mono">{permission.code}{permission.effect === "deny" ? <span className="pill" style={{ marginLeft: 6 }}>deny</span> : null}</span><span>{permission.resource}</span><span>{permission.action}</span>
              <span className="subtle">{permission.description}</span>
              <span className="right"><span className="mono">{permission.roleCount}</span> <button className="btn ghost small" onClick={() => setConfirm(permission.id)} aria-label={t("permissions.deleteLabel", { code: permission.code })}>{t("common.delete")}</button></span>
            </div>
          )) : null}
        </div>
        <ListFooter total={permissionsPage.total} offset={permissionsPage.offset} limit={permissionsPage.limit} busy={permissionsPage.loading} onPage={setOffset} />
        {!loading && !permissionsPage.loading && !permissionsPage.error && !permissionsPage.items.length ? <EmptyState title={t("permissions.empty")} description={t("permissions.emptyDesc")} /> : null}
      </Panel>
      <p className="hint">{t("roles.bindingHint")}</p>
      {confirming ? (
        <ConfirmDialog
          title={t("permissions.deleteLabel", { code: confirming.code })}
          description={t("permissions.confirmDelete", { code: confirming.code, roles: confirming.roleCount })}
          onClose={() => setConfirm(null)}
          onConfirm={() => write("PERMISSION_DELETE", { id: confirming.id })}
        />
      ) : null}
      {creating ? (
        <Modal title={t("permissions.create")} onClose={() => setCreating(false)} footer={<PendingButton className="btn primary" form="permission-form" pending={creatingPending} disabled={!form.resource.trim() || !form.action.trim()}>{t("common.create")}</PendingButton>}>
          <form id="permission-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!form.resource.trim() || !form.action.trim()) return;
            const result = await write("PERMISSION_CREATE", {
              input: {
                code: `${form.resource.trim()}:${form.action.trim()}`,
                resource: form.resource.trim(), action: form.action.trim(),
                effect: form.effect,
                description: form.description.trim() || "—",
              },
            });
            if (!result.ok) return;
            setForm({ resource: "", action: "", effect: "allow", description: "" }); setCreating(false);
            notify(t("permissions.submitted"), "info");
          }}>
            <label><span>{t("permissions.resource")}</span><input value={form.resource} onChange={(event) => setForm({ ...form, resource: event.target.value })} placeholder="users" autoFocus /></label>
            <label><span>{t("permissions.action")}</span><input value={form.action} onChange={(event) => setForm({ ...form, action: event.target.value })} placeholder="read" /></label>
            <label className="full"><span>策略效果 (Effect)</span><select value={form.effect} onChange={(event) => setForm({ ...form, effect: event.target.value as "allow" | "deny" })}>
              <option value="allow">allow（允许）</option>
              <option value="deny">deny（显式拒绝）</option>
            </select></label>
            <label className="full"><span>{t("permissions.description")}</span><input value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
