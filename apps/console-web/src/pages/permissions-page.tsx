import { t } from "../i18n/index.ts";
// 权限目录
import { useState } from "react";
import { ConfirmDialog, EmptyState, Modal, PageHead, Panel } from "../components";
import { useConsole } from "../store";

export function PermissionsPage() {
  const { data, origins, addPermission, removePermission, notify } = useConsole();
  const [creating, setCreating] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [form, setForm] = useState({ resource: "", action: "", description: "" });
  const confirming = data.permissions.find((permission) => permission.id === confirm) ?? null;

  return (
    <>
      <PageHead
        title={t("nav.permissions")}
        subtitle={t("permissions.desc")}
        origin={origins.permissions}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>{t("permissions.create")}</button>}
      />
      <Panel>
        <div className="row c5 head"><span>{t("nav.permissions")}</span><span>{t("permissions.resource")}</span><span>{t("permissions.action")}</span><span>{t("permissions.description")}</span><span className="right">{t("permissions.roleCount")}</span></div>
        {data.permissions.map((permission) => (
          <div className="row c5" key={permission.id}>
            <span className="mono">{permission.code}</span><span>{permission.resource}</span><span>{permission.action}</span>
            <span className="subtle">{permission.description}</span>
            <span className="right"><span className="mono">{permission.roleCount}</span> <button className="btn ghost small" onClick={() => setConfirm(permission.id)} aria-label={t("permissions.deleteLabel", { code: permission.code })}>{t("common.delete")}</button></span>
          </div>
        ))}
        {!data.permissions.length ? <EmptyState title={t("permissions.empty")} description={t("permissions.emptyDesc")} /> : null}
      </Panel>
      <p className="hint">{t("roles.bindingHint")}</p>
      {confirming ? (
        <ConfirmDialog
          title={t("permissions.deleteLabel", { code: confirming.code })}
          description={t("permissions.confirmDelete", { code: confirming.code, roles: confirming.roleCount })}
          onClose={() => setConfirm(null)}
          onConfirm={() => removePermission(confirming.id)}
        />
      ) : null}
      {creating ? (
        <Modal title={t("permissions.create")} onClose={() => setCreating(false)} footer={<button className="btn primary" form="permission-form" disabled={!form.resource.trim() || !form.action.trim()}>{t("common.create")}</button>}>
          <form id="permission-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.resource.trim() || !form.action.trim()) return;
            addPermission({
              code: `${form.resource.trim()}:${form.action.trim()}`,
              resource: form.resource.trim(), action: form.action.trim(),
              description: form.description.trim() || "—",
            });
            setForm({ resource: "", action: "", description: "" }); setCreating(false);
            notify(t("permissions.submitted"), "info");
          }}>
            <label><span>{t("permissions.resource")}</span><input value={form.resource} onChange={(event) => setForm({ ...form, resource: event.target.value })} placeholder="users" autoFocus /></label>
            <label><span>{t("permissions.action")}</span><input value={form.action} onChange={(event) => setForm({ ...form, action: event.target.value })} placeholder="read" /></label>
            <label className="full"><span>{t("permissions.description")}</span><input value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
