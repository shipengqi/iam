import { t } from "../i18n/index.ts";
// 角色与成员绑定
import { useEffect, useMemo, useRef, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail } from "../components";
import { useCollections, useConsole, useOrgDirectory } from "../store";
import { OrgPicker } from "../org-picker.tsx";
import { useWritePending } from "../write-pending.ts";
import { inScope, scopeFromSelection, scopeLabel, selectionValue, tenantScope, type RoleScope } from "../scope.ts";

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((code) => b.includes(code));
}

export function RolesPage() {
  const { data, origins, scope, setScope, notify, addRole, updateRole, setRolePermissions, addRoleBinding, removeRoleBinding } = useConsole();
  const { loading, errors, retry } = useCollections(["roles", "permissions"]);
  const creatingPending = useWritePending("ROLE_CREATE");
  const editPending = useWritePending("ROLE_UPDATE");
  const bindingPending = useWritePending("ROLE_BINDING_ADD");
  // 不预设样本角色 id：列表到达后由 roles[0] 兜底，避免演示数据决定首屏选择。
  const [selectedId, setSelectedId] = useState<string>("");
  const [creating, setCreating] = useState(false);
  const [newRole, setNewRole] = useState<{ name: string; scope: RoleScope }>({ name: "", scope: tenantScope });
  const [editing, setEditing] = useState(false);
  const [roleDraft, setRoleDraft] = useState({ name: "", description: "" });
  const [editError, setEditError] = useState<string | null>(null);
  const [addingMember, setAddingMember] = useState(false);
  const [confirmBinding, setConfirmBinding] = useState<string | null>(null);
  const [member, setMember] = useState({ userId: "", orgId: "", inherit: true });
  const directory = useOrgDirectory();
  const nodes = directory.flatten();
  const roles = useMemo(() => data.roles.filter((role) => inScope(role.scope, scope)), [data.roles, scope]);
  const selected = roles.find((role) => role.id === selectedId) || roles[0] || null;
  const reservedRole = selected?.code.toLowerCase() === "superadmin";
  const canEditRole = !!selected?.code && !reservedRole;
  const openEdit = () => {
    if (!selected || !canEditRole) return;
    setRoleDraft({ name: selected.name, description: selected.description });
    setEditError(null);
    setEditing(true);
  };
  const submitEdit = async () => {
    if (!selected || !canEditRole || editPending) return;
    const name = roleDraft.name.trim();
    if (!name) { setEditError(t("roles.error.nameRequired")); return; }
    const result = await updateRole({
      id: selected.id, code: selected.code, name,
      description: roleDraft.description, parentId: selected.parentId, scope: selected.scope,
    });
    if (!result.ok) { setEditError(result.message); return; }
    setEditing(false);
  };
  const confirmingBinding = selected?.bindings.find((binding) => binding.id === confirmBinding) ?? null;
  const [draftPermissions, setDraftPermissions] = useState<string[]>(selected?.permissions ?? []);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const draftRef = useRef(draftPermissions);
  draftRef.current = draftPermissions;
  // 一旦发出保存，本次编辑就由用户持有：部分失败或写后重载都不静默重置草稿。
  const heldRoleRef = useRef<string | null>(null);
  const acknowledgedRef = useRef<{ roleId: string; permissions: string[] } | null>(null);
  useEffect(() => {
    const ack = acknowledgedRef.current;
    // 成功后服务端基准追上目标才释放草稿；失败保留到用户重试或切换角色。
    if (ack && ack.roleId === selected?.id && samePermissions(ack.permissions, selected?.permissions ?? [])) {
      acknowledgedRef.current = null;
      heldRoleRef.current = null;
    }
    if (heldRoleRef.current === selected?.id && selected?.id) {
      setDraftPermissions(draftRef.current);
    } else {
      heldRoleRef.current = null;
      setDraftPermissions(selected?.permissions ?? []);
    }
  }, [selected?.id, selected?.permissions]);

  // 勾选只改本地草稿；服务端变更统一由一次「保存权限」提交。
  const togglePermission = (code: string) => {
    setDraftPermissions((current) => current.includes(code)
      ? current.filter((item) => item !== code)
      : [...current, code]);
  };
  const savePermissions = async () => {
    if (!selected || saving || loading) return;
    if (samePermissions(draftPermissions, selected.permissions)) {
      notify(t("roles.noPermissionChange"), "info");
      return;
    }
    const target = [...draftPermissions];
    heldRoleRef.current = selected.id;
    acknowledgedRef.current = null;
    setSaveError(null);
    setSaving(true);
    try {
      const result = await setRolePermissions(selected.id, selected.permissions, target);
      if (result.ok) acknowledgedRef.current = { roleId: selected.id, permissions: target };
      if (!result.ok) setSaveError(result.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <PageHead
        title={t("nav.roles")}
        subtitle={t("roles.desc")}
        origin={origins.roles}
        actions={<><RefreshHint visible={loading} /><button className="btn primary" onClick={() => setCreating(true)}>{t("roles.create")}</button></>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <div className="split">
        <ScopeRail title={t("common.scope")} nodes={nodes} selected={scope} onSelect={setScope} />
        <div className="split-main">
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && roles.length ? (
            <>
              <div className="row c4r head"><span>{t("nav.roles")}</span><span>{t("common.scope")}</span><span>{t("orgs.members")}</span><span>{t("nav.permissions")}</span></div>
              {roles.map((role) => (
                <div key={role.id} className={`row c4r clickable ${selected?.id === role.id ? "selected" : ""}`} onClick={() => setSelectedId(role.id)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") setSelectedId(role.id); }}>
                  <span>{role.name}</span><span className="subtle">{scopeLabel(role.scope, data.orgs)}</span><span className="mono">{role.members}</span><span className="mono">{role.permissions.length || "—"}</span>
                </div>
              ))}
            </>
          ) : <EmptyState title={t("roles.noMatch")} description={t("roles.emptyDesc")} />}
        </div>
      </div>

      {selected ? (
        <>
          <Panel className="role-info" title={t("roles.infoTitle", { name: selected.name })} subtitle={t("roles.infoHint")}
            actions={canEditRole
              ? <button className="btn small" onClick={openEdit}>{t("common.edit")}</button>
              : <span className="subtle" title={t("roles.reservedHint")}>{t("roles.reserved")}</span>}>
            <div className="panel-body two-col">
              <label className="field-row"><span>{t("roles.name")}</span><span>{selected.name}</span></label>
              <label className="field-row"><span>{t("roles.code")}</span><span className="mono">{selected.code || "—"}</span></label>
              <label className="field-row"><span>{t("roles.description")}</span><span className="subtle">{selected.description || "—"}</span></label>
              <label className="field-row"><span>{t("common.scope")}</span><span className="subtle">{scopeLabel(selected.scope, data.orgs)} · {t("roles.scopeImmutable")}</span></label>
            </div>
          </Panel>

          <Panel className="role-permissions" title={t("roles.permissionsTitle", { name: selected.name })} subtitle={t("roles.permissionHint")}>
            <div className="panel-body">
              {data.permissions.map((permission) => (
                <label className="field-row" key={permission.id} style={{ cursor: "pointer" }}>
                  <span className="mono">{permission.code}</span>
                  <input type="checkbox" checked={draftPermissions.includes(permission.code)} onChange={() => togglePermission(permission.code)} aria-label={permission.code} />
                </label>
              ))}
            </div>
            <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
              <PendingButton className="btn primary" onClick={savePermissions} pending={saving} busyLabel={t("common.saving")} disabled={loading}>{t("roles.savePermissions")}</PendingButton>
              {saveError ? <p className="subtle" role="alert">{saveError}</p> : null}
            </div>
          </Panel>

          <Panel className="role-members" title={t("roles.membersTitle", { name: selected.name })} subtitle={t("roles.memberScopeHint")}
            actions={<button className="btn primary" onClick={() => setAddingMember(true)}>{t("roles.addMember")}</button>}>
            <div className="panel-body">
              <label className="field-row"><span>{t("roles.dataScope")}</span><select value={selected.dataScope} disabled title={t("common.unavailable")}>
                <option value="ALL">ALL</option><option value="DEPT_AND_CHILD">DEPT_AND_CHILD</option><option value="SELF">SELF</option>
              </select><span className="subtle">{t("common.temporarilyUnavailable")}</span></label>
              <div className="row c5 head" style={{ borderTop: "1px solid var(--iam-line)" }}><span>{t("orgs.members")}</span><span>{t("nav.orgs")}</span><span>{t("common.inherit")}</span><span>{t("roles.boundAt")}</span><span>{t("permissions.action")}</span></div>
              {selected.bindings.map((binding) => (
                <div className="row c5" key={binding.id}>
                  <span>{binding.userName}</span><span className="subtle">{binding.org ? directory.name(binding.org.id) : t("roles.scopeTenant")}</span>
                  <span>{binding.inherit ? <span className="pill">{t("roles.inherit")}</span> : <span className="subtle">{t("roles.scopeOrgOnly")}</span>}</span>
                  <span className="mono small">{binding.createdAt}</span>
                  <PendingRegion target={binding.id}><button className="btn ghost small" onClick={() => setConfirmBinding(binding.id)}>{t("common.remove")}</button></PendingRegion>
                </div>
              ))}
              {!selected.bindings.length ? <EmptyState title={t("roles.noMembers")} description={t("roles.membersHint")} /> : null}
            </div>
          </Panel>
        </>
      ) : null}

      {selected && confirmingBinding ? (
        <ConfirmDialog
          title={t("common.remove")}
          description={t("roles.confirmRemoveBinding", { name: confirmingBinding.userName, role: selected.name })}
          onClose={() => setConfirmBinding(null)}
          onConfirm={() => removeRoleBinding(selected.id, confirmingBinding.id)}
        />
      ) : null}

      {creating ? (
        <Modal title={t("roles.create")} onClose={() => setCreating(false)} footer={<PendingButton className="btn primary" form="role-form" pending={creatingPending} disabled={!newRole.name.trim()}>{t("common.create")}</PendingButton>}>
          <form id="role-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            if (!newRole.name.trim()) return;
            const result = await addRole(newRole.name.trim(), newRole.scope);
            if (!result.ok) return;
            setNewRole({ name: "", scope: tenantScope }); setCreating(false);
          }}>
            <label className="full"><span>{t("roles.name")}</span><input value={newRole.name} onChange={(event) => setNewRole({ ...newRole, name: event.target.value })} autoFocus /></label>
            <label className="full" title={t("roles.scopeHint")}><span>{t("common.scope")}</span><select value={selectionValue(newRole.scope)} onChange={(event) => setNewRole({ ...newRole, scope: scopeFromSelection(event.target.value) })}>
              <option value="tenant">{t("roles.scopeTenant")}</option>
              <option value="organization">{t("roles.scopeOrg")}</option>
            </select></label>
          </form>
        </Modal>
      ) : null}

      {editing && selected && canEditRole ? (
        <Modal title={t("roles.editInfo")} onClose={() => setEditing(false)} footer={<PendingButton className="btn primary" form="role-edit-form" pending={editPending} disabled={!roleDraft.name.trim()}>{t("common.save")}</PendingButton>}>
          <form id="role-edit-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            await submitEdit();
          }}>
            <label className="full"><span>{t("roles.name")}</span><input maxLength={255} value={roleDraft.name} onChange={(event) => setRoleDraft({ ...roleDraft, name: event.target.value })} autoFocus /></label>
            <label className="full"><span>{t("roles.description")}</span><textarea maxLength={512} rows={3} value={roleDraft.description} onChange={(event) => setRoleDraft({ ...roleDraft, description: event.target.value })} /></label>
            <label className="full"><span>{t("roles.code")}</span><input className="mono" value={selected.code} readOnly /></label>
            <label className="full"><span>{t("common.scope")}</span><input value={scopeLabel(selected.scope, data.orgs)} readOnly /><span className="small subtle hint-line">{t("roles.scopeImmutable")}</span></label>
          </form>
          {editError ? <p className="subtle" role="alert">{editError}</p> : null}
        </Modal>
      ) : null}

      {addingMember && selected ? (
        <Modal title={t("roles.addRoleMember")} onClose={() => setAddingMember(false)} footer={<PendingButton className="btn primary" form="binding-form" pending={bindingPending} disabled={!member.userId}>{t("common.add")}</PendingButton>}>
          <form id="binding-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            const user = data.users.find((item) => item.id === member.userId);
            if (!user) return;
            const result = await addRoleBinding(selected.id, {
              userId: user.id, userName: user.name,
              org: directory.ref(member.orgId),
              inherit: member.inherit,
            });
            if (!result.ok) return;
            setMember({ userId: "", orgId: "", inherit: true }); setAddingMember(false);
          }}>
            <label className="full"><span>{t("nav.users")}</span><select value={member.userId} onChange={(event) => setMember({ ...member, userId: event.target.value })}>
              <option value="">{t("roles.selectUser")}</option>
              {data.users.map((user) => <option key={user.id} value={user.id}>{user.name} · {user.id}</option>)}
            </select></label>
            <label className="full"><span>{t("nav.orgs")}</span><OrgPicker
              value={member.orgId}
              onChange={(orgId) => setMember({ ...member, orgId, inherit: orgId ? member.inherit : false })}
              nullLabel={t("roles.scopeTenant")}
            /></label>
            <div className="full policy-flags">
              <label>
                <input type="checkbox" checked={member.inherit} disabled={!member.orgId} onChange={(event) => setMember({ ...member, inherit: event.target.checked })} />
                {t("roles.inheritToChildren")}
              </label>
              {!member.orgId ? <span className="small subtle hint-line">{t("roles.inheritNeedsOrg")}</span> : null}
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
