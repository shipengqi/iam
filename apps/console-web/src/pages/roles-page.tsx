import { t } from "../i18n/index.ts";
// 角色与成员绑定
import { useEffect, useMemo, useRef, useState } from "react";
import { CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail } from "../components";
import { useCollections, useConsole, useOrgDirectory } from "../store";
import { useWritePending } from "../write-pending.ts";
import { inScope, scopeFromSelection, scopeLabel, selectionValue, tenantScope, type RoleScope } from "../scope.ts";
import { isPartialWrite } from "../write-ports.ts";

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((code) => b.includes(code));
}

export function RolesPage() {
  const { data, origins, scope, setScope, notify, addRole, setRolePermissions, addRoleBinding, removeRoleBinding } = useConsole();
  const { loading, errors, retry } = useCollections(["roles", "permissions"]);
  const creatingPending = useWritePending("ROLE_CREATE");
  const bindingPending = useWritePending("ROLE_BINDING_ADD");
  // 不预设样本角色 id：列表到达后由 roles[0] 兜底，避免演示数据决定首屏选择。
  const [selectedId, setSelectedId] = useState<string>("");
  const [creating, setCreating] = useState(false);
  const [newRole, setNewRole] = useState<{ name: string; scope: RoleScope }>({ name: "", scope: tenantScope });
  const [addingMember, setAddingMember] = useState(false);
  const [confirmBinding, setConfirmBinding] = useState<string | null>(null);
  const [member, setMember] = useState({ userId: "", orgId: "", inherit: true });
  const directory = useOrgDirectory();
  const nodes = directory.flatten();
  const roles = useMemo(() => data.roles.filter((role) => inScope(role.scope, scope)), [data.roles, scope]);
  const selected = roles.find((role) => role.id === selectedId) || roles[0] || null;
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
    // 成功后服务端基准追上目标才释放草稿；部分失败永远保留到用户重试或切换角色。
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
      if (!result.ok && isPartialWrite(result.value)) {
        setSaveError(t("roles.partialResult", {
          applied: result.value.applied.length,
          pending: result.value.pending.length,
        }));
      }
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
            <label className="full"><span>{t("nav.orgs")}</span><select value={member.orgId} onChange={(event) => setMember({ ...member, orgId: event.target.value })}>
              <option value="">{t("roles.scopeTenant")}</option>
              {nodes.map(({ org, depth }) => <option key={org.id} value={org.id}>{"— ".repeat(depth)}{org.name}</option>)}
            </select></label>
            <label className="full"><input type="checkbox" checked={member.inherit} onChange={(event) => setMember({ ...member, inherit: event.target.checked })} />{t("roles.inheritToChildren")}</label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
