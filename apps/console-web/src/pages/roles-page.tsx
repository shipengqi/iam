import { t } from "../i18n/index.ts";
// 角色与成员绑定
import { useEffect, useRef, useState } from "react";
import { Callout, CollectionErrors, ConfirmDialog, EmptyState, LoadingRows, Modal, PageHead, Panel, PendingButton, PendingRegion, RefreshHint, ScopeRail } from "../components";
import { ListFooter, ListHint, ListToolbar } from "../list-controls.tsx";
import { api } from "../api.ts";
import { emptyPage } from "../page-read.ts";
import type { RoleBinding } from "../data.ts";
import { useCollections, useConsole, useOrgDirectory, useConsolePage } from "../store";
import { OrgPicker } from "../org-picker.tsx";
import { useWritePending } from "../write-pending.ts";
import { scopeFromSelection, scopeLabel, selectionValue, tenantScope, type RoleScope } from "../scope.ts";

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((id) => b.includes(id));
}

export function RolesPage() {
  const { data, origins, roleBindings, scope, setScope, notify, addRole, updateRole, setRolePermissions, addRoleBinding, removeRoleBinding, addRoleExclusion, removeRoleExclusion, addGroupBinding, removeGroupBinding } = useConsole();
  const { loading, errors, retry } = useCollections(["roles", "permissions"]);
  const creatingPending = useWritePending("ROLE_CREATE");
  const editPending = useWritePending("ROLE_UPDATE");
  const bindingPending = useWritePending("ROLE_BINDING_ADD");
  const [confirmDeleteRole, setConfirmDeleteRole] = useState(false);
  const [exclusions, setExclusions] = useState<Array<{ id: string; role_a_id: string; role_b_id: string }>>([]);
  const [exclRoleA, setExclRoleA] = useState("");
  const [exclRoleB, setExclRoleB] = useState("");
  const [groups, setGroups] = useState<Array<{ id: string; display_name: string }>>([]);
  const [groupBindings, setGroupBindings] = useState<Array<{ id: string; group_id: string; role_id: string }>>([]);
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [delegations, setDelegations] = useState<Array<{ id: string; delegate_binding_id?: string; role_id: string; org_id?: string; inherit?: boolean }>>([]);
  const [delegationDraft, setDelegationDraft] = useState({ delegateBindingId: "", roleId: "", orgId: "", inherit: false });
  const [govReloadKey, setGovReloadKey] = useState(0);
  // 不预设样本角色 id：列表到达后由 items[0] 兜底，避免演示数据决定首屏选择。
  const [selectedId, setSelectedId] = useState<string>("");
  const [roleSearch, setRoleSearch] = useState("");
  const [roleQuery, setRoleQuery] = useState("");
  const [roleOffset, setRoleOffset] = useState(0);
  const rolePage = useConsolePage(
    // 角色作用域由权威绑定派生；传空数组会让组织级角色在范围栏下全部消失。
    (query) => api.loadRolesPage(data.permissions, roleBindings, query),
    { q: roleQuery, orgId: scope ?? undefined, offset: roleOffset, limit: 50 },
    // 权限计数与作用域都是对参考数据的投影：参考数据到达或更新后必须重读。
    [data.permissions, roleBindings],
    "roles",
  );
  const roles = rolePage.items;
  useEffect(() => { setRoleOffset(0); }, [scope]);
  useEffect(() => {
    let live = true;
    void Promise.allSettled([
      api.listRoleExclusions(),
      api.listGroups(),
      api.listGroupBindings(),
      api.listDelegations(),
    ]).then(([exRes, gRes, gbRes, dRes]) => {
      if (!live) return;
      if (exRes.status === "fulfilled") {
        setExclusions((exRes.value.items ?? []).map((item) => ({
          id: String(item.id ?? ""),
          role_a_id: String(item.role_a_id ?? ""),
          role_b_id: String(item.role_b_id ?? ""),
        })));
      }
      if (gRes.status === "fulfilled") setGroups(gRes.value.items ?? []);
      if (gbRes.status === "fulfilled") setGroupBindings(gbRes.value.items ?? []);
      if (dRes.status === "fulfilled") setDelegations(dRes.value.items ?? []);
    });
    return () => { live = false; };
  }, [govReloadKey]);
  const [permissionSearch, setPermissionSearch] = useState("");
  const [permissionQuery, setPermissionQuery] = useState("");
  const [permissionOffset, setPermissionOffset] = useState(0);
  const permissionPage = useConsolePage((query) => api.loadPermissionsPage(query), {
    q: permissionQuery, offset: permissionOffset, limit: 50,
  }, [], "permissions");
  const [memberSearch, setMemberSearch] = useState("");
  const [memberQuery, setMemberQuery] = useState("");
  const [memberOffset, setMemberOffset] = useState(0);
  const [creating, setCreating] = useState(false);
  const [newRole, setNewRole] = useState<{ name: string; scope: RoleScope }>({ name: "", scope: tenantScope });
  const [editing, setEditing] = useState(false);
  const [roleDraft, setRoleDraft] = useState({ name: "", description: "" });
  const [editError, setEditError] = useState<string | null>(null);
  const [addingMember, setAddingMember] = useState(false);
  const [confirmBinding, setConfirmBinding] = useState<string | null>(null);
  const [member, setMember] = useState({ userId: "", orgId: "", inherit: false });
  const [userSearch, setUserSearch] = useState("");
  const [userOptions, setUserOptions] = useState<{ id: string; name: string }[]>([]);
  const [userSearching, setUserSearching] = useState(false);
  const directory = useOrgDirectory();
  const nodes = directory.flatten();
  const selected = roles.find((role) => role.id === selectedId) || roles[0] || null;
  const selectRole = (roleId: string) => {
    // 显式选中：即使点的就是首屏兜底角色，也要把它记成用户的选择。
    setSelectedId(roleId);
    // 换角色即换一页成员列表：上一角色的分页位置对新角色没有意义。
    setMemberOffset(0);
  };
  const memberPage = useConsolePage(
    // 当前角色属于查询条件：切换角色就是换一页，不能由 load 闭包保留旧选择。
    // 未选中角色时成员面板不渲染，也就不必发请求。
    (query) => query.roleId
      ? api.loadBindingsPage(data.users, data.orgs, query)
      : Promise.resolve(emptyPage<RoleBinding>(query)),
    { q: memberQuery, roleId: selected?.id || "", offset: memberOffset, limit: 50 },
    // 成员名与组织名由参考数据解析，到达后重读一次即可显示真实名称。
    [data.users, data.orgs],
    "roles",
  );
  useEffect(() => {
    if (!addingMember) return;
    let live = true;
    setUserSearching(true);
    const timer = setTimeout(() => {
      void api.loadUsersPage({ q: userSearch, offset: 0, limit: 50 }).then((page) => {
        if (live) setUserOptions(page.items.map((user) => ({ id: user.id, name: user.name })));
      }).catch(() => { if (live) setUserOptions([]); }).finally(() => { if (live) setUserSearching(false); });
    }, 275);
    return () => { live = false; clearTimeout(timer); };
  }, [addingMember, userSearch]);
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
  const confirmingBinding = memberPage.items.find((binding) => binding.id === confirmBinding) ?? null;
  const [serverPermissionIds, setServerPermissionIds] = useState<string[]>([]);
  const [draftPermissions, setDraftPermissions] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const draftRef = useRef(draftPermissions);
  draftRef.current = draftPermissions;
  // 一旦发出保存，本次编辑就由用户持有：部分失败或写后重载都不静默重置草稿。
  const heldRoleRef = useRef<string | null>(null);
  const acknowledgedRef = useRef<{ roleId: string; permissions: string[] } | null>(null);
  useEffect(() => {
    if (!selected?.id) { setServerPermissionIds([]); setDraftPermissions([]); return; }
    // listRoles 已内嵌全量 permission_ids，选中角色不再单独发起权限请求。
    const ids = selected.permissionIds;
    const ack = acknowledgedRef.current;
    if (ack && ack.roleId === selected.id && samePermissions(ack.permissions, ids)) {
      acknowledgedRef.current = null;
      heldRoleRef.current = null;
    }
    setServerPermissionIds(ids);
    setDraftPermissions(heldRoleRef.current === selected.id && selected.id ? draftRef.current : ids);
  }, [selected?.id, selected?.permissionIds]);

  // 勾选只改本地草稿；服务端变更统一由一次「保存权限」提交。
  const togglePermission = (id: string) => {
    setDraftPermissions((current) => current.includes(id)
      ? current.filter((item) => item !== id)
      : [...current, id]);
  };
  const savePermissions = async () => {
    if (!selected || saving || loading) return;
    if (samePermissions(draftPermissions, serverPermissionIds)) {
      notify(t("roles.noPermissionChange"), "info");
      return;
    }
    const target = [...draftPermissions];
    heldRoleRef.current = selected.id;
    acknowledgedRef.current = null;
    setSaveError(null);
    setSaving(true);
    try {
      const result = await setRolePermissions(selected.id, serverPermissionIds, target);
      if (result.ok) {
        acknowledgedRef.current = { roleId: selected.id, permissions: target };
        setServerPermissionIds(target);
        await rolePage.reload();
      }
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
          <ListToolbar query={roleSearch} onQuery={setRoleSearch} placeholder={t("list.search")}>
            <button className="btn" onClick={() => { setRoleQuery(roleSearch.trim()); setRoleOffset(0); }}>{t("audit.filter")}</button>
          </ListToolbar>
          {rolePage.loading ? <LoadingRows columns={4} /> : null}
          {rolePage.error ? <ListHint role="alert">{rolePage.error}</ListHint> : null}
          {!rolePage.loading && !rolePage.error && roles.length ? (
            <>
              <div className="row c4r head"><span>{t("nav.roles")}</span><span>{t("common.scope")}</span><span>{t("orgs.members")}</span><span>{t("nav.permissions")}</span></div>
              <div className="list-scroll">
                {roles.map((role) => (
                  <div key={role.id} className={`row c4r clickable ${selected?.id === role.id ? "selected" : ""}`} onClick={() => selectRole(role.id)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") selectRole(role.id); }}>
                    <span>{role.name}</span><span className="subtle">{scopeLabel(role.scope, data.orgs)}</span><span className="mono">{role.members}</span><span className="mono">{role.permissions.length || "—"}</span>
                  </div>
                ))}
              </div>
              <ListFooter total={rolePage.total} offset={rolePage.offset} limit={rolePage.limit} busy={rolePage.loading} onPage={setRoleOffset} />
            </>
          ) : !loading && !rolePage.loading ? <EmptyState title={t("roles.noMatch")} description={t("roles.emptyDesc")} /> : null}
        </div>
      </div>

      {selected ? (
        <>
          <Panel className="role-info" title={t("roles.infoTitle", { name: selected.name })} subtitle={t("roles.infoHint")}
            actions={canEditRole
              ? <div className="head-actions"><button className="btn small" onClick={openEdit}>{t("common.edit")}</button><button className="btn small danger" onClick={() => setConfirmDeleteRole(true)}>{t("common.delete")}</button></div>
              : <span className="subtle" title={t("roles.reservedHint")}>{t("roles.reserved")}</span>}>
            <div className="panel-body two-col">
              <label className="field-row"><span>{t("roles.name")}</span><span>{selected.name}</span></label>
              <label className="field-row"><span>{t("roles.code")}</span><span className="mono">{selected.code || "—"}</span></label>
              <label className="field-row"><span>{t("roles.description")}</span><span className="subtle">{selected.description || "—"}</span></label>
              <label className="field-row"><span>{t("common.scope")}</span><span className="subtle">{scopeLabel(selected.scope, data.orgs)} · {t("roles.scopeImmutable")}</span></label>
            </div>
          </Panel>

          <Panel className="role-permissions" title={t("roles.permissionsTitle", { name: selected.name })} subtitle={t("roles.permissionHint")}>
            <ListToolbar query={permissionSearch} onQuery={setPermissionSearch} placeholder={t("list.search")}>
              <button className="btn" onClick={() => { setPermissionQuery(permissionSearch.trim()); setPermissionOffset(0); }}>{t("audit.filter")}</button>
            </ListToolbar>
            <div className="panel-body list-scroll">
              {permissionPage.loading ? <ListHint>{t("common.loading")}</ListHint> : null}
              {permissionPage.error ? <ListHint role="alert">{permissionPage.error}</ListHint> : null}
              {!permissionPage.loading && !permissionPage.error && !permissionPage.items.length ? <ListHint>{t("roles.noMatch")}</ListHint> : null}
              {permissionPage.items.map((permission) => (
                <label className="field-row" key={permission.id} style={{ cursor: "pointer" }}>
                  <span className="mono">{permission.code}</span>
                  <input type="checkbox" checked={draftPermissions.includes(permission.id)} onChange={() => togglePermission(permission.id)} aria-label={permission.code} />
                </label>
              ))}
            </div>
            <ListFooter total={permissionPage.total} offset={permissionPage.offset} limit={permissionPage.limit} busy={permissionPage.loading} onPage={setPermissionOffset} />
            <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
              <ListHint>{t("list.selectedCount", { count: draftPermissions.length })}</ListHint>
              <PendingButton className="btn primary" onClick={savePermissions} pending={saving} busyLabel={t("common.saving")} disabled={loading}>{t("roles.savePermissions")}</PendingButton>
              {saveError ? <p className="subtle" role="alert">{saveError}</p> : null}
            </div>
          </Panel>

          <Panel className="role-members" title={t("roles.membersTitle", { name: selected.name })} subtitle={t("roles.memberScopeHint")}
            actions={<button className="btn primary" onClick={() => { setUserSearch(""); setMember({ userId: "", orgId: "", inherit: false }); setAddingMember(true); }}>{t("roles.addMember")}</button>}>
            <ListToolbar query={memberSearch} onQuery={setMemberSearch} placeholder={t("list.search")}>
              <button className="btn" onClick={() => { setMemberQuery(memberSearch.trim()); setMemberOffset(0); }}>{t("audit.filter")}</button>
            </ListToolbar>
            <div className="list-scroll">
              <div className="row c5 head"><span>{t("orgs.members")}</span><span>{t("nav.orgs")}</span><span>{t("common.inherit")}</span><span>{t("roles.boundAt")}</span><span>{t("permissions.action")}</span></div>
              {memberPage.loading ? <ListHint>{t("common.loading")}</ListHint> : null}
              {memberPage.error ? <ListHint role="alert">{memberPage.error}</ListHint> : null}
              {!memberPage.loading && !memberPage.error && memberPage.items.map((binding) => (
                <div className="row c5" key={binding.id}>
                  <span>{binding.userName}</span><span className="subtle">{binding.org ? directory.name(binding.org.id) : t("roles.scopeTenant")}</span>
                  <span>{binding.inherit ? <span className="pill">{t("roles.inherit")}</span> : <span className="subtle">{t("roles.scopeOrgOnly")}</span>}</span>
                  <span className="mono small">{binding.createdAt}</span>
                  <PendingRegion target={binding.id}><button className="btn ghost small" onClick={() => setConfirmBinding(binding.id)}>{t("common.remove")}</button></PendingRegion>
                </div>
              ))}
              {!memberPage.loading && !memberPage.error && !memberPage.items.length ? <EmptyState title={t("roles.noMembers")} description={t("roles.membersHint")} /> : null}
            </div>
            <ListFooter total={memberPage.total} offset={memberPage.offset} limit={memberPage.limit} busy={memberPage.loading} onPage={setMemberOffset} />
          </Panel>

          {/* SCIM 组 → 角色绑定 */}
          <Panel title={`SCIM 组授权 · ${selected.name}`} subtitle="将同步的 SCIM 组绑定到当前角色，组成员自动生效">
            <div className="panel-body">
              <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                <select value={selectedGroupId} onChange={(e) => setSelectedGroupId(e.target.value)}>
                  <option value="">选择 SCIM 组…</option>
                  {groups.map((g) => <option key={g.id} value={g.id}>{g.display_name || g.id}</option>)}
                </select>
                <button className="btn primary small" disabled={!selectedGroupId} onClick={async () => {
                  const res = await addGroupBinding(selectedGroupId, selected.id);
                  if (res.ok) { setSelectedGroupId(""); setGovReloadKey((k) => k + 1); }
                }}>绑定组</button>
              </div>
              {groupBindings.filter((gb) => gb.role_id === selected.id).map((gb) => {
                const grp = groups.find((g) => g.id === gb.group_id);
                return (
                  <div className="field-row" key={gb.id}>
                    <span>{grp?.display_name || gb.group_id}</span>
                    <button className="btn ghost small" onClick={async () => {
                      const res = await removeGroupBinding(gb.id);
                      if (res.ok) setGovReloadKey((k) => k + 1);
                    }}>{t("common.remove")}</button>
                  </div>
                );
              })}
              {groupBindings.filter((gb) => gb.role_id === selected.id).length === 0 ? <p className="subtle small">暂无绑定的 SCIM 组。</p> : null}
            </div>
          </Panel>
        </>
      ) : null}

      {/* SoD 互斥角色规则 */}
      <Panel title="互斥角色规则 (SoD)" subtitle="禁止同一用户同时持有互斥对中的两个角色">
        <div className="panel-body">
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
            <select value={exclRoleA} onChange={(e) => setExclRoleA(e.target.value)}>
              <option value="">选择角色 A…</option>
              {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
            <select value={exclRoleB} onChange={(e) => setExclRoleB(e.target.value)}>
              <option value="">选择角色 B…</option>
              {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
            <button className="btn primary small" disabled={!exclRoleA || !exclRoleB || exclRoleA === exclRoleB} onClick={async () => {
              const res = await addRoleExclusion(exclRoleA, exclRoleB);
              if (res.ok) { setExclRoleA(""); setExclRoleB(""); setGovReloadKey((k) => k + 1); }
            }}>添加互斥</button>
          </div>
          {exclusions.map((ex) => {
            const nameOf = (id: string) => roles.find((r) => r.id === id)?.name || id;
            return (
              <div className="field-row" key={ex.id}>
                <span>{nameOf(ex.role_a_id)} ⇄ {nameOf(ex.role_b_id)}</span>
                <button className="btn ghost small" onClick={async () => {
                  const res = await removeRoleExclusion(ex.id);
                  if (res.ok) setGovReloadKey((k) => k + 1);
                }}>{t("common.delete")}</button>
              </div>
            );
          })}
          {exclusions.length === 0 ? <p className="subtle small">暂无互斥角色规则。</p> : null}
        </div>
      </Panel>

      {/* 受控角色委派目录 (D2) */}
      <Panel title="受控角色委派目录 (D2)" subtitle="允许指定绑定持有者在受控组织范围内对外授予目标角色">
        <div className="panel-body">
          <div className="form-grid" style={{ marginBottom: 10 }}>
            <label><span>委托来源绑定 ID</span><input value={delegationDraft.delegateBindingId} onChange={(e) => setDelegationDraft({ ...delegationDraft, delegateBindingId: e.target.value })} placeholder="binding_id" /></label>
            <label><span>可授予目标角色</span><select value={delegationDraft.roleId} onChange={(e) => setDelegationDraft({ ...delegationDraft, roleId: e.target.value })}>
              <option value="">选择角色…</option>
              {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select></label>
            <label><span>委派组织范围</span><OrgPicker value={delegationDraft.orgId} onChange={(orgId) => setDelegationDraft({ ...delegationDraft, orgId })} nullLabel="全租户" /></label>
            <label style={{ display: "flex", alignItems: "center", gap: 6 }}><input type="checkbox" checked={delegationDraft.inherit} onChange={(e) => setDelegationDraft({ ...delegationDraft, inherit: e.target.checked })} /><span>包含子组织</span></label>
          </div>
          <button className="btn primary small" disabled={!delegationDraft.delegateBindingId.trim() || !delegationDraft.roleId} onClick={async () => {
            try {
              await api.publishDelegation({
                delegate_binding_id: delegationDraft.delegateBindingId.trim(),
                role_id: delegationDraft.roleId,
                ...(delegationDraft.orgId ? { org_id: delegationDraft.orgId } : {}),
                inherit: delegationDraft.inherit,
              });
              notify("已发布受控角色委派", "info");
              setDelegationDraft({ delegateBindingId: "", roleId: "", orgId: "", inherit: false });
              setGovReloadKey((k) => k + 1);
            } catch (err) {
              notify(err instanceof Error ? err.message : "发布委派失败", "error");
            }
          }}>发布委派</button>
          <div style={{ marginTop: 10 }}>
            {delegations.map((d) => (
              <div className="field-row" key={d.id}>
                <span className="small">{roles.find((r) => r.id === d.role_id)?.name || d.role_id} · {d.org_id ? directory.name(d.org_id) : "全租户"}{d.inherit ? " (含子组织)" : ""}</span>
                <button className="btn ghost small" onClick={async () => {
                  try {
                    await api.revokeDelegation(d.id);
                    notify("已撤销委派", "info");
                    setGovReloadKey((k) => k + 1);
                  } catch (err) {
                    notify(err instanceof Error ? err.message : "撤销委派失败", "error");
                  }
                }}>{t("common.remove")}</button>
              </div>
            ))}
            {delegations.length === 0 ? <p className="subtle small">暂无受控委派条目。</p> : null}
          </div>
        </div>
      </Panel>

      {selected && confirmDeleteRole ? (
        <ConfirmDialog
          title={`${t("common.delete")} · ${selected.name}`}
          description={`删除角色「${selected.name}」后将同时撤销指向该角色的绑定与互斥规则，确认删除？`}
          requireText={selected.name}
          onClose={() => setConfirmDeleteRole(false)}
          onConfirm={async () => {
            try {
              await api.deleteRole(selected.id);
              notify("角色已删除", "info");
              setSelectedId("");
              await rolePage.reload();
              retry();
              return { ok: true };
            } catch (err) {
              const msg = err instanceof Error ? err.message : "删除角色失败";
              notify(msg, "error");
              return { ok: false, message: msg };
            }
          }}
        />
      ) : null}

      {selected && confirmingBinding ? (
        <ConfirmDialog
          title={t("common.remove")}
          description={t("roles.confirmRemoveBinding", { name: confirmingBinding.userName, role: selected.name })}
          onClose={() => setConfirmBinding(null)}
          onConfirm={async () => {
            const result = await removeRoleBinding(selected.id, confirmingBinding.id);
            await memberPage.reload();
            return result;
          }}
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
            <label className="full"><span>{t("common.scope")}</span><input value={scopeLabel(selected.scope, data.orgs)} readOnly /></label>
            <Callout tone="warning" className="full compact">{t("roles.scopeImmutable")}</Callout>
          </form>
          {editError ? <p className="subtle" role="alert">{editError}</p> : null}
        </Modal>
      ) : null}

      {addingMember && selected ? (
        <Modal title={t("roles.addRoleMember")} onClose={() => setAddingMember(false)} footer={<PendingButton className="btn primary" form="binding-form" pending={bindingPending} disabled={!member.userId}>{t("common.add")}</PendingButton>}>
          <form id="binding-form" className="form-grid" onSubmit={async (event) => {
            event.preventDefault();
            const user = userOptions.find((item) => item.id === member.userId);
            if (!user) return;
            const result = await addRoleBinding(selected.id, {
              userId: user.id, userName: user.name,
              org: directory.ref(member.orgId),
              inherit: member.orgId ? member.inherit : false,
            });
            if (!result.ok) return;
            setMember({ userId: "", orgId: "", inherit: false }); setAddingMember(false);
            await memberPage.reload();
          }}>
            <label className="full"><span>{t("nav.users")}</span><input type="search" value={userSearch} onChange={(event) => setUserSearch(event.target.value)} placeholder={t("list.search")} aria-label={t("nav.users")} /></label>
            <label className="full"><span>{t("roles.selectUser")}</span><select value={member.userId} onChange={(event) => setMember({ ...member, userId: event.target.value })}>
              <option value="">{t("roles.selectUser")}</option>
              {userOptions.map((user) => <option key={user.id} value={user.id}>{user.name} · {user.id}</option>)}
            </select>{userSearching ? <span className="small subtle">{t("common.loading")}</span> : null}</label>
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
