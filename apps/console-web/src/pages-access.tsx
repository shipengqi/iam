import { t } from "./i18n/index.ts";
// 角色 / 权限 / 身份来源 / 集成

import { useEffect, useMemo, useState } from "react";
import { CollectionErrors, EmptyState, LoadingRows, Modal, OriginBadge, PageHead, Panel, ScopeRail, Status } from "./components";
import { useCollections, useConsole, useOrgDirectory } from "./store";
import { inScope, scopeFromSelection, scopeLabel, selectionValue, tenantScope, type RoleScope } from "./scope.ts";

export function RolesPage() {
  const { data, origins, scope, setScope, notify, addRole, saveRolePermissions, revokeRolePermissions, addRoleBinding, removeRoleBinding } = useConsole();
  const { loading, errors, retry } = useCollections(["roles", "permissions"]);
  const [selectedId, setSelectedId] = useState<string>("r3");
  const [creating, setCreating] = useState(false);
  const [newRole, setNewRole] = useState<{ name: string; scope: RoleScope }>({ name: "", scope: tenantScope });
  const [addingMember, setAddingMember] = useState(false);
  const [member, setMember] = useState({ userId: "", orgId: "", inherit: true });
  const directory = useOrgDirectory();
  const nodes = directory.flatten();
  const roles = useMemo(() => data.roles.filter((role) => inScope(role.scope, scope)), [data.roles, scope]);
  const selected = roles.find((role) => role.id === selectedId) || roles[0] || null;
  const [draftPermissions, setDraftPermissions] = useState<string[]>(selected?.permissions ?? []);
  useEffect(() => {
    setDraftPermissions(selected?.permissions ?? []);
  }, [selected?.id, selected?.permissions]);

  // 勾选只改本地草稿；服务端变更统一由「保存权限」提交。
  const togglePermission = (code: string) => {
    setDraftPermissions((current) => current.includes(code)
      ? current.filter((item) => item !== code)
      : [...current, code]);
  };
  const savePermissions = () => {
    if (!selected) return;
    const saved = selected.permissions;
    const added = draftPermissions.filter((code) => !saved.includes(code));
    const removed = saved.filter((code) => !draftPermissions.includes(code));
    if (!added.length && !removed.length) {
      notify(t("roles.noPermissionChange"), "info");
      return;
    }
    if (added.length) saveRolePermissions(selected.id, added);
    if (removed.length) revokeRolePermissions(selected.id, removed);
  };

  return (
    <>
      <PageHead
        title={t("nav.roles")}
        subtitle={t("roles.desc")}
        origin={origins.roles}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>{t("roles.create")}</button>}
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
              <button className="btn primary" onClick={savePermissions}>{t("roles.savePermissions")}</button>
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
                  <button className="btn ghost small" onClick={() => removeRoleBinding(selected.id, binding.id)}>{t("common.remove")}</button>
                </div>
              ))}
              {!selected.bindings.length ? <EmptyState title={t("roles.noMembers")} description={t("roles.membersHint")} /> : null}
            </div>
          </Panel>
        </>
      ) : null}

      {creating ? (
        <Modal title={t("roles.create")} onClose={() => setCreating(false)} footer={<button className="btn primary" form="role-form" disabled={!newRole.name.trim()}>{t("common.create")}</button>}>
          <form id="role-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!newRole.name.trim()) return;
            addRole(newRole.name.trim(), newRole.scope);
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
        <Modal title={t("roles.addRoleMember")} onClose={() => setAddingMember(false)} footer={<button className="btn primary" form="binding-form" disabled={!member.userId}>{t("common.add")}</button>}>
          <form id="binding-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            const user = data.users.find((item) => item.id === member.userId);
            if (!user) return;
            addRoleBinding(selected.id, {
              userId: user.id, userName: user.name,
              org: directory.ref(member.orgId),
              inherit: member.inherit,
            });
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

export function PermissionsPage() {
  const { data, origins, addPermission, removePermission, notify } = useConsole();
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ resource: "", action: "", description: "" });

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
            <span className="right"><span className="mono">{permission.roleCount}</span> <button className="btn ghost small" onClick={() => removePermission(permission.id)} aria-label={t("permissions.deleteLabel", { code: permission.code })}>{t("common.delete")}</button></span>
          </div>
        ))}
        {!data.permissions.length ? <EmptyState title={t("permissions.empty")} description={t("permissions.emptyDesc")} /> : null}
      </Panel>
      <p className="hint">{t("roles.bindingHint")}</p>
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

export function IdentityPage() {
  const { data, origins, addProvider, saveProvider, removeProvider, prebindIdentity } = useConsole();
  const { loading, errors, retry } = useCollections(["providers", "scimTokens"]);
  const [selectedKey, setSelectedKey] = useState("corp");
  const [creating, setCreating] = useState(false);
  const [mapping, setMapping] = useState(false);
  const [form, setForm] = useState({ key: "", name: "", type: "OIDC", callback: "" });
  const [mappingForm, setMappingForm] = useState({ userId: "", providerKey: "corp", subject: "", email: "" });
  const selected = data.providers.find((provider) => provider.key === selectedKey) || data.providers[0] || null;

  return (
    <>
      <PageHead
        title={t("nav.identity")}
        subtitle={t("identity.desc")}
        origin={origins.providers}
        actions={<>
          <button className="btn" onClick={() => setMapping(true)}>{t("identity.presetExternal")}</button>
          <button className="btn primary" onClick={() => setCreating(true)}>{t("identity.add")}</button>
        </>}
      />
      <CollectionErrors errors={errors} retry={retry} />
      <Panel>
        {loading ? <LoadingRows columns={5} /> : null}
        {!loading ? <>
          <div className="row c5 head"><span>{t("common.name")}</span><span>{t("common.type")}</span><span>{t("common.status")}</span><span>{t("apps.callbackUrl")}</span><span>{t("integrations.lastUsed")}</span></div>
          {data.providers.map((provider) => (
            <div key={provider.key} className={`row c5 clickable ${selected?.key === provider.key ? "selected" : ""}`} onClick={() => setSelectedKey(provider.key)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") setSelectedKey(provider.key); }}>
              <span>{provider.name}</span><span>{provider.type}</span><span><Status value={provider.status} /></span>
              <span className="small">{provider.callback || "—"}</span><span className="mono small">{provider.lastUsed || "—"}</span>
            </div>
          ))}
          {!data.providers.length ? <EmptyState title={t("identity.empty")} description={t("identity.emptyDesc")} /> : null}
        </> : null}
      </Panel>

      {selected ? (
        <Panel title={t("integrations.configTitle", { name: selected.name })} subtitle={t("identity.configHint")}
          actions={<>
            <button className="btn" disabled title={t("common.unavailable")}>{t("integrations.testUnavailable")}</button>
            <button className="btn primary" onClick={() => saveProvider(selected.key, { name: selected.name })}>{t("integrations.saveConfig")}</button>
          </>}>
          <div className="panel-body">
            <div className="field-row"><span>Client ID</span><span className="mono">{selected.clientId || "—"}</span></div>
            <div className="field-row"><span>Client Secret</span><span className="mono">••••••••••••</span></div>
            <div className="field-row"><span>Issuer</span><span className="small">{selected.issuer || "—"}</span></div>
            <div className="field-row"><span>{t("identity.claimMapping")}</span><span className="subtle">{selected.claims || "—"}</span></div>
            <div className="field-row"><span>{t("common.status")}</span><button className="btn small" onClick={() => saveProvider(selected.key, { status: selected.status === "active" ? "disabled" : "active" })}>{selected.status === "active" ? t("common.disable") : t("common.enable")}</button></div>
            <div className="field-row"><span>{t("apps.callbackUrl")}</span><span className="small">{selected.callback || "—"}</span></div>
          </div>
          <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
            <button className="btn danger" onClick={() => { removeProvider(selected.key); setSelectedKey(""); }}>{t("identity.delete")}</button>
          </div>
        </Panel>
      ) : null}
      <p className="hint">{t("identity.testDisabled")}</p>

      {creating ? (
        <Modal title={t("identity.add")} onClose={() => setCreating(false)} footer={<button className="btn primary" form="provider-form" disabled={!form.key.trim() || !form.name.trim()}>{t("common.add")}</button>}>
          <form id="provider-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.key.trim() || !form.name.trim()) return;
            addProvider({ key: form.key.trim(), name: form.name.trim(), type: form.type, callback: form.callback.trim() });
            setSelectedKey(form.key.trim());
            setForm({ key: "", name: "", type: "OIDC", callback: "" }); setCreating(false);
          }}>
            <label><span>Key</span><input value={form.key} onChange={(event) => setForm({ ...form, key: event.target.value })} placeholder="corp_sso" /></label>
            <label><span>{t("common.name")}</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
            <label><span>{t("common.type")}</span><select value={form.type} onChange={(event) => setForm({ ...form, type: event.target.value })}>
              {["OIDC", "SAML", "CAS", "LDAP", t("identity.wechat"), t("identity.alipay"), "GitHub"].map((type) => <option key={type}>{type}</option>)}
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
            prebindIdentity({
              userId: mappingForm.userId.trim(),
              providerKey: mappingForm.providerKey.trim(),
              subject: mappingForm.subject.trim(),
              ...(mappingForm.email.trim() ? { email: mappingForm.email.trim() } : {}),
            });
            setMappingForm({ userId: "", providerKey: "corp", subject: "", email: "" });
            setMapping(false);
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

export function IntegrationsPage() {
  const { data, origins, addScimToken, removeScimToken } = useConsole();
  const [addingToken, setAddingToken] = useState(false);
  const [tokenName, setTokenName] = useState("");

  return (
    <>
      <PageHead title={t("nav.integrations")} subtitle={t("integrations.desc")} />
      <div className="two-col">
        <Panel title="SCIM Token" subtitle={t("integrations.scimDesc")}
          actions={<><OriginBadge origin={origins.scimTokens} /><button className="btn primary" onClick={() => setAddingToken(true)}>{t("integrations.createToken")}</button></>}>
          <div className="row c4 head"><span>{t("common.name")}</span><span>{t("identity.prefix")}</span><span>{t("integrations.lastUsed")}</span><span>{t("permissions.action")}</span></div>
          {data.scimTokens.map((token) => (
            <div className="row c4" key={token.id}>
              <span>{token.name}</span><span className="mono small">{token.prefix}</span><span className="mono small">{token.lastUsed || "—"}</span>
              <button className="btn ghost small" onClick={() => removeScimToken(token.id)}>{t("integrations.revoke")}</button>
            </div>
          ))}
          {!data.scimTokens.length ? <EmptyState title={t("integrations.noTokens")} description={t("integrations.tokenDesc")} /> : null}
        </Panel>
        <Panel title="Webhook" subtitle={t("integrations.hmacHint")}
          actions={<><OriginBadge origin={origins.webhooks} /><button className="btn primary" disabled title={t("common.unavailable")}>{t("integrations.addWebhookUnavailable")}</button></>}>
          <div className="row c4 head"><span>{t("common.name")}</span><span>{t("audit.event")}</span><span>{t("common.status")}</span><span>{t("permissions.action")}</span></div>
          {data.webhooks.map((item) => (
            <div className="row c4" key={item.id}>
              <span>{item.name}</span><span className="small">{item.events}</span><span><Status value={item.status} /></span>
              <span className="head-actions"><button className="btn ghost small" disabled title={t("common.unavailable")}>{item.status === "active" ? t("common.disable") : t("common.enable")}</button><button className="btn ghost small" disabled title={t("common.unavailable")}>{t("common.delete")}</button></span>
            </div>
          ))}
          {!data.webhooks.length ? <EmptyState title={t("integrations.noWebhooks")} description={t("integrations.webhookDesc")} /> : null}
        </Panel>
      </div>
      <p className="hint">{t("integrations.scimHint")}</p>

      {addingToken ? (
        <Modal title={t("integrations.createScimToken")} onClose={() => setAddingToken(false)} footer={<button className="btn primary" form="token-form" disabled={!tokenName.trim()}>{t("common.create")}</button>}>
          <form id="token-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!tokenName.trim()) return;
            addScimToken(tokenName.trim()); setTokenName(""); setAddingToken(false);
          }}>
            <label className="full"><span>{t("common.name")}</span><input value={tokenName} onChange={(event) => setTokenName(event.target.value)} placeholder="hr-sync" autoFocus /></label>
          </form>
          <p className="hint">{t("integrations.tokenHint")}</p>
        </Modal>
      ) : null}

    </>
  );
}
