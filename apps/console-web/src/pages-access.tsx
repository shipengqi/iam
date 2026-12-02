// 角色 / 权限 / 身份来源 / 集成

import { describeConsoleError } from "./console-error.ts";
import { useMemo, useState } from "react";
import { EmptyState, ErrorState, LoadingRows, Modal, OriginBadge, PageHead, Panel, ScopeRail, Status } from "./components";
import { useConsole } from "./store";
import { inScope, scopeFromSelection, scopeLabel, selectionValue, tenantScope, type RoleScope } from "./scope.ts";

export function RolesPage() {
  const { data, origins, scope, setScope, loading, errors, retryCollection, addRole, saveRolePermissions, addRoleBinding, removeRoleBinding, setRoleDataScope } = useConsole();
  const error = errors.roles ?? errors.permissions;
  const retry = () => { retryCollection("roles"); retryCollection("permissions"); };
  const [selectedId, setSelectedId] = useState<string>("r3");
  const [creating, setCreating] = useState(false);
  const [newRole, setNewRole] = useState<{ name: string; scope: RoleScope }>({ name: "", scope: tenantScope });
  const [addingMember, setAddingMember] = useState(false);
  const [member, setMember] = useState({ userId: "", orgId: "", inherit: true });
  const roles = useMemo(() => data.roles.filter((role) => inScope(role.scope, scope)), [data.roles, scope]);
  const selected = roles.find((role) => role.id === selectedId) || roles[0] || null;
  const togglePermission = (code: string) => {
    if (!selected) return;
    const next = selected.permissions.includes(code)
      ? selected.permissions.filter((item) => item !== code)
      : [...selected.permissions, code];
    saveRolePermissions(selected.id, next);
  };

  return (
    <>
      <PageHead
        title="角色"
        subtitle="租户级与组织级角色，绑定决定可见范围"
        origin={origins.roles}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>新建角色</button>}
      />
      {error ? <ErrorState description={describeConsoleError(error)} onRetry={retry} /> : null}
      <div className="split">
        <ScopeRail title="作用域" items={data.orgs.map((org) => ({ id: org.id, label: org.name }))} selected={scope} onSelect={setScope} />
        <div className="split-main">
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && roles.length ? (
            <>
              <div className="row c4r head"><span>角色</span><span>作用域</span><span>成员</span><span>权限</span></div>
              {roles.map((role) => (
                <div key={role.id} className={`row c4r clickable ${selected?.id === role.id ? "selected" : ""}`} onClick={() => setSelectedId(role.id)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") setSelectedId(role.id); }}>
                  <span>{role.name}</span><span className="subtle">{scopeLabel(role.scope, data.orgs)}</span><span className="mono">{role.members}</span><span className="mono">{role.permissions.length || "—"}</span>
                </div>
              ))}
            </>
          ) : <EmptyState title="没有匹配的角色" description="切换作用域，或新建一个租户级角色。" />}
        </div>
      </div>

      {selected ? (
        <>
          <Panel className="role-permissions" title={`${selected.name} · 权限绑定`} subtitle="按资源勾选权限点；保存后策略版本递增">
            <div className="panel-body">
              {data.permissions.map((permission) => (
                <label className="field-row" key={permission.id} style={{ cursor: "pointer" }}>
                  <span className="mono">{permission.code}</span>
                  <input type="checkbox" checked={selected.permissions.includes(permission.code)} onChange={() => togglePermission(permission.code)} aria-label={permission.code} />
                </label>
              ))}
            </div>
            <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
              <button className="btn primary" onClick={() => saveRolePermissions(selected.id, selected.permissions)}>保存权限</button>
            </div>
          </Panel>

          <Panel className="role-members" title={`${selected.name} · 成员与数据范围`} subtitle="角色绑定决定谁能拿到角色；数据范围决定能看到哪些数据"
            actions={<button className="btn primary" onClick={() => setAddingMember(true)}>添加成员</button>}>
            <div className="panel-body">
              <label className="field-row"><span>数据范围</span><select value={selected.dataScope} onChange={(event) => setRoleDataScope(selected.id, event.target.value)}>
                <option value="ALL">ALL</option><option value="DEPT_AND_CHILD">DEPT_AND_CHILD</option><option value="SELF">SELF</option>
              </select></label>
              <div className="row c5 head" style={{ borderTop: "1px solid var(--iam-line)" }}><span>成员</span><span>组织</span><span>继承</span><span>绑定时间</span><span>操作</span></div>
              {selected.bindings.map((binding) => (
                <div className="row c5" key={binding.id}>
                  <span>{binding.userName}</span><span className="subtle">{binding.orgName}</span>
                  <span>{binding.inherit ? <span className="pill">向下继承</span> : <span className="subtle">仅本组织</span>}</span>
                  <span className="mono small">{binding.createdAt}</span>
                  <button className="btn ghost small" onClick={() => removeRoleBinding(selected.id, binding.id)}>移除</button>
                </div>
              ))}
              {!selected.bindings.length ? <EmptyState title="还没有成员绑定" description="添加成员后可控制角色在组织树中的生效范围。" /> : null}
            </div>
          </Panel>
        </>
      ) : null}

      {creating ? (
        <Modal title="新建角色" onClose={() => setCreating(false)} footer={<button className="btn primary" form="role-form" disabled={!newRole.name.trim()}>创建</button>}>
          <form id="role-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!newRole.name.trim()) return;
            addRole(newRole.name.trim(), newRole.scope);
            setNewRole({ name: "", scope: tenantScope }); setCreating(false);
          }}>
            <label className="full"><span>角色名称</span><input value={newRole.name} onChange={(event) => setNewRole({ ...newRole, name: event.target.value })} autoFocus /></label>
            <label className="full" title="组织身份由成员绑定决定，角色定义只声明作用范围类型"><span>作用域</span><select value={selectionValue(newRole.scope)} onChange={(event) => setNewRole({ ...newRole, scope: scopeFromSelection(event.target.value) })}>
              <option value="tenant">租户级</option>
              <option value="organization">组织级</option>
            </select></label>
          </form>
        </Modal>
      ) : null}

      {addingMember && selected ? (
        <Modal title="添加角色成员" onClose={() => setAddingMember(false)} footer={<button className="btn primary" form="binding-form" disabled={!member.userId}>添加</button>}>
          <form id="binding-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            const user = data.users.find((item) => item.id === member.userId);
            if (!user) return;
            addRoleBinding(selected.id, {
              userId: user.id, userName: user.name,
              orgName: data.orgs.find((org) => org.id === member.orgId)?.name || "租户级",
              orgId: member.orgId || undefined,
              inherit: member.inherit,
            });
            setMember({ userId: "", orgId: "", inherit: true }); setAddingMember(false);
          }}>
            <label className="full"><span>用户</span><select value={member.userId} onChange={(event) => setMember({ ...member, userId: event.target.value })}>
              <option value="">选择用户</option>
              {data.users.map((user) => <option key={user.id} value={user.id}>{user.name} · {user.id}</option>)}
            </select></label>
            <label className="full"><span>组织</span><select value={member.orgId} onChange={(event) => setMember({ ...member, orgId: event.target.value })}>
              <option value="">租户级</option>
              {data.orgs.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
            </select></label>
            <label className="full"><input type="checkbox" checked={member.inherit} onChange={(event) => setMember({ ...member, inherit: event.target.checked })} /> 向下继承到子组织</label>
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
        title="权限"
        subtitle="权限点 = 资源 + 操作，由业务系统注册后供角色绑定"
        origin={origins.permissions}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>新建权限</button>}
      />
      <Panel>
        <div className="row c5 head"><span>权限</span><span>资源</span><span>操作</span><span>说明</span><span className="right">角色数</span></div>
        {data.permissions.map((permission) => (
          <div className="row c5" key={permission.id}>
            <span className="mono">{permission.code}</span><span>{permission.resource}</span><span>{permission.action}</span>
            <span className="subtle">{permission.description}</span>
            <span className="right"><span className="mono">{permission.roleCount}</span> <button className="btn ghost small" onClick={() => removePermission(permission.id)} aria-label={`删除 ${permission.code}`}>删除</button></span>
          </div>
        ))}
        {!data.permissions.length ? <EmptyState title="还没有权限点" description="注册第一个权限点后，即可在角色中勾选绑定。" /> : null}
      </Panel>
      <p className="hint">保存绑定后由服务端递增策略版本；权限点与角色权限绑定均走 admin API。</p>
      {creating ? (
        <Modal title="新建权限" onClose={() => setCreating(false)} footer={<button className="btn primary" form="permission-form" disabled={!form.resource.trim() || !form.action.trim()}>创建</button>}>
          <form id="permission-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.resource.trim() || !form.action.trim()) return;
            addPermission({
              code: `${form.resource.trim()}:${form.action.trim()}`,
              resource: form.resource.trim(), action: form.action.trim(),
              description: form.description.trim() || "—",
            });
            setForm({ resource: "", action: "", description: "" }); setCreating(false);
            notify("权限点已提交到服务端", "info");
          }}>
            <label><span>资源</span><input value={form.resource} onChange={(event) => setForm({ ...form, resource: event.target.value })} placeholder="users" autoFocus /></label>
            <label><span>操作</span><input value={form.action} onChange={(event) => setForm({ ...form, action: event.target.value })} placeholder="read" /></label>
            <label className="full"><span>说明</span><input value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function IdentityPage() {
  const { data, origins, loading, errors, retryCollection, addProvider, saveProvider, removeProvider, testProvider, prebindIdentity, connected } = useConsole();
  const error = errors.providers ?? errors.scimTokens;
  const retry = () => { retryCollection("providers"); retryCollection("scimTokens"); };
  const [selectedKey, setSelectedKey] = useState("corp");
  const [creating, setCreating] = useState(false);
  const [mapping, setMapping] = useState(false);
  const [form, setForm] = useState({ key: "", name: "", type: "OIDC", callback: "" });
  const [mappingForm, setMappingForm] = useState({ userId: "", providerKey: "corp", subject: "", email: "" });
  const selected = data.providers.find((provider) => provider.key === selectedKey) || data.providers[0] || null;

  return (
    <>
      <PageHead
        title="身份来源"
        subtitle="外部 IdP 联邦登录，支持 OIDC、SAML、CAS、LDAP 与社交登录"
        origin={origins.providers}
        actions={<>
          <button className="btn" onClick={() => setMapping(true)}>预置外部身份</button>
          <button className="btn primary" onClick={() => setCreating(true)}>添加身份来源</button>
        </>}
      />
      {error ? <ErrorState description={describeConsoleError(error)} onRetry={retry} /> : null}
      <Panel>
        {loading ? <LoadingRows columns={5} /> : null}
        {!loading ? <>
          <div className="row c5 head"><span>名称</span><span>类型</span><span>状态</span><span>回调地址</span><span>最近使用</span></div>
          {data.providers.map((provider) => (
            <div key={provider.key} className={`row c5 clickable ${selected?.key === provider.key ? "selected" : ""}`} onClick={() => setSelectedKey(provider.key)} role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") setSelectedKey(provider.key); }}>
              <span>{provider.name}</span><span>{provider.type}</span><span><Status value={provider.status} labels={{ active: "启用", disabled: "停用" }} /></span>
              <span className="small">{provider.callback || "—"}</span><span className="mono small">{provider.lastUsed || "—"}</span>
            </div>
          ))}
          {!data.providers.length ? <EmptyState title="还没有身份来源" description="添加 OIDC / SAML / LDAP 等来源后，用户即可联邦登录。" /> : null}
        </> : null}
      </Panel>

      {selected ? (
        <Panel title={`${selected.name} · 配置`} subtitle="配置以 AES-256-GCM 加密保存；修改后需测试连接"
          actions={<>
            <button className="btn" onClick={() => testProvider(selected.key)}>测试连接</button>
            <button className="btn primary" onClick={() => saveProvider(selected.key, { name: selected.name })}>保存配置</button>
          </>}>
          <div className="panel-body">
            <div className="field-row"><span>Client ID</span><span className="mono">{selected.clientId || "—"}</span></div>
            <div className="field-row"><span>Client Secret</span><span className="mono">••••••••••••</span></div>
            <div className="field-row"><span>Issuer</span><span className="small">{selected.issuer || "—"}</span></div>
            <div className="field-row"><span>Claim 映射</span><span className="subtle">{selected.claims || "—"}</span></div>
            <div className="field-row"><span>状态</span><button className="btn small" onClick={() => saveProvider(selected.key, { status: selected.status === "active" ? "disabled" : "active" })}>{selected.status === "active" ? "停用" : "启用"}</button></div>
            <div className="field-row"><span>回调地址</span><span className="small">{selected.callback || "—"}</span></div>
          </div>
          <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)" }}>
            <button className="btn danger" onClick={() => { removeProvider(selected.key); setSelectedKey(""); }}>删除身份来源</button>
          </div>
        </Panel>
      ) : null}
      {connected ? <p className="hint">真实模式下列表、状态与删除走 admin API；Claim 映射展示与测试连接仍为演示数据。</p> : null}

      {creating ? (
        <Modal title="添加身份来源" onClose={() => setCreating(false)} footer={<button className="btn primary" form="provider-form" disabled={!form.key.trim() || !form.name.trim()}>添加</button>}>
          <form id="provider-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.key.trim() || !form.name.trim()) return;
            addProvider({ key: form.key.trim(), name: form.name.trim(), type: form.type, callback: form.callback.trim() });
            setSelectedKey(form.key.trim());
            setForm({ key: "", name: "", type: "OIDC", callback: "" }); setCreating(false);
          }}>
            <label><span>Key</span><input value={form.key} onChange={(event) => setForm({ ...form, key: event.target.value })} placeholder="corp_sso" /></label>
            <label><span>名称</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
            <label><span>类型</span><select value={form.type} onChange={(event) => setForm({ ...form, type: event.target.value })}>
              {["OIDC", "SAML", "CAS", "LDAP", "微信", "支付宝", "GitHub"].map((type) => <option key={type}>{type}</option>)}
            </select></label>
            <label><span>回调地址</span><input value={form.callback} onChange={(event) => setForm({ ...form, callback: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}

      {mapping ? (
        <Modal title="预置外部身份绑定" onClose={() => setMapping(false)} footer={<button className="btn primary" form="identity-mapping-form" disabled={!mappingForm.userId.trim() || !mappingForm.providerKey.trim() || !mappingForm.subject.trim()}>预置</button>}>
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
            <label><span>目标用户 ID</span><input value={mappingForm.userId} onChange={(event) => setMappingForm({ ...mappingForm, userId: event.target.value })} /></label>
            <label><span>身份来源 Key</span><input value={mappingForm.providerKey} onChange={(event) => setMappingForm({ ...mappingForm, providerKey: event.target.value })} /></label>
            <label className="full"><span>稳定 Subject</span><input value={mappingForm.subject} onChange={(event) => setMappingForm({ ...mappingForm, subject: event.target.value })} /></label>
            <label className="full"><span>邮箱（仅资料）</span><input value={mappingForm.email} onChange={(event) => setMappingForm({ ...mappingForm, email: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function IntegrationsPage() {
  const { data, origins, addScimToken, removeScimToken, addWebhook, toggleWebhook, removeWebhook, connected } = useConsole();
  const [addingToken, setAddingToken] = useState(false);
  const [tokenName, setTokenName] = useState("");
  const [addingHook, setAddingHook] = useState(false);
  const [hook, setHook] = useState({ name: "", events: "" });

  return (
    <>
      <PageHead title="集成" subtitle="身份供应与事件通知的外部系统对接" />
      <div className="two-col">
        <Panel title="SCIM Token" subtitle="供 HR 系统同步用户与组"
          actions={<><OriginBadge origin={origins.scimTokens} /><button className="btn primary" onClick={() => setAddingToken(true)}>创建 Token</button></>}>
          <div className="row c4 head"><span>名称</span><span>前缀</span><span>最近使用</span><span>操作</span></div>
          {data.scimTokens.map((token) => (
            <div className="row c4" key={token.id}>
              <span>{token.name}</span><span className="mono small">{token.prefix}</span><span className="mono small">{token.lastUsed || "—"}</span>
              <button className="btn ghost small" onClick={() => removeScimToken(token.id)}>吊销</button>
            </div>
          ))}
          {!data.scimTokens.length ? <EmptyState title="还没有 Token" description="创建 Token 后，HR 系统即可通过 SCIM 同步用户与组。" /> : null}
        </Panel>
        <Panel title="Webhook" subtitle="HMAC-SHA256 签名，失败按指数退避重试"
          actions={<><OriginBadge origin={origins.webhooks} /><button className="btn primary" onClick={() => setAddingHook(true)}>添加 Webhook</button></>}>
          <div className="row c4 head"><span>名称</span><span>事件</span><span>状态</span><span>操作</span></div>
          {data.webhooks.map((item) => (
            <div className="row c4" key={item.id}>
              <span>{item.name}</span><span className="small">{item.events}</span><span><Status value={item.status} labels={{ active: "启用", disabled: "停用" }} /></span>
              <span className="head-actions"><button className="btn ghost small" onClick={() => toggleWebhook(item.id)}>{item.status === "active" ? "停用" : "启用"}</button><button className="btn ghost small" onClick={() => removeWebhook(item.id)}>删除</button></span>
            </div>
          ))}
          {!data.webhooks.length ? <EmptyState title="还没有 Webhook" description="订阅身份事件后，外部系统可以及时收到变更通知。" /> : null}
        </Panel>
      </div>
      {connected ? <p className="hint">真实模式下 SCIM Token 的创建与吊销走 admin API；Webhook 管理接口待后端补齐。</p> : null}

      {addingToken ? (
        <Modal title="创建 SCIM Token" onClose={() => setAddingToken(false)} footer={<button className="btn primary" form="token-form" disabled={!tokenName.trim()}>创建</button>}>
          <form id="token-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!tokenName.trim()) return;
            addScimToken(tokenName.trim()); setTokenName(""); setAddingToken(false);
          }}>
            <label className="full"><span>名称</span><input value={tokenName} onChange={(event) => setTokenName(event.target.value)} placeholder="hr-sync" autoFocus /></label>
          </form>
          <p className="hint">明文 Token 只在创建时返回一次；创建成功后会弹出一次性凭据窗口，请立即复制并保存到同步系统。</p>
        </Modal>
      ) : null}

      {addingHook ? (
        <Modal title="添加 Webhook" onClose={() => setAddingHook(false)} footer={<button className="btn primary" form="hook-form" disabled={!hook.name.trim() || !hook.events.trim()}>添加</button>}>
          <form id="hook-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!hook.name.trim() || !hook.events.trim()) return;
            addWebhook({ name: hook.name.trim(), events: hook.events.trim(), status: "active" });
            setHook({ name: "", events: "" }); setAddingHook(false);
          }}>
            <label><span>名称</span><input value={hook.name} onChange={(event) => setHook({ ...hook, name: event.target.value })} /></label>
            <label><span>事件</span><input value={hook.events} onChange={(event) => setHook({ ...hook, events: event.target.value })} placeholder="audit.*" /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
