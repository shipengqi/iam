// 概览 / 组织 / 用户

import { describeConsoleError } from "./console-error.ts";
import { useMemo, useState } from "react";
import { EmptyState, ErrorState, LoadingRows, Modal, OriginBadge, PageHead, Panel, ScopeRail, Status } from "./components";
import { useConsole } from "./store";
import { overviewMetrics } from "./origins.ts";

export function OverviewPage() {
  const { data, connected, origins, loading, errors, retryCollection, setPage, notify } = useConsole();
  const error = errors.audit ?? errors.users ?? errors.orgs ?? errors.apps;
  const retry = () => {
    retryCollection("audit"); retryCollection("users"); retryCollection("orgs"); retryCollection("apps");
  };
  const now = new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });

  return (
    <>
      <PageHead
        title="概览"
        subtitle={`${data.tenant.name} · 身份服务运行正常`}
        meta={`截至今天 ${now}${connected ? " · API 已连接，未落地的板块标注为演示数据" : " · 演示数据"}`}
      />
      {error ? <Panel><ErrorState description={`无法加载运营数据：${describeConsoleError(error)}`} onRetry={retry} /></Panel> : null}
      <div className="metrics">
        {overviewMetrics(data, origins).map((metric) => (
          <div className="metric" key={metric.collection}>
            <span>{metric.label}</span>
            <b className="mono">{metric.value}</b>
            <OriginBadge origin={metric.origin} />
          </div>
        ))}
      </div>
      {loading ? <div style={{ marginTop: 12 }}><Panel><LoadingRows /></Panel></div> : null}
      <div className="two-col" style={{ marginTop: 12 }}>
        <Panel title="待处理" actions={<OriginBadge origin={origins.pending} />}>
          {data.pending.map((item) => (
            <div className="card-line" key={item.id}>
              <div>
                <div>{item.text}</div>
                <div className="subtle">{item.at} · {item.action}</div>
              </div>
              <button className="btn small" onClick={() => notify(`已打开：${item.text}`, "info")}>{item.action}</button>
            </div>
          ))}
          {!data.pending.length ? <EmptyState title="没有待处理事项" description="审批、设备确认与到期提醒会显示在这里。" /> : null}
        </Panel>
        <Panel title="最近活动" actions={<OriginBadge origin={origins.activities} />}>
          {data.activities.map((item) => (
            <div className="activity" key={item.id}>
              <i className={`status-dot ${item.tone}`} />
              <span className="text">{item.text}</span>
              <span className="mono small">{item.at}</span>
            </div>
          ))}
          <div className="hint"><button className="btn ghost small" onClick={() => setPage("audit")}>查看全部审计 →</button></div>
        </Panel>
      </div>
    </>
  );
}

export function OrgsPage() {
  const { data, origins, scope, setScope, addOrg, removeOrg, loading, errors, retryCollection } = useConsole();
  const error = errors.orgs;
  const retry = () => retryCollection("orgs");
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [parentId, setParentId] = useState("");
  const selected = data.orgs.find((org) => org.id === scope) || null;

  return (
    <>
      <PageHead
        title="组织"
        subtitle="维护组织树，权限沿物化路径向下继承"
        origin={origins.orgs}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>新建组织</button>}
      />
      {error ? <ErrorState description={describeConsoleError(error)} onRetry={retry} /> : null}
      <div className="split wide">
        <aside className="scope-rail" aria-label="组织树">
          <div className="rail-title">全部组织 <span className="mono">{data.orgs.length}</span></div>
          <button className={`scope-item ${scope === null ? "selected" : ""}`} onClick={() => setScope(null)}>
            <span>全部组织</span><span className="count">{data.orgs.reduce((sum, org) => sum + org.memberCount, 0)}</span>
          </button>
          {data.orgs.map((org) => (
            <button
              key={org.id}
              className={`scope-item ${scope === org.id ? "selected" : ""}`}
              style={{ paddingLeft: org.parentId ? 28 : 10 }}
              onClick={() => setScope(org.id)}
            >
              <span>{org.parentId ? "" : org.path ? "▾ " : ""}{org.name}</span>
              <span className="count">{org.memberCount || ""}</span>
            </button>
          ))}
        </aside>
        <div className="split-main">
          {loading ? <div className="split-inner"><LoadingRows rows={2} columns={2} /></div> : null}
          {selected ? (
            <div className="split-inner">
              <div className="page-head" style={{ marginBottom: 14 }}>
                <div>
                  <h2>{selected.name}</h2>
                  <p className="subtle">路径 {selected.path || "—"} · {data.orgs.filter((org) => org.parentId === selected.id).length} 个子组织 · {selected.memberCount} 名成员</p>
                </div>
                <div className="head-actions">
                  <span className="subtle">编辑组织</span>
                  <button className="btn small danger" onClick={() => { removeOrg(selected.id); setScope(null); }}>删除</button>
                </div>
              </div>
              <div className="two-col" style={{ borderTop: "1px solid var(--iam-selected)", paddingTop: 14 }}>
                <div className="card"><div className="subtle">成员</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.memberCount}</div></div>
                <div className="card"><div className="subtle">角色绑定</div><div className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{selected.bindingCount}</div></div>
              </div>
              <p className="hint">组织级绑定在此节点始终生效；开启继承后，子组织一并生效。</p>
            </div>
          ) : (
            <EmptyState
              title="选择一个组织"
              description="从左侧树中查看成员数、角色绑定与继承关系。"
              action={<button className="btn primary" onClick={() => setCreating(true)}>新建组织</button>}
            />
          )}
        </div>
      </div>
      {creating ? (
        <Modal
          title="新建组织"
          onClose={() => setCreating(false)}
          footer={<button className="btn primary" form="org-form" disabled={!name.trim()}>创建</button>}
        >
          <form id="org-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!name.trim()) return;
            addOrg({ name: name.trim(), code: code.trim() || name.trim(), ...(parentId ? { parentId } : {}) });
            setName(""); setCode(""); setParentId(""); setCreating(false);
          }}>
            <label className="full"><span>组织名称</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder="例如：算法组" autoFocus /></label>
            <label><span>标识 code</span><input value={code} onChange={(event) => setCode(event.target.value)} placeholder="algorithm" /></label>
            <label><span>上级组织</span><select value={parentId} onChange={(event) => setParentId(event.target.value)}>
              <option value="">无（顶层组织）</option>
              {data.orgs.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
            </select></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function UsersPage() {
  const { data, origins, scope, setScope, connected, loading, errors, retryCollection, addUser, toggleUserStatus, removeUser, resetPassword, forceLogout } = useConsole();
  const error = errors.users ?? errors.orgs;
  const retry = () => { retryCollection("users"); retryCollection("orgs"); };
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: "", username: "", password: "", email: "", orgId: "" });

  const filtered = useMemo(() => data.users.filter((user) => {
    const inScope = !scope || user.orgIds.includes(scope);
    const matchesSearch = !search || user.name.includes(search) || user.username.includes(search) || user.email.includes(search);
    const matchesStatus = status === "all" || user.status === status;
    return inScope && matchesSearch && matchesStatus;
  }), [data.users, scope, search, status]);
  const selected = data.users.find((user) => user.id === selectedId) || filtered[0] || null;
  const orgName = (id: string) => data.orgs.find((org) => org.id === id)?.name || id;

  return (
    <>
      <PageHead
        title="用户"
        subtitle="管理组织内的身份、状态与登录方式"
        origin={origins.users}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>创建用户</button>}
      />
      {error ? <ErrorState description={describeConsoleError(error)} onRetry={retry} /> : null}
      <div className="split">
        <ScopeRail
          title="作用域"
          items={data.orgs.map((org) => ({ id: org.id, label: org.name, count: org.memberCount }))}
          selected={scope}
          onSelect={setScope}
        />
        <div className="split-main">
          <div className="toolbar">
            <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="搜索姓名或邮箱" aria-label="搜索用户" />
            <div className="segmented" role="group" aria-label="状态筛选">
              {[["all", "全部"], ["active", "正常"], ["disabled", "已停用"]].map(([value, label]) => (
                <button key={value} className={status === value ? "active" : ""} onClick={() => setStatus(value)}>{label}</button>
              ))}
            </div>
          </div>
          {loading ? <LoadingRows columns={4} /> : null}
          {!loading && filtered.length ? (
            <>
              <div className="row c4 head"><span>姓名</span><span>状态</span><span>组织</span><span className="right">最近登录</span></div>
              {filtered.map((user) => (
                <div
                  key={user.id}
                  className={`row c4 clickable ${selected?.id === user.id ? "selected" : ""}`}
                  onClick={() => setSelectedId(user.id)}
                  onKeyDown={(event) => { if (event.key === "Enter") setSelectedId(user.id); }}
                  role="button"
                  tabIndex={0}
                >
                  <span>{user.name} <span className="mono small">{user.id}</span></span>
                  <span><Status value={user.status} labels={{ active: "正常", disabled: "已停用" }} /></span>
                  <span className="subtle">{user.orgIds.map(orgName).join(" / ") || "—"}</span>
                  <span className="mono small right">{user.lastLogin ?? "—"}</span>
                </div>
              ))}
            </>
          ) : null}
          {!loading && !filtered.length ? (
            <EmptyState title="没有匹配的用户" description="试试清除搜索条件，或切换到其他作用域。" />
          ) : null}
        </div>
      </div>

      {selected ? (
        <Panel className="user-detail" title={`${selected.name} · 用户详情`} subtitle="点击列表行打开；包含基本信息、组织、角色、会话与安全设置">
          <div className="panel-body two-col">
            <div className="field-stack">
              <div className="field-row"><span>手机号</span><span className="mono">{selected.phone || "—"}</span></div>
              <div className="field-row"><span>邮箱</span><span>{selected.email || "—"}</span></div>
              <div className="field-row"><span>组织</span><span>{selected.orgIds.map(orgName).join(" / ") || "—"}</span></div>
            </div>
            <div className="field-stack">
              <div className="field-row"><span>角色</span><span>{selected.roles.join("、") || "未分配"}</span></div>
              <div className="field-row"><span>活动会话</span><span className="mono">{selected.sessions ?? "—"}</span></div>
              <div className="field-row"><span>MFA</span><span>{selected.mfa == null ? "—" : selected.mfa ? <><i className="status-dot ok" />已启用</> : "未启用"}</span></div>
            </div>
          </div>
          <div className="panel-body" style={{ borderTop: "1px solid var(--iam-line)", display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" onClick={() => resetPassword(selected.id)}>重置密码</button>
            <button className="btn" onClick={() => forceLogout(selected.id)}>强制下线</button>
            <button className="btn" onClick={() => toggleUserStatus(selected.id)}>{selected.status === "active" ? "停用账号" : "启用账号"}</button>
            <button className="btn danger" onClick={() => { removeUser(selected.id); setSelectedId(null); }}>删除用户</button>
          </div>
        </Panel>
      ) : null}
      {connected ? <p className="hint">真实模式下仅用户列表、状态、创建、删除与组织归属走 admin API；其余操作已在交接文档中记录为后端缺口。</p> : null}

      {creating ? (
        <Modal
          title="创建用户"
          onClose={() => setCreating(false)}
          footer={<button className="btn primary" form="user-form" disabled={!form.name.trim() || !form.username.trim() || !form.password}>创建</button>}
        >
          <form id="user-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.username.trim() || !form.password) return;
            addUser({
              name: form.name.trim(), username: form.username.trim(), password: form.password,
              email: form.email.trim(), orgIds: form.orgId ? [form.orgId] : [],
            });
            setForm({ name: "", username: "", password: "", email: "", orgId: "" });
            setCreating(false);
          }}>
            <label><span>姓名</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} autoFocus /></label>
            <label><span>用户名</span><input value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} /></label>
            <label><span>邮箱</span><input type="email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} /></label>
            <label><span>初始密码</span><input type="password" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} /></label>
            <label className="full"><span>组织</span><select value={form.orgId} onChange={(event) => setForm({ ...form, orgId: event.target.value })}>
              <option value="">不指定</option>
              {data.orgs.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
            </select></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
