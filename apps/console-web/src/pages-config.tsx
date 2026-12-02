// 应用 / 品牌 / 策略 / 审计

import { useEffect, useMemo, useState } from "react";
import { EmptyState, Modal, PageHead, Panel, Status } from "./components";
import { useConsole } from "./store";
import type { Branding, Policies } from "./data";
import { AUDIT_HEADERS, formatInstant, inRange, type AuditRange } from "./audit-time.ts";

export function AppsPage() {
  const { data, origins, addApp, toggleApp, removeApp } = useConsole();
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: "", protocol: "OIDC", clientId: "", callback: "", clientType: "public" as "public" | "confidential" });

  return (
    <>
      <PageHead
        title="应用"
        subtitle="注册 OIDC / SAML 客户端与回调地址"
        origin={origins.apps}
        actions={<button className="btn primary" onClick={() => setCreating(true)}>注册应用</button>}
      />
      <Panel>
        <div className="row c5a head"><span>应用</span><span>协议</span><span>Client ID</span><span>回调地址</span><span>状态</span></div>
        {data.apps.map((app) => (
          <div className="row c5a" key={app.id}>
            <span>{app.name}</span><span>{app.protocol}</span><span className="mono small">{app.clientId}</span>
            <span className="small">{app.callback}</span>
            <span className="head-actions"><Status value={app.status} /><button className="btn ghost small" onClick={() => toggleApp(app.id)}>{app.status === "active" ? "停用" : "启用"}</button><button className="btn ghost small" onClick={() => removeApp(app.id)}>删除</button></span>
          </div>
        ))}
        {!data.apps.length ? (
          <EmptyState title="还没有应用" description="注册第一个应用后，即可在此查看客户端与回调地址。" action={<button className="btn primary" onClick={() => setCreating(true)}>注册应用</button>} />
        ) : null}
      </Panel>
      <p className="hint">应用登记写入后端并立即生效：public 客户端使用 PKCE，confidential 客户端的 Client Secret 仅创建时展示一次。</p>

      {creating ? (
        <Modal title="注册应用" onClose={() => setCreating(false)} footer={<button className="btn primary" form="app-form" disabled={!form.name.trim() || !form.clientId.trim()}>注册</button>}>
          <form id="app-form" className="form-grid" onSubmit={(event) => {
            event.preventDefault();
            if (!form.name.trim() || !form.clientId.trim()) return;
            addApp({
              name: form.name.trim(), protocol: form.protocol as "OIDC" | "SAML",
              clientId: form.clientId.trim(), callback: form.callback.trim(),
              clientType: form.clientType, status: "active",
            });
            setForm({ name: "", protocol: "OIDC", clientId: "", callback: "", clientType: "public" }); setCreating(false);
          }}>
            <label><span>应用名称</span><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} autoFocus /></label>
            <label><span>协议</span><select value={form.protocol} onChange={(event) => setForm({ ...form, protocol: event.target.value })}><option>OIDC</option></select></label>
            <label><span>客户端类型</span><select value={form.clientType} onChange={(event) => setForm({ ...form, clientType: event.target.value as "public" | "confidential" })}><option value="public">public（PKCE）</option><option value="confidential">confidential（Client Secret）</option></select></label>
            <label><span>Client ID</span><input value={form.clientId} onChange={(event) => setForm({ ...form, clientId: event.target.value })} /></label>
            <label className="full"><span>回调地址</span><input value={form.callback} onChange={(event) => setForm({ ...form, callback: event.target.value })} /></label>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function BrandingPage() {
  const { data, origins, updateBranding, publishBranding, notify } = useConsole();
  const [draft, setDraft] = useState<Branding>(data.branding);
  useEffect(() => setDraft(data.branding), [data.branding]);
  const set = (patch: Partial<Branding>) => setDraft((current) => ({ ...current, ...patch }));

  return (
    <>
      <PageHead
        title="品牌"
        subtitle={`草稿 v${draft.draftVersion} · 上次发布 ${draft.publishedAt || "—"}`}
        origin={origins.branding}
        actions={<>
          <button className="btn" onClick={() => updateBranding(draft)}>保存草稿</button>
          <button className="btn primary" onClick={() => { publishBranding(); notify("品牌配置已发布到本地预览", "success"); }}>发布</button>
        </>}
      />
      <div className="preview-wrap">
        <div className="preview-pane">
          <div className="subtle" style={{ marginBottom: 12 }}>登录页预览</div>
          <div className="login-preview">
            <div className="login-mark" style={{ background: draft.primaryColor }} />
            <div className="login-title">{draft.productName}</div>
            <div className="subtle" style={{ marginBottom: 16 }}>登录以继续</div>
            <div className="login-field">邮箱</div>
            <div className="login-field" style={{ marginBottom: 0 }}>密码</div>
          </div>
        </div>
        <div>
          <Panel title="基础信息">
            <div className="panel-body">
              <label className="field-row"><span>产品名称</span><input value={draft.productName} onChange={(event) => set({ productName: event.target.value })} /></label>
              <label className="field-row"><span>版权文案</span><input value={draft.copyright} onChange={(event) => set({ copyright: event.target.value })} /></label>
              <label className="field-row"><span>品牌主色</span><span className="head-actions"><span className="mono">{draft.primaryColor.toUpperCase()}</span><input type="color" value={draft.primaryColor} onChange={(event) => set({ primaryColor: event.target.value })} aria-label="品牌主色" /></span></label>
              <div className="field-row"><span>Logo</span><span className="head-actions"><span className="mono small">{draft.logoUrl || "—"}</span><button className="btn small" onClick={() => notify("Logo 上传接口待后端补齐", "info")}>更换</button></span></div>
            </div>
          </Panel>
          <p className="hint">品牌草稿与发布当前为本地演示状态；公开读取端点已存在，写入端点待后端补齐。</p>
        </div>
      </div>
    </>
  );
}

export function PoliciesPage() {
  const { data, origins, savePolicies } = useConsole();
  const [draft, setDraft] = useState<Policies>(data.policies);
  const [open, setOpen] = useState("login");
  useEffect(() => setDraft(data.policies), [data.policies]);
  const set = (patch: Partial<Policies>) => setDraft((current) => ({ ...current, ...patch }));
  const toggle = (key: string) => setOpen((current) => (current === key ? "" : key));

  return (
    <>
      <PageHead
        title="策略"
        subtitle="租户级配置，保存后版本递增并推送到各服务"
        origin={origins.policies}
        actions={<button className="btn primary" onClick={() => savePolicies(draft)}>保存更改</button>}
      />
      <Panel>
        <div className="policy-group">
          <button className="policy-toggle" onClick={() => toggle("password")} aria-expanded={open === "password"}>
            <span><strong>密码策略</strong><span className="subtle" style={{ display: "block" }}>长度 ≥ {draft.password.minLength} · 禁止最近 {draft.password.reuse} 次重用 · {draft.password.blacklist ? "弱密码黑名单" : "未启用黑名单"}</span></span><span className="subtle">{open === "password" ? "⌄" : "›"}</span>
          </button>
          {open === "password" ? <div className="policy-body">
            <label className="field-row"><span>最小长度</span><input type="number" min={4} max={64} value={draft.password.minLength} onChange={(event) => set({ password: { ...draft.password, minLength: Number(event.target.value) } })} /></label>
            <label className="field-row"><span>禁止重用次数</span><input type="number" min={0} max={20} value={draft.password.reuse} onChange={(event) => set({ password: { ...draft.password, reuse: Number(event.target.value) } })} /></label>
            <label className="field-row"><span>弱密码黑名单</span><input type="checkbox" checked={draft.password.blacklist} onChange={(event) => set({ password: { ...draft.password, blacklist: event.target.checked } })} /></label>
          </div> : null}
        </div>
        <div className="policy-group">
          <button className="policy-toggle" onClick={() => toggle("login")} aria-expanded={open === "login"}>
            <span><strong>登录策略</strong><span className="subtle" style={{ display: "block" }}>{draft.login.sessionPolicy} · 最多 {draft.login.maxSessions} 个会话 · 空闲 {draft.login.idleMinutes} 分钟</span></span><span className="subtle">{open === "login" ? "⌄" : "›"}</span>
          </button>
          {open === "login" ? <div className="policy-body">
            <label className="field-row"><span>会话策略</span><select value={draft.login.sessionPolicy} onChange={(event) => set({ login: { ...draft.login, sessionPolicy: event.target.value } })}><option value="single">single</option><option value="multi">multi</option></select></label>
            <label className="field-row"><span>最多同时在线</span><input type="number" min={1} max={100} value={draft.login.maxSessions} onChange={(event) => set({ login: { ...draft.login, maxSessions: Number(event.target.value) } })} /></label>
            <label className="field-row"><span>空闲超时（分钟）</span><input type="number" min={1} max={1440} value={draft.login.idleMinutes} onChange={(event) => set({ login: { ...draft.login, idleMinutes: Number(event.target.value) } })} /></label>
            <label className="field-row"><span>验证码模式</span><select value={draft.login.captcha} onChange={(event) => set({ login: { ...draft.login, captcha: event.target.value } })}><option>字符图</option><option>行为验证</option></select></label>
          </div> : null}
        </div>
        <div className="policy-group">
          <button className="policy-toggle" onClick={() => toggle("sso")} aria-expanded={open === "sso"}>
            <span><strong>SSO 与 MFA</strong><span className="subtle" style={{ display: "block" }}>SSO {draft.ssoMfa.sso ? "已开启" : "已关闭"} · 强制 MFA：{draft.ssoMfa.mfaTenant ? "租户级" : "未开启"}{draft.ssoMfa.mfaOrg ? " + 组织级" : ""}</span></span><span className="subtle">{open === "sso" ? "⌄" : "›"}</span>
          </button>
          {open === "sso" ? <div className="policy-body">
            <label className="field-row"><span>启用 SSO</span><input type="checkbox" checked={draft.ssoMfa.sso} onChange={(event) => set({ ssoMfa: { ...draft.ssoMfa, sso: event.target.checked } })} /></label>
            <label className="field-row"><span>租户级强制 MFA</span><input type="checkbox" checked={draft.ssoMfa.mfaTenant} onChange={(event) => set({ ssoMfa: { ...draft.ssoMfa, mfaTenant: event.target.checked } })} /></label>
            <label className="field-row"><span>组织级强制 MFA</span><input type="checkbox" checked={draft.ssoMfa.mfaOrg} onChange={(event) => set({ ssoMfa: { ...draft.ssoMfa, mfaOrg: event.target.checked } })} /></label>
          </div> : null}
        </div>
      </Panel>
      <p className="hint">当前策略版本 v{draft.version} · 变更将在数秒内生效（真实端点为租户配置整包更新，需 superadmin）。</p>
    </>
  );
}

export function AuditPage() {
  const { data, origins, exportAudit } = useConsole();
  const [actor, setActor] = useState("");
  const [eventType, setEventType] = useState("all");
  const [range, setRange] = useState<AuditRange>("all");
  const [applied, setApplied] = useState<{ actor: string; eventType: string; range: AuditRange }>({ actor: "", eventType: "all", range: "all" });
  const filtered = useMemo(() => {
    const now = new Date();
    return data.audit.filter((event) => {
      const matchesActor = !applied.actor || event.actor.includes(applied.actor);
      const matchesType = applied.eventType === "all" || event.event.includes(applied.eventType);
      // 时间范围只由唯一 instant 事实判定，与展示串无关。
      const matchesRange = inRange(event.occurredAt, applied.range, now);
      return matchesActor && matchesType && matchesRange;
    });
  }, [data.audit, applied]);

  return (
    <>
      <PageHead title="审计" subtitle="登录、权限变更与配置发布全量留痕" origin={origins.audit} actions={<button className="btn" onClick={() => exportAudit()}>导出</button>} />
      <div className="toolbar" style={{ border: "1px solid var(--iam-line)", borderRadius: "var(--iam-radius)", background: "var(--iam-surface)", marginBottom: 12 }}>
        <select value={eventType} onChange={(event) => setEventType(event.target.value)} aria-label="事件类型">
          <option value="all">全部事件</option><option value="登录">登录</option><option value="角色">角色</option><option value="发布">发布</option><option value="密码">密码</option>
        </select>
        <select value={range} onChange={(event) => setRange(event.target.value as AuditRange)} aria-label="时间范围">
          <option value="all">全部时间</option><option value="today">今天</option><option value="older">更早</option>
        </select>
        <input type="search" value={actor} onChange={(event) => setActor(event.target.value)} placeholder="操作者" aria-label="操作者" />
        <button className="btn" onClick={() => setApplied({ actor, eventType, range })}>筛选</button>
      </div>
      <Panel>
        <div className="row c5d head">{AUDIT_HEADERS.map((label) => <span key={label}>{label}</span>)}</div>
        {filtered.map((event) => (
          <div className="row c5d" key={event.id}>
            <span className="mono">{formatInstant(event.occurredAt)}</span><span>{event.event}</span><span>{event.actor}</span>
            <span className="mono small">{event.ip}</span><span><Status value={event.result} /></span>
          </div>
        ))}
        {!filtered.length ? <EmptyState title="没有匹配的审计事件" description="调整筛选条件后再试。" /> : null}
      </Panel>
      <p className="hint">审计日志查询与导出接口待后端补齐；当前展示演示数据，导出为本地 CSV。</p>
    </>
  );
}
