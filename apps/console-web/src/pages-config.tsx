// 应用 / 品牌 / 策略 / 审计

import { useMemo, useState } from "react";
import { type ResolvedTheme } from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
import { resolveLoginPage } from "./login-page-url.ts";
import { EmptyState, Modal, PageHead, Panel, Status } from "./components";
import { useConsole } from "./store";
import { useTenantPolicy } from "./use-tenant-policy.ts";
import { CAPTCHA_MODE_OPTIONS } from "./tenant-policy.ts";
import type { CaptchaMode } from "./tenant-config.ts";
import { createBrandingEditor } from "./branding-editor.ts";
import { useBranding } from "./use-branding.ts";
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

const brandEditor = createBrandingEditor();

export function BrandingPage() {
  const { origins } = useConsole();
  const { draft, dirty, saving, publishing, error, update, save, publish, reload } = useBranding();
  const locales = draft?.locale?.join(", ") ?? "";
  const [previewTheme, setPreviewTheme] = useState<ResolvedTheme>("light");
  // 部署期配置在挂载前已加载完成，一次解析即可；与 OIDC 登录共用 loginBase。
  const loginPage = useMemo(() => resolveLoginPage(), []);
  const openDisabledReason = !draft?.publishedAt
    ? "尚未发布：托管登录页仍使用默认品牌"
    : dirty
      ? "请先保存或放弃未发布的草稿，避免打开后看到旧版本"
      : loginPage.ok ? "" : loginPage.reason;

  return (
    <>
      <PageHead
        title="品牌"
        subtitle={draft ? `草稿 v${draft.draftVersion} · ${draft.publishedAt ? `上次发布 ${draft.publishedAt.slice(0, 10)}` : "尚未发布"}` : "加载中…"}
        origin={origins.branding}
        actions={<>
          <button className="btn" onClick={reload} disabled={saving || publishing}>重新加载</button>
          <button className="btn" onClick={() => void save()} disabled={!draft || saving || publishing || !dirty}>保存草稿</button>
          <button className="btn primary" onClick={() => void publish()} disabled={!draft || saving || publishing || dirty}>发布</button>
        </>}
      />
      {error ? <p className="policy-error" role="alert">{error}</p> : null}
      <div className="preview-wrap">
        <div className="preview-pane">
          <div className="subtle" style={{ marginBottom: 12 }}>登录页预览 · 移动端</div>
          <div className="branding-preview-frame">
            {draft ? (
              <BrandingView
                brand={draft}
                theme={previewTheme}
                preview
                onToggleTheme={() => setPreviewTheme((current) => current === "light" ? "dark" : "light")}
              />
            ) : <div className="small" style={{ padding: 16 }}>加载中…</div>}
          </div>
          <p className="small" style={{ marginTop: 12 }}>
            预览与托管登录页使用同一套渲染；Favicon 仅在发布后作用于浏览器标签。
          </p>
          <div style={{ marginTop: 12 }}>
            {loginPage.ok && !openDisabledReason && !saving && !publishing ? (
              <a
                className="btn"
                href={loginPage.target.url}
                target="_blank"
                rel="noopener noreferrer"
                title={`打开 ${loginPage.target.host} 上当前租户的已发布登录页`}
              >打开已发布登录页 ↗</a>
            ) : (
              <button
                className="btn"
                disabled
                title={openDisabledReason || "正在保存或发布…"}
              >打开已发布登录页 ↗</button>
            )}
          </div>
        </div>
        <Panel title="品牌字段" subtitle="字段修改先保存为草稿，发布后才会出现在托管登录页。">
          <div className="panel-body">
            {!draft ? <p className="small">加载中…</p> : (
              <div className="form-grid">
                <label><span>产品名称</span><input value={draft.productName} onChange={(event) => update({ productName: event.target.value })} /></label>
                <label><span>组织名称</span><input value={draft.organizationName ?? ""} onChange={(event) => update({ organizationName: event.target.value })} /></label>
                <label className="full"><span>版权文案</span><input value={draft.copyright} onChange={(event) => update({ copyright: event.target.value })} /></label>
                <label><span>主色（#RRGGBB）</span><input value={draft.primaryColor} onChange={(event) => update({ primaryColor: event.target.value })} /></label>
                <div className="field-row" style={{ alignItems: "end" }}>
                  <span className="login-mark" style={{ marginBottom: 0, background: draft.primaryColor }} />
                </div>
                <label><span>Logo 地址</span><input value={draft.logoUrl ?? ""} placeholder="/logo.svg" onChange={(event) => update({ logoUrl: event.target.value })} /></label>
                <label><span>Favicon 地址</span><input value={draft.faviconUrl ?? ""} placeholder="https://…/favicon.ico" onChange={(event) => update({ faviconUrl: event.target.value })} /></label>
                <label className="full"><span>语言（逗号分隔）</span><input value={locales} placeholder="zh-CN, en-US" onChange={(event) => update({ locale: brandEditor.parseLocales(event.target.value) })} /></label>
                <div className="full policy-flags">
                  <label><input type="checkbox" checked={draft.login?.showRegister !== false} onChange={(event) => update({ login: { ...draft.login, showRegister: event.target.checked } })} /><span>显示注册入口</span></label>
                  <label><input type="checkbox" checked={draft.login?.showForgotPassword !== false} onChange={(event) => update({ login: { ...draft.login, showForgotPassword: event.target.checked } })} /><span>显示忘记密码</span></label>
                </div>
              </div>
            )}
          </div>
        </Panel>
      </div>
      <p className="hint">品牌草稿只影响管理端预览；只有发布后，托管登录页才会使用新配置。修改租户授权策略不在此处完成。</p>
    </>
  );
}

export function PoliciesPage() {
  const { draft, loading, saving, error, updatePassword, updateCaptchaMode, updateRequireMfa, updateRequireVerifiedEmail, reload, save } = useTenantPolicy();
  const numeric = (value: string) => (value === "" ? 0 : Number(value));

  return (
    <>
      <PageHead
        title="策略"
        subtitle="配置口令强度与登录验证码模式"
        actions={<>
          <button className="btn" onClick={() => void reload()} disabled={loading}>重新加载</button>
          <button className="btn primary" onClick={() => void save()} disabled={!draft || loading || saving}>
            {saving ? "保存中…" : "保存策略"}
          </button>
        </>}
      />
      <Panel title="密码策略" subtitle="保存后由服务端校验并递增策略版本，注册与找回密码立即使用新规则。">
        <div className="panel-body">
          {loading ? <p className="small">加载中…</p> : null}
          {error ? <p className="policy-error" role="alert">{error}</p> : null}
          {draft ? (
            <div className="form-grid">
              <label>
                <span>最小长度（4–64）</span>
                <input type="number" aria-label="最小长度" min={4} max={64} value={draft.password.minLength}
                  onChange={(event) => updatePassword({ minLength: numeric(event.target.value) })} />
              </label>
              <label>
                <span>最大长度（≤ 256）</span>
                <input type="number" aria-label="最大长度" min={4} max={256} value={draft.password.maxLength}
                  onChange={(event) => updatePassword({ maxLength: numeric(event.target.value) })} />
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label="要求大写字母" checked={draft.password.requireUpper}
                  onChange={(event) => updatePassword({ requireUpper: event.target.checked })} /><span>要求大写字母</span></label>
                <label><input type="checkbox" aria-label="要求小写字母" checked={draft.password.requireLower}
                  onChange={(event) => updatePassword({ requireLower: event.target.checked })} /><span>要求小写字母</span></label>
                <label><input type="checkbox" aria-label="要求数字" checked={draft.password.requireDigit}
                  onChange={(event) => updatePassword({ requireDigit: event.target.checked })} /><span>要求数字</span></label>
                <label><input type="checkbox" aria-label="要求特殊字符" checked={draft.password.requireSymbol}
                  onChange={(event) => updatePassword({ requireSymbol: event.target.checked })} /><span>要求特殊字符</span></label>
                <label><input type="checkbox" aria-label="检查弱口令" checked={draft.password.checkLeaked}
                  onChange={(event) => updatePassword({ checkLeaked: event.target.checked })} /><span>检查弱口令</span></label>
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
      <Panel title="登录保护" subtitle="验证码模式决定托管登录页在风控命中时展示的挑战类型；强制 MFA 要求所有用户登录时完成二次验证；邮箱验证要求用户先验证邮箱才能登录。保存后即生效。">
        <div className="panel-body">
          {draft ? (
            <div className="form-grid">
              <label>
                <span>验证码模式</span>
                <select aria-label="验证码模式" value={draft.captchaMode}
                  onChange={(event) => updateCaptchaMode(event.target.value as CaptchaMode)}>
                  {CAPTCHA_MODE_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>{option.label}</option>
                  ))}
                </select>
              </label>
              <div className="full policy-flags">
                <label><input type="checkbox" aria-label="强制 MFA" checked={draft.requireMfa}
                  onChange={(event) => updateRequireMfa(event.target.checked)} /><span>强制 MFA</span></label>
                <label><input type="checkbox" aria-label="要求邮箱验证" checked={draft.requireVerifiedEmail}
                  onChange={(event) => updateRequireVerifiedEmail(event.target.checked)} /><span>要求邮箱验证</span></label>
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
      <p className="hint">修改租户策略需要平台管理员权限；管理端创建 / 重置用户密码仍使用默认策略。</p>
    </>
  );
}

export function AuditPage() {
  const { data, origins } = useConsole();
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
      <PageHead title="审计" subtitle="登录、权限变更与配置发布全量留痕" origin={origins.audit} actions={<button className="btn" disabled title="功能暂不可用">导出（暂不可用）</button>} />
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
      <p className="hint">当前仅提供审计统计摘要，详细日志查询与导出暂不可用。</p>
    </>
  );
}
