// 共享展示组件：Apple 风格外壳、状态、弹窗与作用域栏。

import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import type { DataOrigin } from "./data";
import { originLabel } from "./origins.ts";
import { useConsole } from "./store";

export function OriginBadge({ origin }: { origin: DataOrigin }) {
  const label = originLabel(origin);
  if (!label) return null;
  return (
    <span className="origin-badge" title="该板块没有真实数据源，展示演示数据">{label}</span>
  );
}

export function PageHead({ title, subtitle, meta, actions, origin }: {
  title: string;
  subtitle: string;
  meta?: string;
  actions?: ReactNode;
  origin?: DataOrigin;
}) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}{origin ? <OriginBadge origin={origin} /> : null}</h1>
        <p className="subtle">{subtitle}</p>
        {meta ? <p className="small">{meta}</p> : null}
      </div>
      {actions ? <div className="head-actions">{actions}</div> : null}
    </div>
  );
}

export function Panel({ title, subtitle, actions, children, className = "" }: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) ? (
        <div className="panel-head">
          <div>
            {title ? <strong>{title}</strong> : null}
            {subtitle ? <div className="subtle">{subtitle}</div> : null}
          </div>
          {actions ? <div className="head-actions">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function Status({ value, labels }: { value: string; labels?: Record<string, string> }) {
  const normalized = value === "active" || value === "success" ? "active" : value === "failure" || value === "bad" ? "failure" : "disabled";
  return <span><i className={`status-dot ${normalized}`} />{labels?.[value] ?? (
    normalized === "active" ? "正常" : normalized === "failure" ? "失败" : "已停用"
  )}</span>;
}

export function ScopeRail({ title, items, selected, onSelect }: {
  title: string;
  items: { id: string; label: string; count?: number | string }[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  return (
    <aside className="scope-rail" aria-label="作用域">
      <div className="rail-title">{title}</div>
      <button className={`scope-item ${selected === null ? "selected" : ""}`} onClick={() => onSelect(null)}>
        <span>全部</span><span className="count">{items.reduce((sum, item) => sum + (Number(item.count) || 0), 0) || ""}</span>
      </button>
      {items.map((item) => (
        <button key={item.id} className={`scope-item ${selected === item.id ? "selected" : ""}`} onClick={() => onSelect(item.id)}>
          <span>{item.label}</span>{item.count !== undefined ? <span className="count">{item.count}</span> : null}
        </button>
      ))}
    </aside>
  );
}

export function EmptyState({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return (
    <div className="empty" role="status">
      <div className="empty-title">{title}</div>
      <div className="subtle">{description}</div>
      {action}
    </div>
  );
}

export function ErrorState({ description, onRetry }: { description: string; onRetry: () => void }) {
  return (
    <EmptyState
      title="请求失败"
      description={description}
      action={<button className="btn" onClick={onRetry}>重试</button>}
    />
  );
}

export function LoadingRows({ rows = 3, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div aria-busy="true" aria-label="正在加载">
      {Array.from({ length: rows }, (_, index) => (
        <div className="row" key={index} style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}>
          {Array.from({ length: columns }, (__, column) => <div className="skeleton" key={column} style={{ width: column === 0 ? "70%" : "50%" }} />)}
        </div>
      ))}
    </div>
  );
}

export function Modal({ title, children, onClose, footer }: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  footer?: ReactNode;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">{title}</div>
        <div className="modal-body">{children}</div>
        <div className="modal-foot">
          <button className="btn" onClick={onClose}>取消</button>
          {footer}
        </div>
      </div>
    </div>
  );
}

export function Notice() {
  const { notice, dismissNotice } = useConsole();
  if (!notice) return null;
  return (
    <div className={`notice ${notice.tone}`} role="status" aria-live="polite">
      <i className="status-dot" />
      <span style={{ flex: 1 }}>{notice.text}</span>
      <button className="btn ghost small" onClick={dismissNotice} aria-label="关闭提示">关闭</button>
    </div>
  );
}

/** 一次性明文凭据：复制后关闭即清空内存，绝不在本地视图里伪造明文。 */
export function OneTimeCredentialModal() {
  const { credential, closeCredential } = useConsole();
  const [copied, setCopied] = useState(false);

  useEffect(() => { setCopied(false); }, [credential]);
  if (!credential) return null;

  const copy = () => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(credential.value);
    }
    setCopied(true);
  };

  return (
    <Modal
      title={credential.label}
      onClose={closeCredential}
      footer={<button className="btn primary" onClick={copy}>{copied ? "已复制" : "复制"}</button>}
    >
      <p className="hint">{credential.hint}</p>
      <code className="mono credential-plain">{credential.value}</code>
      <p className="hint">关闭此窗口后明文不再保留，请立即保存到同步系统。</p>
    </Modal>
  );
}

export function ConnectionDialog({ onClose }: { onClose: () => void }) {
  const { connection, connect, disconnect, connected } = useConsole();
  const [draft, setDraft] = useState(connection);
  const set = (key: keyof typeof draft, value: string) => setDraft((current) => ({ ...current, [key]: value }));
  return (
    <Modal
      title="连接 admin API"
      onClose={onClose}
      footer={<button className="btn primary" onClick={() => { void connect(draft).then(onClose); }}>保存并连接</button>}
    >
      <div className="form-grid">
        <label className="full"><span>租户 ID</span><input value={draft.tenant} onChange={(event) => set("tenant", event.target.value)} /></label>
        <label className="full"><span>Access Token（Bearer）</span><input value={draft.token} placeholder="留空即使用演示数据" onChange={(event) => set("token", event.target.value)} /></label>
        <label className="full"><span>API 地址（留空走同源 /api 代理）</span><input value={draft.base} placeholder="http://localhost:8081" onChange={(event) => set("base", event.target.value)} /></label>
      </div>
      <p className="hint">管理端只接受 Bearer Token，不使用托管登录页的 SSO Cookie。留空 Token 时所有页面使用演示数据。</p>
      {connected ? <p className="hint"><button className="btn small" onClick={() => { disconnect(); onClose(); }}>断开并恢复演示数据</button></p> : null}
    </Modal>
  );
}
