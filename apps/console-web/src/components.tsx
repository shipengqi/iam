import { t } from "./i18n/index.ts";
// 共享展示组件：Apple 风格外壳、状态、弹窗与作用域栏。

import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import type { DataOrigin } from "./data";
import type { OrgNode } from "./org-directory.ts";
import { collectionLabel, type CollectionErrors } from "./collections.ts";
import { describeConsoleError, type ConsoleError } from "./console-error.ts";
import { originLabel, type LoadedCollection } from "./origins.ts";
import { statusPresentation, type StatusValue } from "./status.ts";
import { useConsole } from "./store";

export function OriginBadge({ origin }: { origin: DataOrigin }) {
  const label = originLabel(origin);
  if (!label) return null;
  return (
    <span className="origin-badge" title={t("common.noServerData")}>{label}</span>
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

/** 状态视图只接受已命名的联合类型；文案与圆点样式由 status.ts 一处给出。 */
export function Status({ value }: { value: StatusValue }) {
  const { tone, label } = statusPresentation(value);
  return <span><i className={`status-dot ${tone}`} />{label}</span>;
}

/** 唯一的作用域栏：缩进与展开标记来自目录的 depth / hasChildren，不再读 path。 */
export function ScopeRail({ title, nodes, selected, onSelect }: {
  title: string;
  nodes: readonly OrgNode[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const total = nodes.reduce((sum, node) => sum + node.org.memberCount, 0);
  return (
    <aside className="scope-rail" aria-label={t("common.scope")}>
      <div className="rail-title">{title} <span className="mono">{nodes.length}</span></div>
      <button className={`scope-item ${selected === null ? "selected" : ""}`} onClick={() => onSelect(null)}>
        <span>{t("common.all")}</span><span className="count">{total || ""}</span>
      </button>
      {nodes.map(({ org, depth, hasChildren }) => (
        <button
          key={org.id}
          className={`scope-item ${selected === org.id ? "selected" : ""}`}
          style={{ paddingLeft: 10 + depth * 18 }}
          onClick={() => onSelect(org.id)}
        >
          <span>{hasChildren ? "▾ " : ""}{org.name}</span>
          <span className="count">{org.memberCount || ""}</span>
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
      title={t("common.requestFailed")}
      description={description}
      action={<button className="btn" onClick={onRetry}>{t("common.retry")}</button>}
    />
  );
}

/** 每个失败集合一条，不再用 errors.a ?? errors.b 只露第一个。 */
export function CollectionErrors({ errors, retry }: { errors: CollectionErrors; retry: () => void }) {
  const failed = Object.entries(errors) as [LoadedCollection, ConsoleError][];
  if (!failed.length) return null;
  return <>{failed.map(([collection, error]) => (
    <Panel key={collection}>
      <ErrorState
        description={t("error.collectionLoadFailed", {
          collection: collectionLabel(collection), detail: describeConsoleError(error),
        })}
        onRetry={retry}
      />
    </Panel>
  ))}</>;
}

export function LoadingRows({ rows = 3, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div aria-busy="true" aria-label={t("common.loadingShort")}>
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
          <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
          {footer}
        </div>
      </div>
    </div>
  );
}

/** 危险操作的统一二次确认；requireText 非空时必须原样输入资源名才能提交。 */
export function ConfirmDialog({ title, description, confirmLabel, requireText, onConfirm, onClose }: {
  title: string;
  description: string;
  confirmLabel?: string;
  requireText?: string;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const ready = !requireText || typed === requireText;
  const prompt = requireText ? t("dialog.confirmType", { name: requireText }) : "";
  return (
    <Modal
      title={title}
      onClose={onClose}
      footer={
        <button className="btn danger-solid" disabled={!ready} onClick={() => { onConfirm(); onClose(); }}>
          {confirmLabel ?? t("common.confirm")}
        </button>
      }
    >
      <p>{description}</p>
      {requireText ? (
        <label className="confirm-type">
          <span className="small subtle">{prompt}</span>
          <input value={typed} onChange={(event) => setTyped(event.target.value)} aria-label={prompt} autoFocus />
        </label>
      ) : null}
    </Modal>
  );
}

export function Notice() {
  const { notice, dismissNotice } = useConsole();
  if (!notice) return null;
  return (
    <div className={`notice ${notice.tone}`} role="status" aria-live="polite">
      <i className="status-dot" />
      <span style={{ flex: 1 }}>{notice.text}</span>
      <button className="btn ghost small" onClick={dismissNotice} aria-label={t("common.closeNotice")}>{t("common.close")}</button>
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
      footer={<button className="btn primary" onClick={copy}>{copied ? t("common.copied") : t("common.copy")}</button>}
    >
      <p className="hint">{credential.hint}</p>
      <code className="mono credential-plain">{credential.value}</code>
      <p className="hint">{t("dialog.credentialHint")}</p>
    </Modal>
  );
}

export function ConnectionDialog({ onClose }: { onClose: () => void }) {
  const { connection, connect, connected } = useConsole();
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={connected ? t("dialog.signedIn") : t("dialog.loginConsole")}
      onClose={onClose}
      footer={connected
        ? undefined
        : <button className="btn primary" disabled={busy} onClick={() => {
            setBusy(true);
            void connect();
          }}>{busy ? t("app.redirecting") : t("dialog.goToLogin")}</button>}
    >
      <p className="hint">{t("dialog.tenant")}<code className="mono">{connection.tenant}</code></p>
      <p className="hint">{t("dialog.adminApi")}<code className="mono">{connection.base || t("dialog.sameOriginProxy")}</code></p>
      <p className="hint">{t("dialog.configHint")}</p>
      <p className="hint">{t("dialog.loginHosted")}{connected ? t("dialog.oidcSignedIn") : t("dialog.mustSignIn")}</p>
    </Modal>
  );
}
