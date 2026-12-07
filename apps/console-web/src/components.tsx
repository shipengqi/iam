import { t } from "./i18n/index.ts";
// 共享展示组件：Apple 风格外壳、状态、弹窗与作用域栏。

import { useEffect, useRef, useState } from "react";
import type { ButtonHTMLAttributes, CSSProperties, HTMLAttributes, KeyboardEvent as ReactKeyboardEvent, ReactNode } from "react";
import type { DataOrigin } from "./data";
import type { OrgNode } from "./org-directory.ts";
import { useOrgTree } from "./org-tree.ts";
import { collectionLabel, type CollectionErrors } from "./collections.ts";
import { describeConsoleError, type ConsoleError } from "./console-error.ts";
import { originLabel, type LoadedCollection } from "./origins.ts";
import { statusPresentation, type StatusValue } from "./status.ts";
import { usePendingAction } from "./pending-action.ts";
import { useAnyWritePending, useWritePending } from "./write-pending.ts";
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

/** 树形作用域列表：行负责选中，chevron 负责展开；键盘操作与 ARIA 状态收在这里。 */
function ScopeTree({ title, nodes, selected, onSelect, tree }: {
  title: string;
  nodes: readonly OrgNode[];
  selected: string | null;
  onSelect: (id: string) => void;
  tree: ReturnType<typeof useOrgTree>;
}) {
  const [activeID, setActiveID] = useState<string | null>(selected);
  const container = useRef<HTMLDivElement>(null);

  useEffect(() => { if (selected) setActiveID(selected); }, [selected]);

  const selectButtons = () =>
    Array.from(container.current?.querySelectorAll<HTMLButtonElement>(".scope-select") ?? []);

  const focusAt = (index: number) => {
    const buttons = selectButtons();
    if (!buttons.length) return;
    const next = Math.max(0, Math.min(index, buttons.length - 1));
    setActiveID(nodes[next]?.org.id ?? null);
    buttons[next].focus();
  };

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const id = (event.target as HTMLElement).closest<HTMLElement>("[data-org-id]")?.dataset.orgId;
    if (!id) return;
    const index = nodes.findIndex((node) => node.org.id === id);
    if (index < 0) return;
    const node = nodes[index];

    if (event.key === "ArrowDown") { event.preventDefault(); focusAt(index + 1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); focusAt(index - 1); }
    else if (event.key === "Home") { event.preventDefault(); focusAt(0); }
    else if (event.key === "End") { event.preventDefault(); focusAt(nodes.length - 1); }
    else if (event.key === "ArrowRight") {
      event.preventDefault();
      if (node.hasChildren && !tree.isExpanded(id)) tree.toggle(id);
      else focusAt(index + 1);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      if (node.hasChildren && tree.isExpanded(id)) tree.toggle(id);
      else {
        for (let cursor = index - 1; cursor >= 0; cursor -= 1) {
          if (nodes[cursor].depth < node.depth) { focusAt(cursor); break; }
        }
      }
    }
  };

  return (
    <div className="scope-tree" role="tree" aria-label={title} ref={container} onKeyDown={onKeyDown}>
      {nodes.map(({ org, depth, hasChildren }) => {
        const expanded = tree.isExpanded(org.id);
        const active = org.id === (activeID ?? nodes[0]?.org.id);
        return (
          <div
            key={org.id}
            className={`scope-item ${selected === org.id ? "selected" : ""}`}
            role="treeitem"
            aria-level={depth + 1}
            aria-selected={selected === org.id}
            aria-expanded={hasChildren ? expanded : undefined}
            style={{
              "--tree-indent": `${6 + depth * 16}px`,
              "--guide-left": `${10 + (depth - 1) * 16}px`,
            } as CSSProperties}
          >
            {hasChildren ? (
              <span
                className="tree-toggle"
                role="button"
                tabIndex={-1}
                aria-label={expanded ? t("common.collapse") : t("common.expand")}
                aria-expanded={expanded}
                onClick={(event) => { event.stopPropagation(); tree.toggle(org.id); }}
              >
                <svg viewBox="0 0 12 12" aria-hidden="true">
                  <path d="M4 2.5 8 6l-4 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </span>
            ) : <span className="tree-toggle-spacer" aria-hidden="true" />}
            <button
              type="button"
              className="scope-select"
              data-org-id={org.id}
              tabIndex={active ? 0 : -1}
              title={org.name}
              onClick={() => { setActiveID(org.id); onSelect(org.id); }}
            >
              <span className="tree-label">{org.name}</span>
            </button>
            <span className="count" aria-hidden="true">{org.memberCount || ""}</span>
          </div>
        );
      })}
    </div>
  );
}

/** 唯一的作用域栏：桌面是侧栏，窄屏是同构树的抽屉。 */
export function ScopeRail({ title, nodes, selected, onSelect }: {
  title: string;
  nodes: readonly OrgNode[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const tree = useOrgTree(nodes, selected);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const total = nodes.reduce((sum, node) => sum + node.org.memberCount, 0);
  const selectedName = nodes.find((node) => node.org.id === selected)?.org.name ?? t("common.all");

  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setDrawerOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  const choose = (id: string | null) => { onSelect(id); setDrawerOpen(false); };
  const list = (
    <>
      <button className={`scope-item all ${selected === null ? "selected" : ""}`} onClick={() => choose(null)}>
        <span className="tree-label">{t("common.all")}</span><span className="count">{total || ""}</span>
      </button>
      <ScopeTree title={title} nodes={tree.visible} selected={selected} onSelect={choose} tree={tree} />
    </>
  );

  return (
    <>
      <aside className="scope-rail" aria-label={t("common.scope")}>
        <div className="rail-title">{title} <span className="mono">{nodes.length}</span></div>
        {list}
      </aside>
      <button type="button" className="scope-trigger" aria-expanded={drawerOpen} onClick={() => setDrawerOpen(true)}>
        <span>{t("common.scope")}</span><strong>{selectedName}</strong>
      </button>
      {drawerOpen ? (
        <div className="scope-drawer-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setDrawerOpen(false); }}>
          <aside className="scope-drawer" role="dialog" aria-modal="true" aria-label={title}>
            <div className="scope-drawer-head">
              <strong>{title}</strong>
              <button className="btn ghost small" onClick={() => setDrawerOpen(false)}>{t("common.close")}</button>
            </div>
            <div className="scope-drawer-body">{list}</div>
          </aside>
        </div>
      ) : null}
    </>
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

/** 统一的写请求按钮：pending 时禁用、切换文案，并暴露 aria-busy 给辅助技术。 */
export function PendingButton({ pending, busyLabel, children, disabled, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & {
  pending: boolean;
  busyLabel?: string;
}) {
  return (
    <button {...props} disabled={disabled || pending} aria-busy={pending || undefined}>
      {pending ? (busyLabel ?? t("common.processing")) : children}
    </button>
  );
}

/** 读后刷新提示：保留旧数据，只在头部给一个轻量状态，不再整页闪骨架屏。 */
export function RefreshHint({ visible }: { visible: boolean }) {
  if (!visible) return null;
  return <span className="small subtle" role="status" aria-live="polite">{t("common.refreshing")}</span>;
}

/** 行级写状态：按业务目标 id 置灰，阻止重复点击，不打断整页操作。 */
export function PendingRegion({ target, children, className, style, ...props }: HTMLAttributes<HTMLSpanElement> & {
  target: string;
}) {
  const pending = useWritePending(undefined, target);
  return (
    <span {...props} className={className} aria-busy={pending || undefined} style={{ ...style, opacity: pending ? 0.55 : style?.opacity, pointerEvents: pending ? "none" : style?.pointerEvents }}>
      {children}
    </span>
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
  onConfirm: () => void | Promise<unknown>;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const { pending, run } = usePendingAction();
  const writePending = useAnyWritePending();
  const ready = !requireText || typed === requireText;
  const prompt = requireText ? t("dialog.confirmType", { name: requireText }) : "";
  const confirm = async () => {
    try {
      await run(onConfirm);
    } finally {
      onClose();
    }
  };
  return (
    <Modal
      title={title}
      onClose={onClose}
      footer={
        <PendingButton className="btn danger-solid" pending={pending || writePending} disabled={!ready} onClick={() => void confirm()}>
          {confirmLabel ?? t("common.confirm")}
        </PendingButton>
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
  const { pending, run } = usePendingAction();
  return (
    <Modal
      title={connected ? t("dialog.signedIn") : t("dialog.loginConsole")}
      onClose={onClose}
      footer={connected
        ? undefined
        : <PendingButton className="btn primary" pending={pending} busyLabel={t("app.redirecting")} onClick={() => void run(connect)}>{t("dialog.goToLogin")}</PendingButton>}
    >
      <p className="hint">{t("dialog.tenant")}<code className="mono">{connection.tenant}</code></p>
      <p className="hint">{t("dialog.adminApi")}<code className="mono">{connection.base || t("dialog.sameOriginProxy")}</code></p>
      <p className="hint">{t("dialog.configHint")}</p>
      <p className="hint">{t("dialog.loginHosted")}{connected ? t("dialog.oidcSignedIn") : t("dialog.mustSignIn")}</p>
    </Modal>
  );
}
