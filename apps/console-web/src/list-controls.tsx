import type { ReactNode } from "react";
import { t } from "./i18n/index.ts";

/** 统一列表搜索/筛选栏：所有主数据列表都从这里渲染搜索框与操作区。 */
export function ListToolbar({ query, onQuery, placeholder, children, actions }: {
  query: string;
  onQuery: (query: string) => void;
  placeholder: string;
  children?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="list-toolbar">
      <input type="search" value={query} onChange={(event) => onQuery(event.target.value)} placeholder={placeholder} aria-label={placeholder} />
      {children}
      {actions ? <div className="list-toolbar-actions">{actions}</div> : null}
    </div>
  );
}

/** 统一列表底栏：总数、已加载范围与翻页都在同一位置。 */
export function ListFooter({ total, offset, limit, onPage, busy }: {
  total: number;
  offset: number;
  limit: number;
  onPage: (offset: number) => void;
  busy?: boolean;
}) {
  const page = Math.floor(offset / Math.max(limit, 1)) + 1;
  const pages = Math.max(1, Math.ceil(total / Math.max(limit, 1)));
  const start = total ? offset + 1 : 0;
  const end = Math.min(offset + limit, total);
  return (
    <div className="list-footer">
      <span className="subtle small">{t("list.loaded", { start, end, total })}</span>
      <div className="list-pager">
        <button className="btn ghost small" disabled={busy || page <= 1} onClick={() => onPage(Math.max(0, offset - limit))}>{t("list.previous")}</button>
        <span className="small mono">{t("list.page", { page, pages })}</span>
        <button className="btn ghost small" disabled={busy || page >= pages} onClick={() => onPage(offset + limit)}>{t("list.next")}</button>
      </div>
    </div>
  );
}

/** 列表加载/空态共用的轻量提示，保持与 row 高度一致。 */
export function ListHint({ children, role }: { children: ReactNode; role?: "alert" | "status" }) {
  return <p className="list-hint small subtle" role={role}>{children}</p>;
}
