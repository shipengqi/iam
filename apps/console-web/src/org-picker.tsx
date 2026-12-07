// 组织选择器：触发器 + 树形 popover + 搜索 + 完整路径回显。
// 只暴露「当前值 / 变更回调 / 空值文案」，层级、折叠、搜索与路径都由组织目录和树模块收口。

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { t } from "./i18n/index.ts";
import { useOrgTree } from "./org-tree.ts";
import { OrgTreeView } from "./org-tree-view.tsx";
import { useOrgDirectory } from "./store.tsx";

export function OrgPicker({ value, onChange, nullLabel, disabled = false }: {
  /** 空字符串表示调用方定义的空值语义（顶层组织 / 无组织 / 租户级）。 */
  value: string;
  onChange: (value: string) => void;
  nullLabel: string;
  disabled?: boolean;
}) {
  const directory = useOrgDirectory();
  const all = useMemo(() => directory.flatten(), [directory]);
  const selected = value || null;
  const path = useMemo(
    () => selected ? [...directory.ancestors(selected).map((org) => org.name), directory.name(selected)] : [],
    [directory, selected],
  );

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [anchor, setAnchor] = useState<{ left: number; top?: number; bottom?: number; width: number } | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);

  // fixed 定位让浮层不被弹窗的滚动容器裁剪；空间不足时向上展开。
  const place = useCallback(() => {
    const rect = triggerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const width = Math.min(Math.max(rect.width, 280), 360);
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
    const openUp = window.innerHeight - rect.bottom < 340 && rect.top > 340;
    setAnchor({
      left,
      width,
      top: openUp ? undefined : rect.bottom + 4,
      bottom: openUp ? window.innerHeight - rect.top + 4 : undefined,
    });
  }, []);

  const toggle = () => {
    if (!open) place();
    setOpen((previous) => !previous);
  };

  const matches = useMemo(() => directory.search(query), [directory, query]);
  const forcedExpanded = useMemo(
    () => query.trim() ? new Set(matches.map((node) => node.org.id)) : new Set<string>(),
    [query, matches],
  );
  const tree = useOrgTree(matches, selected, { defaultCollapsedDepth: 1, forcedExpanded });

  useEffect(() => { if (open) searchRef.current?.focus(); }, [open]);

  useEffect(() => {
    if (!open) return;
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open, place]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // 只关选择器；拦截捕获阶段，避免外层弹窗的 Escape 监听一并关闭。
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
      setQuery("");
      triggerRef.current?.focus();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (popoverRef.current?.contains(target) || triggerRef.current?.contains(target)) return;
      setOpen(false);
      setQuery("");
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  const choose = (id: string) => {
    onChange(id);
    setOpen(false);
    setQuery("");
    triggerRef.current?.focus();
  };

  const disabledPicker = disabled || all.length === 0;

  return (
    <div className="org-picker">
      <button
        type="button"
        ref={triggerRef}
        className="org-picker-trigger"
        aria-haspopup="tree"
        aria-expanded={open}
        disabled={disabledPicker}
        title={all.length ? path.join(" / ") || nullLabel : t("orgPicker.empty")}
        onClick={toggle}
      >
        <span className="org-picker-text">
          <span className="org-picker-value">{all.length ? (selected ? directory.name(selected) : nullLabel) : t("orgPicker.empty")}</span>
          {selected ? <span className="org-picker-path">{path.join(" / ")}</span> : null}
        </span>
        <svg className="org-picker-caret" viewBox="0 0 12 12" aria-hidden="true">
          <path d="M3 4.5 6 7.5l3-3" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open ? (
        <div
          className="org-picker-popover"
          ref={popoverRef}
          style={anchor ? { left: anchor.left, top: anchor.top, bottom: anchor.bottom, width: anchor.width } : undefined}
        >
          <input
            type="search"
            ref={searchRef}
            className="org-picker-search"
            aria-label={t("orgPicker.search")}
            placeholder={t("orgPicker.search")}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
          <button
            type="button"
            className={`org-picker-null ${selected === null ? "selected" : ""}`}
            aria-selected={selected === null}
            onClick={() => choose("")}
          >
            {nullLabel}
          </button>
          <div className="org-picker-tree">
            {tree.visible.length ? (
              <OrgTreeView
                label={t("orgPicker.select")}
                nodes={tree.visible}
                selected={selected}
                onSelect={choose}
                tree={tree}
              />
            ) : <p className="small subtle org-picker-empty">{t("orgPicker.noResult")}</p>}
          </div>
        </div>
      ) : null}
    </div>
  );
}
