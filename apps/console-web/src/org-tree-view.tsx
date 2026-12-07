// 组织树的唯一渲染实现：行负责选中，chevron 负责展开；键盘操作与 ARIA 状态收在这里。
// 作用域栏与组织选择器共用同一实现，避免在调用方重复层级样式与交互语义。

import { useEffect, useRef, useState } from "react";
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent } from "react";
import { t } from "./i18n/index.ts";
import type { OrgNode } from "./org-directory.ts";
import type { useOrgTree } from "./org-tree.ts";

export type OrgTreeState = ReturnType<typeof useOrgTree>;

export function OrgTreeView({ label, nodes, selected, onSelect, tree, showCount = false }: {
  label: string;
  /** 已经按折叠/搜索过滤后的可见节点，保持先序。 */
  nodes: readonly OrgNode[];
  selected: string | null;
  onSelect: (id: string) => void;
  tree: OrgTreeState;
  showCount?: boolean;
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
    <div className="scope-tree" role="tree" aria-label={label} ref={container} onKeyDown={onKeyDown}>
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
            {showCount ? <span className="count" aria-hidden="true">{org.memberCount || ""}</span> : null}
          </div>
        );
      })}
    </div>
  );
}
