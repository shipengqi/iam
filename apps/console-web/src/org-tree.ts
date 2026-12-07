// 组织树的展开状态：默认全展开，只记录用户显式折叠的节点。
// 数据仍由 org-directory 提供；这里只负责「哪些节点此刻可见」。

import { useEffect, useMemo, useState } from "react";
import type { OrgNode } from "./org-directory.ts";

export type CollapsedSet = ReadonlySet<string>;

/** 从完整节点列表建父索引；孤儿、自环和互环都按无父处理。 */
export function parentIndex(nodes: readonly OrgNode[]): Map<string, string | null> {
  const byID = new Map(nodes.map((node) => [node.org.id, node]));
  const parents = new Map<string, string | null>();
  for (const node of nodes) {
    const parent = node.org.parentId;
    parents.set(node.org.id, parent && byID.has(parent) && parent !== node.org.id ? parent : null);
  }
  return parents;
}

/** flatten 是先序：祖先一旦折叠，其整棵子树都不可见。 */
export function visibleOrgNodes(nodes: readonly OrgNode[], collapsed: CollapsedSet): OrgNode[] {
  const parents = parentIndex(nodes);
  const hiddenUnder = new Set<string>();
  const visible: OrgNode[] = [];
  for (const node of nodes) {
    const parent = parents.get(node.org.id) ?? null;
    if (parent && hiddenUnder.has(parent)) {
      hiddenUnder.add(node.org.id);
      continue;
    }
    visible.push(node);
    if (collapsed.has(node.org.id)) hiddenUnder.add(node.org.id);
  }
  return visible;
}

/** 选中一个后代时展开它的祖先链；不改用户对其他分支的折叠。 */
export function withExpandedAncestors(
  nodes: readonly OrgNode[],
  collapsed: CollapsedSet,
  orgID: string,
): CollapsedSet {
  if (!collapsed.size) return collapsed;
  const parents = parentIndex(nodes);
  const next = new Set(collapsed);
  const seen = new Set<string>([orgID]);
  let cursor = parents.get(orgID) ?? null;
  while (cursor && !seen.has(cursor)) {
    next.delete(cursor);
    seen.add(cursor);
    cursor = parents.get(cursor) ?? null;
  }
  return next.size === collapsed.size ? collapsed : next;
}

export function useOrgTree(nodes: readonly OrgNode[], selected: string | null) {
  const [collapsed, setCollapsed] = useState<CollapsedSet>(() => new Set<string>());

  useEffect(() => {
    if (!selected) return;
    setCollapsed((previous) => withExpandedAncestors(nodes, previous, selected));
  }, [nodes, selected]);

  const visible = useMemo(() => visibleOrgNodes(nodes, collapsed), [nodes, collapsed]);

  const toggle = (orgID: string) => {
    setCollapsed((previous) => {
      const next = new Set(previous);
      if (next.has(orgID)) next.delete(orgID);
      else next.add(orgID);
      return next;
    });
  };

  return { visible, collapsed, isExpanded: (orgID: string) => !collapsed.has(orgID), toggle };
}
