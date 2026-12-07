// 组织目录：把后端物化 path 之外的父子关系收成一个模块。
// 层级只由 parentId 解释；path 是服务端字段，UI 不解析、不展示。
// 脏数据（孤儿、自环、互环）在这里收敛，调用方只拿到可遍历的树。

import type { Org, OrgRef } from "./data.ts";

export interface OrgNode {
  org: Org;
  /** 0 = 根；子 = 1，孙 = 2。 */
  depth: number;
  /** 存在真实子节点，与 path 是否为空无关。 */
  hasChildren: boolean;
}

export interface OrgDirectory {
  /** ID → 展示名；未知 ID 原样返回，绝不编造名字。 */
  name(orgID: string): string;
  org(orgID: string): Org | undefined;
  /** 从下拉/表单的 ID 造绑定引用；空 ID = 租户级（null）。 */
  ref(orgID: string): OrgRef | null;
  /** 直接子节点；null = 根（含父节点不存在的孤儿）。 */
  children(parentID: string | null): Org[];
  /** 根 → 父的有序链；遇到环即停，不会无限循环。 */
  ancestors(orgID: string): Org[];
  /** 深度优先先序；孤儿按根处理，环只访问每个节点一次。 */
  flatten(): OrgNode[];
  /** 按名称或 code 搜索；命中节点连同祖先一并返回，保持先序。空查询等于 flatten。 */
  search(query: string): OrgNode[];
}

export function createOrgDirectory(orgs: readonly Org[]): OrgDirectory {
  const byID = new Map(orgs.map((org) => [org.id, org]));
  const effectiveParent = (org: Org): string | null =>
    org.parentId && byID.has(org.parentId) ? org.parentId : null;
  const byParent = new Map<string, Org[]>();
  for (const org of orgs) {
    const parent = effectiveParent(org);
    if (!parent) continue;
    const siblings = byParent.get(parent);
    if (siblings) siblings.push(org);
    else byParent.set(parent, [org]);
  }

  const directory: OrgDirectory = {
    name: (orgID) => byID.get(orgID)?.name ?? orgID,
    org: (orgID) => byID.get(orgID),
    ref: (orgID) => (orgID ? { id: orgID, name: directory.name(orgID) } : null),
    children: (parentID) => {
      if (!parentID) return orgs.filter((org) => !effectiveParent(org));
      return byParent.get(parentID) ?? [];
    },
    ancestors: (orgID) => {
      const chain: Org[] = [];
      const seen = new Set([orgID]);
      let cursor = byID.get(orgID);
      while (cursor && effectiveParent(cursor) && !seen.has(effectiveParent(cursor)!)) {
        const parentID = effectiveParent(cursor)!;
        seen.add(parentID);
        const parent = byID.get(parentID)!;
        chain.push(parent);
        cursor = parent;
      }
      return chain.reverse();
    },
    flatten: () => {
      const nodes: OrgNode[] = [];
      const visited = new Set<string>();
      const visit = (org: Org, depth: number, onPath: Set<string>) => {
        if (visited.has(org.id) || onPath.has(org.id)) return;
        visited.add(org.id);
        onPath.add(org.id);
        const children = directory.children(org.id);
        nodes.push({ org, depth, hasChildren: children.length > 0 });
        for (const child of children) visit(child, depth + 1, onPath);
        onPath.delete(org.id);
      };
      // 先从真根展开；环里的节点没有根，第二轮按输入顺序破环，保证每个节点恰好出现一次。
      for (const org of orgs) {
        if (directory.ancestors(org.id).length === 0) visit(org, 0, new Set());
      }
      for (const org of orgs) visit(org, 0, new Set());
      return nodes;
    },
    search: (query) => {
      const all = directory.flatten();
      const needle = query.trim().toLocaleLowerCase();
      if (!needle) return all;
      const keep = new Set<string>();
      for (const node of all) {
        const haystack = `${node.org.name} ${node.org.code}`.toLocaleLowerCase();
        if (!haystack.includes(needle)) continue;
        keep.add(node.org.id);
        for (const ancestor of directory.ancestors(node.org.id)) keep.add(ancestor.id);
      }
      return all.filter((node) => keep.has(node.org.id));
    },
  };
  return directory;
}
