import assert from "node:assert/strict";
import { test } from "node:test";
import type { Org } from "./data.ts";
import type { OrgNode } from "./org-directory.ts";
import { visibleOrgNodes, withExpandedAncestors } from "./org-tree.ts";

function node(id: string, parentId: string | null, depth: number, hasChildren = false): OrgNode {
  const org: Org = {
    id, name: id, code: id, parentId, path: "", memberCount: 0, bindingCount: 0,
    status: "active" as Org["status"],
  };
  return { org, depth, hasChildren };
}

const tree = [
  node("root", null, 0, true),
  node("rd", "root", 1, true),
  node("algo", "rd", 2),
  node("ops", "root", 1),
];

test("默认不折叠时全部可见", () => {
  assert.deepEqual(
    visibleOrgNodes(tree, new Set()).map((item) => item.org.id),
    ["root", "rd", "algo", "ops"],
  );
});

test("折叠父节点只隐藏其子树，兄弟节点仍可见", () => {
  assert.deepEqual(
    visibleOrgNodes(tree, new Set(["rd"])).map((item) => item.org.id),
    ["root", "rd", "ops"],
  );
});

test("折叠祖先链时整段后代都不可见", () => {
  assert.deepEqual(
    visibleOrgNodes(tree, new Set(["root"])).map((item) => item.org.id),
    ["root"],
  );
});

test("选中后代时只展开它的祖先，其他折叠保持", () => {
  const collapsed = new Set(["root", "ops"]);
  const next = withExpandedAncestors(tree, collapsed, "algo");
  assert.deepEqual([...next].sort(), ["ops"]);
  assert.equal(withExpandedAncestors(tree, next, "algo"), next);
});

test("强制展开的祖先让搜索命中的后代可见", () => {
  const nodes = [node("root", null, 0, true), node("rd", "root", 1, true), node("algo", "rd", 2)];
  const collapsed = new Set(["root", "rd"]);
  assert.deepEqual(visibleOrgNodes(nodes, collapsed).map((item) => item.org.id), ["root"]);
  assert.deepEqual(
    visibleOrgNodes(nodes, collapsed, new Set(["root", "rd"])).map((item) => item.org.id),
    ["root", "rd", "algo"],
  );
});

test("互环不会让祖先展开无限循环", () => {
  const looped = [node("a", "b", 0, true), node("b", "a", 1, true)];
  const next = withExpandedAncestors(looped, new Set(["a", "b"]), "a");
  assert.equal(next.size, 1);
});
