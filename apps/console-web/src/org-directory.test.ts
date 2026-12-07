// C7：组织目录的输入形态与遍历语义。表里所有 org 的 path 都是不可解析的脏值，
// 保证测试只认 parentId，防止调用方重新拾起 path 解释。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { Org } from "./data.ts";
import { createOrgDirectory, type OrgNode } from "./org-directory.ts";

function org(id: string, parentId: string | null = null, name = `组织-${id}`): Org {
  return {
    id, name, code: id, parentId, path: "/不可解析/原始路径",
    memberCount: 0, bindingCount: 0, status: "active",
  };
}

const shape = (nodes: readonly OrgNode[]) => nodes.map((node) => [node.org.id, node.depth, node.hasChildren]);

test("flatten 的深度来自真实父子链，孙子不与子同缩进", () => {
  const cases: Array<{ name: string; orgs: Org[]; expected: (string | number | boolean)[][] }> = [
    { name: "单根", orgs: [org("r")], expected: [["r", 0, false]] },
    {
      name: "三层链",
      orgs: [org("r"), org("c", "r"), org("g", "c")],
      expected: [["r", 0, true], ["c", 1, true], ["g", 2, false]],
    },
    {
      name: "同级子",
      orgs: [org("r"), org("c1", "r"), org("c2", "r")],
      expected: [["r", 0, true], ["c1", 1, false], ["c2", 1, false]],
    },
  ];
  for (const item of cases) {
    const directory = createOrgDirectory(item.orgs);
    assert.deepEqual(shape(directory.flatten()), item.expected, item.name);
  }
  const chain = createOrgDirectory([org("r"), org("c", "r"), org("g", "c")]);
  assert.deepEqual(chain.ancestors("g").map((node) => node.id), ["r", "c"]);
  assert.deepEqual(chain.children("g"), []);
  assert.equal(chain.children("c").length > 0, true, "有子节点来自真实子链接，不是 path 是否为空");
});

test("孤儿按根处理，名字不编造", () => {
  const directory = createOrgDirectory([org("lost", "ghost"), org("r"), org("child", "r")]);
  assert.deepEqual(shape(directory.flatten()), [["lost", 0, false], ["r", 0, true], ["child", 1, false]]);
  assert.deepEqual(directory.children(null).map((node) => node.id), ["lost", "r"]);
  assert.deepEqual(directory.ancestors("lost"), []);
  assert.equal(directory.name("ghost"), "ghost");
  assert.deepEqual(directory.ref("ghost"), { id: "ghost", name: "ghost" });
  assert.equal(directory.ref(""), null, "租户级绑定没有组织引用");
});

test("环不会无限递归，每个节点只出现一次", () => {
  const mutual = createOrgDirectory([org("a", "b"), org("b", "a")]);
  assert.deepEqual(shape(mutual.flatten()), [["a", 0, true], ["b", 1, true]]);
  assert.deepEqual(mutual.ancestors("a").map((node) => node.id), ["b"]);
  assert.deepEqual(mutual.ancestors("b").map((node) => node.id), ["a"]);

  const selfLoop = createOrgDirectory([org("self", "self")]);
  assert.deepEqual(shape(selfLoop.flatten()), [["self", 0, true]]);
  assert.deepEqual(selfLoop.ancestors("self"), []);
});

test("多根按输入顺序先序展开", () => {
  const directory = createOrgDirectory([org("r1"), org("x", "r1"), org("r2"), org("y", "r2")]);
  assert.deepEqual(directory.children(null).map((node) => node.id), ["r1", "r2"]);
  assert.deepEqual(directory.flatten().map((node) => node.org.id), ["r1", "x", "r2", "y"]);
});

test("搜索保留命中节点的祖先链，并保持先序", () => {
  const directory = createOrgDirectory([
    org("r", null, "根组织"),
    org("c", "r", "研发中心"),
    org("g", "c", "算法组"),
    org("ops", "r", "运维组"),
  ]);
  assert.deepEqual(
    directory.search("算法").map((node) => node.org.id),
    ["r", "c", "g"],
  );
  assert.deepEqual(directory.search("  ").map((node) => node.org.id), ["r", "c", "g", "ops"]);
  assert.deepEqual(directory.search("不存在"), []);
  assert.deepEqual(directory.search("G").map((node) => node.org.id), ["r", "c", "g"], "code 也参与匹配");
});
