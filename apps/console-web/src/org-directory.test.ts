// C7：组织目录的输入形态与遍历语义。表里所有 org 的 path 都是不可解析的脏值，
// 保证测试只认 parentId，防止调用方重新拾起 path 解释。

import assert from "node:assert/strict";
import { test } from "node:test";
import type { Org } from "./data.ts";
import { createOrgDirectory, type OrgNode } from "./org-directory.ts";
import { demoData } from "./data.ts";
import { inScope, roleScope } from "./scope.ts";
import { createLocalWritePort } from "./local-write-port.ts";
import { createAdminWriteModule } from "./write-transaction.ts";
import { createAdminActions } from "./write-actions.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";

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

test("本地新增绑定后仍在角色作用域内", async () => {
  const data = demoData();
  const directory = createOrgDirectory(data.orgs);
  let snapshot = data;
  const local = createLocalWritePort({
    current: () => snapshot,
    update: (updater) => { snapshot = updater(snapshot); },
  });
  const effects = createMemoryEffects(false);
  const write = createAdminWriteModule({ mode: effects, effects, http: createRecordingHttpPort(), local });
  const actions = createAdminActions({ write, data: snapshot });

  actions.addRoleBinding("r3", {
    userId: "u_9a14", userName: "吴桐", org: directory.ref("o2"), inherit: true,
  });
  await new Promise((resolve) => setTimeout(resolve, 0));

  const role = snapshot.roles.find((item) => item.id === "r3");
  if (!role) throw new Error("fixture r3 missing");
  const added = role.bindings.at(-1);
  assert.equal(added?.org?.id, "o2", "写意图与 RoleBinding 必须共用同一个 OrgRef.id");
  assert.equal(directory.name(added?.org?.id ?? ""), "平台组");
  const scope = roleScope("organization", role.bindings);
  assert.equal(inScope(scope, "o2"), true);
  assert.equal(inScope(scope, "o5"), false);
});
