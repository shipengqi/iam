// 本地 adapter 的行为测试：证明它只做诚实的本地视图变更，不复制服务端领域规则。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createLocalWritePort } from "./local-write-port.ts";
import { demoData } from "./data.ts";
import type { ConsoleData } from "./data.ts";
import type { WriteSpec } from "./write-ports.ts";

function store(initial: ConsoleData = demoData()) {
  let data = initial;
  const port = createLocalWritePort({
    current: () => data,
    update: (updater) => { data = updater(data); },
  });
  return { port, get: () => data };
}

test("TestLocalIdsArePredictable: 本地 id 是可预测占位而非随机 hex", () => {
  const { port, get } = store();
  port.perform({
    intent: "USER_CREATE",
    label: "创建用户",
    params: { name: "张三", username: "zhang.san", password: "x", email: "z@acme.com", orgIds: [] },
    refresh: "none",
    localOnly: false,
  } satisfies WriteSpec);
  port.perform({
    intent: "USER_CREATE",
    label: "创建用户",
    params: { name: "李四", username: "li.si", password: "x", email: "l@acme.com", orgIds: [] },
    refresh: "none",
    localOnly: false,
  } satisfies WriteSpec);

  const created = get().users.slice(0, 2).map((user) => user.id).sort();
  assert.deepEqual(created, ["local-user-1", "local-user-2"]);
});

test("TestLocalDoesNotFabricateServerFields: 新建用户不伪造 lastLogin / sessions / MFA", () => {
  const { port, get } = store();
  port.perform({
    intent: "USER_CREATE",
    label: "创建用户",
    params: { name: "张三", username: "zhang.san", password: "x", email: "z@acme.com", orgIds: [] },
    refresh: "none",
    localOnly: false,
  } satisfies WriteSpec);

  const user = get().users[0];
  assert.equal(user.lastLogin, null);
  assert.equal(user.sessions, null);
  assert.equal(user.mfa, null);
  assert.equal(user.phone, "");
});

test("TestLocalOrgDoesNotCascadeOrComputePath: 删组织不级联、建组织不拼 path", () => {
  const { port, get } = store();
  port.perform({
    intent: "ORG_CREATE",
    label: "创建组织",
    params: { name: "算法组", code: "algo", parentId: "o1" },
    refresh: "none",
    localOnly: false,
  } satisfies WriteSpec);
  const created = get().orgs[get().orgs.length - 1];
  assert.equal(created.path, "");

  port.perform({
    intent: "ORG_DELETE",
    label: "删除组织",
    params: { id: "o1" },
    refresh: "none",
    localOnly: false,
  } satisfies WriteSpec);
  const ids = get().orgs.map((org) => org.id);
  assert.ok(!ids.includes("o1"), "被删组织应移除");
  assert.ok(ids.includes("o2"), "本地不应像服务端那样级联删除子节点");
});

test("TestLocalDoesNotRecomputeRoleMembers: 增删绑定不改成员数", () => {
  const { port, get } = store();
  const before = get().roles.find((role) => role.id === "r3");
  if (!before) throw new Error("fixture r3 missing");

  port.perform({
    intent: "ROLE_BINDING_ADD",
    label: "添加成员",
    params: {
      roleId: "r3",
      binding: { userId: "u_8f2a", userName: "林知远", org: { id: "o1", name: "研发中心" }, inherit: true },
    },
    refresh: "none",
    localOnly: true,
  } satisfies WriteSpec);

  const added = get().roles.find((role) => role.id === "r3");
  if (!added) throw new Error("role r3 missing after add");
  assert.equal(added.members, before.members, "成员数由服务端聚合，本地不得自增");
  assert.equal(added.bindings.length, before.bindings.length + 1);
  assert.equal(added.bindings[added.bindings.length - 1].createdAt, "—");

  const bindingId = added.bindings[added.bindings.length - 1].id;
  port.perform({
    intent: "ROLE_BINDING_REMOVE",
    label: "移除成员",
    params: { roleId: "r3", bindingId },
    refresh: "none",
    localOnly: true,
  } satisfies WriteSpec);

  const removed = get().roles.find((role) => role.id === "r3");
  if (!removed) throw new Error("role r3 missing after remove");
  assert.equal(removed.members, before.members, "成员数由服务端聚合，本地不得自减");
});
