// 一页读取的身份与参考数据规则：查询换页、参考数据重读，两者不能混用。

import assert from "node:assert/strict";
import { test } from "node:test";
import { emptyPage, itemInPage, pageQueryKey, sameReferences } from "./page-read.ts";

test("pageQueryKey ignores field order and treats missing fields as empty", () => {
  assert.equal(pageQueryKey({ q: "admin", offset: 0 }), pageQueryKey({ offset: 0, q: "admin" }));
  assert.equal(pageQueryKey({ offset: 0 }), pageQueryKey({ offset: 0, q: "" }));
  assert.equal(pageQueryKey({}), pageQueryKey({ q: "", roleId: "", status: "" }));
});

test("pageQueryKey separates pages that differ only by role, status or offset", () => {
  // FE-02 的回归点：当前角色必须是查询身份的一部分，否则切角色不会换页。
  assert.notEqual(pageQueryKey({ roleId: "role-a" }), pageQueryKey({ roleId: "role-b" }));
  assert.notEqual(pageQueryKey({ roleId: "role-a" }), pageQueryKey({}));
  assert.notEqual(pageQueryKey({ status: "active" }), pageQueryKey({ status: "disabled" }));
  assert.notEqual(pageQueryKey({ offset: 0 }), pageQueryKey({ offset: 50 }));
  assert.notEqual(pageQueryKey({ q: "a" }), pageQueryKey({ q: "b" }));
});

test("pageQueryKey keeps a value that would collide under naive concatenation", () => {
  // "a|b" + "" 与 "a" + "|b" 这类拼接碰撞必须区分开。
  assert.notEqual(pageQueryKey({ q: "a|b" }), pageQueryKey({ q: "a", roleId: "b" }));
});

test("sameReferences compares each entry by identity", () => {
  const users: unknown[] = [];
  const orgs: unknown[] = [];
  const emptyLookalike: unknown[] = [];
  assert.equal(sameReferences([], []), true);
  assert.equal(sameReferences([users, orgs], [users, orgs]), true);
  assert.equal(sameReferences([users], [users, orgs]), false);
  assert.equal(sameReferences([users], [emptyLookalike]), false, "内容相同的不同数组仍是新引用");
  assert.equal(sameReferences([undefined], [null]), false);
  assert.equal(sameReferences([0], [""]), false);
});

test("sameReferences leaves the caller in charge of deciding when content changed", () => {
  const before = [{ id: "u1" }];
  const after = [{ id: "u1" }];
  // 同一个快照对象反复比较必须稳定，否则每次 render 都会触发重读。
  assert.equal(sameReferences(before, before), true);
  assert.equal(sameReferences(before, after), false);
});

test("emptyPage keeps pagination inputs and reports nothing to show", () => {
  const page = emptyPage<{ id: string }>({ offset: 100, limit: 20 });
  assert.deepEqual(page, { items: [], total: 0, offset: 100, limit: 20 });
  const defaults = emptyPage<{ id: string }>({});
  assert.equal(defaults.offset, 0);
  assert.equal(defaults.limit, 50);
});

test("itemInPage resolves only what this page holds", () => {
  // FE-08 的回归点：详情/确认框只认当前页条目，第 201 条之后在全局快照里查不到。
  const page = { items: [{ id: "u1" }, { id: "u2" }] };
  assert.deepEqual(itemInPage(page, "u2"), { id: "u2" });
  assert.equal(itemInPage(page, "u201"), null, "越界条目不回落到别处");
  assert.equal(itemInPage(page, null), null);
  assert.equal(itemInPage({ items: [] }, "u1"), null);
});

test("itemInPage keeps the item identity of the page snapshot", () => {
  // 引用必须来自这一页，调用方才能直接把对象带进草稿/确认框。
  const target = { id: "p1", code: "users:read" };
  assert.equal(itemInPage({ items: [target] }, "p1"), target);
});

