// 共享视图文案契约：两种语言必须一一对应，且注入/回退顺序稳定。
import assert from "node:assert/strict";
import { test } from "node:test";
import { sharedEnUS, sharedMessage, sharedZhCN } from "./messages.ts";

test("TestSharedDictionariesHaveIdenticalKeys", () => {
  assert.deepEqual(Object.keys(sharedEnUS).sort(), Object.keys(sharedZhCN).sort());
});

test("TestSharedMessagePrefersInjectedTranslation", () => {
  assert.equal(sharedMessage("en-US", "login.title", () => "注入文案"), "注入文案");
});

test("TestSharedMessageFallsBackToLocaleThenChinese", () => {
  assert.equal(sharedMessage("en-US", "login.title"), "Sign in");
  assert.equal(sharedMessage("zh-CN", "login.title"), "登录");
  assert.equal(sharedMessage("en-US", "unknown.key"), "unknown.key");
});
