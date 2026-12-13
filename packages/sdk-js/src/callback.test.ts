// node --test：授权回调终态的解析（success / error / none）与 SDK 侧换发行为。
// 关键不变量：`?error=` 是终态，既不能换 token，也不能留下旧的 PKCE 槽位。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { authorizationCallbackFailure, readAuthorizationCallback } from "./callback.ts";
import { IAMClient, pkceKeys } from "./index.ts";
import { oidcFixture } from "../test-support/oidc.ts";

const KEYS = pkceKeys("sdk-js");

/** 在 Node 下模拟浏览器 window.location.search + sessionStorage。 */
function withBrowser(fn: (store: Map<string, string>) => Promise<void>): Promise<void> {
  const g = globalThis as any;
  const prev = { window: g.window, sessionStorage: g.sessionStorage, fetch: g.fetch };
  const store = new Map<string, string>();
  g.window = { location: { search: "", origin: "https://rp.example.com" } };
  g.sessionStorage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => { store.set(key, value); },
    removeItem: (key: string) => { store.delete(key); },
  };
  return fn(store).finally(() => {
    g.window = prev.window;
    g.sessionStorage = prev.sessionStorage;
    g.fetch = prev.fetch;
  });
}

function newClient(): IAMClient {
  return new IAMClient({
    baseURL: "https://auth.example.com",
    issuer: "https://auth.example.com",
    tenantID: "t1",
    clientID: "console",
    redirectURI: "https://rp.example.com/callback",
  });
}

test("回调三态：只有 code + state 齐备才算成功，其余都不是回调", () => {
  assert.deepEqual(readAuthorizationCallback("?code=c&state=s"), { kind: "code", code: "c", state: "s" });
  assert.deepEqual(readAuthorizationCallback(""), { kind: "none" });
  assert.deepEqual(readAuthorizationCallback("?code=c"), { kind: "none" }, "缺 state 不能当成功回调");
  assert.deepEqual(readAuthorizationCallback("?state=s"), { kind: "none" });
  assert.deepEqual(readAuthorizationCallback("?code=&state="), { kind: "none" });
  assert.deepEqual(readAuthorizationCallback("?error="), { kind: "none" }, "空 error 不是失败");
});

test("error 是终态：同时带 code 也判失败，描述按标准字段解码", () => {
  assert.deepEqual(readAuthorizationCallback("?error=access_denied&error_description=user+cancelled"), {
    kind: "error", error: "access_denied", description: "user cancelled",
  });
  assert.deepEqual(
    readAuthorizationCallback("?error=server_error&code=c&state=s"),
    { kind: "error", error: "server_error", description: "" },
    "错误响应里的 code 不得被拿去换 token",
  );
});

test("失败终态映射为 IAMError：code 取大写标识，描述进 details", () => {
  const withDescription = authorizationCallbackFailure({
    kind: "error", error: "access_denied", description: "用户拒绝授权",
  });
  assert.equal(withDescription.code, "ACCESS_DENIED");
  assert.equal(withDescription.message, "用户拒绝授权");
  assert.deepEqual(withDescription.details, {
    oauth_error: "access_denied", error_description: "用户拒绝授权",
  });

  const withoutDescription = authorizationCallbackFailure({
    kind: "error", error: "server_error", description: "",
  });
  assert.equal(withoutDescription.code, "SERVER_ERROR");
  assert.match(withoutDescription.message, /server_error/, "无描述时给出可定位的兜底文案");
});

test("completeHostedLogin 遇 ?error= 不换 token，并清掉一次性 PKCE 槽位", async () => {
  await withBrowser(async (store) => {
    store.set(KEYS.verifier, "stale_verifier");
    store.set(KEYS.state, "stale_state");
    store.set(KEYS.nonce, "stale_nonce");
    const g = globalThis as any;
    let fetched = 0;
    g.fetch = async () => { fetched++; throw new Error("must not exchange a denied callback"); };
    await assert.rejects(
      () => newClient().completeHostedLogin("?error=access_denied&state=stale_state"),
      (error: any) => error.code === "ACCESS_DENIED",
    );
    assert.equal(fetched, 0, "失败回调不得发起 token 请求");
    for (const key of [KEYS.verifier, KEYS.state, KEYS.nonce]) {
      assert.equal(store.get(key), undefined, `${key} 必须清除，否则下一次登录会带旧值`);
    }
  });
});

test("completeHostedLogin 成功路径仍按 state 消费 verifier 并换 token", async () => {
  await withBrowser(async (store) => {
    const fixture = await oidcFixture("https://auth.example.com/t/t1", "console", "original_nonce");
    store.set(KEYS.state, "real_state");
    store.set(KEYS.verifier, "real_verifier");
    store.set(KEYS.nonce, "original_nonce");
    (globalThis as any).fetch = fixture.fetcher;
    const tokens = await newClient().completeHostedLogin("?code=abc&state=real_state");
    assert.equal(tokens.access_token, fixture.tokens.access_token);
    const body = new URLSearchParams(String(fixture.calls[0].init?.body));
    assert.equal(body.get("code_verifier"), "real_verifier");
    assert.equal(store.get(KEYS.state), undefined, "state 一次性");
    assert.equal(store.get(KEYS.verifier), undefined, "verifier 一次性");
  });
});
