// node --test：验证托管登录页代理授权模式（PKCE 参数来自上游 app）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

/** 在 Node 下模拟浏览器 window.location.search + sessionStorage。 */
function withBrowser(search: string, fn: () => Promise<void>): Promise<void> {
  const g = globalThis as any;
  const prevWindow = g.window;
  const prevSS = g.sessionStorage;
  const store = new Map<string, string>();
  g.window = { location: { search, origin: "https://pages.example.com" } };
  g.sessionStorage = {
    setItem: (k: string, v: string) => { store.set(k, v); },
    getItem: (k: string) => store.get(k) ?? null,
    removeItem: (k: string) => { store.delete(k); },
  };
  return fn().finally(() => {
    g.window = prevWindow;
    g.sessionStorage = prevSS;
  });
}

function newClient(): IAMClient {
  return new IAMClient({
    baseURL: "https://auth.example.com",
    tenantID: "t1",
    clientID: "console",
    redirectURI: "https://console.example.com/",
    issuer: "https://auth.example.com",
  });
}

test("authorizeURL 代理模式：复用上游 PKCE 参数，且不覆盖 verifier", async () => {
  await withBrowser("?client_id=console&state=s_up&nonce=n_up&code_challenge=ch_up&redirect_uri=https%3A%2F%2Fconsole.example.com%2F", async () => {
    const client = newClient();
    const url = await client.authorizeURL();
    const q = new URL(url).searchParams;
    assert.equal(q.get("state"), "s_up", "must reuse upstream state");
    assert.equal(q.get("nonce"), "n_up", "must reuse upstream nonce");
    assert.equal(q.get("code_challenge"), "ch_up", "must reuse upstream challenge");
    assert.equal(q.get("client_id"), "console");
    assert.equal(q.get("redirect_uri"), "https://console.example.com/");
    assert.equal(q.get("code_challenge_method"), "S256");
    assert.equal(q.get("tenant_id"), "t1");
    assert.equal((globalThis as any).sessionStorage.getItem("iam_pkce_verifier"), null,
      "proxy mode must not store verifier — upstream holds it");
  });
});

test("authorizeURL 直接模式：无外部参数时自行生成并存 verifier", async () => {
  await withBrowser("", async () => {
    const url = await newClient().authorizeURL();
    const q = new URL(url).searchParams;
    assert.ok(q.get("state"));
    assert.ok(q.get("nonce"));
    assert.ok(q.get("code_challenge"));
    assert.equal(q.get("redirect_uri"), "https://console.example.com/");
    assert.ok((globalThis as any).sessionStorage.getItem("iam_pkce_verifier"),
      "direct mode must store verifier in sessionStorage");
  });
});

test("externalPKCEParams 半截参数不进入代理模式", async () => {
  await withBrowser("?state=s_only&nonce=", async () => {
    const url = await newClient().authorizeURL();
    const q = new URL(url).searchParams;
    assert.notEqual(q.get("state"), "s_only", "incomplete params must be ignored");
    assert.ok((globalThis as any).sessionStorage.getItem("iam_pkce_verifier"));
  });
});

test("exchangeCode 用 form 编码提交 code+verifier，返回 token 集", async () => {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; init: RequestInit }> = [];
  (globalThis as any).fetch = async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({
      success: true,
      data: {
        access_token: "at", token_type: "Bearer", expires_in: 900,
        refresh_token: "rt", id_token: "idt",
      },
    }) };
  };
  try {
    const tokens = await newClient().exchangeCode({
      code: "code123", codeVerifier: "verifier456",
    });
    assert.equal(tokens.access_token, "at");
    assert.equal(tokens.refresh_token, "rt");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "https://auth.example.com/oauth2/token");
    const body = new URLSearchParams(String(calls[0].init.body));
    assert.equal(body.get("grant_type"), "authorization_code");
    assert.equal(body.get("code"), "code123");
    assert.equal(body.get("code_verifier"), "verifier456");
    assert.equal(body.get("client_id"), "console");
    assert.equal(body.get("redirect_uri"), "https://console.example.com/");
    assert.equal(new Headers(calls[0].init.headers).get("X-Tenant-ID"), "t1");
  } finally {
    globalThis.fetch = original;
  }
});

test("exchangeCode 缺参不发请求；失败映射为 IAMError", async () => {
  await assert.rejects(
    () => newClient().exchangeCode({ code: "", codeVerifier: "v" }),
    (error: any) => error.code === "VALIDATION_ERROR",
  );
  const original = globalThis.fetch;
  (globalThis as any).fetch = async () => ({
    ok: true, status: 400, json: async () => ({
      success: false, error: { code: "invalid_grant", message: "bad code" },
    }),
  });
  try {
    await assert.rejects(
      () => newClient().exchangeCode({ code: "bad", codeVerifier: "v" }),
      (error: any) => error.code === "invalid_grant",
    );
  } finally {
    globalThis.fetch = original;
  }
});
