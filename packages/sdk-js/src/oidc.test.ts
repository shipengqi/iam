// node --test：验证托管登录页代理授权模式（PKCE 参数来自上游 app）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient, pkceKeys } from "./index.ts";
import { oidcFixture } from "../test-support/oidc.ts";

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
    assert.equal((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier), null,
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
    assert.ok((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier),
      "direct mode must store verifier in sessionStorage");
  });
});

test("externalPKCEParams 半截参数不进入代理模式", async () => {
  await withBrowser("?state=s_only&nonce=", async () => {
    const url = await newClient().authorizeURL();
    const q = new URL(url).searchParams;
    assert.notEqual(q.get("state"), "s_only", "incomplete params must be ignored");
    assert.ok((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier));
  });
});

test("exchangeCode submits standard form and verifies signed ID Token with nonce", async () => {
 const original = globalThis.fetch;
 const fixture = await oidcFixture("https://auth.example.com/t/t1","console","original_nonce");
 globalThis.fetch = fixture.fetcher;
 try {
  await withBrowser("",async()=> {
   const tokens = await newClient().exchangeCode({code:"code123",codeVerifier:"verifier456",nonce:"original_nonce"});
   assert.equal(tokens.access_token,"at");
   assert.equal(tokens.id_token,fixture.idToken);
   assert.equal(fixture.calls[0].url,"https://auth.example.com/t/t1/oauth2/token");
   const body = new URLSearchParams(String(fixture.calls[0].init?.body));
   assert.equal(body.get("client_id"),"console");
   assert.equal(body.get("code_verifier"),"verifier456");
   assert.equal(body.get("redirect_uri"),"https://console.example.com/");
  });
 } finally { globalThis.fetch=original; }
});

test("exchangeCode 缺参不发请求；失败映射为 IAMError", async () => {
  await assert.rejects(
    () => newClient().exchangeCode({ code: "", codeVerifier: "v" }),
    (error: any) => error.code === "VALIDATION_ERROR",
  );
  const original = globalThis.fetch;
  (globalThis as any).fetch = async () => ({
    ok: false, status: 400, json: async () => ({
      error: "invalid_grant", error_description: "bad code",
    }),
  });
  try {
    await assert.rejects(
      () => newClient().exchangeCode({ code: "bad", codeVerifier: "v" }),
      (error: any) => error.code === "UNAUTHORIZED",
    );
  } finally {
    globalThis.fetch = original;
  }
});
