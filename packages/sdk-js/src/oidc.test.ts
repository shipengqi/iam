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


/** 在 Node 下模拟 PAR 端点：返回固定 request_uri，并记录推送的表单。 */
function stubPAR(): { calls: URLSearchParams[]; restore: () => void } {
  const g = globalThis as any;
  const original = g.fetch;
  const calls: URLSearchParams[] = [];
  g.fetch = async (_input: any, init?: any) => {
    calls.push(new URLSearchParams(String(init?.body ?? "")));
    return new Response(
      JSON.stringify({ request_uri: "urn:ietf:params:oauth:request_uri:abc", expires_in: 60 }),
      { status: 201, headers: { "Content-Type": "application/json" } },
    );
  };
  return { calls, restore: () => { g.fetch = original; } };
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

test("authorizeURL 代理模式：参数经 PAR 推送，authorize 只带 request_uri", async () => {
  const par = stubPAR();
  try {
    await withBrowser("?client_id=console&state=s_up&nonce=n_up&code_challenge=ch_up&redirect_uri=https%3A%2F%2Fconsole.example.com%2F", async () => {
      const client = newClient();
      const url = await client.authorizeURL();
      const q = new URL(url).searchParams;
      assert.equal(q.get("client_id"), "console");
      assert.equal(q.get("request_uri"), "urn:ietf:params:oauth:request_uri:abc");
      // 授权参数不得出现在 authorize URL 上（不进日志/历史/Referer）。
      assert.equal(q.get("state"), null);
      assert.equal(q.get("scope"), null);
      const pushed = par.calls[0];
      assert.equal(pushed.get("state"), "s_up", "must reuse upstream state");
      assert.equal(pushed.get("nonce"), "n_up", "must reuse upstream nonce");
      assert.equal(pushed.get("code_challenge"), "ch_up", "must reuse upstream challenge");
      assert.equal(pushed.get("redirect_uri"), "https://console.example.com/");
      assert.equal(pushed.get("code_challenge_method"), "S256");
      assert.equal(pushed.get("tenant_id"), "t1");
      assert.equal(pushed.get("resource"), "iam-userinfo");
      assert.equal((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier), null,
        "proxy mode must not store verifier — upstream holds it");
    });
  } finally { par.restore(); }
});

test("authorizeURL 直接模式：无外部参数时自行生成并存 verifier", async () => {
  const par = stubPAR();
  try {
    await withBrowser("", async () => {
      const url = await newClient().authorizeURL();
      const q = new URL(url).searchParams;
      assert.ok(q.get("request_uri"));
      const pushed = par.calls[0];
      assert.ok(pushed.get("state"));
      assert.ok(pushed.get("nonce"));
      assert.ok(pushed.get("code_challenge"));
      assert.equal(pushed.get("redirect_uri"), "https://console.example.com/");
      assert.ok((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier),
        "direct mode must store verifier in sessionStorage");
    });
  } finally { par.restore(); }
});

test("externalPKCEParams 半截参数不进入代理模式", async () => {
  const par = stubPAR();
  try {
    await withBrowser("?state=s_only&nonce=", async () => {
      await newClient().authorizeURL();
      assert.notEqual(par.calls[0].get("state"), "s_only", "incomplete params must be ignored");
      assert.ok((globalThis as any).sessionStorage.getItem(pkceKeys("sdk-js").verifier));
    });
  } finally { par.restore(); }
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
