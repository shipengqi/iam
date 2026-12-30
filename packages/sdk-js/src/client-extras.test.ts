// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import assert from "node:assert/strict";
// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import { test } from "node:test";
import { IAMClient } from "./client.ts";

test("Node 环境无 window/sessionStorage 时可构造 IAMClient 并支持自定义 scope、endSessionURL 与 revoke", async () => {
  const prevWindow = (globalThis as Record<string, unknown>).window;
  const prevSession = (globalThis as Record<string, unknown>).sessionStorage;
  const prevFetch = globalThis.fetch;
  delete (globalThis as Record<string, unknown>).window;
  delete (globalThis as Record<string, unknown>).sessionStorage;

  const calls: Array<{ url: string; body: string }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? init.body : "";
    calls.push({ url, body });
    if (url.endsWith("/oauth2/par")) {
      return new Response(JSON.stringify({ request_uri: "urn:ietf:params:oauth:request_uri:test", expires_in: 60 }), { status: 201 });
    }
    if (url.endsWith("/oauth2/revoke")) {
      return new Response(JSON.stringify({ revoked: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, data: { message: "logged out" } }), { status: 200 });
  }) as typeof fetch;

  try {
    const client = new IAMClient({
      baseURL: "https://auth.example.com",
      tenantID: "t_node",
      clientID: "node-app",
      redirectURI: "https://app.example.com/cb",
      scope: "openid email orders:read",
    });

    const authURL = await client.authorizeURL();
    assert.ok(authURL.includes("request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Atest"));
    assert.ok(calls[0].body.includes("scope=openid+email+orders%3Aread"));

    const endURL = client.endSessionURL({
      idTokenHint: "id_tok",
      postLogoutRedirectURI: "https://app.example.com/",
      state: "s1",
    });
    assert.equal(
      endURL,
      "https://auth.example.com/t/t_node/oauth2/end_session?client_id=node-app&id_token_hint=id_tok&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2F&state=s1",
    );

    await client.revoke("rt_abc", "refresh_token");
    assert.equal(calls[1].url, "https://auth.example.com/t/t_node/oauth2/revoke");
    assert.ok(calls[1].body.includes("token=rt_abc") && calls[1].body.includes("token_type_hint=refresh_token"));

    const out = await client.logout(true);
    assert.equal(out.message, "logged out");
    assert.equal(calls[2].url, "https://auth.example.com/api/v1/sso/logout-all");
  } finally {
    globalThis.fetch = prevFetch;
    if (prevWindow !== undefined) (globalThis as Record<string, unknown>).window = prevWindow;
    if (prevSession !== undefined) (globalThis as Record<string, unknown>).sessionStorage = prevSession;
  }
});

test("Consent、Grants 与 GDPR 端点与 auth-service wire 契约逐项一致", async () => {
  const prevFetch = globalThis.fetch;
  const calls: Array<{ method: string; url: string; accept: string | null; body: unknown }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", url, accept: headers.get("accept"), body });
    if (url.includes("/api/v1/consent/challenge")) {
      return new Response(JSON.stringify({
        success: true,
        data: { token: "tok-1", client_id: "app1", client_name: "App One", scopes: [{ code: "openid" }, { code: "profile" }] },
      }), { status: 200 });
    }
    if (url.endsWith("/api/v1/consent/decision")) {
      return new Response(JSON.stringify({
        success: true,
        data: { redirect_url: "https://app.example.com/cb?code=abc" },
      }), { status: 200 });
    }
    if (url.endsWith("/api/v1/me/grants")) {
      return new Response(JSON.stringify({
        success: true,
        data: { grants: [{ id: "g1", client_id: "app1", client_name: "App One", scopes: ["openid", "profile"] }] },
      }), { status: 200 });
    }
    if (url.endsWith("/api/v1/me/grants/revoke")) {
      return new Response(JSON.stringify({ success: true, data: { revoked: true } }), { status: 200 });
    }
    if (url.includes("/api/v1/me/data-export")) {
      return new Response(`{"user":"alice"}`, {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="iam-personal-data.json"',
        },
      });
    }
    if (url.endsWith("/api/v1/me/deletion-request")) {
      return new Response(JSON.stringify({
        success: true,
        data: { retain_until: "2027-06-22T00:00:00Z" },
      }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: false, error: { code: "NOT_FOUND", message: "missing" } }), { status: 404 });
  }) as typeof fetch;

  try {
    const client = new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t_1" });

    const challenge = await client.getConsentChallenge("tok-1");
    assert.equal(challenge.token, "tok-1");
    assert.equal(challenge.client_id, "app1");

    const decision = await client.submitConsent({ token: "tok-1", approved: true, scopes: ["openid", "profile"] });
    assert.equal(decision.redirect_url, "https://app.example.com/cb?code=abc");

    const grants = await client.listGrants();
    assert.equal(grants.grants[0].client_id, "app1");

    const revoked = await client.revokeGrant("app1");
    assert.equal(revoked.revoked, true);

    const exported = await client.exportMyData("json");
    assert.equal(exported.filename, "iam-personal-data.json");
    assert.equal(await exported.blob.text(), `{"user":"alice"}`);

    const deleted = await client.requestAccountDeletion();
    assert.equal(deleted.retain_until, "2027-06-22T00:00:00Z");

    assert.deepEqual(calls, [
      { method: "GET", url: "https://auth.example.com/api/v1/consent/challenge?token=tok-1", accept: null, body: undefined },
      { method: "POST", url: "https://auth.example.com/api/v1/consent/decision", accept: "application/json", body: { token: "tok-1", approved: true, scopes: "openid profile" } },
      { method: "GET", url: "https://auth.example.com/api/v1/me/grants", accept: null, body: undefined },
      { method: "POST", url: "https://auth.example.com/api/v1/me/grants/revoke", accept: null, body: { client_id: "app1" } },
      { method: "GET", url: "https://auth.example.com/api/v1/me/data-export?format=json", accept: null, body: undefined },
      { method: "POST", url: "https://auth.example.com/api/v1/me/deletion-request", accept: null, body: {} },
    ]);
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("federationLoginURL 编码绝对 return_to，支持 pages/auth 分域回跳", () => {
  const client = new IAMClient({
    baseURL: "https://auth.example.com",
    tenantID: "t1",
    clientID: "pages-web",
    redirectURI: "https://pages.example.com/",
  });
  const target = new URL(client.federationLoginURL("corp", "https://pages.example.com/login?state=s&nonce=n"));
  assert.equal(target.origin, "https://auth.example.com");
  assert.equal(target.pathname, "/t/t1/api/v1/federation/corp/login");
  assert.equal(target.searchParams.get("return_to"), "https://pages.example.com/login?state=s&nonce=n");
});
