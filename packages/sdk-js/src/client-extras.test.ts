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
