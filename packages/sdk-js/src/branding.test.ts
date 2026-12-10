// node --test：品牌读取只把 client_id 作为查询键透传，前端不做合并。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

function newClient(): IAMClient {
  return new IAMClient({
    baseURL: "https://auth.example.com",
    tenantID: "t1",
    clientID: "console",
    redirectURI: "https://pages.example.com/",
    issuer: "https://auth.example.com",
  });
}

function stubFetch(seen: { url: string }) {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    seen.url = String(input);
    return new Response(JSON.stringify({
      success: true,
      data: { tenantId: "t1", productName: "Acme CRM" },
      timestamp: "2026-12-10T00:00:00Z",
    }), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  return () => { globalThis.fetch = original; };
}

test("getBranding 缺省不带 client_id", async () => {
  const seen = { url: "" };
  const restore = stubFetch(seen);
  try {
    const branding = await newClient().getBranding();
    assert.equal(branding.productName, "Acme CRM");
    assert.equal(seen.url, "https://auth.example.com/api/v1/public/tenants/t1/branding");
  } finally {
    restore();
  }
});

test("getBranding 透传并编码 client_id，忽略空白", async () => {
  const seen = { url: "" };
  const restore = stubFetch(seen);
  try {
    await newClient().getBranding("  app / 1 ");
    assert.equal(seen.url,
      "https://auth.example.com/api/v1/public/tenants/t1/branding?client_id=app%20%2F%201");
    await newClient().getBranding("   ");
    assert.equal(seen.url, "https://auth.example.com/api/v1/public/tenants/t1/branding");
  } finally {
    restore();
  }
});
