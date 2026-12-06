// node --test：租户发现是租户上下文建立前的调用，禁止注入 X-Tenant-ID。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient, IAMError } from "./index.ts";

function newClient(): IAMClient {
  return new IAMClient({
    baseURL: "https://auth.example.com",
    tenantID: "t-bootstrap",
    clientID: "console",
    redirectURI: "https://pages.example.com/",
    issuer: "https://auth.example.com",
  });
}

test("discoverTenant 只发邮箱且不注入默认租户头", async () => {
  const original = globalThis.fetch;
  let seenURL = "";
  let seenHeaderNames: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seenURL = String(input);
    seenHeaderNames = [...new Headers(init?.headers).keys()];
    return new Response(JSON.stringify({
      success: true,
      data: { tenant_id: "t-corp" },
      timestamp: "2026-12-06T00:00:00Z",
    }), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  try {
    const tenantID = await newClient().discoverTenant(" Alice@Corp.COM ");
    assert.equal(tenantID, "t-corp");
    assert.equal(seenURL, "https://auth.example.com/api/v1/public/tenant-discovery?email=Alice%40Corp.COM");
    assert.equal(seenHeaderNames.some((name) => name.toLowerCase() === "x-tenant-id"), false);
  } finally {
    globalThis.fetch = original;
  }
});

test("discoverTenant 保留服务端未知域名错误，不回退默认租户", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({
    success: false,
    error: { code: "TENANT_NOT_FOUND", message: "tenant for domain not found" },
    timestamp: "2026-12-06T00:00:00Z",
  }), { status: 404, headers: { "Content-Type": "application/json" } })) as typeof fetch;
  try {
    await assert.rejects(
      () => newClient().discoverTenant("alice@unknown.example"),
      (error: unknown) => error instanceof IAMError && error.code === "TENANT_NOT_FOUND" && error.status === 404,
    );
  } finally {
    globalThis.fetch = original;
  }
});

test("forTenant 只替换租户标识", () => {
  const client = newClient().forTenant("t-corp");
  assert.equal(client.tenantID, "t-corp");
  assert.equal(client.baseURL, "https://auth.example.com");
});
