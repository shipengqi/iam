// node --test：验证浏览器端 SDK 的集中鉴权封装。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

function stubFetch(status: number, body: unknown): { restore: () => void; calls: Array<{ url: string; init: RequestInit }> } {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; init: RequestInit }> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return { status, ok: status >= 200 && status < 300, json: async () => body };
  }) as unknown as typeof fetch;
  return { restore: () => { globalThis.fetch = original; }, calls };
}

function newClient(): IAMClient {
  return new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1", redirectURI: "https://app.example.com/" });
}

test("introspect 把 token/resource/action 交给 auth-service，身份不从入参伪造", async () => {
  const stub = stubFetch(200, {
    success: true,
    data: { allowed: true, user_id: "u_from_token", tenant_id: "t1", roles: ["viewer"], policy_version: 7 },
  });
  try {
    const client = newClient();
    const decision = await client.introspect({
      token: "jwt", resource: "/api/v1/orders/:id", action: "GET", orgID: "org1",
      attrs: { "request.path": "/api/v1/orders/42" },
    });
    assert.equal(decision.allowed, true);
    assert.equal(decision.user_id, "u_from_token");
    assert.equal(stub.calls.length, 1);
    assert.equal(stub.calls[0].url, "https://auth.example.com/api/v1/introspect");
    const body = JSON.parse(String(stub.calls[0].init.body));
    assert.equal(body.token, "jwt");
    assert.equal(body.action, "GET"); // 由服务端 lowercase 规范化
    assert.equal(body.org_id, "org1");
    assert.equal(body.attrs["request.path"], "/api/v1/orders/42");
    assert.equal("user_id" in body, false, "request must not carry user_id (identity from token)");
    const headers = new Headers(stub.calls[0].init.headers);
    assert.equal(headers.get("Authorization"), "Bearer jwt");
    assert.equal(headers.get("X-Tenant-ID"), "t1");
  } finally {
    stub.restore();
  }
});

test("introspect 缺参数时不发请求", async () => {
  const stub = stubFetch(200, { success: true, data: {} });
  try {
    await assert.rejects(
      () => newClient().introspect({ token: "", resource: "/r", action: "get" }),
      (error: any) => error.code === "VALIDATION_ERROR",
    );
    assert.equal(stub.calls.length, 0);
  } finally {
    stub.restore();
  }
});

test("introspect 401 抛 IAMError，策略拒绝返回 allowed=false", async () => {
  const denied = stubFetch(401, { success: false, error: { code: "UNAUTHORIZED", message: "token is not valid" } });
  try {
    await assert.rejects(
      () => newClient().introspect({ token: "expired", resource: "/r", action: "get" }),
      (error: any) => error.code === "UNAUTHORIZED",
    );
  } finally {
    denied.restore();
  }
  const policyDeny = stubFetch(200, {
    success: true,
    data: { allowed: false, user_id: "u1", tenant_id: "t1", roles: [], policy_version: 1 },
  });
  try {
    const decision = await newClient().introspect({ token: "jwt", resource: "/r", action: "get" });
    assert.equal(decision.allowed, false);
  } finally {
    policyDeny.restore();
  }
});
