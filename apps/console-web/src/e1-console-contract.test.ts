// E1 前端契约：UI 的 disabled 必须在 HTTP adapter 映射为后端 suspended；
// 应用注册/状态/删除必须走真实 admin API，而不是 localOnly 演示状态。

import assert from "node:assert/strict";
import { test } from "node:test";
import { createHttpWritePort, type HttpTransport } from "./http-write-port.ts";
import type { WriteSpec } from "./write-ports.ts";

interface HttpCall {
  method: string;
  endpoint: string;
  body: unknown;
}

function fakeTransport(calls: HttpCall[]): HttpTransport {
  return async <T = unknown>(endpoint: string, init?: RequestInit): Promise<T> => {
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", endpoint, body });
    return { ok: true } as T;
  };
}

function ws(intent: WriteSpec["intent"], params: unknown): WriteSpec {
  return { intent, label: intent, params, refresh: "server", localOnly: false } as unknown as WriteSpec;
}

/** 跑一次 APP_CREATE，取回 adapter 发往 admin API 的 wire 创建负载。 */
async function appCreatePayload(input: Record<string, unknown>): Promise<Record<string, unknown>> {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("APP_CREATE", {
    name: "rp", protocol: "OIDC", clientId: "rp-1", callback: "https://rp.example.com/cb", status: "active",
    ...input,
  }));
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].endpoint, "/api/v1/apps");
  return calls[0].body as Record<string, unknown>;
}

test("TestE1StatusVocabularyAdapter: 界面 disabled 映射为后端 suspended", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("USER_STATUS", { id: "u1", status: "active" }));
  await port.perform(ws("USER_STATUS", { id: "u1", status: "disabled" }));
  assert.deepEqual(calls, [
    { method: "PATCH", endpoint: "/api/v1/users/u1/status", body: { status: "active" } },
    { method: "PATCH", endpoint: "/api/v1/users/u1/status", body: { status: "suspended" } },
  ]);
});

test("TestE1AppActionsUseHttpPort: 应用写意图调用真实 CRUD", async () => {
  const calls: HttpCall[] = [];
  const port = createHttpWritePort(fakeTransport(calls));
  await port.perform(ws("APP_CREATE", {
    name: "new rp", protocol: "OIDC", clientId: "rp-e1", callback: "http://localhost:9000/cb", status: "active",
  }));
  await port.perform(ws("APP_TOGGLE", { id: "app1", status: "disabled" }));
  await port.perform(ws("APP_DELETE", { id: "app1" }));
  assert.deepEqual(calls, [
    {
      method: "POST",
      endpoint: "/api/v1/apps",
      body: {
        name: "new rp", client_id: "rp-e1", client_type: "public", token_endpoint_auth_method: "none",
        redirect_uris: ["http://localhost:9000/cb"], status: "active",
      },
    },
    { method: "PATCH", endpoint: "/api/v1/apps/app1", body: { status: "disabled" } },
    { method: "DELETE", endpoint: "/api/v1/apps/app1", body: undefined },
  ]);
});

test("TestE1AppCreateConfidentialAuthMethod: confidential 应用默认提交 client_secret_basic", async () => {
  // 服务端校验要求 client_type 与 token_endpoint_auth_method 配对：
  // confidential 配 none 会被 ValidateAppPolicy 直接拒绝。
  const payload = await appCreatePayload({ clientType: "confidential", clientId: "rp-billing" });
  assert.deepEqual(payload, {
    name: "rp", client_id: "rp-billing", client_type: "confidential",
    token_endpoint_auth_method: "client_secret_basic",
    redirect_uris: ["https://rp.example.com/cb"], status: "active",
  });
});

test("TestE1AppCreatePublicAuthMethod: public 与省略 clientType 都提交 none", async () => {
  const explicitPublic = await appCreatePayload({ clientType: "public" });
  assert.equal(explicitPublic.client_type, "public");
  assert.equal(explicitPublic.token_endpoint_auth_method, "none");

  const omitted = await appCreatePayload({});
  assert.equal(omitted.client_type, "public");
  assert.equal(omitted.token_endpoint_auth_method, "none");
});
