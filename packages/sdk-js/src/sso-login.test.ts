// node --test：SSO 登录必须与非 SSO 登录一样透传 captcha（P0 死锁回归）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

function stubFetch(): { restore: () => void; calls: Array<{ url: string; init: RequestInit }> } {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; init: RequestInit }> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return { status: 200, ok: true, json: async () => ({ success: true, data: { user_id: "u1" } }) };
  }) as unknown as typeof fetch;
  return { restore: () => { globalThis.fetch = original; }, calls };
}

function newClient(): IAMClient {
  return new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1", redirectURI: "https://app.example.com/" });
}

test("ssoLogin 把 captcha 映射为服务端 snake_case 字段", async () => {
  const stub = stubFetch();
  try {
    await newClient().ssoLogin({
      identifier: "alice",
      password: "pw",
      captcha: { id: "cap-1", mode: "behavior", x: 12, y: 34 },
    });
    assert.equal(stub.calls.length, 1);
    assert.equal(stub.calls[0].url, "https://auth.example.com/api/v1/sso/login");
    assert.deepEqual(JSON.parse(String(stub.calls[0].init.body)), {
      identifier: "alice",
      password: "pw",
      captcha_id: "cap-1",
      captcha_mode: "behavior",
      captcha_x: 12,
      captcha_y: 34,
    });
  } finally {
    stub.restore();
  }
});

test("ssoLogin 未传 captcha 时不产生 captcha_* 字段", async () => {
  const stub = stubFetch();
  try {
    await newClient().ssoLogin({ identifier: "alice", password: "pw" });
    assert.deepEqual(JSON.parse(String(stub.calls[0].init.body)), { identifier: "alice", password: "pw" });
  } finally {
    stub.restore();
  }
});

test("ssoLogin 透传 rotate 的 captcha_angle", async () => {
  const stub = stubFetch();
  try {
    await newClient().ssoLogin({
      identifier: "alice",
      password: "pw",
      captcha: { id: "cap-rotate", mode: "behavior", angle: 217 },
    });
    assert.deepEqual(JSON.parse(String(stub.calls[0].init.body)), {
      identifier: "alice",
      password: "pw",
      captcha_id: "cap-rotate",
      captcha_mode: "behavior",
      captcha_angle: 217,
    });
  } finally {
    stub.restore();
  }
});
