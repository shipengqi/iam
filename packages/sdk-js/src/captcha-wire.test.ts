// node --test：所有提交路径的 captcha 答案映射必须一致；kind 不进请求体。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

function stubFetch(): { restore: () => void; calls: Array<{ url: string; body: Record<string, unknown> }> } {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, body: init.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {} });
    return { status: 200, ok: true, json: async () => ({ success: true, data: { user_id: "u1" } }) };
  }) as unknown as typeof fetch;
  return { restore: () => { globalThis.fetch = original; }, calls };
}

function newClient(): IAMClient {
  return new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1", redirectURI: "https://app.example.com/" });
}

const captcha = { id: "cap-1", x: 12, y: 34 };
const expected = { captcha_id: "cap-1", captcha_x: 12, captcha_y: 34 };

test("五条提交路径的 captcha 映射一致且不带 kind", async () => {
  for (const [label, run] of [
    ["login", () => newClient().login({ identifier: "alice", password: "pw", captcha })],
    ["ssoLogin", () => newClient().ssoLogin({ identifier: "alice", password: "pw", captcha })],
    ["forgotPassword", () => newClient().forgotPassword({ identifier: "alice", captcha })],
    ["register", () => newClient().register({ phone: "13800000001", password: "pw", captcha })],
    ["resend", () => newClient().resendEmailVerification({ identifier: "alice", captcha })],
  ] as const) {
    const stub = stubFetch();
    try {
      await run();
      assert.equal(stub.calls.length, 1, label);
      for (const [key, value] of Object.entries(expected)) {
        assert.equal(stub.calls[0].body[key], value, `${label}: ${key}`);
      }
      assert.equal(stub.calls[0].body.captcha_mode, undefined, label);
      assert.equal(stub.calls[0].body.captcha_kind, undefined, label);
    } finally {
      stub.restore();
    }
  }
});

test("click 多点与 rotate 角度在五条路径中不丢字段", async () => {
  const cases: Array<{
    name: string;
    captcha: { id: string; points?: Array<{ x: number; y: number }>; angle?: number };
    field: string;
  }> = [
    { name: "points", captcha: { id: "cap-click", points: [{ x: 12, y: 34 }, { x: 56, y: 78 }] }, field: "captcha_points" },
    { name: "angle", captcha: { id: "cap-rotate", angle: 217 }, field: "captcha_angle" },
  ];
  for (const tc of cases) {
    for (const [label, run] of [
      ["login", () => newClient().login({ identifier: "alice", password: "pw", captcha: tc.captcha })],
      ["ssoLogin", () => newClient().ssoLogin({ identifier: "alice", password: "pw", captcha: tc.captcha })],
      ["forgotPassword", () => newClient().forgotPassword({ identifier: "alice", captcha: tc.captcha })],
      ["register", () => newClient().register({ phone: "13800000001", password: "pw", captcha: tc.captcha })],
      ["resend", () => newClient().resendEmailVerification({ identifier: "alice", captcha: tc.captcha })],
    ] as const) {
      const stub = stubFetch();
      try {
        await run();
        assert.notEqual(stub.calls[0].body[tc.field], undefined, `${tc.name}/${label}`);
      } finally {
        stub.restore();
      }
    }
  }
});

test("未传 captcha 时不产生 captcha_* 字段", async () => {
  const stub = stubFetch();
  try {
    await newClient().forgotPassword({ identifier: "alice" });
    assert.deepEqual(stub.calls[0].body, { identifier: "alice" });
  } finally {
    stub.restore();
  }
});

test("getCaptcha 用 kind 查询参数", async () => {
  const stub = stubFetch();
  try {
    await newClient().getCaptcha("behavior");
    assert.equal(stub.calls[0].url, "https://auth.example.com/api/v1/captcha?kind=behavior");
  } finally {
    stub.restore();
  }
});
