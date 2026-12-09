// node --test：三条 captcha wire 映射必须一致，尤其是 forgot-password 曾漏 captcha_mode。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMClient } from "./index.ts";

function stubFetch(): { restore: () => void; calls: Array<{ url: string; body: Record<string, unknown> }> } {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, body: JSON.parse(String(init.body)) as Record<string, unknown> });
    return { status: 200, ok: true, json: async () => ({ success: true, data: { user_id: "u1" } }) };
  }) as unknown as typeof fetch;
  return { restore: () => { globalThis.fetch = original; }, calls };
}

function newClient(): IAMClient {
  return new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1", redirectURI: "https://app.example.com/" });
}

const captcha = { id: "cap-1", mode: "behavior" as const, x: 12, y: 34 };

/** 三条提交路径的 captcha 映射必须逐字一致；mode 只作传输，服务端按权威配置校验。 */
const expected = {
  captcha_id: "cap-1",
  captcha_mode: "behavior",
  captcha_x: 12,
  captcha_y: 34,
};

test("login / ssoLogin / forgotPassword 的 captcha 映射一致", async () => {
  for (const [label, run] of [
    ["login", () => newClient().login({ identifier: "alice", password: "pw", captcha })],
    ["ssoLogin", () => newClient().ssoLogin({ identifier: "alice", password: "pw", captcha })],
    ["forgotPassword", () => newClient().forgotPassword({ identifier: "alice", captcha })],
  ] as const) {
    const stub = stubFetch();
    try {
      await run();
      assert.equal(stub.calls.length, 1, label);
      assert.deepEqual(stub.calls[0].body, {
        identifier: "alice",
        ...(label === "forgotPassword" ? {} : { password: "pw" }),
        ...expected,
      }, label);
    } finally {
      stub.restore();
    }
  }
});

test("click 多点按点击顺序映射为 captcha_points", async () => {
  const pointsCaptcha = {
    id: "cap-click",
    mode: "behavior" as const,
    points: [{ x: 12, y: 34 }, { x: 56, y: 78 }],
  };
  for (const [label, run] of [
    ["login", () => newClient().login({ identifier: "alice", password: "pw", captcha: pointsCaptcha })],
    ["ssoLogin", () => newClient().ssoLogin({ identifier: "alice", password: "pw", captcha: pointsCaptcha })],
    ["forgotPassword", () => newClient().forgotPassword({ identifier: "alice", captcha: pointsCaptcha })],
  ] as const) {
    const stub = stubFetch();
    try {
      await run();
      assert.deepEqual(stub.calls[0].body.captcha_points, pointsCaptcha.points, label);
      assert.equal(stub.calls[0].body.captcha_x, undefined, label);
    } finally {
      stub.restore();
    }
  }
});

test("forgotPassword 未传 captcha 时不产生 captcha_* 字段", async () => {
  const stub = stubFetch();
  try {
    await newClient().forgotPassword({ identifier: "alice" });
    assert.deepEqual(stub.calls[0].body, { identifier: "alice" });
  } finally {
    stub.restore();
  }
});

test("rotate 答案的 captcha_angle 在三条路径中一致映射", async () => {
  const angleCaptcha = { id: "cap-rotate", mode: "behavior" as const, angle: 217 };
  for (const [label, run] of [
    ["login", () => newClient().login({ identifier: "alice", password: "pw", captcha: angleCaptcha })],
    ["ssoLogin", () => newClient().ssoLogin({ identifier: "alice", password: "pw", captcha: angleCaptcha })],
    ["forgotPassword", () => newClient().forgotPassword({ identifier: "alice", captcha: angleCaptcha })],
  ] as const) {
    const stub = stubFetch();
    try {
      await run();
      assert.equal(stub.calls[0].body.captcha_angle, 217, label);
      assert.equal(stub.calls[0].body.captcha_x, undefined, label);
    } finally {
      stub.restore();
    }
  }
});
