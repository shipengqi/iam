// Consent 与 Account 控制器测试：经真实 IAMClient + stubbed fetch 验证 URL、方法、载荷与浏览器副作用。

import assert from "node:assert/strict";
import { test } from "node:test";
import { IAMClient } from "@iam/sdk-js";
import { createConsentController, readConsentToken } from "../../controllers/consent.ts";
import { createAccountController } from "../../controllers/account.ts";

test("ConsentController 读取 token 查询参数、校验 openid 不可取消并按契约提交决策", async () => {
  assert.equal(readConsentToken("?tenant_id=t1&token=tok_abc"), "tok_abc");
  assert.equal(readConsentToken("?tenant_id=t1"), "");

  const prevFetch = globalThis.fetch;
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", url, body });
    if (url.includes("/api/v1/consent/challenge")) {
      return new Response(JSON.stringify({
        success: true,
        data: { token: "tok_abc", client_id: "rp1", client_name: "RP One", scopes: [{ code: "openid" }, { code: "profile" }, { code: "email" }] },
      }), { status: 200 });
    }
    return new Response(JSON.stringify({
      success: true,
      data: { redirect_url: "https://rp.example.com/cb?code=123" },
    }), { status: 200 });
  }) as typeof fetch;

  try {
    const client = new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1" });
    const redirects: string[] = [];
    const ctrl = createConsentController(client, { assign: (url) => redirects.push(url) });

    await ctrl.load("tok_abc");
    assert.equal(ctrl.state.challenge?.client_id, "rp1");
    assert.deepEqual(ctrl.state.selected, ["openid", "profile", "email"]);

    ctrl.toggleScope("openid"); // 必选，不可取消
    ctrl.toggleScope("email");
    assert.deepEqual(ctrl.state.selected, ["openid", "profile"]);

    await ctrl.decide(true);
    assert.deepEqual(redirects, ["https://rp.example.com/cb?code=123"]);
    assert.deepEqual(calls, [
      { method: "GET", url: "https://auth.example.com/api/v1/consent/challenge?token=tok_abc", body: undefined },
      { method: "POST", url: "https://auth.example.com/api/v1/consent/decision", body: { token: "tok_abc", approved: true, scopes: "openid profile" } },
    ]);
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("AccountController 按真实契约撤销授权、下载附件数据与登记注销保留期", async () => {
  const prevFetch = globalThis.fetch;
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  let revoked = false;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", url, body });
    if (url.endsWith("/api/v1/me/grants")) {
      return new Response(JSON.stringify({
        success: true,
        data: { grants: revoked ? [] : [{ id: "g1", client_id: "rp1", client_name: "RP One", scopes: ["openid"] }] },
      }), { status: 200 });
    }
    if (url.endsWith("/api/v1/auth/mfa/status")) {
      return new Response(JSON.stringify({
        success: true,
        data: { totp_enabled: true, totp_pending: false, recovery_codes_remaining: 8, mfa_required: true },
      }), { status: 200 });
    }
    if (url.endsWith("/api/v1/me/grants/revoke")) {
      revoked = true;
      return new Response(JSON.stringify({ success: true, data: { revoked: true } }), { status: 200 });
    }
    if (url.includes("/api/v1/me/data-export")) {
      return new Response(`{"id":"u1"}`, {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="iam-personal-data.json"',
        },
      });
    }
    if (url.endsWith("/api/v1/me/deletion-request")) {
      return new Response(JSON.stringify({ success: true, data: { retain_until: "2027-06-22T00:00:00Z" } }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, data: {} }), { status: 200 });
  }) as typeof fetch;

  try {
    const client = new IAMClient({ baseURL: "https://auth.example.com", tenantID: "t1" });
    const downloads: Array<{ filename: string; text: string }> = [];
    const ctrl = createAccountController(client, {
      downloadFile(filename, blob) {
        void blob.text().then((text) => downloads.push({ filename, text }));
      },
    });

    await ctrl.refresh();
    assert.equal(ctrl.state.grants.length, 1);
    assert.equal(ctrl.state.mfaStatus?.totp_enabled, true);

    assert.equal(await ctrl.revokeGrant("rp1"), true);
    assert.equal(ctrl.state.grants.length, 0);
    assert.ok(calls.some((c) => c.method === "POST" && c.url.endsWith("/api/v1/me/grants/revoke") && (c.body as { client_id?: string })?.client_id === "rp1"));

    assert.equal(await ctrl.exportPersonalData("json"), true);
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(downloads, [{ filename: "iam-personal-data.json", text: `{"id":"u1"}` }]);

    assert.equal(await ctrl.requestAccountDeletion(), true);
    assert.equal(ctrl.state.deletionRetainUntil, "2027-06-22T00:00:00Z");
  } finally {
    globalThis.fetch = prevFetch;
  }
});
