// node --test：验证 token 自动刷新深模块（轮换写回 / 并发单飞 / 401 重试 / 错误分类）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { IAMError, TokenSession, type TokenSnapshot } from "./index.ts";

/** 简化：显式计数版 store。 */
function store(snapshot: TokenSnapshot | null) {
  let value = snapshot;
  const s = {
    writes: 0, clears: 0,
    read: () => value,
    write: (next: TokenSnapshot) => { value = next; s.writes++; },
    clear: () => { value = null; s.clears++; },
    data: () => value,
  };
  return s;
}

function snap(overrides: Partial<TokenSnapshot> = {}): TokenSnapshot {
  return {
    accessToken: "at_old", refreshToken: "rt_old", idToken: "idt",
    expiresAt: Date.now() + 600_000, ...overrides,
  };
}

/** 假 IAMClient：只实现 refreshToken；记录调用次数，可注入延迟/错误。 */
function fakeClient(opts: {
  tokens?: () => { access_token: string; refresh_token: string; expires_in: number; id_token?: string };
  delayMs?: number;
  error?: Error;
}) {
  const f = {
    calls: 0,
    requestIDs: [] as (string | undefined)[],
    error: opts.error,
    async refreshToken(_token: string, requestID?: string) {
      f.calls++;
      f.requestIDs.push(requestID);
      if (opts.delayMs) await new Promise((r) => setTimeout(r, opts.delayMs));
      if (f.error) throw f.error;
      const t = opts.tokens?.() || { access_token: "at_new", refresh_token: "rt_new", expires_in: 900, id_token: "idt_new" };
      return t;
    },
  };
  return f;
}

test("accessToken 未临期直接返回，不触发刷新", async () => {
  const s = store(snap({ expiresAt: Date.now() + 600_000 }));
  const client = fakeClient({});
  const session = new TokenSession(client as any, s);
  assert.equal(await session.accessToken(), "at_old");
  assert.equal(client.calls, 0);
  assert.equal(s.writes, 0);
});

test("临期 access token 主动刷新，写回轮换后的新 refresh token", async () => {
  const s = store(snap({ expiresAt: Date.now() + 10_000 }));
  const client = fakeClient({});
  const session = new TokenSession(client as any, s);
  assert.equal(await session.accessToken(), "at_new");
  assert.equal(client.calls, 1);
  // 第一次写落 request_id（供响应丢失重试），第二次写轮换结果。
  assert.equal(s.writes, 2);
  assert.equal(s.data()?.refreshToken, "rt_new", "rotated refresh token must be persisted");
  assert.equal(s.data()?.idToken, "idt_new");
});

test("并发刷新单飞：10 个并发调用只轮换一次", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  const client = fakeClient({ delayMs: 20 });
  const session = new TokenSession(client as any, s);
  const results = await Promise.all(Array.from({ length: 10 }, () => session.accessToken()));
  assert.ok(results.every((v) => v === "at_new"));
  assert.equal(client.calls, 1, "concurrent refresh must be deduplicated");
  assert.equal(s.writes, 2);
});

test("401 触发刷新并重试一次；二次 401 原样上抛", async () => {
  const s = store(snap());
  const client = fakeClient({});
  let attempts = 0;
  const session = new TokenSession(client as any, s);
  // 用 request 的私有逻辑：mock requestEnvelope 的行为通过注入 fetch。
  const originalFetch = globalThis.fetch;
  (globalThis as any).fetch = async () => {
    attempts++;
    return { ok: true, status: 401, json: async () => ({
      success: false, error: { code: "UNAUTHORIZED", message: "expired" },
    }) };
  };
  try {
    await assert.rejects(
      () => session.request("https://api.example.com/x", {}, {}, undefined),
      (e: any) => e.code === "UNAUTHORIZED",
    );
    assert.equal(attempts, 2, "original + one retry only");
    assert.equal(client.calls, 1, "401 must trigger one refresh");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("401 带非标准 code：仍触发一次 refresh-and-retry", async () => {
  const s = store(snap());
  const client = fakeClient({});
  const session = new TokenSession(client as any, s);
  let attempts = 0;
  const originalFetch = globalThis.fetch;
  (globalThis as any).fetch = async () => {
    attempts++;
    return { ok: true, status: 401, json: async () => ({
      success: false, error: { code: "TOKEN_STALE", message: "stale" },
    }) };
  };
  try {
    await assert.rejects(
      () => session.request("https://api.example.com/x", {}, {}, undefined),
      (e: any) => e.code === "TOKEN_STALE",
    );
    assert.equal(attempts, 2, "非标准 code 的 401 也必须刷新后重试一次");
    assert.equal(client.calls, 1, "必须真正发起一次 refresh");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("refresh 返回 401（凭证失效）→ 清本地 + onExpired", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  let expiredCalls = 0;
  const client = fakeClient({ error: new IAMError("refresh token invalid", "UNAUTHORIZED") });
  const session = new TokenSession(client as any, s, { onExpired: () => { expiredCalls++; } });
  await assert.rejects(() => session.accessToken(), (e: any) => e.code === "UNAUTHORIZED");
  assert.equal(s.clears, 1);
  assert.equal(expiredCalls, 1);
});

test("refresh 返回 503（服务故障）→ 保留本地、不触发重登", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  let expiredCalls = 0;
  const client = fakeClient({ error: new IAMError("store unavailable", "STATE_UNAVAILABLE") });
  const session = new TokenSession(client as any, s, { onExpired: () => { expiredCalls++; } });
  await assert.rejects(() => session.accessToken(), (e: any) => e.code === "STATE_UNAVAILABLE");
  assert.equal(s.clears, 0, "must keep local token on service failure");
  assert.equal(expiredCalls, 0);
});

test("refresh 响应缺新 refresh token → 判失效（防续用旧 token replay）", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  const client = fakeClient({ tokens: () => ({ access_token: "at", refresh_token: "", expires_in: 900 }) });
  const session = new TokenSession(client as any, s);
  await assert.rejects(() => session.accessToken(), (e: any) => e.code === "UNAUTHORIZED");
  assert.equal(s.clears, 1);
});

test("C3: 网络失败后重试沿用同一 request_id，成功后清除", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  const client = fakeClient({ error: new IAMError("network", "STATE_UNAVAILABLE") });
  const session = new TokenSession(client as any, s);
  await assert.rejects(() => session.accessToken(), (e: any) => e.code === "STATE_UNAVAILABLE");
  const pendingID = s.data()?.refreshRequestID;
  assert.ok(pendingID, "request_id must be persisted before the call");

  // 恢复后同一会话重试：必须带原 ID，服务端才能回取已提交结果。
  client.error = undefined;
  await session.refresh();
  assert.equal(client.requestIDs[0], pendingID);
  assert.equal(client.requestIDs[1], pendingID);
  assert.equal(s.data()?.refreshRequestID, undefined, "request_id is scoped to one rotation");
});
