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
    async refreshToken(_token: string) {
      f.calls++;
      if (opts.delayMs) await new Promise((r) => setTimeout(r, opts.delayMs));
      if (opts.error) throw opts.error;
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
  assert.equal(s.writes, 1);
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
  assert.equal(s.writes, 1);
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
