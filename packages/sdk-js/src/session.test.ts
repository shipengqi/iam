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

test("FE-13: 错峰 401 复用已轮换 token，不触发第二次 refresh", async () => {
  const s = store(snap());
  const client = fakeClient({ delayMs: 10 });
  const session = new TokenSession(client as any, s);
  let releaseSecond!: () => void;
  const secondGate = new Promise<void>((resolve) => { releaseSecond = resolve; });
  const seenAuths: string[] = [];
  const originalFetch = globalThis.fetch;
  (globalThis as any).fetch = async (url: string, init: RequestInit) => {
    const auth = new Headers(init.headers).get("Authorization") ?? "";
    seenAuths.push(`${String(url)} ${auth}`);
    if (auth === "Bearer at_old") {
      if (String(url).endsWith("/b")) await secondGate;
      return { ok: false, status: 401, json: async () => ({
        success: false, error: { code: "UNAUTHORIZED", message: "expired" },
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ success: true, data: auth }) };
  };
  try {
    const first = session.request<string>("https://api.example.com/a", {}, {}, undefined);
    const second = session.request<string>("https://api.example.com/b", {}, {}, undefined);
    assert.equal(await first, "Bearer at_new");
    // 此时第一次刷新已完成并写回；放行第二个错峰到达的 401。
    releaseSecond();
    assert.equal(await second, "Bearer at_new");
    assert.equal(client.calls, 1, "错峰 401 不得触发第二次 refresh");
    assert.equal(seenAuths.filter((v) => v.endsWith("Bearer at_new")).length, 2,
      "两个请求都应使用已轮换的新 token 重试");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("FE-13: requestRaw 遇到 401 时若 store 已被并发刷新，复用当前 token 不重复刷新", async () => {
  const s = store(snap());
  const client = fakeClient({});
  const session = new TokenSession(client as any, s);
  const auths: string[] = [];
  const originalFetch = globalThis.fetch;
  (globalThis as any).fetch = async (_url: string, init: RequestInit) => {
    const auth = new Headers(init.headers).get("Authorization") ?? "";
    auths.push(auth);
    if (auth === "Bearer at_old") {
      // 模拟另一并发请求在本次 401 返回前已轮换并写回新 token。
      s.write(snap({ accessToken: "at_new", refreshToken: "rt_new" }));
      return { ok: false, status: 401, json: async () => ({
        success: false, error: { code: "UNAUTHORIZED", message: "expired" },
      }) };
    }
    return { ok: true, status: 200 };
  };
  try {
    const res = await session.requestRaw("https://api.example.com/export", {}, {}, undefined);
    assert.equal(res.status, 200);
    assert.deepEqual(auths, ["Bearer at_old", "Bearer at_new"]);
    assert.equal(client.calls, 0, "已有新 token 时不得再触发 refresh");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("FE-13: 刷新在途时登出，丢弃轮换结果不写回，不复活已登出会话", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let calls = 0;
  const client = {
    async refreshToken() {
      calls++;
      await gate;
      return { access_token: "at_new", refresh_token: "rt_new", expires_in: 900 };
    },
  };
  let expiredCalls = 0;
  const session = new TokenSession(client as any, s, { onExpired: () => { expiredCalls++; } });
  const pending = session.refresh();
  // 等 request_id 写入、refreshToken 请求发出后再登出。
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(s.writes, 1, "request_id 已持久化");
  session.expire();
  release();
  await assert.rejects(() => pending, (e: any) => e.code === "UNAUTHORIZED");
  assert.equal(calls, 1);
  assert.equal(s.data(), null, "登出后不得写回轮换后的新 token");
  assert.equal(s.writes, 1, "不得发生轮换结果写回");
  assert.equal(s.clears, 1);
  assert.equal(expiredCalls, 1, "onExpired 只由显式 expire 触发一次");
});

test("FE-13: 刷新在途时登出，随后刷新返回凭证失效不重复触发 onExpired", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  let reject!: (err: Error) => void;
  const gate = new Promise<never>((_resolve, rej) => { reject = rej; });
  const client = {
    async refreshToken() {
      return await gate;
    },
  };
  let expiredCalls = 0;
  const session = new TokenSession(client as any, s, { onExpired: () => { expiredCalls++; } });
  const pending = session.refresh();
  await new Promise((r) => setTimeout(r, 0));
  session.expire();
  reject(new IAMError("refresh token invalid", "UNAUTHORIZED"));
  await assert.rejects(() => pending, (e: any) => e.code === "UNAUTHORIZED");
  assert.equal(s.data(), null);
  assert.equal(s.clears, 1);
  assert.equal(expiredCalls, 1, "已登出后刷新失败不得再次跳登录");
});

test("FE-13: 会话已清除后的 401 直接按未认证失败，不触发刷新或重复 onExpired", async () => {
  const s = store(snap());
  const client = fakeClient({});
  let expiredCalls = 0;
  const session = new TokenSession(client as any, s, { onExpired: () => { expiredCalls++; } });
  const originalFetch = globalThis.fetch;
  (globalThis as any).fetch = async () => {
    // 模拟请求在途时用户登出。
    session.expire();
    return { ok: false, status: 401, json: async () => ({
      success: false, error: { code: "UNAUTHORIZED", message: "expired" },
    }) };
  };
  try {
    await assert.rejects(
      () => session.request("https://api.example.com/x", {}, {}, undefined),
      (e: any) => e.code === "UNAUTHORIZED",
    );
    assert.equal(client.calls, 0, "无会话时不得触发 refresh");
    assert.equal(expiredCalls, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("FE-13: expire 丢弃旧 inFlight，重新登录后可发起新的刷新", async () => {
  const s = store(snap({ expiresAt: Date.now() - 1 }));
  let releaseFirst!: () => void;
  const firstGate = new Promise<void>((resolve) => { releaseFirst = resolve; });
  let calls = 0;
  const client = {
    async refreshToken() {
      calls++;
      if (calls === 1) {
        await firstGate;
        return { access_token: "at_stale", refresh_token: "rt_stale", expires_in: 900 };
      }
      return { access_token: "at_fresh", refresh_token: "rt_fresh", expires_in: 900 };
    },
  };
  const session = new TokenSession(client as any, s);
  const stale = session.refresh();
  await new Promise((r) => setTimeout(r, 0));
  session.expire();
  // 重新登录写入新会话。
  s.write(snap({ accessToken: "at_relogin", refreshToken: "rt_relogin", expiresAt: Date.now() - 1 }));
  const fresh = session.refresh();
  assert.equal((await fresh).accessToken, "at_fresh");
  releaseFirst();
  await assert.rejects(() => stale, (e: any) => e.code === "UNAUTHORIZED");
  assert.equal(s.data()?.accessToken, "at_fresh", "旧刷新不得覆盖新会话");
  assert.equal(calls, 2);
});
