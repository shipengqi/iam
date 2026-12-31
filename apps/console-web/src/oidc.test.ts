// node --test：验证 console 的 OIDC 会话层（P2-7）。
// @ts-ignore
import assert from "node:assert/strict";
// @ts-ignore
import { test } from "node:test";
import { clearIDTokenCache } from "../../../packages/sdk-js/src/oauth.ts";

// @ts-ignore
import { webcrypto } from "node:crypto";
import {
  login, completeLogin, accessToken, isAuthenticated, logout, validateSession,
  isCallback, oidcConfig, storageKeys, tokenStore, clearLocalSession, resetTokenSession, tokenSession,
} from "./oidc.ts";

import { HOSTED_LOGIN_KEYS, validateLoginBase } from "@iam/sdk-js";
import { oidcFixture } from "../../../packages/sdk-js/test-support/oidc.ts";

interface BrowserMock {
  assignCalls: string[];
  replaceCalls: string[];
  location: { hash: string };
  ls: Map<string, string>;
  ss: Map<string, string>;
  restore: () => void;
}

/** 模拟浏览器window/localStorage/sessionStorage/crypto；search 控制回调 URL。 */
function withBrowser(search: string, fn: (m: BrowserMock) => Promise<void>): Promise<void> {
  clearIDTokenCache();
  const g = globalThis as any;
  const prev = {
    window: g.window, localStorage: g.localStorage, sessionStorage: g.sessionStorage,
    cryptoDesc: Object.getOwnPropertyDescriptor(g, "crypto"), fetch: g.fetch,
  };
  const ls = new Map<string, string>();
  const ss = new Map<string, string>();
  const assignCalls: string[] = [];
  const replaceCalls: string[] = [];
  const storage = (map: Map<string, string>) => ({
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => { map.set(k, v); },
    removeItem: (k: string) => { map.delete(k); },
  });
  const location = {
    search,
    origin: "https://console.example.com",
    href: "https://console.example.com/" + search,
    hash: "",
    assign: (url: string) => assignCalls.push(url),
  };
  g.window = {
    location,
    history: { replaceState: (_s: unknown, _t: string, url: string) => replaceCalls.push(url) },
  };
  g.localStorage = storage(ls);
  g.sessionStorage = storage(ss);
  Object.defineProperty(g, "crypto", { value: webcrypto, configurable: true, writable: true });
  resetTokenSession();
  const mock: BrowserMock = { assignCalls, replaceCalls, location, ls, ss, restore: () => {
    resetTokenSession();
    g.window = prev.window; g.localStorage = prev.localStorage;
    g.sessionStorage = prev.sessionStorage; g.fetch = prev.fetch;
    if (prev.cryptoDesc) Object.defineProperty(g, "crypto", prev.cryptoDesc);
    else delete g.crypto;
  } };
  return fn(mock).finally(mock.restore);
}

const testConfig = {
  loginBase: "https://pages.acme.com",
  authBase: "https://auth.example.com",
  tenant: "t1",
  clientID: "console",
  redirectURI: "https://console.example.com/",
};

test("login 生成 PKCE 参数存本域并跳 pages-web（verifier 不出 console）", async () => {
  await withBrowser("", async (m) => {
    await login("user", testConfig);
    assert.equal(m.assignCalls.length, 1);
    const url = new URL(m.assignCalls[0]);
    assert.equal(url.origin + url.pathname, "https://pages.acme.com/login");
    const q = url.searchParams;
    assert.equal(q.get("tenant_id"), "t1");
    assert.equal(q.get("client_id"), "console");
    assert.equal(q.get("redirect_uri"), "https://console.example.com/");
    assert.equal(q.get("code_challenge_method"), "S256");
    assert.deepEqual([...q.keys()].sort(), [...HOSTED_LOGIN_KEYS].sort());
    assert.ok(q.get("state"));
    assert.ok(q.get("nonce"));
    assert.ok(q.get("code_challenge"));
    // verifier 存本域、命名空间独立的 sessionStorage——pages-web 只拿到 challenge。
    assert.equal(storageKeys.verifier, "iam_pkce_console_verifier");
    assert.ok(m.ss.get(storageKeys.verifier));
    assert.equal(m.ss.get(storageKeys.state), q.get("state"));
    assert.equal(q.get("code_verifier"), null, "URL must never carry verifier");
    assert.equal(q.get("api_base"), null, "认证地址由托管页部署配置解析，不进 URL");
    assert.equal(q.get("issuer"), null, "issuer 由托管页部署配置解析，不进 URL");
  });
});

test("占位/非法 loginBase 时 login 抛 SDK 错误且不跳转", async () => {
  for (const loginBase of ["https://pages.example.com", "ftp://pages.acme.com", "", "not-a-url"]) {
    await withBrowser("", async (m) => {
      await assert.rejects(() => login("user", { ...testConfig, loginBase }),
        (error: any) => error.code === "VALIDATION_ERROR" && error.details.code === validateLoginBase(loginBase));
      assert.equal(m.assignCalls.length, 0, loginBase);
    });
  }
});

test("会话过期触发的登录带过期标记，并记住当前页", async () => {
  await withBrowser("", async (m) => {
    m.location.hash = "#users";
    await login("session-expired", testConfig);
    const q = new URL(m.assignCalls[0]).searchParams;
    assert.equal(q.get("session_expired"), "1");
    assert.equal(m.ss.get(storageKeys.returnTo), "users", "只存页面键，不存 URL");
  });
});

test("回调成功后一次性恢复所在页；恶意 return_to 不会被写入 hash", async () => {
  for (const saved of ["users", "https://evil.example/"]) {
    await withBrowser("?code=abc&state=real_state", async (m) => {
      m.ss.set(storageKeys.state, "real_state");
      m.ss.set(storageKeys.verifier, "verifier");
      m.ss.set(storageKeys.nonce, "nonce");
      m.ss.set(storageKeys.returnTo, saved);
      const prevFetch = globalThis.fetch;
      const fixture = await oidcFixture("https://auth.example.com/t/t1", "console", "nonce");
      globalThis.fetch = fixture.fetcher;
      try {
        await completeLogin(testConfig);
        assert.equal(m.location.hash, saved === "users" ? "#users" : "");
        assert.equal(m.ss.get(storageKeys.returnTo), undefined, "回跳目标一次消费");
      } finally {
        globalThis.fetch = prevFetch;
      }
    });
  }
});

test("completeLogin 校验 state：不匹配则拒绝且不换 token", async () => {
  await withBrowser("?code=abc&state=attacker", async (m) => {
    m.ss.set(storageKeys.state, "real_state");
    m.ss.set(storageKeys.verifier, "verifier");
    const prevFetch = globalThis.fetch;
    let fetched = false;
    (globalThis as any).fetch = async () => { fetched = true; throw new Error("should not fetch"); };
    try {
      await (assert as any).rejects(() => completeLogin(testConfig), /state 不匹配/);
      assert.equal(fetched, false, "must not exchange code when state mismatches");
      assert.equal(m.ls.get(storageKeys.access), undefined);
      assert.equal(m.ss.get(storageKeys.access), undefined);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("completeLogin 用本域 verifier 换 token，存会话并清理一次性参数", async () => {
  await withBrowser("?code=abc&state=real_state", async (m) => {
    m.ss.set(storageKeys.state, "real_state");
    m.ss.set(storageKeys.verifier, "my_verifier");
    m.ss.set(storageKeys.nonce, "original_nonce");
    const prevFetch = globalThis.fetch;
    const fixture = await oidcFixture("https://auth.example.com/t/t1","console","original_nonce");
    fixture.tokens.access_token = "at123";
    globalThis.fetch = fixture.fetcher;
    try {
      const tokens = await completeLogin(testConfig);
      assert.equal(tokens.access_token, "at123");
      assert.equal(accessToken(), "at123");
      assert.equal(isAuthenticated(), true);
      assert.equal(m.ss.get(storageKeys.idToken), fixture.idToken);
      for (const key of [storageKeys.access, storageKeys.refresh, storageKeys.idToken, storageKeys.expires]) {
        assert.equal(m.ls.get(key), undefined, `token 不得写入 localStorage: ${key}`);
      }
      assert.ok(new URLSearchParams(String(fixture.calls[0].init?.body)).get("code_verifier") === "my_verifier");
      assert.equal(m.ss.get(storageKeys.verifier), undefined, "verifier single-use");
      assert.equal(m.ss.get(storageKeys.state), undefined, "state single-use");
      assert.ok(m.replaceCalls.length >= 1, "callback params must be cleared from URL");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("console 与 SDK 直接模式键空间隔离；verifier 单次消费", async () => {
  // @ts-ignore -- workspace 依赖，node ESM 可解析
  const { pkceKeys } = await import("@iam/sdk-js");
  assert.notEqual(storageKeys.verifier, pkceKeys("sdk-js").verifier);
  assert.notEqual(storageKeys.state, pkceKeys("sdk-js").state);

  await withBrowser("?code=abc&state=real_state", async (m) => {
    m.ss.set(storageKeys.state, "real_state");
    m.ss.set(storageKeys.verifier, "one_time_verifier");
    m.ss.set(storageKeys.nonce, "nonce");
    const prevFetch = globalThis.fetch;
    const fixture = await oidcFixture("https://auth.example.com/t/t1", "console", "nonce");
    globalThis.fetch = fixture.fetcher;
    try {
      await completeLogin(testConfig);
      assert.equal(m.ss.get(storageKeys.verifier), undefined, "首次换发后 verifier 必须清除");
      await (assert as any).rejects(() => completeLogin(testConfig), /state 不匹配/);
      const tokenCalls = fixture.calls.filter((call) => String(call.url).endsWith("/oauth2/token"));
      assert.equal(tokenCalls.length, 1, "重放不得再次换 token");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("validateSession 接受仍有效的本地凭据", async () => {
  await withBrowser("", async () => {
    tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const prevFetch = globalThis.fetch;
    let called = "";
    (globalThis as any).fetch = async (url: string, init: any) => {
      called = String(url);
      assert.equal(new Headers(init.headers).get("Authorization"), "Bearer at");
      assert.equal(new Headers(init.headers).get("X-Tenant-ID"), "t1");
      return new Response("{}");
    };
    try {
      assert.equal(await validateSession(testConfig), true);
      assert.equal(isAuthenticated(), true, "有效凭据不能被清掉");
      assert.equal(called, "https://auth.example.com/oauth2/userinfo");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("validateSession 读完 userinfo 响应体，避免浏览器连接悬挂", async () => {
  await withBrowser("", async () => {
    tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    const prevFetch = globalThis.fetch;
    let consumed = false;
    (globalThis as any).fetch = async () => ({
      ok: true, status: 200,
      body: new Uint8Array([1]),
      arrayBuffer: async () => { consumed = true; return new ArrayBuffer(0); },
    });
    try {
      assert.equal(await validateSession(testConfig), true);
      assert.equal(consumed, true, "userinfo body 必须被消费，否则 networkidle 永不收敛");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("validateSession 只在明确拒绝时清会话，服务不可用时不冒充退出", async () => {
  for (const status of [401, 403]) {
    await withBrowser("", async () => {
      tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
      const prevFetch = globalThis.fetch;
      globalThis.fetch = async input => String(input).endsWith("/oauth2/token")
        ? new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 })
        : new Response("{}", { status });
      try {
        assert.equal(await validateSession(testConfig), false);
        assert.equal(isAuthenticated(), false);
        if (status === 401) await login("session-expired", testConfig);
      } finally {
        globalThis.fetch = prevFetch;
      }
    });
  }
  for (const outcome of [{ status: 503 }, new Error("network down")]) {
    await withBrowser("", async () => {
      tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
      const prevFetch = globalThis.fetch;
      (globalThis as any).fetch = async () => {
        if (outcome instanceof Error) throw outcome;
        return new Response("{}", { status: outcome.status });
      };
      try {
        assert.equal(await validateSession(testConfig), true);
        assert.equal(isAuthenticated(), true, "无法判定时不能清掉用户会话");
      } finally {
        globalThis.fetch = prevFetch;
      }
    });
  }
});

test("userinfo 401 后的刷新故障保留凭据和 request_id，不跳登录", async () => {
  for (const failure of ["network", "unavailable", "conflict"]) {
    await withBrowser("", async (m) => {
      tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
      let checks = 0;
      globalThis.fetch = async input => {
        if (String(input).endsWith("/oauth2/userinfo")) {
          checks++;
          return new Response("{}", { status: 401 });
        }
        if (failure === "network") throw new Error("response lost");
        return new Response(JSON.stringify({ error: failure === "unavailable" ? "server_error" : "invalid_request" }), {
          status: failure === "unavailable" ? 503 : 400,
        });
      };
      assert.equal(await validateSession(testConfig), true, failure);
      assert.equal(checks, 1);
      assert.equal(tokenStore().read()?.refreshToken, "rt");
      assert.ok(tokenStore().read()?.refreshRequestID);
      assert.deepEqual(m.assignCalls, []);
    });
  }
});

test("明确刷新失效只发起一次过期登录，保留新握手供回调", async () => {
  await withBrowser("", async m => {
    tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    globalThis.fetch = async input => new Response(JSON.stringify(
      String(input).endsWith("/oauth2/token") ? { error: "invalid_grant" } : {},
    ), { status: String(input).endsWith("/oauth2/token") ? 400 : 401 });
    assert.equal(await validateSession(testConfig), false);
    await login("session-expired", testConfig);
    assert.equal(m.assignCalls.length, 1);
    assert.equal(tokenStore().read(), null);
    const url = new URL(m.assignCalls[0]);
    assert.equal(url.searchParams.get("session_expired"), "1");
    assert.equal(m.ss.get(storageKeys.state), url.searchParams.get("state"));
    assert.ok(m.ss.get(storageKeys.verifier));
  });
});

test("logout 清本地 token；end_session 拒绝旧 hint 也不停在错误页", async () => {
  for (const status of [302, 401]) {
    await withBrowser("", async (m) => {
      tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
      m.ss.set(storageKeys.idToken, "idt");
      const prevFetch = globalThis.fetch;
      let endpoint = "";
      (globalThis as any).fetch = async (url: string, init: any) => {
        endpoint = String(url);
        assert.equal(init.credentials, "include");
        assert.equal(init.redirect, "manual");
        return { status };
      };
      try {
        await logout(testConfig);
      } finally {
        globalThis.fetch = prevFetch;
      }
      assert.equal(isAuthenticated(), false);
      const url = new URL(endpoint);
      assert.equal(url.origin + url.pathname, "https://auth.example.com/t/t1/oauth2/end_session");
      assert.equal(url.searchParams.get("id_token_hint"), "idt");
      assert.equal(url.searchParams.get("client_id"), "console");
      assert.equal(url.searchParams.get("post_logout_redirect_uri"), "https://console.example.com/");
      assert.deepEqual(m.assignCalls, ["https://console.example.com/"]);
    });
  }
});

test("logout 在认证服务不可用时仍完成本地退出", async () => {
  await withBrowser("", async (m) => {
    m.ls.set(storageKeys.access, "at");
    m.ls.set(storageKeys.idToken, "idt");
    const prevFetch = globalThis.fetch;
    (globalThis as any).fetch = async () => { throw new Error("network down"); };
    try {
      await logout(testConfig);
    } finally {
      globalThis.fetch = prevFetch;
    }
    assert.equal(isAuthenticated(), false);
    assert.deepEqual(m.assignCalls, ["https://console.example.com/"]);
  });
});

test("isCallback 覆盖成功与失败两种终态；oidcConfig 有合理默认", async () => {
  await withBrowser("?code=abc", async () => {
    assert.equal(isCallback(), false, "state missing");
  });
  await withBrowser("?error=access_denied", async () => {
    assert.equal(isCallback(), true, "失败回调也是终态，不能再当成「没登录」去跳登录页");
  });
  await withBrowser("?code=abc&state=s", async () => {
    assert.equal(isCallback(), true);
    assert.equal(oidcConfig().loginBase, "http://localhost:5173");
    assert.equal(oidcConfig().clientID, "console");
  });
});

test("?error= 回调是终态：不换 token、清 PKCE 与地址栏，并抛出语义化错误", async () => {
  const cases = [
    ["access_denied", "ACCESS_DENIED"],
    ["server_error", "SERVER_ERROR"],
  ] as const;
  for (const [oauthError, expectedCode] of cases) {
    await withBrowser(`?error=${oauthError}&error_description=denied&state=real_state`, async (m) => {
      m.ss.set(storageKeys.state, "real_state");
      m.ss.set(storageKeys.verifier, "verifier");
      m.ss.set(storageKeys.nonce, "nonce");
      m.ss.set(storageKeys.access, "at_from_old_session");
      const prevFetch = globalThis.fetch;
      let fetched = false;
      (globalThis as any).fetch = async () => { fetched = true; throw new Error("must not exchange"); };
      try {
        await (assert as any).rejects(
          () => completeLogin(testConfig),
          (error: any) => error.code === expectedCode
            && typeof error.message === "string" && error.message.length > 0,
        );
        assert.equal(fetched, false, "失败回调不得发起 token 请求");
        assert.equal(m.assignCalls.length, 0, "失败回调不得再发起登录跳转，否则形成无限跳转");
        for (const key of [storageKeys.verifier, storageKeys.state, storageKeys.nonce]) {
          assert.equal(m.ss.get(key), undefined, `${key} 必须清除，避免下次登录带旧值`);
        }
        assert.ok(m.replaceCalls.length >= 1, "地址栏必须清掉失败痕迹");
        assert.ok(!/error=/.test(m.replaceCalls[m.replaceCalls.length - 1]), "error 参数不得留在地址栏");
      } finally {
        globalThis.fetch = prevFetch;
      }
    });
  }
});

test("?error= 与 code 同时出现仍判失败，绝不用 code 换 token", async () => {
  await withBrowser("?error=access_denied&code=abc&state=real_state", async (m) => {
    m.ss.set(storageKeys.state, "real_state");
    m.ss.set(storageKeys.verifier, "verifier");
    m.ss.set(storageKeys.nonce, "nonce");
    const prevFetch = globalThis.fetch;
    let fetched = false;
    (globalThis as any).fetch = async () => { fetched = true; throw new Error("must not exchange"); };
    try {
      await (assert as any).rejects(() => completeLogin(testConfig), /./);
      assert.equal(fetched, false);
      assert.equal(m.ss.get(storageKeys.verifier), undefined);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("tokenStore 保留未完成刷新的 request_id，刷新落地后清除", async () => {
  await withBrowser("", async (m) => {
    const store = tokenStore();
    store.write({
      accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000,
      refreshRequestID: "req-1",
    });
    // 请求已发出、响应未回：ID 必须落在本地，标签页重载后重试才有机会复用。
    assert.equal(m.ss.get(storageKeys.refreshRequestID), "req-1");
    assert.equal(store.read()?.refreshRequestID, "req-1", "重试前必须读回同一个 ID");

    // 轮换成功：SDK 写回不带 ID，残留键必须删除——否则下一次轮换会带着过期 ID。
    store.write({ accessToken: "at2", refreshToken: "rt2", expiresAt: Date.now() + 900_000 });
    assert.equal(m.ss.get(storageKeys.refreshRequestID), undefined);
    assert.equal(store.read()?.refreshRequestID, undefined);
    assert.equal(store.read()?.refreshToken, "rt2");

    // 退出/失效清理不能只清 token 而留下 ID。
    store.write({ accessToken: "at3", refreshToken: "rt3", expiresAt: 1, refreshRequestID: "req-2" });
    clearLocalSession();
    assert.equal(m.ss.get(storageKeys.refreshRequestID), undefined);
    assert.equal(store.read(), null);
  });
});

test("刷新响应丢失后重试沿用同一 request_id（console 存储适配 + SDK 单飞）", async () => {
  await withBrowser("", async (m) => {
    tokenStore().write({
      accessToken: "at_old", refreshToken: "rt_old",
      expiresAt: Date.now() - 1_000, // 已临期，直接触发刷新
    });
    const bodies: URLSearchParams[] = [];
    const prevFetch = globalThis.fetch;
    let attempt = 0;
    (globalThis as any).fetch = async (url: string, init: any) => {
      assert.ok(String(url).endsWith("/oauth2/token"), `unexpected url ${url}`);
      bodies.push(new URLSearchParams(String(init.body)));
      attempt++;
      // 第一次：服务端可能已提交轮换，但响应在网络中丢失。
      if (attempt === 1) throw new Error("network lost");
      return {
        ok: true, status: 200,
        json: async () => ({ access_token: "at_new", refresh_token: "rt_new", expires_in: 900 }),
      };
    };
    try {
      const session = tokenSession(testConfig);
      await (assert as any).rejects(
        () => session.accessToken(),
        (e: any) => e.code === "STATE_UNAVAILABLE",
        "网络故障不得被判成凭证失效",
      );
      // 网络故障后本地会话与未完成 ID 都保留，用户不会被踢下线。
      assert.equal(m.ss.get(storageKeys.refresh), "rt_old", "不得在服务不可用时丢弃 refresh token");

      const pending = m.ss.get(storageKeys.refreshRequestID);
      assert.ok(pending, "发起刷新前必须持久化 request_id");

      const next = await session.accessToken();
      assert.equal(next, "at_new");
      assert.equal(bodies.length, 2, "同一会话只发起两次：失败一次 + 重试一次");
      assert.equal(bodies[0].get("request_id"), pending);
      assert.equal(bodies[1].get("request_id"), pending, "重试必须复用原 request_id");
      assert.equal(bodies[1].get("refresh_token"), "rt_old", "重试仍用未被轮换的旧 refresh token");
      assert.equal(m.ss.get(storageKeys.refreshRequestID), undefined, "轮换成功后清除 request_id");
      assert.equal(m.ss.get(storageKeys.refresh), "rt_new");
      assert.equal(m.ls.get(storageKeys.refresh), undefined, "refresh token 不得落入 localStorage");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("tokenStore 只读写 sessionStorage，绝不把 token 写入 localStorage", async () => {
  await withBrowser("", async (m) => {
    const store = tokenStore();
    store.write({
      accessToken: "at", refreshToken: "rt", idToken: "idt",
      expiresAt: Date.now() + 600_000, refreshRequestID: "req-1",
    });
    assert.equal(m.ss.get(storageKeys.access), "at");
    assert.equal(m.ss.get(storageKeys.refresh), "rt");
    assert.equal(m.ss.get(storageKeys.idToken), "idt");
    assert.ok(Number(m.ss.get(storageKeys.expires)) > Date.now(), "expires_at 写入 sessionStorage");
    assert.equal(m.ss.get(storageKeys.refreshRequestID), "req-1");
    assert.equal(m.ls.size, 0, "localStorage 不得出现任何 token 键");
    assert.equal(store.read()?.accessToken, "at");
    assert.equal(store.read()?.refreshRequestID, "req-1");

    clearLocalSession();
    assert.equal(m.ss.size, 0, "退出必须清空 sessionStorage 中的 token 与刷新状态");
    assert.equal(m.ls.size, 0);
    assert.equal(store.read(), null);
  });
});

test("旧版本残留在 localStorage 的 token 不被信任且会被清理", async () => {
  await withBrowser("", async (m) => {
    m.ls.set(storageKeys.access, "legacy-at");
    m.ls.set(storageKeys.refresh, "legacy-rt");
    m.ls.set(storageKeys.idToken, "legacy-idt");
    m.ls.set(storageKeys.expires, String(Date.now() + 600_000));
    m.ls.set(storageKeys.refreshRequestID, "legacy-req");

    assert.equal(accessToken(), "", "遗留 localStorage token 不得再被当作有效会话");
    assert.equal(isAuthenticated(), false);
    assert.equal(tokenStore().read(), null, "遗留持久化 token 不得被 SDK 读取");
    for (const key of [
      storageKeys.access, storageKeys.refresh, storageKeys.idToken,
      storageKeys.expires, storageKeys.refreshRequestID,
    ]) {
      assert.equal(m.ls.get(key), undefined, `遗留 localStorage 键必须清理: ${key}`);
    }
  });
});

test("completeLogin 清理遗留 localStorage token，并把新会话写入 sessionStorage", async () => {
  await withBrowser("?code=abc&state=real_state", async (m) => {
    m.ss.set(storageKeys.state, "real_state");
    m.ss.set(storageKeys.verifier, "my_verifier");
    m.ss.set(storageKeys.nonce, "original_nonce");
    m.ls.set(storageKeys.access, "legacy-at");
    m.ls.set(storageKeys.refresh, "legacy-rt");
    const prevFetch = globalThis.fetch;
    const fixture = await oidcFixture("https://auth.example.com/t/t1", "console", "original_nonce");
    fixture.tokens.access_token = "at-new";
    globalThis.fetch = fixture.fetcher;
    try {
      await completeLogin(testConfig);
      assert.equal(m.ss.get(storageKeys.access), "at-new");
      assert.ok(m.ss.get(storageKeys.refresh));
      assert.equal(m.ls.get(storageKeys.access), undefined, "登录后不得保留遗留持久化 token");
      assert.equal(m.ls.get(storageKeys.refresh), undefined);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

test("logout 从 sessionStorage 读取 id_token 并同时清理遗留 localStorage token", async () => {
  await withBrowser("", async (m) => {
    tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 600_000 });
    m.ss.set(storageKeys.idToken, "idt-session");
    m.ls.set(storageKeys.access, "legacy-at");
    m.ls.set(storageKeys.idToken, "legacy-idt");
    const prevFetch = globalThis.fetch;
    let endpoint = "";
    (globalThis as any).fetch = async (url: string) => {
      endpoint = String(url);
      return { status: 302 };
    };
    try {
      await logout(testConfig);
    } finally {
      globalThis.fetch = prevFetch;
    }
    assert.equal(new URL(endpoint).searchParams.get("id_token_hint"), "idt-session");
    assert.equal(m.ss.size, 0);
    assert.equal(m.ls.size, 0);
  });
});

test("跨模块契约：console login 的 PKCE 参数被 SDK 代理模式原样复用", async () => {
  // @ts-ignore -- workspace 依赖，node ESM 可解析
  const { IAMClient } = await import("@iam/sdk-js");
  let jumpSearch = "";
  await withBrowser("", async (m) => {
    await login("user", testConfig);
    jumpSearch = new URL(m.assignCalls[0]).search;
  });
  // PAR 是参数进入 auth-service 的唯一入口：PKCE 参数应原样出现在推送表单里，
  // authorize URL 只带 request_uri。
  const pushed: URLSearchParams[] = [];
  const g = globalThis as any;
  const originalFetch = g.fetch;
  g.fetch = async (_input: any, init?: any) => {
    pushed.push(new URLSearchParams(String(init?.body ?? "")));
    return new Response(
      JSON.stringify({ request_uri: "urn:ietf:params:oauth:request_uri:par-1", expires_in: 60 }),
      { status: 201, headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    // pages-web 收到 console 的跳转 URL：SDK 从其 location.search 读 PKCE 参数。
    await withBrowser(jumpSearch, async () => {
      const client = new IAMClient({
        baseURL: "https://auth.example.com", issuer: "https://auth.example.com",
        tenantID: "t1", clientID: "console", redirectURI: "https://console.example.com/",
      });
      const authorizeURL = await client.authorizeURL();
      const q = new URL(authorizeURL).searchParams;
      const form = pushed[0];
      const original = new URLSearchParams(jumpSearch);
      assert.equal(q.get("request_uri"), "urn:ietf:params:oauth:request_uri:par-1");
      assert.equal(q.get("state"), null, "授权参数不得出现在 authorize URL 上");
      assert.equal(form.get("state"), original.get("state"), "state must survive console→pages→authorize");
      assert.equal(form.get("nonce"), original.get("nonce"), "nonce must survive");
      assert.equal(form.get("code_challenge"), original.get("code_challenge"), "challenge must survive");
      assert.equal(form.get("redirect_uri"), "https://console.example.com/", "code must return to console");
      assert.equal(form.get("code_challenge_method"), "S256");
      assert.equal(form.get("resource"), "iam-admin");
    });
  } finally {
    g.fetch = originalFetch;
  }
});
