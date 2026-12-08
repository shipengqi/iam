// 托管登录握手 URL 的唯一实现测试：路径拼接、键白名单、拒绝危险 base。
// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import assert from "node:assert/strict";
// @ts-ignore -- Node 22 内置 runner，workspace 未装 @types/node
import { test } from "node:test";
import { HOSTED_LOGIN_KEYS, hostedLoginURL } from "./hosted-login.ts";

const PKCE = { state: "s1", nonce: "n1", challenge: "c1" };

function config(overrides: Partial<Parameters<typeof hostedLoginURL>[0]> = {}) {
  return {
    loginBase: "http://127.0.0.1:4183",
    tenantID: "t1",
    clientID: "demo-rp",
    redirectURI: "http://127.0.0.1:4184/callback",
    ...overrides,
  };
}

test("握手 URL 指向托管页 /login，并带齐 PKCE 与回调参数", () => {
  const url = new URL(hostedLoginURL(config(), PKCE));
  assert.equal(url.origin, "http://127.0.0.1:4183");
  assert.equal(url.pathname, "/login");
  assert.equal(url.searchParams.get("tenant_id"), "t1");
  assert.equal(url.searchParams.get("client_id"), "demo-rp");
  assert.equal(url.searchParams.get("redirect_uri"), "http://127.0.0.1:4184/callback");
  assert.equal(url.searchParams.get("resource"), "iam-userinfo");
  assert.equal(url.searchParams.get("state"), "s1");
  assert.equal(url.searchParams.get("nonce"), "n1");
  assert.equal(url.searchParams.get("code_challenge"), "c1");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
});

test("URL 只含白名单键：verifier 与认证地址永不进入", () => {
  const url = new URL(hostedLoginURL(config(), PKCE));
  const keys = [...url.searchParams.keys()].sort();
  assert.deepEqual(keys, [...HOSTED_LOGIN_KEYS].sort());
  assert.equal(url.search.includes("verifier"), false);
  assert.equal(url.searchParams.has("api_base"), false);
  assert.equal(url.searchParams.has("issuer"), false);
});

test("保留 loginBase 的路径前缀，供反代子路径部署", () => {
  const url = new URL(hostedLoginURL(config({ loginBase: "https://acme.com/iam/" }), PKCE));
  assert.equal(url.pathname, "/iam/login");
});

test("丢弃 loginBase 自带的 query / hash，不把旧参数带进握手", () => {
  const url = new URL(hostedLoginURL(config({ loginBase: "https://acme.com/iam?x=1#frag" }), PKCE));
  assert.equal(url.hash, "");
  assert.equal(url.searchParams.has("x"), false);
  assert.equal(url.pathname, "/iam/login");
});

test("非 http(s)、带凭据、空 base 一律拒绝", () => {
  for (const loginBase of ["javascript:alert(1)", "ftp://acme.com", "https://u:p@acme.com", "  "]) {
    assert.throws(() => hostedLoginURL(config({ loginBase }), PKCE), /loginBase/, loginBase);
  }
});

test("缺 tenant / client / redirect_uri 或 PKCE 参数时拒绝", () => {
  assert.throws(() => hostedLoginURL(config({ tenantID: " " }), PKCE), /tenantID/);
  assert.throws(() => hostedLoginURL(config({ clientID: "" }), PKCE), /clientID/);
  assert.throws(() => hostedLoginURL(config({ redirectURI: "" }), PKCE), /redirectURI/);
  assert.throws(
    () => hostedLoginURL(config(), { state: "", nonce: "n", challenge: "c" }),
    /PKCE/,
  );
});
