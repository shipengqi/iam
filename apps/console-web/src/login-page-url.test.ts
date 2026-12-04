// 跳转正确性：地址来自部署契约 loginBase，且必须锁定当前租户，绝不猜域名。
import assert from "node:assert/strict";
import { test } from "node:test";
import { LOGIN_PAGE_ERROR_KEYS, resolveLoginPage } from "./login-page-url.ts";
import type { OIDCConfig } from "./oidc.ts";

const cfg: OIDCConfig = {
  loginBase: "https://login.acme.com",
  authBase: "https://login.acme.com",
  tenant: "t-acme",
  clientID: "console",
  redirectURI: "https://console.acme.test/",
};

test("复用 loginBase 并强制带 tenant_id，目标站点可供 UI 展示", () => {
  const result = resolveLoginPage(cfg);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.target.url, "https://login.acme.com/login?tenant_id=t-acme");
  assert.equal(result.target.host, "login.acme.com");
});

test("带路径前缀或尾斜杠时保留前缀，不产生 //login", () => {
  for (const base of ["https://login.acme.com/mock-login", "https://login.acme.com/mock-login/"]) {
    const result = resolveLoginPage({ ...cfg, loginBase: base });
    assert.equal(result.ok, true, base);
    if (result.ok) assert.equal(result.target.url, "https://login.acme.com/mock-login/login?tenant_id=t-acme");
  }
});

test("清掉 loginBase 自带的 query/hash，只保留显式注入的 tenant_id", () => {
  const result = resolveLoginPage({ ...cfg, loginBase: "https://login.acme.com?foo=bar#frag" });
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.target.url, "https://login.acme.com/login?tenant_id=t-acme");
});

test("占位域名、非法协议、缺租户一律拒绝，不猜地址", () => {
  const bad = [
    { ...cfg, loginBase: "https://pages.example.com" },
    { ...cfg, loginBase: "https://auth.example.org" },
    { ...cfg, loginBase: "https://pages.acme.test" },
    { ...cfg, loginBase: "https://pages.internal" },
    { ...cfg, loginBase: "https://10.0.0.5" },
    { ...cfg, loginBase: "" },
    { ...cfg, loginBase: "not-a-url" },
    { ...cfg, loginBase: "ftp://login.acme.com" },
    { ...cfg, loginBase: "https://user:pass@login.acme.com" },
    { ...cfg, tenant: "" },
  ];
  for (const config of bad) {
    const result = resolveLoginPage(config);
    assert.equal(result.ok, false, JSON.stringify(config));
    if (!result.ok) assert.ok(LOGIN_PAGE_ERROR_KEYS[result.code].length > 0);
  }
});

test("本地开发的 localhost 地址是合法目标", () => {
  const result = resolveLoginPage({ ...cfg, loginBase: "http://localhost:5173/" });
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.target.url, "http://localhost:5173/login?tenant_id=t-acme");
});

test("只透传 code，翻译由调用方在渲染期完成", () => {
  const result = resolveLoginPage({ ...cfg, loginBase: "https://pages.example.com" });
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "placeholder");
    assert.equal(LOGIN_PAGE_ERROR_KEYS[result.code], "error.loginBasePlaceholder");
    assert.ok(!("reason" in result), "解析结果不携带已翻译文案");
  }
});
