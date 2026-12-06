// G: 登录页构建产物必须能从同源 /config.json 读取外部域名配置。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { test } from "node:test";
import { loadPagesRuntimeConfig, resolvePagesOptions } from "../../runtime-config.ts";

test("TestRuntimeConfigReadsSameOriginJSON", async () => {
  let requested = "";
  const fetchFn = (async (input: RequestInfo | URL) => {
    requested = String(input);
    return {
      ok: true,
      json: async () => ({
        tenantID: "t-g", issuer: "https://auth.example.com",
        clientID: "console", baseURL: "", redirectURI: "https://pages.example.com/",
        ignored: { secret: true },
      }),
    };
  }) as unknown as typeof fetch;
  const config = await loadPagesRuntimeConfig(fetchFn);
  assert.equal(requested, "/config.json");
  assert.equal(config.tenantID, "t-g");
  assert.equal(config.issuer, "https://auth.example.com");
  assert.equal(config.clientID, "console");
});

test("TestRuntimeConfigFailsClosedToDefaults", async () => {
  const fetchFn = (async () => ({ ok: false, json: async () => ({}) })) as unknown as typeof fetch;
  assert.equal(JSON.stringify(await loadPagesRuntimeConfig(fetchFn, {})), "{}");
  const throwing = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
  assert.equal(JSON.stringify(await loadPagesRuntimeConfig(throwing, {})), "{}");
});

test("TestRuntimeConfigFallsBackToSharedViteNames", async () => {
  const fetchFn = (async () => ({ ok: false, json: async () => ({}) })) as unknown as typeof fetch;
  const config = await loadPagesRuntimeConfig(fetchFn, {
    VITE_IAM_TENANT: "t-dev",
    VITE_IAM_ISSUER: "http://localhost:8080",
    VITE_IAM_CLIENT_ID: "console-dev",
    VITE_IAM_AUTH_BASE: "http://localhost:8080",
    VITE_IAM_REDIRECT_URI: "http://localhost:5173/",
  });
  assert.equal(config.tenantID, "t-dev");
  assert.equal(config.issuer, "http://localhost:8080");
  assert.equal(config.clientID, "console-dev");
  assert.equal(config.baseURL, "http://localhost:8080");
  assert.equal(config.redirectURI, "http://localhost:5173/");
});

test("TestConfigJsonWinsOverViteEnv", async () => {
  const fetchFn = (async (input: RequestInfo | URL) => {
    assert.equal(String(input), "/config.json");
    return { ok: true, json: async () => ({ tenantID: "t-prod", issuer: "https://auth.acme.com" }) };
  }) as unknown as typeof fetch;
  const config = await loadPagesRuntimeConfig(fetchFn, {
    VITE_IAM_TENANT: "t-dev", VITE_IAM_ISSUER: "http://localhost:8080",
  });
  assert.equal(config.tenantID, "t-prod");
  assert.equal(config.issuer, "https://auth.acme.com");
});

test("TestQueryCannotOverrideAuthAddress", () => {
  const runtime = {
    tenantID: "t-prod", issuer: "https://auth.acme.com", clientID: "console",
    baseURL: "", redirectURI: "https://console.acme.com/",
  };
  const params = new URLSearchParams(
    "tenant_id=t-prod&client_id=console&redirect_uri=https%3A%2F%2Fconsole.acme.com%2F" +
    "&api_base=https%3A%2F%2Fevil.test&issuer=https%3A%2F%2Fevil.test&state=s&nonce=n&code_challenge=c",
  );
  const options = resolvePagesOptions(params, runtime, "https://pages.acme.com");
  assert.equal(options.baseURL, "", "query 的 api_base 不生效");
  assert.equal(options.issuer, "https://auth.acme.com", "query 的 issuer 不生效");
  assert.equal(options.tenantID, "t-prod");
  assert.equal(options.clientID, "console");
  assert.equal(options.redirectURI, "https://console.acme.com/");
});

test("TestDiscoveredTenantFillsOnlyWhenQueryIsAbsent", () => {
  const runtime = {
    tenantID: "t-bootstrap", issuer: "https://auth.acme.com", clientID: "console",
    baseURL: "", redirectURI: "https://pages.acme.com/",
  };
  const explicit = resolvePagesOptions(
    new URLSearchParams("tenant_id=t-console"), runtime, "https://pages.acme.com", "t-discovered",
  );
  assert.equal(explicit.tenantID, "t-console", "显式 tenant_id 锁定 console 登录流程");
  const hosted = resolvePagesOptions(
    new URLSearchParams(""), runtime, "https://pages.acme.com", "t-discovered",
  );
  assert.equal(hosted.tenantID, "t-discovered", "域名发现只填充没有显式租户的托管入口");
});
