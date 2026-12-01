// G: 登录页构建产物必须能从同源 /config.json 读取外部域名配置。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { test } from "node:test";
import { loadPagesRuntimeConfig } from "../../runtime-config.ts";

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
  assert.equal(JSON.stringify(await loadPagesRuntimeConfig(fetchFn)), "{}");
  const throwing = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
  assert.equal(JSON.stringify(await loadPagesRuntimeConfig(throwing)), "{}");
});
