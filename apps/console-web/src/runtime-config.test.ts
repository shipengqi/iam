// G: 控制台构建产物必须能从同源 /config.json 读取外部域名配置。

import assert from "node:assert/strict";
import { test } from "node:test";
import { consoleRuntimeConfig, loadConsoleRuntimeConfig } from "./runtime-config.ts";
import { oidcConfig } from "./oidc.ts";

test("TestConsoleRuntimeConfigOverridesBuildDefaults", async () => {
  const failing = (async () => ({ ok: false, json: async () => ({}) })) as unknown as typeof fetch;
  await loadConsoleRuntimeConfig(failing);
  assert.equal(JSON.stringify(consoleRuntimeConfig()), "{}");

  const fetchFn = (async () => ({
    ok: true,
    json: async () => ({
      loginBase: "https://pages.example.com",
      authBase: "https://auth.example.com",
      tenant: "t-g",
      clientID: "console-g",
      redirectURI: "https://console.example.com/",
    }),
  })) as unknown as typeof fetch;
  await loadConsoleRuntimeConfig(fetchFn);
  assert.equal(consoleRuntimeConfig().tenant, "t-g");
  (globalThis as unknown as { window: unknown }).window = {
    location: { origin: "https://console.example.com" },
  };
  const cfg = oidcConfig();
  assert.equal(cfg.loginBase, "https://pages.example.com");
  assert.equal(cfg.authBase, "https://auth.example.com");
  assert.equal(cfg.tenant, "t-g");
  assert.equal(cfg.clientID, "console-g");
});
