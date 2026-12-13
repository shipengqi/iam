// FE-11（前）：运行配置必须在 App 挂载前落定，否则首帧用空 baseURL / 占位租户发请求。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { test } from "node:test";
import { startPages } from "../../bootstrap.ts";
import type { PagesRuntimeConfig } from "../../runtime-config.ts";

test("TestMountWaitsForRuntimeConfig", async () => {
  let settled = false;
  const mounted: Array<{ config: PagesRuntimeConfig; configSettled: boolean }> = [];
  const runtime: PagesRuntimeConfig = { tenantID: "t-prod", baseURL: "https://auth.acme.com" };
  const returned = await startPages(
    async () => {
      // 模拟真实网络往返：配置在下一轮事件循环才可用。
      await new Promise((resolve) => setTimeout(resolve, 1));
      settled = true;
      return runtime;
    },
    (config) => mounted.push({ config, configSettled: settled }),
  );
  assert.equal(mounted.length, 1, "只挂载一次");
  assert.equal(mounted[0]!.configSettled, true, "挂载时配置已落定");
  assert.equal(mounted[0]!.config.baseURL, "https://auth.acme.com", "挂载拿到的是真实配置而非空对象");
  assert.equal(returned, runtime);
});

test("TestMountHappensAfterConfigLoadRejects", async () => {
  const mounted: PagesRuntimeConfig[] = [];
  const returned = await startPages(
    async () => {
      throw new Error("config.json unavailable");
    },
    (config) => mounted.push(config),
  );
  assert.equal(mounted.length, 1, "读取异常也必须挂载：白屏比配置不可用错误态更糟");
  assert.equal(JSON.stringify(mounted[0]), "{}");
  assert.equal(JSON.stringify(returned), "{}");
});

test("TestMountReceivesEmptyConfigWhenNothingConfigured", async () => {
  const mounted: PagesRuntimeConfig[] = [];
  await startPages(async () => ({}), (config) => mounted.push(config));
  assert.equal(JSON.stringify(mounted), "[{}]");
});
