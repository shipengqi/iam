// public/config 503 显式态守卫：App 必须在租户配置加载失败时呈现不可用态，
// 不能用空配置继续渲染登录页（后端此刻 503 fail-closed，用户提交必失败）。
// 运行：pnpm --filter @iam/pages-web test

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

function appSource(): string {
  return readFileSync(new URL("../../App.tsx", import.meta.url), "utf8");
}

function messagesSource(): string {
  return readFileSync(new URL("../../i18n/messages.ts", import.meta.url), "utf8");
}

test("TestConfig503ShowsExplicitUnavailableState", () => {
  const app = appSource();
  assert.ok(app.includes("configFailed"), "App 必须跟踪 public/config 加载失败状态");
  assert.ok(app.includes("tenantConfig.status === \"fulfilled\"") && app.includes("setConfigFailed(false)"),
    "成功时必须清除失败态");
  assert.ok(app.includes("setConfigFailed(true)"), "失败时必须置位（不能用 allSettled 静默吞掉）");
  assert.ok(app.includes('<ErrorState kind="config"'), "失败时必须走共享错误态组件");
  assert.ok(app.includes("setReloadKey"), "必须提供重试入口");
  // 关键：失败态必须替代页面渲染，而不是与登录页并存。
  assert.ok(app.includes("configFailed ? (") && app.includes(") : ("), "失败态必须替换而非叠加页面");
});

test("TestConfig503SuppressesBrandingErrorCard", () => {
  const app = appSource();
  const providerIndex = app.indexOf("<IamProvider");
  const configBranchIndex = app.indexOf("configFailed ? (");
  const brandCardIndex = app.indexOf('<ErrorState kind="branding"');
  assert.ok(providerIndex > -1 && configBranchIndex > -1 && brandCardIndex > -1,
    "App 必须包含配置失败分支与品牌错误卡");
  assert.ok(configBranchIndex > providerIndex && brandCardIndex > configBranchIndex,
    "品牌错误卡必须位于配置失败分支之后（配置成功的正常页面分支），不能与之并排渲染");
});

test("TestConfig503MessagesExistInBothLocales", () => {
  const msgs = messagesSource();
  for (const key of ["service.unavailable.title", "service.unavailable.detail", "service.unavailable.retry"]) {
    const hits = msgs.split(`"${key}"`).length - 1;
    assert.equal(hits, 2, `${key} 必须在 zhCN 与 enUS 各出现一次，实际 ${hits}`);
  }
});
