import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

// 跨应用契约 e2e：同时启动管理台与托管页，两端共用测试进程内的租户状态。
const CONSOLE_URL = "http://127.0.0.1:4180";
const PAGES_URL = "http://127.0.0.1:4181";

export default defineConfig({
  testDir: "./e2e-cross-app",
  outputDir: join(tmpdir(), `iam-cross-app-e2e-${process.pid}`),
  fullyParallel: true,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: CONSOLE_URL,
    channel: "chrome",
    headless: true,
    trace: "off",
    locale: "zh-CN",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], channel: "chrome" } },
  ],
  webServer: [
    {
      command: "pnpm exec vite --host 127.0.0.1 --port 4180 --strictPort",
      url: CONSOLE_URL,
      reuseExistingServer: !process.env.CI,
      cwd: ".",
      timeout: 30_000,
    },
    {
      command: "pnpm exec vite --host 127.0.0.1 --port 4181 --strictPort",
      url: PAGES_URL,
      reuseExistingServer: !process.env.CI,
      cwd: "../pages-web",
      timeout: 30_000,
    },
  ],
});
