import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

// 手动全栈 e2e：Go 服务与数据库由 scripts/e2e-full.sh 负责启动，本配置只拉两个前端。
const CONSOLE_URL = "http://127.0.0.1:4182";
const PAGES_URL = "http://127.0.0.1:4183";
const DEMO_URL = "http://127.0.0.1:4184";

export default defineConfig({
  testDir: "./e2e-full-stack",
  outputDir: join(tmpdir(), `iam-full-stack-e2e-${process.pid}`),
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  timeout: 60_000,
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
      command: "pnpm exec vite --host 127.0.0.1 --port 4182 --strictPort",
      url: CONSOLE_URL,
      reuseExistingServer: !process.env.CI,
      cwd: ".",
      timeout: 30_000,
    },
    {
      command: "pnpm exec vite --host 127.0.0.1 --port 4183 --strictPort",
      url: PAGES_URL,
      reuseExistingServer: !process.env.CI,
      cwd: "../pages-web",
      timeout: 30_000,
    },
    {
      // 第三方接入示例：独立源，只依赖 @iam/sdk-js 公开 API。
      command: "pnpm exec vite --host 127.0.0.1 --port 4184 --strictPort",
      url: DEMO_URL,
      reuseExistingServer: !process.env.CI,
      cwd: "../demo-rp",
      timeout: 30_000,
    },
  ],
});
