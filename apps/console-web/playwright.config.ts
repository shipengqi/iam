import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = 4179;
const BASE_URL = `http://127.0.0.1:${PORT}`;

export default defineConfig({
  testDir: "./e2e",
  // 每次运行使用独立临时目录，避免沙箱清理旧目录时触发批量删除拦截。
  outputDir: join(tmpdir(), `iam-console-e2e-${process.pid}`),
  fullyParallel: true,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: BASE_URL,
    // 复用本机已安装的 Chrome，避免下载 Playwright 浏览器。
    channel: "chrome",
    headless: true,
    trace: "off",
    locale: "zh-CN",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], channel: "chrome" } },
  ],
  webServer: {
    // 直接跑源码 dev server，避免 preview 使用过期 dist 让测试验证到旧行为。
    command: "pnpm exec vite --host 127.0.0.1 --port 4179 --strictPort",
    url: BASE_URL,
    reuseExistingServer: !process.env.CI,
    cwd: ".",
    timeout: 30_000,
  },
});
