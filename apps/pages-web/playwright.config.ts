import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = 4178;
const BASE_URL = `http://127.0.0.1:${PORT}`;

export default defineConfig({
  testDir: "./e2e",
  // 每次运行使用独立临时目录，避免 Playwright 清空旧目录时触发沙箱批量删除拦截。
  outputDir: join(tmpdir(), `iam-pages-e2e-${process.pid}`),
  fullyParallel: true,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: BASE_URL,
    // 复用本机已安装的 Chrome，避免下载 Playwright 浏览器。
    channel: "chrome",
    headless: true,
    // 关闭 trace 落盘，避免沙箱清理 artifacts 时触发安全删除拦截。
    trace: "off",
    locale: "zh-CN",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], channel: "chrome" } },
    { name: "mobile", use: { ...devices["Pixel 7"], channel: "chrome" } },
  ],
  webServer: {
    command: "pnpm exec vite preview --host 127.0.0.1 --port 4178 --strictPort",
    url: BASE_URL,
    reuseExistingServer: !process.env.CI,
    cwd: ".",
    timeout: 30_000,
  },
});
