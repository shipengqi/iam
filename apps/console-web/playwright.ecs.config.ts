import { defineConfig } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

export default defineConfig({
  testDir: "./e2e-ecs",
  outputDir: join(tmpdir(), "iam-ecs-browser-" + process.pid),
  workers: 1,
  retries: 0,
  timeout: 60_000,
  reporter: "list",
  use: {
    baseURL: process.env.ECS_CONSOLE_URL || "https://console.47.114.47.216.sslip.io",
    channel: "chrome",
    headless: true,
    locale: "zh-CN",
    ignoreHTTPSErrors: true,
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
