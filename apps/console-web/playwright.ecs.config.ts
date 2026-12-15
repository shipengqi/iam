import { defineConfig } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const baseURL = process.env.ECS_CONSOLE_URL;
if (!baseURL) {
  throw new Error("ECS_CONSOLE_URL is required, e.g. https://console.<ECS_PUBLIC_IP>.sslip.io");
}

export default defineConfig({
  testDir: "./e2e-ecs",
  outputDir: join(tmpdir(), "iam-ecs-browser-" + process.pid),
  workers: 1,
  retries: 0,
  timeout: 60_000,
  reporter: "list",
  use: {
    baseURL,
    channel: "chrome",
    headless: true,
    locale: "zh-CN",
    ignoreHTTPSErrors: true,
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
