import { test, expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { join } from "node:path";

function adminPassword(): string {
  if (process.env.ECS_ADMIN_PASSWORD) return process.env.ECS_ADMIN_PASSWORD;
  try {
    return execFileSync("ssh", [
      "-F", process.env.IAM_ECS_SSH_CONFIG || join(homedir(), ".ssh", "iam_ecs_dev.conf"),
      "-o", "BatchMode=yes", process.env.IAM_ECS_SSH_ALIAS || "iam-dev-ecs",
      "cat /opt/iam-dev/config/bootstrap-admin-password",
    ], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    throw new Error("Cannot read ECS fixture credentials; set ECS_ADMIN_PASSWORD or SSH configuration.");
  }
}

test("real console login, reload, logout and login again", async ({ page }) => {
  const password = adminPassword();
  const failures: string[] = [];
  page.on("response", (response) => {
    const path = new URL(response.url()).pathname;
    if (response.status() >= 400 && (path.includes("/api/") || path.includes("/oauth2/"))) {
      failures.push(response.status() + " " + path);
    }
  });
  async function login(): Promise<void> {
    const account = page.locator("input[placeholder='手机号 / 邮箱 / 用户名']");
    await expect(account).toBeVisible({ timeout: 20_000 });
    await account.fill(process.env.ECS_ADMIN_USERNAME || "admin");
    const input = page.locator("input[placeholder='输入密码']");
    await expect(input).toBeVisible();
    try { await input.fill(password); }
    catch { throw new Error("Unable to fill password field (details redacted)."); }
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await expect(page.locator(".console-nav")).toBeVisible({ timeout: 20_000 });
    await page.waitForLoadState("networkidle");
  }

  await page.goto("/");
  await login();
  await page.reload();
  await expect(page.locator(".console-nav")).toBeVisible();
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "管理员", exact: true }).click();
  const signOut = page.getByRole("menuitem", { name: "退出登录", exact: true });
  await signOut.click();
  await expect(page.locator("input[placeholder='手机号 / 邮箱 / 用户名']")).toBeVisible({ timeout: 20_000 });
  await login();
  expect(failures, "real API and OIDC responses").toEqual([]);
  await page.getByRole("button", { name: "管理员", exact: true }).click();
  await page.getByRole("menuitem", { name: "退出登录", exact: true }).click();
  await expect(page.locator("input[placeholder='手机号 / 邮箱 / 用户名']")).toBeVisible({ timeout: 20_000 });
});
