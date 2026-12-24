// 自助账号与隐私中心（/account）全流程 e2e：覆盖已授权应用撤销、自助改密、
// TOTP 恢复码重生成与解绑，以及 GDPR 个人数据导出与账号注销登记。
import { expect, test } from "@playwright/test";
import { mockBackend } from "./fixtures";

test("账号与隐私中心完整覆盖授权撤销、改密、TOTP 管理与 GDPR 导出/注销", async ({ page }) => {
  await mockBackend(page);

  let grants = [
    { id: "g-1", client_id: "orders-app", client_name: "订单中心", scopes: ["openid", "orders:read"] },
    { id: "g-2", client_id: "crm-app", client_name: "客户管理", scopes: ["openid", "profile"] },
  ];
  let mfaStatus = { totp_enabled: true, recovery_codes_remaining: 6 };
  const calls: Array<{ method: string; path: string; body?: unknown }> = [];

  await page.route("**/api/v1/me/grants", async (route) => {
    await route.fulfill({ json: { success: true, data: { grants } } });
  });
  await page.route("**/api/v1/me/grants/revoke", async (route) => {
    const body = JSON.parse(route.request().postData() ?? "{}") as { client_id?: string };
    calls.push({ method: "POST", path: "/api/v1/me/grants/revoke", body });
    grants = grants.filter((item) => item.client_id !== body.client_id);
    await route.fulfill({ json: { success: true, data: { revoked: true } } });
  });
  await page.route("**/api/v1/auth/mfa/status", async (route) => {
    await route.fulfill({ json: { success: true, data: mfaStatus } });
  });
  await page.route("**/api/v1/auth/password/change", async (route) => {
    const body = JSON.parse(route.request().postData() ?? "{}");
    calls.push({ method: "POST", path: "/api/v1/auth/password/change", body });
    await route.fulfill({ json: { success: true, data: { changed: true } } });
  });
  await page.route("**/api/v1/auth/mfa/recovery-codes/regenerate", async (route) => {
    const body = JSON.parse(route.request().postData() ?? "{}");
    calls.push({ method: "POST", path: "/api/v1/auth/mfa/recovery-codes/regenerate", body });
    mfaStatus = { totp_enabled: true, recovery_codes_remaining: 8 };
    await route.fulfill({ json: { success: true, data: { recovery_codes: ["REC1-AAAA", "REC2-BBBB"] } } });
  });
  await page.route("**/api/v1/auth/mfa/disable", async (route) => {
    const body = JSON.parse(route.request().postData() ?? "{}");
    calls.push({ method: "POST", path: "/api/v1/auth/mfa/disable", body });
    mfaStatus = { totp_enabled: false, recovery_codes_remaining: 0 };
    await route.fulfill({ json: { success: true, data: { disabled: true } } });
  });
  await page.route("**/api/v1/me/data-export*", async (route) => {
    calls.push({ method: "GET", path: new URL(route.request().url()).pathname + new URL(route.request().url()).search });
    await route.fulfill({
      status: 200,
      headers: {
        "content-type": "application/json",
        "content-disposition": 'attachment; filename="my-iam-export.json"',
      },
      body: JSON.stringify({ user: "alice" }),
    });
  });
  await page.route("**/api/v1/me/deletion-request", async (route) => {
    calls.push({ method: "POST", path: "/api/v1/me/deletion-request" });
    await route.fulfill({
      json: { success: true, data: { status: "pending", retain_until: "2027-01-23T00:00:00Z" } },
    });
  });

  await page.goto("/account");
  await expect(page.getByText("账号与隐私中心")).toBeVisible();

  // 1. 撤销订单中心授权，客户管理保留
  await expect(page.getByText("订单中心")).toBeVisible();
  await expect(page.getByText("客户管理")).toBeVisible();
  await page.getByRole("button", { name: "撤销" }).first().click();
  await expect(page.getByText("订单中心")).toHaveCount(0);
  await expect(page.getByText("客户管理")).toBeVisible();

  // 2. 自助修改密码
  await page.getByLabel("当前密码").fill("Old!Pass123");
  await page.getByLabel("新密码").fill("New!Pass456");
  await page.getByRole("button", { name: "保存新密码" }).click();
  await expect(page.getByLabel("当前密码")).toHaveValue("");
  await expect(page.getByLabel("新密码")).toHaveValue("");

  // 3. TOTP 重生成恢复码并展示新恢复码，随后关闭 TOTP
  await expect(page.getByText(/已启用（剩余恢复码 6 个）/)).toBeVisible();
  await page.getByLabel("当前 6 位动态验证码").fill("123456");
  await page.getByRole("button", { name: "重生成恢复码" }).click();
  await expect(page.getByText("REC1-AAAA")).toBeVisible();
  await expect(page.getByText(/已启用（剩余恢复码 8 个）/)).toBeVisible();

  await page.getByLabel("当前 6 位动态验证码").fill("654321");
  await page.getByRole("button", { name: "关闭 TOTP" }).click();
  await expect(page.getByText("状态：未启用")).toBeVisible();
  await expect(page.getByRole("button", { name: "前往绑定 TOTP" })).toBeVisible();

  // 4. GDPR 数据导出与账号注销登记
  await page.getByRole("button", { name: "导出我的个人数据 (JSON)" }).click();
  await expect(page.locator(".iam-success")).toBeVisible();

  await page.getByRole("button", { name: "申请注销账号" }).click();
  await expect(page.getByText(/2027-01-23T00:00:00Z/)).toBeVisible();
  await expect(page.getByRole("button", { name: "申请注销账号" })).toHaveCount(0);

  expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
    "POST /api/v1/me/grants/revoke",
    "POST /api/v1/auth/password/change",
    "POST /api/v1/auth/mfa/recovery-codes/regenerate",
    "POST /api/v1/auth/mfa/disable",
    "GET /api/v1/me/data-export?format=json",
    "POST /api/v1/me/deletion-request",
  ]);
});
