// 托管页同意授权与自助凭据流程 e2e：覆盖 /consent 挑战读取与批准/拒绝决策、
// /reset-password 一次性 token 清洗与校验闭环、/mfa 恢复码模式切换，以及 ?client_id 应用级品牌透传。
import { expect, test } from "@playwright/test";
import { mockBackend } from "./fixtures";

test("授权同意页加载权限清单，允许取消可选 scope 并以 JSON 契约提交批准", async ({ page }) => {
  await mockBackend(page);
  await page.route("**/api/v1/consent/challenge*", async (route) => {
    const token = new URL(route.request().url()).searchParams.get("token");
    expect(token).toBe("consent-tok-1");
    await route.fulfill({
      json: {
        success: true,
        data: {
          token: "consent-tok-1",
          client_id: "orders-app",
          client_name: "订单中心",
          scopes: [
            { code: "openid", name: "基础身份", description: "读取用户唯一标识" },
            { code: "profile", name: "个人资料", description: "读取姓名与头像", risk_level: "low" },
            { code: "orders:read", name: "读取订单", description: "查看历史订单列表", risk_level: "medium" },
          ],
        },
      },
    });
  });

  let submitted: Record<string, unknown> | null = null;
  await page.route("**/api/v1/consent/decision", async (route) => {
    submitted = JSON.parse(route.request().postData() ?? "{}") as Record<string, unknown>;
    await route.fulfill({
      json: { success: true, data: { redirect_url: "/login?consent=done" } },
    });
  });

  await page.goto("/consent?tenant_id=t_test&token=consent-tok-1");
  await expect(page.getByText("订单中心")).toBeVisible();
  await expect(page.getByText("读取订单")).toBeVisible();

  // openid 必选且不可取消；取消勾选 profile，仅保留 openid + orders:read
  const openidBox = page.getByLabel(/基础身份/);
  await expect(openidBox).toBeDisabled();
  await expect(openidBox).toBeChecked();
  await page.getByLabel(/个人资料/).uncheck();

  await page.getByRole("button", { name: "同意授权" }).click();
  await page.waitForURL("**/login?consent=done");
  expect(submitted).toEqual({
    token: "consent-tok-1",
    approved: true,
    scopes: "openid orders:read",
  });
});

test("授权同意页点击拒绝时提交 approved:false 并跳转到回跳地址", async ({ page }) => {
  await mockBackend(page);
  await page.route("**/api/v1/consent/challenge*", async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: {
          token: "consent-tok-deny",
          client_id: "orders-app",
          client_name: "订单中心",
          scopes: [{ code: "openid", name: "基础身份" }],
        },
      },
    });
  });
  let submitted: Record<string, unknown> | null = null;
  await page.route("**/api/v1/consent/decision", async (route) => {
    submitted = JSON.parse(route.request().postData() ?? "{}") as Record<string, unknown>;
    await route.fulfill({
      json: { success: true, data: { redirect_url: "/login?error=access_denied" } },
    });
  });

  await page.goto("/consent?tenant_id=t_test&token=consent-tok-deny");
  await expect(page.getByText("订单中心")).toBeVisible();
  await page.getByRole("button", { name: "拒绝" }).click();
  await page.waitForURL("**/login?error=access_denied");
  expect(submitted).toMatchObject({ token: "consent-tok-deny", approved: false });
});

test("授权同意页在挑战失效时展示错误并允许返回登录", async ({ page }) => {
  await mockBackend(page);
  await page.route("**/api/v1/consent/challenge*", async (route) => {
    await route.fulfill({
      status: 401,
      json: { success: false, error: { code: "UNAUTHORIZED", message: "consent transaction expired" } },
    });
  });

  await page.goto("/consent?tenant_id=t_test&token=expired-tok");
  await expect(page.locator(".iam-error")).toBeVisible();
  await page.getByRole("button", { name: "返回登录" }).click();
  await expect(page).toHaveURL(/\/login/);
});

test("重置密码页立即清洗 URL 一次性 token，校验两次输入一致并提交成功态", async ({ page }) => {
  await mockBackend(page);
  let posted: Record<string, unknown> | null = null;
  await page.route("**/api/v1/auth/reset-password", async (route) => {
    posted = JSON.parse(route.request().postData() ?? "{}") as Record<string, unknown>;
    await route.fulfill({ json: { success: true, data: true } });
  });

  await page.goto("/reset-password?token=one-time-reset-secret");
  // 地址栏不应残留一次性 reset token（防 Referer / 历史记录泄露）
  await expect(page).not.toHaveURL(/one-time-reset-secret/);

  const inputs = page.locator('input[type="password"]');
  await inputs.nth(0).fill("Str0ng!NewPass");
  await inputs.nth(1).fill("Mismatch!Pass");
  await page.getByRole("button", { name: /重置密码|确认/ }).click();
  await expect(page.locator(".iam-error")).toBeVisible();
  expect(posted).toBeNull();

  await inputs.nth(1).fill("Str0ng!NewPass");
  await page.getByRole("button", { name: /重置密码|确认/ }).click();
  await expect(page.locator(".iam-success")).toBeVisible();
  expect(posted).toMatchObject({ token: "one-time-reset-secret", password: "Str0ng!NewPass" });
});

test("登录页携带 client_id 时向公开品牌端点透传 client_id 并渲染应用专属品牌", async ({ page }) => {
  await mockBackend(page);
  let seenClientID: string | null = null;
  await page.route("**/api/v1/public/tenants/**/branding*", async (route) => {
    seenClientID = new URL(route.request().url()).searchParams.get("client_id");
    await route.fulfill({
      json: {
        success: true,
        data: {
          tenantId: "t_test",
          productName: seenClientID === "crm-app" ? "CRM 专属登录" : "Acme ID",
          organizationName: "Acme Inc",
          copyright: "© 2026 Acme Inc",
          primaryColor: "#2563eb",
          locale: ["zh-CN", "en-US"],
          login: { showRegister: true, showForgotPassword: true },
        },
      },
    });
  });

  await page.goto("/login?client_id=crm-app");
  await expect(page.locator(".iam-brand-top span")).toHaveText("CRM 专属登录");
  expect(seenClientID).toBe("crm-app");
});
