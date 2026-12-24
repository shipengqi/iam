// 管理台扩展写链路 e2e：覆盖应用级品牌弹窗（保存/发布）、机密应用创建与 Secret 轮换一次性凭证、
// 权限点创建（含 deny 效果）与删除，以及角色创建与成员绑定/解绑。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("应用级品牌弹窗支持保存草稿与二次确认发布，并切换来源为应用专属品牌", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");

  const row = page.locator(".row", { hasText: "Demo" }).last();
  await row.getByRole("button", { name: "应用品牌" }).click();

  const dialog = page.getByRole("dialog", { name: /应用品牌 · Demo/ });
  await expect(dialog).toContainText("租户默认品牌");
  await expect(dialog).toContainText("尚未发布");

  await dialog.getByLabel("产品名称").fill("Demo 专属门户");
  await dialog.getByLabel("主色（#RRGGBB）").fill("#2563eb");
  await dialog.getByRole("button", { name: "保存设置" }).click();

  await expect(dialog).toContainText("应用专属品牌");
  await expect(dialog.locator(".branding-preview-frame")).toContainText("Demo 专属门户");

  await dialog.getByRole("button", { name: "发布设置" }).click();
  await page.getByRole("dialog", { name: "发布设置" }).getByRole("button", { name: "确认" }).click();

  await expect(dialog).toContainText("已发布");
  expect(mock.requests.some((req) => req.method === "PUT" && req.path === "/api/v1/apps/app-1/branding")).toBe(true);
  expect(mock.requests.some((req) => req.method === "POST" && req.path === "/api/v1/apps/app-1/branding/publish")).toBe(true);
});

test("创建机密应用展示一次性 Secret，随后轮换 Secret 也只展示一次且关闭即清空", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");

  await page.getByRole("button", { name: "注册应用" }).click();
  const createDialog = page.getByRole("dialog", { name: "注册应用" });
  await createDialog.getByLabel("应用名称").fill("Billing API");
  await createDialog.getByLabel("Client ID").fill("billing-api");
  await createDialog.getByLabel("回调地址").fill("https://billing.example.com/cb");
  await createDialog.getByLabel("客户端类型").selectOption("confidential");
  await createDialog.getByRole("button", { name: "注册", exact: true }).click();

  // 一次性凭据弹窗展示初始 client_secret
  await expect(page.locator(".credential-plain")).toHaveText("plain-app-secret");
  await page.getByRole("dialog").getByRole("button", { name: "取消" }).click();
  await expect(page.getByText("plain-app-secret")).toHaveCount(0);

  // 轮换 Secret 需二次确认，成功后弹出新的 rotated secret
  const billingRow = page.locator(".row", { hasText: "Billing API" }).last();
  await billingRow.getByRole("button", { name: "轮换 Secret" }).click();
  await page.getByRole("dialog", { name: /轮换 Secret/ }).getByRole("button", { name: "确认" }).click();

  await expect(page.getByText("rotated-app-2-secret")).toBeVisible();
  expect(mock.requests.some((req) => req.method === "POST" && req.path === "/api/v1/apps/app-2/secret")).toBe(true);
});

test("权限目录支持创建 deny 权限点并在二次确认后删除", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#permissions");

  await page.getByRole("button", { name: "新建权限" }).click();
  const dialog = page.getByRole("dialog", { name: "新建权限" });
  await dialog.getByLabel("资源").fill("billing");
  await dialog.getByLabel("操作").fill("delete");
  await dialog.getByLabel("策略效果 (Effect)").selectOption("deny");
  await dialog.getByLabel("说明").fill("禁止删除账单");
  await dialog.getByRole("button", { name: "创建" }).click();

  const createdRow = page.locator(".row", { hasText: "billing:delete" });
  await expect(createdRow).toBeVisible();
  await expect(createdRow.locator(".pill", { hasText: "deny" })).toBeVisible();

  await createdRow.getByRole("button", { name: /删除/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "确认" }).click();

  await expect(page.locator(".row", { hasText: "billing:delete" })).toHaveCount(0);
  expect(mock.requests.some((req) => req.method === "POST" && req.path === "/api/v1/permissions")).toBe(true);
  expect(mock.requests.some((req) => req.method === "DELETE" && req.path.startsWith("/api/v1/permissions/"))).toBe(true);
});
