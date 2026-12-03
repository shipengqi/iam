// 品牌页：草稿保存、全 wire 预览、发布链路与客户端校验。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

const BRANDING_PATH = "/api/v1/tenants/me/branding";

test("品牌页加载草稿，编辑即时预览，保存后再发布", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#branding");

  const productName = page.getByLabel("产品名称");
  await expect(productName).toHaveValue("Acme Corp");
  await expect(page.locator(".login-preview")).toContainText("Acme Corp");
  await expect(page.getByLabel("语言（逗号分隔）")).toHaveValue("zh-CN");

  await productName.fill("New Brand");
  await expect(page.locator(".login-preview")).toContainText("New Brand");
  const publish = page.getByRole("button", { name: "发布", exact: true });
  await expect(publish).toBeDisabled();

  await page.getByRole("button", { name: "保存草稿" }).click();
  await expect(page.locator(".notice", { hasText: "保存品牌草稿成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === BRANDING_PATH);
  expect(put?.body).toMatchObject({ productName: "New Brand", organizationName: "Acme Ltd" });
  expect((put?.body as Record<string, unknown>).draftVersion).toBeUndefined();
  expect((put?.body as Record<string, unknown>).publishedAt).toBeUndefined();
  await expect(publish).toBeEnabled();

  await publish.click();
  await expect(page.locator(".notice", { hasText: "发布品牌成功" })).toBeVisible();
  expect(mock.requests.some((request) =>
    request.method === "POST" && request.path === `${BRANDING_PATH}/publish`)).toBe(true);
  await expect(productName).toHaveValue("New Brand");
});

test("非法主色在客户端被拦截，不产生 PUT 请求", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#branding");
  // 等服务端快照落地再编辑，避免加载完成时的基线同步覆盖草稿。
  await expect(page.getByLabel("产品名称")).toHaveValue("Acme Corp");

  await page.getByLabel("主色（#RRGGBB）").fill("red");
  await page.getByRole("button", { name: "保存草稿" }).click();

  await expect(page.getByRole("alert")).toContainText("主色必须是 #RRGGBB 格式");
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === BRANDING_PATH)).toBe(false);
});
