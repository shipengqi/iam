// 品牌页：草稿保存、全 wire 预览（与托管登录页同一渲染）、发布链路与客户端校验。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

const BRANDING_PATH = "/api/v1/tenants/me/branding";
const OPEN_LINK = /打开已发布登录页/;

test("品牌页加载草稿，编辑即时预览，保存后再发布", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#branding");

  const preview = page.locator(".branding-preview-frame");
  const productName = page.getByLabel("产品名称");
  await expect(productName).toHaveValue("Acme Corp");
  await expect(preview).toContainText("Acme Corp");
  await expect(preview).toContainText("Acme Ltd");
  await expect(preview).toContainText("© 2026 Acme");
  await expect(preview).toContainText("t-bootstrap");
  await expect(preview.locator('[data-branding-field="logoUrl"]')).toHaveAttribute("src", "/acme.svg");
  await expect(preview).toContainText("登录");
  await expect(preview).toContainText("注册账号");
  await expect(page.getByLabel("语言（逗号分隔）")).toHaveValue("zh-CN");

  // 整宽预览默认按真实桌面两列渲染；切到移动端才按容器宽度收成单列。
  const brandBox = await preview.locator(".iam-brand").boundingBox();
  const cardBox = await preview.locator(".iam-card").boundingBox();
  expect(brandBox).not.toBeNull();
  expect(cardBox).not.toBeNull();
  expect(brandBox!.y).toBeLessThan(cardBox!.y + cardBox!.height);
  expect(cardBox!.y).toBeLessThan(brandBox!.y + brandBox!.height);
  expect(brandBox!.x + brandBox!.width).toBeLessThanOrEqual(cardBox!.x + 1);

  await page.getByRole("button", { name: "移动端" }).click();
  await expect(preview).toHaveClass(/mobile/);
  const mobileBrand = await preview.locator(".iam-brand").boundingBox();
  const mobileCard = await preview.locator(".iam-card").boundingBox();
  expect(mobileBrand!.y + mobileBrand!.height).toBeLessThanOrEqual(mobileCard!.y + 1);

  // 已发布且无未保存草稿时，开放指向当前租户的托管登录页。
  const openLink = page.getByRole("link", { name: OPEN_LINK });
  await expect(openLink).toHaveAttribute("href", /\/mock-login\/login\?tenant_id=t-bootstrap/);

  await productName.fill("New Brand");
  await expect(preview).toContainText("New Brand");
  const publish = page.getByRole("button", { name: "发布", exact: true });
  await expect(publish).toBeDisabled();
  // 草稿未保存：不能打开真实页面，否则看到的是上一版品牌。
  await expect(page.getByRole("button", { name: OPEN_LINK })).toBeDisabled();

  await page.getByRole("button", { name: "保存草稿" }).click();
  await expect(page.locator(".notice", { hasText: "保存品牌草稿成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === BRANDING_PATH);
  expect(put?.body).toMatchObject({ productName: "New Brand", organizationName: "Acme Ltd" });
  expect((put?.body as Record<string, unknown>).draftVersion).toBeUndefined();
  expect((put?.body as Record<string, unknown>).publishedAt).toBeUndefined();
  await expect(publish).toBeEnabled();
  await expect(page.getByRole("link", { name: OPEN_LINK })).toBeVisible();

  await publish.click();
  const confirm = page.getByRole("dialog", { name: "发布" });
  await expect(confirm).toContainText("登录页外观");
  await confirm.getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".notice", { hasText: "发布品牌成功" })).toBeVisible();
  expect(mock.requests.some((request) =>
    request.method === "POST" && request.path === `${BRANDING_PATH}/publish`)).toBe(true);
  await expect(productName).toHaveValue("New Brand");
});

test("预览覆盖全部品牌字段：链接显隐、语言与主题都随草稿变化", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#branding");
  const preview = page.locator(".branding-preview-frame");
  await expect(preview).toContainText("忘记密码");

  await page.getByLabel("显示忘记密码").uncheck();
  await expect(preview).not.toContainText("忘记密码");

  await page.getByLabel("语言（逗号分隔）").fill("en-US");
  await expect(preview).toContainText("Sign in");
  await expect(preview).not.toContainText("使用手机号、邮箱或用户名继续。");

  await preview.getByRole("button", { name: /切换主题|Toggle theme/ }).click();
  await expect(preview.locator(".iam-view")).toHaveAttribute("data-iam-theme", "dark");
});

test("默认 favicon 指向 IAM 图标", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#branding");

  await expect(page.locator("link[rel='icon']")).toHaveAttribute("href", "/favicon.svg");
  const response = await page.request.get("/favicon.svg");
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toContain("image/svg+xml");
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
