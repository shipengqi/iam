// 策略页：从平台 API 加载、全量回传配置、客户端校验与服务端失败保留草稿。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole, type RecordedRequest } from "./fixtures";

const CONFIG_PATH = "/api/v1/tenants/me/config";

function bodyOf(request: RecordedRequest | undefined): Record<string, unknown> {
  return request?.body && typeof request.body === "object" && !Array.isArray(request.body)
    ? request.body as Record<string, unknown>
    : {};
}

test("策略页加载密码策略，保存时全量回传且只改 editable 字段", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const min = page.getByLabel("最小长度");
  const symbol = page.getByLabel("要求特殊字符");
  await expect(min).toHaveValue("8");
  await expect(symbol).toBeChecked();

  await min.fill("12");
  await symbol.uncheck();
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put)).toMatchObject({
    auth: { sso_enabled: true, sso_session_ttl: 43200, captcha_mode: "image" },
    login: { captcha_after: 3, max_failures: 5, lock_minutes: 15, backoff_factor: 2 },
  });
  expect(bodyOf(put).password).toEqual({
    min_length: 12, max_length: 128,
    require_upper: true, require_lower: true, require_digit: true,
    require_symbol: false, check_leaked: true,
  });
  await expect(min).toHaveValue("12");
  await expect(symbol).not.toBeChecked();
});

test("验证码模式通过下拉保存，写入 auth.captcha_mode 并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const mode = page.getByRole("combobox", { name: "验证码模式" });
  await expect(mode).toHaveValue("image");
  await mode.selectOption("behavior");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    sso_enabled: true, sso_session_ttl: 43200, captcha_mode: "behavior",
  });
  await expect(mode).toHaveValue("behavior");
});

test("强制 MFA 通过勾选写入 auth.require_mfa 并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const toggle = page.getByRole("checkbox", { name: "强制 MFA" });
  await expect(toggle).not.toBeChecked();
  await toggle.check();
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    sso_enabled: true, sso_session_ttl: 43200, captcha_mode: "image", require_mfa: true,
  });
  await expect(toggle).toBeChecked();
});

test("非法长度在客户端被拦截，不产生 PUT 请求", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  await page.getByLabel("最小长度").fill("2");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.getByRole("alert")).toContainText("最小长度需为 4–64 的整数");
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === CONFIG_PATH)).toBe(false);
});

test("服务端保存失败展示错误，未提交成功的草稿仍留在页面", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");
  await expect(page.getByLabel("最小长度")).toHaveValue("8");

  mock.fail(CONFIG_PATH);
  await page.getByLabel("最小长度").fill("10");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.getByRole("alert")).toContainText("注入失败");
  await expect(page.locator(".notice", { hasText: "保存策略失败：注入失败" })).toBeVisible();
  await expect(page.getByLabel("最小长度")).toHaveValue("10");
});


test("邮箱验证开关写入 auth.require_verified_email 并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const toggle = page.getByRole("checkbox", { name: "要求邮箱验证" });
  await expect(toggle).toBeChecked();
  await toggle.uncheck();
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({ require_verified_email: false });
  await expect(toggle).not.toBeChecked();
});
