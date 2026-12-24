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
    auth: { sso_enabled: true, sso_session_ttl: 43200, captcha_image_enabled: true, captcha_behavior_enabled: true },
    login: { behavior_captcha_after: 3, max_failures: 5, lock_minutes: 15, backoff_factor: 2 },
  });
  expect(bodyOf(put).password).toEqual({
    min_length: 12, max_length: 128,
    require_upper: true, require_lower: true, require_digit: true,
    require_symbol: false, check_leaked: true, history_count: 5, reset_token_ttl_minutes: 15,
  });
  await expect(min).toHaveValue("12");
  await expect(symbol).not.toBeChecked();
});

test("两组验证码开关独立保存并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const image = page.getByRole("checkbox", { name: "启用图像验证码" });
  const behavior = page.getByRole("checkbox", { name: "启用行为验证码" });
  await expect(image).toBeChecked();
  await expect(behavior).toBeChecked();
  await image.uncheck();
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    sso_enabled: true, captcha_image_enabled: false, captcha_behavior_enabled: true,
  });
  await expect(image).not.toBeChecked();
  await expect(behavior).toBeChecked();
});

test("高风险入口始终要求人机验证的说明可见", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#policies");
  await expect(page.getByText("找回密码、注册等入口始终要求人机验证")).toBeVisible();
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
    sso_enabled: true, sso_session_ttl: 43200, captcha_image_enabled: true, captcha_behavior_enabled: true, require_mfa: true,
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

  // 服务端保存失败走 notice 通道；role=alert 只用于客户端字段校验。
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

test("失败保护四个字段写入 login 段并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const threshold = page.getByLabel("失败次数阈值");
  const maxFailures = page.getByLabel("锁定阈值");
  const lockMinutes = page.getByLabel("锁定基准时长");
  const backoff = page.getByLabel("递增倍数");
  await expect(threshold).toHaveValue("3");
  await expect(maxFailures).toHaveValue("5");
  await expect(lockMinutes).toHaveValue("15");
  await expect(backoff).toHaveValue("2");

  await threshold.fill("5");
  await maxFailures.fill("8");
  await lockMinutes.fill("30");
  await backoff.fill("3");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).login).toMatchObject({
    behavior_captcha_after: 5, max_failures: 8, lock_minutes: 30, backoff_factor: 3,
  });
  await expect(threshold).toHaveValue("5");
  await expect(backoff).toHaveValue("3");
});

test("MFA 挑战与重置令牌 TTL 写入对应字段并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  await page.getByLabel("挑战有效期").fill("600");
  await page.getByLabel("最大失败次数").fill("3");
  await page.getByLabel("重置令牌有效期").fill("30");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).login).toMatchObject({
    mfa_challenge_ttl_seconds: 600, mfa_challenge_max_attempts: 3,
  });
  expect(bodyOf(put).password).toMatchObject({ reset_token_ttl_minutes: 30 });
  await expect(page.getByLabel("挑战有效期")).toHaveValue("600");
});

test("身份与会话开关写入 auth 段并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const sso = page.getByRole("checkbox", { name: "启用 SSO 静默认证" });
  const register = page.getByRole("checkbox", { name: "允许自助注册" });
  await expect(sso).toBeChecked();
  await expect(register).toBeChecked();

  await sso.uncheck();
  await register.uncheck();
  await page.getByLabel("SSO 会话时长").fill("3600");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    sso_enabled: false, allow_register: false, sso_session_ttl: 3600,
  });
  await expect(sso).not.toBeChecked();
  await expect(register).not.toBeChecked();
});

test("越界的锁定参数在客户端被拦截，不产生 PUT 请求", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  await page.getByLabel("锁定阈值").fill("0");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.getByRole("alert")).toContainText("锁定阈值需为 1–50 的整数");
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === CONFIG_PATH)).toBe(false);
});

test("越界的 MFA 挑战有效期被客户端拦截", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  await page.getByLabel("挑战有效期").fill("30");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.getByRole("alert")).toContainText("MFA 挑战有效期需为 60–1800 的整数");
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === CONFIG_PATH)).toBe(false);
});

test("高级 JSON 编辑写入 features/custom_claims，未编辑的 password_grant 原样保留", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");
  // 高级声明默认收起，先展开再编辑。
  await page.getByText("编辑原始字段").click();

  const features = page.getByLabel("功能开关（JSON 对象，值为布尔）");
  const claims = page.getByLabel("自定义声明（JSON 对象，值为字符串）");
  await expect(features).toHaveValue('{\n  "passkey": true\n}');
  await features.fill('{"new_ui": true, "passkey": false}');
  await claims.fill('{"department": "rd"}');
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    features: { new_ui: true, passkey: false },
    custom_claims: { department: "rd" },
    password_grant: false,
  });
  await expect(features).toHaveValue('{\n  "new_ui": true,\n  "passkey": false\n}');
});

test("非法高级 JSON 在请求前被拦截并保留草稿", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");
  await page.getByText("编辑原始字段").click();

  const claims = page.getByLabel("自定义声明（JSON 对象，值为字符串）");
  await claims.fill('{"roles": "admin"}');
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.getByRole("alert")).toContainText("保留名称");
  await expect(claims).toHaveValue('{"roles": "admin"}');
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === CONFIG_PATH)).toBe(false);
});

test("ABAC 页创建、启停与删除走独立写意图并全量回传条件", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#abac");

  await expect(page.getByText("Owner only")).toBeVisible();
  await page.getByRole("button", { name: "新建策略" }).click();
  const dialog = page.getByRole("dialog", { name: "新建策略" });
  await dialog.getByLabel("策略名称").fill("Deny interns");
  await dialog.getByLabel("效果").selectOption("deny");
  await dialog.getByLabel("资源").fill("/api/v1/orders/*");
  await dialog.getByLabel("动作").fill("get");
  await dialog.getByLabel("条件（JSON 对象）").fill('{"attr":"user.level","op":"eq","value":"intern"}');
  await dialog.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "创建 ABAC 策略成功" })).toBeVisible();
  const post = mock.requests.find((request) => request.method === "POST" && request.path === "/api/v1/abac-policies");
  expect(bodyOf(post)).toMatchObject({
    name: "Deny interns", effect: "deny", resource: "/api/v1/orders/*", action: "get",
    conditions: { attr: "user.level", op: "eq", value: "intern" }, enabled: true,
  });
  await expect(page.getByText("Deny interns")).toBeVisible();

  const denyRow = page.locator(".row", { hasText: "Deny interns" });
  await denyRow.getByRole("button", { name: "停用" }).click();
  await page.getByRole("dialog", { name: "停用 · Deny interns" }).getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".notice", { hasText: "保存 ABAC 策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path.startsWith("/api/v1/abac-policies/"));
  expect(bodyOf(put).enabled).toBe(false);

  await denyRow.getByRole("button", { name: "删除" }).click();
  await page.getByRole("dialog", { name: "删除 · Deny interns" }).getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".notice", { hasText: "删除 ABAC 策略成功" })).toBeVisible();
  expect(mock.requests.some((request) => request.method === "DELETE" && request.path.startsWith("/api/v1/abac-policies/"))).toBe(true);
});

test("ABAC 条件非法 JSON 在请求前被拦截，服务端失败保留草稿", async ({ page }) => {
  const mock = await mockConsole(page, { fail: ["/api/v1/abac-policies"] });
  await gotoConsole(page, "#abac");
  // 空态提示里还有一个同名按钮，取头部操作区的那个。
  await page.getByRole("button", { name: "新建策略" }).first().click();
  const dialog = page.getByRole("dialog", { name: "新建策略" });
  const conditions = dialog.getByLabel("条件（JSON 对象）");
  await dialog.getByLabel("策略名称").fill("Draft kept");
  await dialog.getByLabel("资源").fill("/r");
  await dialog.getByLabel("动作").fill("get");
  await conditions.fill("{");
  await dialog.getByRole("button", { name: "保存策略" }).click();
  await expect(dialog.getByRole("alert")).toContainText("JSON");
  expect(mock.requests.some((request) => request.method === "POST" && request.path === "/api/v1/abac-policies")).toBe(false);

  await conditions.fill("{}");
  await dialog.getByRole("button", { name: "保存策略" }).click();
  // ABAC 写失败把服务端原因放进 alert，而不是页面 notice。
  await expect(page.getByRole("alert")).toContainText("注入失败");
  await expect(dialog.getByLabel("策略名称")).toHaveValue("Draft kept");
  await expect(conditions).toHaveValue("{}");
});

test("关闭某组验证码时隐藏该组参数，保存后仍保留并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  const difficulty = page.getByRole("combobox", { name: "字符图片难度" });
  const behavior = page.getByRole("combobox", { name: "行为类型" });
  await expect(difficulty).toBeVisible();
  await expect(behavior).toBeVisible();

  await page.getByRole("checkbox", { name: "启用图像验证码" }).uncheck();
  await expect(difficulty).toHaveCount(0);
  await behavior.selectOption("slide");
  await page.getByRole("spinbutton", { name: "有效期", exact: true }).fill("120");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    captcha_image_enabled: false, captcha_behavior_enabled: true,
    captcha_image_difficulty: "low", captcha_behavior_type: "slide", captcha_ttl_seconds: 120,
  });
  await expect(behavior).toHaveValue("slide");
  await expect(page.getByRole("spinbutton", { name: "有效期", exact: true })).toHaveValue("120");
});

test("字符图片难度与有效期写入 auth 并回显", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#policies");

  await page.getByRole("combobox", { name: "字符图片难度" }).selectOption("high");
  await page.getByRole("spinbutton", { name: "有效期", exact: true }).fill("600");
  await page.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PUT" && request.path === CONFIG_PATH);
  expect(bodyOf(put).auth).toMatchObject({
    captcha_image_enabled: true, captcha_image_difficulty: "high", captcha_ttl_seconds: 600,
  });
});
