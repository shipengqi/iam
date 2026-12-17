// 关键交互：品牌定制不影响核心流程；错误提示透传；验证码两种模式可渲染。
import { expect, test } from "@playwright/test";
import { gotoPage, mockBackend } from "./fixtures";

test("注册成功页显示定制品牌与成功态", async ({ page }) => {
  await mockBackend(page, { branding: { productName: "流程 ID", copyright: "© Flow" } });
  await page.goto("/register");
  // 没有风险信号时不要求验证码：直接填业务字段提交。
  await page.getByLabel("手机号").fill("13800000001");
  await page.getByPlaceholder("设置登录密码").fill("Str0ng!Pass");
  await page.getByRole("button", { name: "创建账号" }).click();

  await expect(page.locator(".iam-title")).toHaveText("账号已创建");
  await expect(page.locator(".iam-success")).toContainText("验证邮件已发送");
  // 品牌区仍在
  await expect(page.locator(".iam-brand-top span")).toHaveText("流程 ID");
  await expect(page.locator(".iam-brand-foot")).toContainText("© Flow");
});

test("忘记密码成功态", async ({ page }) => {
  await gotoPage(page, "/forgot-password");
  // 没有风险信号时不要求验证码，页面只要求填写账号标识。
  await page.getByPlaceholder("手机号或邮箱").fill("user@example.com");
  await page.getByRole("button", { name: "发送重置链接" }).click();
  await expect(page.locator(".iam-title")).toHaveText("检查你的邮箱");
});

test("登录失败时展示可见错误提示", async ({ page }) => {
  await mockBackend(page, { fail: ["/api/v1/auth/login"] });
  await page.goto("/login");
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("someone");
  await page.getByPlaceholder("输入密码").fill("wrong-password");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  // 状态机按既定设计优先展示本地化兜底文案（login.failed → 登录失败），
  // 服务端文案只作 fallback；这里断言「失败有可见提示」而非服务端原文。
  await expect(page.locator(".iam-error")).toBeVisible();
  await expect(page.locator(".iam-error")).toContainText("登录失败");
});

async function signInWithBehaviorCaptcha(page: import("@playwright/test").Page) {
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("alice");
  await page.getByPlaceholder("输入密码").fill("pw");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  return page.getByRole("dialog", { name: "安全验证" });
}

test("行为验证码（点选）在弹窗中渲染，不潜入登录表单", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "login", kind: "behavior" } });
  await page.goto("/login");
  // 表单默认态没有任何验证码挑战；挑战只在提交后按需获取。
  await expect(page.getByText("请依次点击图片中的图标")).toHaveCount(0);
  const dialog = await signInWithBehaviorCaptcha(page);
  await expect(dialog).toBeVisible();
  // 中文模式显示服务端返回的 prompt（验证定制配置生效）
  await expect(dialog.getByText("请依次点击图片中的图标")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "确认验证" })).toBeDisabled();
  const image = dialog.getByAltText("点选验证码");
  const box = (await image.boundingBox())!;
  await image.click({ position: { x: box.width / 2, y: box.height / 2 } });
  await expect(dialog.getByText("已选 1 个图标")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "确认验证" })).toBeEnabled();
});

test("关闭行为验证码弹窗后再次提交可重新弹出", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "login", kind: "behavior" } });
  await page.goto("/login");
  let dialog = await signInWithBehaviorCaptcha(page);
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "取消" }).click();
  await expect(dialog).toHaveCount(0);
  dialog = await signInWithBehaviorCaptcha(page);
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
});

test("Passkey 管理态可切换", async ({ page }) => {
  await gotoPage(page, "/passkey");
  await page.getByRole("button", { name: "管理我的 Passkey" }).click();
  await expect(page.getByText("尚未绑定 Passkey")).toBeVisible();
  await expect(page.getByRole("button", { name: "添加 Passkey" })).toBeVisible();
});


test("邮箱验证链接自动提交并显示成功态", async ({ page }) => {
  await gotoPage(page, "/verify-email?token=tk_verify");
  await expect(page.locator(".iam-title")).toHaveText("邮箱已验证");
  await expect(page.locator(".iam-success")).toContainText("现在可以返回登录");
});

test("邮箱验证页可重发验证邮件", async ({ page }) => {
  await gotoPage(page, "/verify-email");
  await page.getByPlaceholder("邮箱地址").fill("user@example.com");
  await page.getByRole("button", { name: "重新发送验证邮件" }).click();
  await expect(page.locator(".iam-title")).toHaveText("检查你的邮箱");
});

test("行为验证码（滑动）在弹窗中渲染并可拖动滑块", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "login", kind: "behavior" }, captchaBehavior: "slide" });
  await page.goto("/login");
  const dialog = await signInWithBehaviorCaptcha(page);
  await expect(dialog.getByAltText("滑动拼图验证码")).toBeVisible();
  const handle = dialog.getByRole("button", { name: "拖动滑块完成拼图" });
  const box = (await handle.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 + 80, box.y + box.height / 2);
  await page.mouse.up();
  await expect(dialog.getByRole("button", { name: "确认验证" })).toBeEnabled();
});

test("行为验证码（旋转）确认后按角度提交", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "login", kind: "behavior" }, captchaBehavior: "rotate" });
  await page.goto("/login");
  const dialog = await signInWithBehaviorCaptcha(page);
  await expect(dialog.getByAltText("旋转验证码")).toBeVisible();
  const slider = dialog.locator(".captcha-slider");
  const box = (await slider.boundingBox())!;
  const y = box.y + box.height / 2;
  await page.mouse.move(box.x + 2, y);
  await page.mouse.down();
  await page.mouse.move(box.x + (217 / 359) * box.width, y);
  await page.mouse.up();
  const request = page.waitForRequest((req) => req.url().includes("/api/v1/auth/login"));
  await dialog.getByRole("button", { name: "确认验证" }).click();
  const body = JSON.parse((await request).postData() ?? "{}");
  expect(body.captcha_angle).toBeGreaterThanOrEqual(215);
  expect(body.captcha_angle).toBeLessThanOrEqual(219);
  await expect(dialog).toHaveCount(0);
});

test("图像验证码按配置常驻，答案随登录提交", async ({ page }) => {
  await mockBackend(page, { captchaImageEnabled: true });
  await page.goto("/login");
  await expect(page.getByPlaceholder("输入图中字符")).toBeVisible();
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("alice");
  await page.getByPlaceholder("输入密码").fill("pw");
  await page.getByPlaceholder("输入图中字符").fill("A1B2");
  const request = page.waitForRequest((req) => req.url().includes("/api/v1/auth/login"));
  await page.getByRole("button", { name: "登录", exact: true }).click();
  const body = JSON.parse((await request).postData() ?? "{}");
  expect(body.captcha_id).toBe("cap-1");
  expect(body.captcha_answer).toBe("A1B2");
});

test("服务端要求图像但未常驻时补渲染并提示", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "login", kind: "image" } });
  await page.goto("/login");
  await expect(page.getByPlaceholder("输入图中字符")).toHaveCount(0);
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("alice");
  await page.getByPlaceholder("输入密码").fill("pw");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByPlaceholder("输入图中字符")).toBeVisible();
  await expect(page.locator(".iam-notice")).toContainText("请输入图中字符");
});

test("注册命中服务端要求时才弹行为验证码", async ({ page }) => {
  await mockBackend(page, { requireCaptcha: { endpoint: "register", kind: "behavior" } });
  await page.goto("/register");
  await expect(page.getByRole("dialog", { name: "安全验证" })).toHaveCount(0);
  await page.getByLabel("手机号").fill("13800000001");
  await page.getByPlaceholder("设置登录密码").fill("Str0ng!Pass");
  await page.getByRole("button", { name: "创建账号" }).click();
  const dialog = page.getByRole("dialog", { name: "安全验证" });
  await expect(dialog).toBeVisible();
  const image = dialog.getByAltText("点选验证码");
  const box = (await image.boundingBox())!;
  await image.click({ position: { x: box.width / 4, y: box.height / 4 } });
  const request = page.waitForRequest((req) => req.url().includes("/api/v1/auth/register"));
  await dialog.getByRole("button", { name: "确认验证" }).click();
  const body = JSON.parse((await request).postData() ?? "{}");
  expect(body.captcha_id).toBe("cap-2");
  // 点击位置换算到挑战坐标：300×160 画布上约 (75, 40)，允许亚像素取整误差。
  expect(body.captcha_points).toHaveLength(1);
  expect(body.captcha_points[0].x).toBeGreaterThanOrEqual(72);
  expect(body.captcha_points[0].x).toBeLessThanOrEqual(78);
  expect(body.captcha_points[0].y).toBeGreaterThanOrEqual(37);
  expect(body.captcha_points[0].y).toBeLessThanOrEqual(43);
  await expect(page.locator(".iam-title")).toHaveText("账号已创建");
});

test("高风险入口双开验证码时首屏不渲染图像，避免行为挑战被当作图像答案", async ({ page }) => {
  // 图像与行为都开：服务端对注册入口恒要求 behavior。若首屏渲染图像，
  // 用户填的图像答案会被行为校验判为 CAPTCHA_INVALID 而无法推进。
  await mockBackend(page, { captchaImageEnabled: true, captchaBehaviorEnabled: true });
  await page.goto("/register");
  await expect(page.getByPlaceholder("输入图中字符")).toHaveCount(0);
});

test("验证码加载失败只显示本地化文案，不泄露服务端英文原文", async ({ page }) => {
  await mockBackend(page, {
    captchaImageEnabled: true,
    failCaptchaMessage: "INTERNAL captcha backend unavailable on node-7",
  });
  await page.goto("/login");
  await expect(page.locator(".iam-error")).toContainText("验证码加载失败");
  await expect(page.locator(".iam-error")).not.toContainText("node-7");
  await expect(page.locator(".iam-error")).not.toContainText("INTERNAL");
});
