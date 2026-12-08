// 关键交互：品牌定制不影响核心流程；错误提示透传；验证码两种模式可渲染。
import { expect, test } from "@playwright/test";
import { gotoPage, mockBackend } from "./fixtures";

test("注册成功页显示定制品牌与成功态", async ({ page }) => {
  await mockBackend(page, { branding: { productName: "流程 ID", copyright: "© Flow" } });
  await page.goto("/register");
  // 注册端点不校验验证码，页面也不渲染验证码：直接填业务字段提交。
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
  // 找回端点不校验验证码，页面只要求填写账号标识。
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

test("行为验证码（点选）可渲染，并展示服务端定制 prompt", async ({ page }) => {
  await mockBackend(page, { captchaMode: "behavior" });
  await page.goto("/login");
  // 中文模式显示服务端返回的 prompt（验证定制配置生效）
  await expect(page.getByText("点击圆形")).toBeVisible();
  await expect(page.getByRole("button", { name: "键盘输入" })).toBeVisible();
  await page.getByRole("button", { name: "键盘输入" }).click();
  await expect(page.getByLabel("目标 x 坐标")).toBeVisible();
  await expect(page.getByLabel("目标 y 坐标")).toBeVisible();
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

test("行为验证码（滑动）可渲染并支持键盘输入", async ({ page }) => {
  await mockBackend(page, { captchaMode: "behavior", captchaBehavior: "slide" });
  await page.goto("/login");
  await expect(page.getByText("把拼图块拖到缺口位置")).toBeVisible();
  await page.getByRole("button", { name: "键盘输入" }).click();
  await expect(page.getByLabel("目标 x 坐标")).toBeVisible();
});

test("行为验证码（旋转）按角度提交", async ({ page }) => {
  await mockBackend(page, { captchaMode: "behavior", captchaBehavior: "rotate" });
  await page.goto("/login");
  await expect(page.getByText("拖动滑块旋转上方图片")).toBeVisible();
  await page.getByRole("button", { name: "键盘输入" }).click();
  await page.getByRole("spinbutton", { name: "旋转角度" }).fill("217");
  const request = page.waitForRequest((req) => req.url().includes("/api/v1/auth/login"));
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("alice");
  await page.getByPlaceholder("输入密码").fill("pw");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  const body = JSON.parse((await request).postData() ?? "{}");
  expect(body.captcha_angle).toBe(217);
});
