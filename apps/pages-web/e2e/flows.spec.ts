// 关键交互：品牌定制不影响核心流程；错误提示透传；验证码两种模式可渲染。
import { expect, test } from "@playwright/test";
import { gotoPage, mockBackend } from "./fixtures";

test("注册成功页显示定制品牌与成功态", async ({ page }) => {
  await mockBackend(page, { branding: { productName: "流程 ID", copyright: "© Flow" } });
  await page.goto("/register");
  // 验证码 mock 返回 image 模式，填入字符后可提交
  await page.locator(".iam-captcha-image").waitFor();
  await page.getByPlaceholder("输入图中字符").fill("abcd");
  await page.getByRole("button", { name: "创建账号" }).click();

  await expect(page.locator(".iam-title")).toHaveText("账号已创建");
  await expect(page.locator(".iam-success")).toContainText("现在可以登录");
  // 品牌区仍在
  await expect(page.locator(".iam-brand-top span")).toHaveText("流程 ID");
  await expect(page.locator(".iam-brand-foot")).toContainText("© Flow");
});

test("忘记密码成功态", async ({ page }) => {
  await gotoPage(page, "/forgot-password");
  await page.getByPlaceholder("手机号或邮箱").fill("user@example.com");
  await page.getByPlaceholder("输入图中字符").fill("abcd");
  await page.getByRole("button", { name: "发送重置链接" }).click();
  await expect(page.locator(".iam-title")).toHaveText("检查你的邮箱");
});

test("登录失败时展示服务端错误文案", async ({ page }) => {
  await mockBackend(page, { fail: ["/api/v1/auth/login"] });
  await page.goto("/");
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("someone");
  await page.getByPlaceholder("输入密码").fill("wrong-password");
  await page.getByPlaceholder("输入图中字符").fill("abcd");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.locator(".iam-error")).toContainText("服务端错误提示");
});

test("行为验证码（点选）可渲染，并展示服务端定制 prompt", async ({ page }) => {
  await mockBackend(page, { captchaMode: "behavior" });
  await page.goto("/");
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
