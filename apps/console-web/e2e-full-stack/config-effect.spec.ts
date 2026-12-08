// 真实全栈闭环：管理台用真实 OIDC 登录后配置，托管页从真实公开端点读取并渲染。
// 手动运行：bash scripts/e2e-full.sh（不进 CI）。
import { expect, test, type Page } from "@playwright/test";
import { loginConsole, openHostedLogin } from "./fixture";

async function gotoHash(page: Page, hash: string) {
  await page.goto("http://127.0.0.1:4182/#" + hash);
  await page.locator(".console-nav").waitFor();
}

test("品牌发布后，真实托管登录页使用新品牌", async ({ context }) => {
  const admin = await context.newPage();
  await loginConsole(admin, "t-e2e-full");
  await gotoHash(admin, "branding");

  await admin.getByLabel("产品名称").fill("全栈 E2E 品牌");
  await admin.getByRole("button", { name: "保存草稿" }).click();
  await expect(admin.locator(".notice", { hasText: "保存品牌草稿成功" })).toBeVisible();
  await admin.getByRole("button", { name: "发布", exact: true }).click();
  await admin.getByRole("dialog", { name: "发布" }).getByRole("button", { name: "确认" }).click();
  await expect(admin.locator(".notice", { hasText: "发布品牌成功" })).toBeVisible();

  const guest = await context.newPage();
  await openHostedLogin(guest, "t-e2e-full");
  await expect(guest.locator(".iam-brand-top span")).toHaveText("全栈 E2E 品牌");
});

test("策略页切换验证码模式后，真实托管登录页切换形态", async ({ context }) => {
  const admin = await context.newPage();
  await loginConsole(admin, "t-e2e-policy");
  await gotoHash(admin, "policies");

  await admin.getByRole("combobox", { name: "验证码模式" }).selectOption("behavior");
  await admin.getByRole("button", { name: "保存策略" }).click();
  await expect(admin.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();

  const guest = await context.newPage();
  await openHostedLogin(guest, "t-e2e-policy");
  await expect(guest.getByText("请依次点击图片中的目标")).toBeVisible();
  await expect(guest.getByRole("button", { name: "键盘输入" })).toBeVisible();
});
