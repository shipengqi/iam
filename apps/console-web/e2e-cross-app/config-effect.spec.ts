// 跨应用契约 e2e：在管理台真实点击保存/发布，再到托管页断言配置生效。
// 两端共享同一份租户状态；公开端点只读已发布配置与已发布品牌。
import { expect, test, type Page } from "@playwright/test";
import { gotoConsole } from "../e2e/fixtures";
import { createSharedBackend } from "./shared-backend";

const PAGES_BASE = "http://127.0.0.1:4181";

async function openPages(page: Page, state: ReturnType<typeof createSharedBackend>, path = "/login") {
  await state.mountPages(page, PAGES_BASE);
  await page.goto(PAGES_BASE + path);
  await page.locator(".iam-brand-top span").waitFor();
}

test("策略页切换验证码模式后，托管登录页渲染对应形态", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#policies");

  const guest = await context.newPage();
  await openPages(guest, backend);
  await expect(guest.getByLabel("目标 x 坐标")).toHaveCount(0);

  await admin.getByRole("combobox", { name: "验证码模式" }).selectOption("behavior");
  await admin.getByRole("button", { name: "保存策略" }).click();
  await expect(admin.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();

  await guest.reload();
  await expect(guest.getByText("点击圆形")).toBeVisible();
  await expect(guest.getByRole("button", { name: "键盘输入" })).toBeVisible();
});

test("策略页关闭自助注册后，托管登录页注册入口消失", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#policies");

  const guest = await context.newPage();
  await openPages(guest, backend);
  await expect(guest.getByRole("button", { name: "注册账号" })).toBeVisible();

  await admin.getByLabel("允许自助注册").uncheck();
  await admin.getByRole("button", { name: "保存策略" }).click();
  await expect(admin.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();

  await guest.reload();
  await expect(guest.getByRole("button", { name: "注册账号" })).toHaveCount(0);
  await expect(guest.getByRole("button", { name: "忘记密码" })).toBeVisible();
});

test("策略页提高密码最小长度后，托管注册页强度条按新策略计算", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#policies");

  const guest = await context.newPage();
  await openPages(guest, backend, "/register");
  const meter = guest.locator(".iam-meter");
  await guest.getByPlaceholder("设置登录密码").fill("Abcdefgh1");
  await expect(meter).toHaveAttribute("aria-label", "密码强度 83%");

  await admin.getByLabel("最小长度").fill("12");
  await admin.getByRole("button", { name: "保存策略" }).click();
  await expect(admin.locator(".notice", { hasText: "保存策略成功" })).toBeVisible();

  await guest.reload();
  await guest.getByPlaceholder("设置登录密码").fill("Abcdefgh1");
  await expect(meter).toHaveAttribute("aria-label", "密码强度 67%");
});

test("品牌草稿不生效，发布后托管登录页才换品牌", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#branding");

  const guest = await context.newPage();
  await openPages(guest, backend);
  await expect(guest.locator(".iam-brand-top span")).toHaveText("Acme Corp");

  await admin.getByLabel("产品名称").fill("星辰身份中心");
  await admin.getByLabel("版权文案").fill("© 2026 星辰科技");
  await admin.getByLabel("主色（#RRGGBB）").fill("#ff0000");
  await admin.getByRole("button", { name: "保存草稿" }).click();
  await expect(admin.locator(".notice", { hasText: "保存品牌草稿成功" })).toBeVisible();

  // 草稿只进管理端，公开端点必须仍返回上一版已发布品牌。
  await guest.reload();
  await expect(guest.locator(".iam-brand-top span")).toHaveText("Acme Corp");

  await admin.getByRole("button", { name: "发布", exact: true }).click();
  await admin.getByRole("dialog", { name: "发布" }).getByRole("button", { name: "确认" }).click();
  await expect(admin.locator(".notice", { hasText: "发布品牌成功" })).toBeVisible();

  await guest.reload();
  await expect(guest.locator(".iam-brand-top span")).toHaveText("星辰身份中心");
  await expect(guest.locator(".iam-brand-foot")).toContainText("© 2026 星辰科技");
  expect((await guest.evaluate(() =>
    document.documentElement.style.getPropertyValue("--brand-primary").trim())).toLowerCase()).toBe("#ff0000");
});

test("品牌登录开关发布后控制托管页注册入口", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#branding");

  const guest = await context.newPage();
  await openPages(guest, backend);
  await expect(guest.getByRole("button", { name: "注册账号" })).toBeVisible();

  await admin.getByLabel("显示注册入口").uncheck();
  await admin.getByRole("button", { name: "保存草稿" }).click();
  await admin.getByRole("button", { name: "发布", exact: true }).click();
  await admin.getByRole("dialog", { name: "发布" }).getByRole("button", { name: "确认" }).click();
  await expect(admin.locator(".notice", { hasText: "发布品牌成功" })).toBeVisible();

  await guest.reload();
  await expect(guest.getByRole("button", { name: "注册账号" })).toHaveCount(0);
  await expect(guest.getByRole("button", { name: "忘记密码" })).toBeVisible();
});
