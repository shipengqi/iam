// 页面语义：作用域只含直接归属、切页清空 scope、localOnly 入口禁用。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("组织作用域只显示直接归属成员，切换页面后清空作用域", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#users");
  await expect(page.getByText("仅显示直接归属所选组织的用户；子组织成员请从左侧选择。")).toBeVisible();

  const rail = page.locator(".scope-rail");
  await rail.getByRole("button", { name: /研发中心/ }).click();
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
  await expect(page.locator(".row", { hasText: "Bob" })).toHaveCount(0);

  await rail.getByRole("button", { name: /算法组/ }).click();
  await expect(page.locator(".row", { hasText: "Bob" })).toBeVisible();
  await expect(page.locator(".row", { hasText: "Alice" })).toHaveCount(0);

  await page.locator(".console-nav a", { hasText: "概览" }).click();
  await page.locator(".console-nav a", { hasText: "用户" }).click();
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
  await expect(page.locator(".row", { hasText: "Bob" })).toBeVisible();
});

test("卡片之间保留间距，暂不可用文案在面板内有内边距", async ({ page }) => {
  await mockConsole(page, { fail: ["/api/v1/users"] });
  await gotoConsole(page, "#users");

  const errorBox = await page.locator(".panel", { hasText: "无法加载用户" }).boundingBox();
  const splitBox = await page.locator(".split").boundingBox();
  expect(splitBox!.y - (errorBox!.y + errorBox!.height)).toBeGreaterThanOrEqual(10);

  await page.locator(".console-nav a", { hasText: "概览" }).click();
  const overviewBox = await page.locator(".panel", { hasText: "无法加载用户" }).boundingBox();
  const metricsBox = await page.locator(".metrics").boundingBox();
  expect(metricsBox!.y - (overviewBox!.y + overviewBox!.height)).toBeGreaterThanOrEqual(10);

  await page.locator(".console-nav a", { hasText: "品牌" }).click();
  const paddingLeft = await page.locator(".panel-body").evaluate((el) => getComputedStyle(el).paddingLeft);
  expect(parseInt(paddingLeft, 10)).toBeGreaterThanOrEqual(12);
});

test("退出登录位于右上角管理员菜单，连接设置弹窗不再提供退出", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);

  const userChip = page.locator(".console-user-chip");
  await expect(userChip).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "退出登录" })).toHaveCount(0);
  await userChip.click();
  await expect(page.getByRole("menuitem", { name: "退出登录" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem", { name: "退出登录" })).toHaveCount(0);

  await page.locator(".console-chip").first().click();
  const dialog = page.getByRole("dialog", { name: "已登录 IAM" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "退出登录" })).toHaveCount(0);
});

test("localOnly 功能入口一律禁用并标注暂不可用", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);

  await page.locator(".console-nav a", { hasText: "角色" }).click();
  await expect(page.locator(".role-members select")).toBeDisabled();
  await expect(page.locator(".role-members", { hasText: "暂不可用" })).toBeVisible();

  await page.locator(".console-nav a", { hasText: "身份来源" }).click();
  await expect(page.getByRole("button", { name: "测试连接（暂不可用）" })).toBeDisabled();

  await page.locator(".console-nav a", { hasText: "集成" }).click();
  await expect(page.getByRole("button", { name: "添加 Webhook（暂不可用）" })).toBeDisabled();

  await page.locator(".console-nav a", { hasText: "审计" }).click();
  await expect(page.getByRole("button", { name: "导出（暂不可用）" })).toBeDisabled();
});
