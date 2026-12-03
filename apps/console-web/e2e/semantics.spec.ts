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
