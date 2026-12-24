// 跨应用契约 e2e：在管理台编辑应用级品牌，草稿阶段托管页（?client_id=demo）不泄露，
// 发布后立即在对应应用的托管登录页生效，且不污染其他应用或默认租户品牌。
import { expect, test, type Page } from "@playwright/test";
import { gotoConsole } from "../e2e/fixtures";
import { createSharedBackend } from "./shared-backend";

const PAGES_BASE = "http://127.0.0.1:4181";

async function openAppLogin(page: Page, backend: ReturnType<typeof createSharedBackend>, clientID?: string) {
  await backend.mountPages(page, PAGES_BASE);
  const query = clientID ? `?client_id=${encodeURIComponent(clientID)}` : "";
  await page.goto(`${PAGES_BASE}/login${query}`);
  await page.locator(".iam-brand-top span").waitFor();
}

test("应用级品牌草稿不生效，发布后仅对目标 client_id 的托管登录页生效", async ({ context }) => {
  const backend = createSharedBackend();
  const admin = await context.newPage();
  await backend.mountConsole(admin);
  await gotoConsole(admin, "#apps");

  const demoGuest = await context.newPage();
  await openAppLogin(demoGuest, backend, "demo");
  await expect(demoGuest.locator(".iam-brand-top span")).toHaveText("Acme Corp");

  // 1. 打开 Demo 应用的品牌弹窗，保存草稿（尚未发布）
  await admin.locator(".row", { hasText: "Demo" }).last().getByRole("button", { name: "应用品牌" }).click();
  const dialog = admin.getByRole("dialog", { name: /应用品牌 · Demo/ });
  await dialog.getByLabel("产品名称").fill("Demo 专属认证");
  await dialog.getByLabel("主色（#RRGGBB）").fill("#0f766e");
  await dialog.getByRole("button", { name: "保存设置" }).click();
  await expect(dialog).toContainText("应用专属品牌");

  // 草稿不能泄露给托管页
  await demoGuest.reload();
  await expect(demoGuest.locator(".iam-brand-top span")).toHaveText("Acme Corp");

  // 2. 二次确认发布应用品牌
  await dialog.getByRole("button", { name: "发布设置" }).click();
  await admin.getByRole("dialog", { name: "发布设置" }).getByRole("button", { name: "确认" }).click();
  await expect(dialog).toContainText("已发布");

  // 目标 client_id=demo 立即切换到新品牌名称与主色
  await demoGuest.reload();
  await expect(demoGuest.locator(".iam-brand-top span")).toHaveText("Demo 专属认证");
  expect((await demoGuest.evaluate(() =>
    document.documentElement.style.getPropertyValue("--brand-primary").trim())).toLowerCase()).toBe("#0f766e");

  // 3. 其他未配置覆盖的 client_id 仍沿用租户默认品牌，互不污染
  const otherGuest = await context.newPage();
  await openAppLogin(otherGuest, backend, "other-app");
  await expect(otherGuest.locator(".iam-brand-top span")).toHaveText("Acme Corp");
});
