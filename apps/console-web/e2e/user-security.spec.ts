import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("管理员重发验证邮件并确认邮箱，成功后刷新验证状态", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 const detail = page.locator(".user-detail");
 await expect(detail).toContainText("未验证");
 await page.getByRole("button", { name: "重发验证邮件", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/users/u-alice/email-verification/resend")).toBe(true);
 page.once("dialog", (dialog) => dialog.accept());
 await page.getByRole("button", { name: "标记邮箱已验证", exact: true }).click();
 await expect(detail.locator(".field-row", { hasText: "邮箱验证状态" })).toContainText("已验证");
 expect(mock.requests.find((r) => r.path.endsWith("email-verification/confirm"))?.body).toEqual({ email: mock.state.users.find((u) => u.id === "u-alice")?.email });
 await expect(page.getByRole("button", { name: "标记邮箱已验证", exact: true })).toBeDisabled();
});

test("真实锁定状态展示并可解锁，成功后重新读取状态", async ({ page }) => {
 const mock = await mockConsole(page);
 mock.state.users.find((u) => u.id === "u-alice")!.locked_until = new Date(Date.now() + 3600000).toISOString();
 await gotoConsole(page, "#users");
 await expect(page.locator(".row", { hasText: "Alice" })).toContainText("锁定至");
 await page.getByRole("button", { name: "解锁", exact: true }).click();
 await expect(page.locator(".user-detail")).toContainText("未锁定");
 await expect(page.getByRole("button", { name: "解锁", exact: true })).toBeDisabled();
 expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/users/u-alice/unlock")).toBe(true);
});

test("邮箱确认与解锁失败保留状态，不显示成功", async ({ page }) => {
 const mock = await mockConsole(page, { fail: ["/api/v1/users/u-alice/email-verification/confirm", "/api/v1/users/u-alice/unlock"] });
 mock.state.users.find((u) => u.id === "u-alice")!.locked_until = new Date(Date.now() + 3600000).toISOString();
 await gotoConsole(page, "#users");
 page.once("dialog", (dialog) => dialog.accept());
 await page.getByRole("button", { name: "标记邮箱已验证", exact: true }).click();
 await expect(page.locator(".notice")).toContainText("标记邮箱已验证失败");
 await expect(page.locator(".user-detail")).toContainText("未验证");
 await page.getByRole("button", { name: "解锁", exact: true }).click();
 await expect(page.locator(".notice")).toContainText("解锁失败");
 await expect(page.getByRole("button", { name: "解锁", exact: true })).toBeEnabled();
});
