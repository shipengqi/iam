import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("管理员重发验证邮件并确认邮箱，成功后刷新验证状态", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 const detail = page.locator(".user-detail");
 await expect(detail).toContainText("未验证");
 await page.getByRole("button", { name: "重发验证邮件", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/users/u-alice/email-verification/resend")).toBe(true);
 await page.getByRole("button", { name: "标记邮箱已验证", exact: true }).click();
 const confirm = page.getByRole("dialog", { name: "标记邮箱已验证" });
 await expect(confirm).toContainText("alice@example.com");
 await confirm.getByRole("button", { name: "确认" }).click();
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
 await page.getByRole("button", { name: "标记邮箱已验证", exact: true }).click();
 await page.getByRole("dialog", { name: "标记邮箱已验证" }).getByRole("button", { name: "确认" }).click();
 await expect(page.locator(".notice")).toContainText("标记邮箱已验证失败");
 await expect(page.locator(".user-detail")).toContainText("未验证");
 await page.getByRole("button", { name: "解锁", exact: true }).click();
 await expect(page.locator(".notice")).toContainText("解锁失败");
 await expect(page.getByRole("button", { name: "解锁", exact: true })).toBeEnabled();
});

test("强制下线经二次确认，删除用户必须原样输入用户名", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 await page.locator(".row", { hasText: "Alice" }).first().click();
 const detail = page.locator(".user-detail");

 await detail.getByRole("button", { name: "强制下线", exact: true }).click();
 const logout = page.getByRole("dialog", { name: "强制下线" });
 await expect(logout).toContainText("Alice");
 await logout.getByRole("button", { name: "确认" }).click();
 expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/users/u-alice/logout-all")).toBe(true);

 await detail.getByRole("button", { name: "删除用户", exact: true }).click();
 const remove = page.getByRole("dialog", { name: "删除用户" });
 const confirm = remove.getByRole("button", { name: "确认" });
 const prompt = remove.getByLabel("请输入「Alice」以确认");
 await expect(confirm).toBeDisabled();
 await prompt.fill("Ali");
 await expect(confirm).toBeDisabled();
 await prompt.fill("Alice");
 await expect(confirm).toBeEnabled();
 await confirm.click();
 expect(mock.requests.some((r) => r.method === "DELETE" && r.path === "/api/v1/users/u-alice")).toBe(true);
});

test("用户资料可编辑姓名与手机号，成功后列表和详情刷新", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 await page.locator(".user-detail").getByRole("button", { name: "编辑用户", exact: true }).click();
 const dialog = page.getByRole("dialog", { name: "编辑用户 · Alice" });

 await dialog.getByLabel("姓名").fill("Alice Chen");
 await dialog.getByRole("button", { name: "保存基本资料", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "PATCH" && r.path === "/api/v1/users/u-alice" && (r.body as Record<string, unknown>)?.display_name === "Alice Chen")).toBe(true);

 await dialog.getByLabel("手机号").fill("13900000000");
 await dialog.getByRole("button", { name: "保存手机号", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "PATCH" && r.path === "/api/v1/users/u-alice/phone" && (r.body as Record<string, unknown>)?.phone === "13900000000")).toBe(true);

 await dialog.getByRole("button", { name: "关闭", exact: true }).click();
 await expect(page.locator(".row", { hasText: "Alice Chen" })).toContainText("u-alice");
 await expect(page.locator(".user-detail")).toContainText("13900000000");
});

test("改绑邮箱清空验证状态并允许重发验证邮件", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 await page.locator(".user-detail").getByRole("button", { name: "编辑用户", exact: true }).click();
 const dialog = page.getByRole("dialog", { name: "编辑用户 · Alice" });
 await expect(dialog).toContainText("清空邮箱验证状态");

 await dialog.getByLabel("邮箱").fill("alice.new@example.com");
 await dialog.getByRole("button", { name: "保存邮箱", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "PATCH" && r.path === "/api/v1/users/u-alice/email" && (r.body as Record<string, unknown>)?.email === "alice.new@example.com")).toBe(true);

 await dialog.getByRole("button", { name: "关闭", exact: true }).click();
 await expect(page.locator(".user-detail")).toContainText("alice.new@example.com");
 await expect(page.locator(".user-detail")).toContainText("未验证");
 await expect(page.getByRole("button", { name: "重发验证邮件", exact: true })).toBeEnabled();
});

test("组织归属按选择顺序全量替换", async ({ page }) => {
 const mock = await mockConsole(page);
 await gotoConsole(page, "#users");
 await page.locator(".user-detail").getByRole("button", { name: "编辑用户", exact: true }).click();
 const dialog = page.getByRole("dialog", { name: "编辑用户 · Alice" });
 await expect(dialog).toContainText("第一项为主组织");

 // 回归：form-grid 的 input { width: 100% } 曾把 checkbox 拉宽，挤压组织名并让勾选框错位。
 const orgLabel = dialog.locator(".org-multi-options label", { hasText: "算法组" });
 const checkbox = await orgLabel.locator("input").boundingBox();
 expect(checkbox).not.toBeNull();
 expect(checkbox!.width).toBeLessThan(20);
 const orgName = await orgLabel.locator("span").boundingBox();
 expect(orgName).not.toBeNull();
 expect(orgName!.height).toBeLessThan(24);
 expect(orgName!.width).toBeGreaterThan(30);

 await dialog.getByLabel("算法组").check();
 await dialog.getByRole("button", { name: "保存组织归属", exact: true }).click();
 await expect.poll(() => mock.requests.some((r) => r.method === "PUT" && r.path === "/api/v1/users/u-alice/orgs" && JSON.stringify((r.body as Record<string, unknown>)?.org_ids) === JSON.stringify(["o-root", "o-child"]))).toBe(true);

 await dialog.getByRole("button", { name: "关闭", exact: true }).click();
 await expect(page.locator(".user-detail")).toContainText("研发中心 / 算法组");
});

test("用户资料编辑的客户端校验与服务端失败都不提交成功状态", async ({ page }) => {
 const mock = await mockConsole(page, { fail: ["/api/v1/users/u-alice"] });
 await gotoConsole(page, "#users");
 await page.locator(".user-detail").getByRole("button", { name: "编辑用户", exact: true }).click();
 const dialog = page.getByRole("dialog", { name: "编辑用户 · Alice" });

 await dialog.getByLabel("姓名").fill("   ");
 await dialog.getByRole("button", { name: "保存基本资料", exact: true }).click();
 await expect(dialog.getByRole("alert")).toContainText("姓名不能为空");
 expect(mock.requests.some((r) => r.method === "PATCH" && r.path === "/api/v1/users/u-alice")).toBe(false);

 await dialog.getByLabel("姓名").fill("Alice Chen");
 await dialog.getByRole("button", { name: "保存基本资料", exact: true }).click();
 await expect(dialog.getByRole("alert")).toContainText("注入失败");
 await expect(dialog.getByLabel("姓名")).toHaveValue("Alice Chen");
});
