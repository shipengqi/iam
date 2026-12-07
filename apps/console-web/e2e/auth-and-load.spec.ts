// 启动认证与读取生命周期：未登录跳转、回调校验、来源标识、逐集合错误与定向重试。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("未登录时跳转到托管登录页并带完整 PKCE 参数", async ({ page }) => {
  await mockConsole(page, { authenticated: false });
  await page.goto("/");
  await page.waitForURL(/\/mock-login\/login/);
  const url = new URL(page.url());
  expect(url.searchParams.get("tenant_id")).toBe("t-bootstrap");
  expect(url.searchParams.get("client_id")).toBe("console");
  expect(url.searchParams.get("resource")).toBe("iam-admin");
  expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  expect(url.searchParams.get("code_challenge")).toBeTruthy();
  expect(url.searchParams.get("state")).toBeTruthy();
  await expect(page.getByRole("heading", { name: "mock login" })).toBeVisible();
});

test("授权回调 state 不匹配时停在失败页，不挂载管理台", async ({ page }) => {
  await mockConsole(page, { authenticated: false });
  await page.goto("/?code=forged&state=bad-state");
  await expect(page.getByRole("alert")).toContainText("登录失败");
  await expect(page.getByRole("alert")).toContainText("state 不匹配或会话已过期");
  await expect(page.getByRole("button", { name: "重新登录" })).toBeVisible();
  await expect(page.locator(".console-nav")).toHaveCount(0);
});

test("已登录时加载真实集合，且不可用集合不冒充 live 数据", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);
  await expect(page.locator(".console-mark")).toHaveAttribute("src", "/favicon.svg");
  await expect(page.locator(".console-chip", { hasText: "t-bootstrap" })).toBeVisible();
  // 集合是异步加载的：用可重试断言等待每个 metric 收敛，避免 allTextContents 读到加载前快照。
  await expect(page.locator(".metric").filter({ hasText: "用户" })).toContainText("2");
  await expect(page.locator(".metric").filter({ hasText: "组织" })).toContainText("2");
  await expect(page.locator(".metric").filter({ hasText: "应用" })).toContainText("1");
  // 待处理来自真实聚合端点：指标是两类待办的总条数（2+1），不是类别数。
  await expect(page.locator(".metric").filter({ hasText: "待处理" })).toContainText("3");

  // 最近活动已接真实审计端点：面板列出审计行，不再是「暂无数据」。
  const activityPanel = page.locator(".panel", { hasText: "最近活动" });
  await expect(activityPanel.locator(".activity")).toHaveCount(2);
  await expect(activityPanel).toContainText("login");
  await expect(activityPanel).not.toContainText("暂无数据");

  // 待处理列出按 kind 派生的本地化文案；「查看」按钮走站内导航。
  const pendingPanel = page.locator(".panel", { hasText: "待处理" });
  await expect(pendingPanel.locator(".card-line")).toHaveCount(2);
  await expect(pendingPanel).toContainText("账号删除请求待处理：2 个");
  await expect(pendingPanel).toContainText("认证器待确认：1 个");
  await pendingPanel.getByRole("button", { name: "查看" }).first().click();
  await expect(page.locator(".console-nav a", { hasText: "用户" })).toHaveAttribute("aria-current", "page");
});

test("单个集合失败时只标记自己，重试只恢复该集合", async ({ page }) => {
  const mock = await mockConsole(page, { fail: ["/api/v1/users"] });
  await gotoConsole(page);
  await expect(page.getByText("无法加载用户")).toBeVisible();
  const metrics = await page.locator(".metric").allTextContents();
  expect(metrics.find((text) => text.includes("用户"))).toContain("暂无数据");
  expect(metrics.find((text) => text.includes("组织"))).toContain("2");

  const before = mock.requests.filter((request) => request.path === "/api/v1/users").length;
  mock.clearFail("/api/v1/users");
  await page.getByRole("button", { name: "重试" }).click();
  await expect(page.getByText("无法加载用户")).toHaveCount(0);
  expect(mock.requests.filter((request) => request.path === "/api/v1/users").length).toBeGreaterThan(before);

  await page.locator(".console-nav a", { hasText: "用户" }).click();
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
});
