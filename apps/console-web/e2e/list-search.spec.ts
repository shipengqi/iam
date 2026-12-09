// 列表统一交互回归：主数据搜索下推服务端，配置列表本地过滤。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

function queryOf(search: string | undefined): URLSearchParams {
  return new URLSearchParams((search ?? "").replace(/^\?/, ""));
}

test("用户列表把搜索与状态过滤下推服务端，并只展示命中行", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#users");

  await page.getByRole("searchbox", { name: "搜索姓名或邮箱" }).fill("Bob");
  await page.getByRole("button", { name: "筛选" }).click();

  await expect(page.locator(".list-scroll .row", { hasText: "Bob" })).toBeVisible();
  await expect(page.locator(".list-scroll .row", { hasText: "Alice" })).toHaveCount(0);
  const searched = mock.requests.find((request) =>
    request.method === "GET" && request.path === "/api/v1/users" && queryOf(request.query).get("q") === "Bob");
  expect(searched).toBeDefined();

  await page.getByRole("button", { name: "已停用", exact: true }).click();
  const statusFiltered = mock.requests.find((request) =>
    request.method === "GET" && request.path === "/api/v1/users" && queryOf(request.query).get("status") === "disabled");
  expect(statusFiltered).toBeDefined();
  expect(queryOf(statusFiltered?.query).get("q")).toBe("Bob");
  await expect(page.locator(".list-scroll .row", { hasText: "Bob" })).toBeVisible();
});

test("角色权限目录搜索走服务端分页，不把未命中的权限点混进结果", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#roles");
  const panel = page.locator(".role-permissions");

  await panel.getByRole("searchbox", { name: "搜索" }).fill("write");
  await panel.getByRole("button", { name: "筛选" }).click();

  await expect(panel.locator('input[aria-label="users:write"]')).toBeVisible();
  await expect(panel.locator('input[aria-label="users:read"]')).toHaveCount(0);
  const searched = mock.requests.find((request) =>
    request.method === "GET" && request.path === "/api/v1/permissions" && queryOf(request.query).get("q") === "write");
  expect(searched).toBeDefined();
  expect(queryOf(searched?.query).get("limit")).toBe("50");
});

test("组织树搜索下推服务端，并只渲染命中组织", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#orgs");

  await page.getByRole("searchbox", { name: "搜索组织名称或 Code" }).fill("算法");
  await page.getByRole("button", { name: "筛选" }).click();

  await expect(page.locator(".scope-rail")).toContainText("算法组");
  await expect(page.locator(".scope-rail")).not.toContainText("研发中心");
  const searched = mock.requests.find((request) =>
    request.method === "GET" && request.path === "/api/v1/orgs" && queryOf(request.query).get("q") === "算法");
  expect(searched).toBeDefined();
});

test("应用列表本地搜索只改展示，不重复请求后端", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");
  const search = page.getByRole("searchbox", { name: "搜索应用名称、Client ID 或回调地址" });

  await expect(page.locator(".row.c5a", { hasText: "Demo" })).toBeVisible();
  const before = mock.requests.filter((request) => request.method === "GET" && request.path === "/api/v1/apps").length;

  await search.fill("Demo");
  await expect(page.locator(".row.c5a", { hasText: "Demo" })).toBeVisible();
  await search.fill("missing");
  await expect(page.getByText("没有匹配的记录")).toBeVisible();

  const after = mock.requests.filter((request) => request.method === "GET" && request.path === "/api/v1/apps").length;
  expect(after).toBe(before);
});
