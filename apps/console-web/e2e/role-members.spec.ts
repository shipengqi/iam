// 角色页回归（FE-02）：切换角色必须换成员页，权限计数必须按参考数据投影。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole, seedState } from "./fixtures";
import type { ConsoleMockState } from "./fixtures";

function twoRoleState(): ConsoleMockState {
  const state = seedState();
  state.roles = [
    { id: "r-1", name: "管理员", code: "admin", description: "管理角色与成员", parent_id: "", scope_type: "tenant" },
    { id: "r-2", name: "审计员", code: "auditor", description: "只读审计", parent_id: "", scope_type: "tenant" },
  ];
  state.bindings = [
    { id: "b-1", role_id: "r-1", user_id: "u-alice", org_id: null, inherit: true, created_at: "2026-12-01T10:00:00Z" },
    { id: "b-2", role_id: "r-2", user_id: "u-bob", org_id: null, inherit: true, created_at: "2026-12-02T10:00:00Z" },
  ];
  state.grants = { "r-1": ["p-read"], "r-2": ["p-read", "p-write"] };
  return state;
}

function queryOf(search: string | undefined): URLSearchParams {
  return new URLSearchParams((search ?? "").replace(/^\?/, ""));
}

test("切换角色后成员列表按新角色重读，不再停留在首个角色", async ({ page }) => {
  const mock = await mockConsole(page, { state: twoRoleState() });
  await gotoConsole(page, "#roles");
  const members = page.locator(".role-members");

  await expect(members.locator(".row", { hasText: "Alice" })).toBeVisible();
  await expect(members.locator(".row", { hasText: "Bob" })).toHaveCount(0);

  await page.locator(".list-scroll .row", { hasText: "审计员" }).click();

  await expect(members.locator(".row", { hasText: "Bob" })).toBeVisible();
  await expect(members.locator(".row", { hasText: "Alice" })).toHaveCount(0);

  const reread = mock.requests.filter((request) =>
    request.method === "GET" && request.path === "/api/v1/role-bindings"
    && queryOf(request.query).get("role_id") === "r-2");
  expect(reread.length).toBeGreaterThan(0);
});

test("角色行的权限计数在权限目录到达后投影，不以空目录收官", async ({ page }) => {
  await mockConsole(page, { state: twoRoleState() });
  await gotoConsole(page, "#roles");

  // 首次渲染时权限目录可能还没到；修复后必须重读一次并显示真实计数。
  const admin = page.locator(".list-scroll .row", { hasText: "管理员" });
  const auditor = page.locator(".list-scroll .row", { hasText: "审计员" });
  await expect(admin.locator("span.mono").last()).toHaveText("1");
  await expect(auditor.locator("span.mono").last()).toHaveText("2");
});
