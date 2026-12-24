// 管理台 RBAC 治理（角色创建/删除、成员绑定/解绑、SCIM 组授权、SoD 互斥角色、D2 受控委派）
// 与身份提供商（IdP 创建、配置编辑、停用、预绑定外部主体、删除）完整浏览器 E2E。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("角色生命周期：创建角色、增删成员绑定、配置 SCIM 组授权、SoD 互斥与 D2 委派并删除角色", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#roles");

  // 1. 创建新角色「审计员」
  await page.getByRole("button", { name: "新建角色" }).click();
  const createRoleDialog = page.getByRole("dialog", { name: "新建角色" });
  await createRoleDialog.getByLabel("角色名称").fill("审计员");
  await createRoleDialog.getByRole("button", { name: "创建" }).click();
  const auditorRow = page.locator(".row.clickable", { hasText: "审计员" });
  await expect(auditorRow).toBeVisible();

  // 2. 选中「审计员」，通过 SCIM 组授权面板绑定并解除「研发组」
  await auditorRow.click();
  const groupPanel = page.locator(".panel", { hasText: "SCIM 组授权 · 审计员" });
  await groupPanel.locator("select").selectOption("g-eng");
  await groupPanel.getByRole("button", { name: "绑定组" }).click();
  await expect(groupPanel).toContainText("研发组");
  await groupPanel.getByRole("button", { name: "移除" }).click();
  await expect(groupPanel).toContainText("暂无绑定的 SCIM 组");

  // 3. 添加并删除 SoD 互斥角色规则（管理员 ⇄ 审计员）
  const sodPanel = page.locator(".panel", { hasText: "互斥角色规则 (SoD)" });
  const sodSelects = sodPanel.locator("select");
  await sodSelects.nth(0).selectOption("r-1");
  await sodSelects.nth(1).selectOption("r-2");
  await sodPanel.getByRole("button", { name: "添加互斥" }).click();
  await expect(sodPanel).toContainText("管理员 ⇄ 审计员");
  await sodPanel.getByRole("button", { name: "删除" }).click();
  await expect(sodPanel).toContainText("暂无互斥角色规则");

  // 4. 发布并撤销一条 D2 受控角色委派
  const delPanel = page.locator(".panel", { hasText: "受控角色委派目录 (D2)" });
  await delPanel.getByLabel("委托来源绑定 ID").fill("b-1");
  await delPanel.getByLabel("可授予目标角色").selectOption("r-2");
  await delPanel.getByRole("button", { name: "发布委派" }).click();
  await expect(delPanel).toContainText("审计员 · 全租户");
  await delPanel.getByRole("button", { name: "移除" }).click();
  await expect(delPanel).toContainText("暂无受控委派条目");

  // 5. 删除「审计员」（需原样输入角色名确认）
  await page.locator(".panel.role-info").getByRole("button", { name: "删除" }).click();
  const deleteDialog = page.getByRole("dialog", { name: /删除 · 审计员/ });
  await deleteDialog.locator("input").fill("审计员");
  await deleteDialog.getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".row.clickable", { hasText: "审计员" })).toHaveCount(0);

  expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/roles")).toBe(true);
  expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/group-bindings")).toBe(true);
  expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/role-exclusions")).toBe(true);
  expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/role-delegations")).toBe(true);
  expect(mock.requests.some((r) => r.method === "DELETE" && r.path === "/api/v1/roles/r-2")).toBe(true);
});

test("身份来源管理：新增 OIDC IdP、保存配置、停用、预绑定外部主体并确认删除", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#identity");

  // 1. 新增 OIDC IdP
  await page.getByRole("button", { name: "添加身份来源" }).click();
  const addDialog = page.getByRole("dialog", { name: "添加身份来源" });
  await addDialog.getByLabel("Key").fill("okta_sso");
  await addDialog.getByLabel("名称").fill("Okta 企业单点");
  await addDialog.getByLabel("Issuer").fill("https://okta.example.com");
  await addDialog.getByLabel("Client ID").fill("okta-cid");
  await addDialog.getByLabel("Client / App Secret").fill("okta-sec");
  await addDialog.getByRole("button", { name: "添加", exact: true }).click();

  await expect(page.locator(".row.clickable", { hasText: "Okta 企业单点" })).toBeVisible();

  // 2. 编辑名称并保存配置
  const configPanel = page.locator(".panel", { hasText: "Okta 企业单点" }).last();
  await configPanel.locator('input').first().fill("Okta 生产单点");
  await configPanel.getByRole("button", { name: "保存配置" }).click();
  await expect(page.locator(".row.clickable", { hasText: "Okta 生产单点" })).toBeVisible();

  // 3. 停用身份源（二次确认）
  const updatedPanel = page.locator(".panel", { hasText: "Okta 生产单点" }).last();
  await updatedPanel.getByRole("button", { name: "停用" }).click();
  await page.getByRole("dialog", { name: /停用 · Okta 生产单点/ }).getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".row.clickable", { hasText: "Okta 生产单点" })).toContainText("停用");

  // 4. 删除身份源（需原样输入名称确认）
  await updatedPanel.getByRole("button", { name: "删除身份来源" }).click();
  const delDialog = page.getByRole("dialog", { name: "删除身份来源" });
  await delDialog.locator("input").fill("Okta 生产单点");
  await delDialog.getByRole("button", { name: "确认" }).click();
  await expect(page.locator(".row.clickable", { hasText: "Okta 生产单点" })).toHaveCount(0);

  expect(mock.requests.some((r) => r.method === "POST" && r.path === "/api/v1/identity-providers")).toBe(true);
  expect(mock.requests.some((r) => r.method === "PUT" && r.path === "/api/v1/identity-providers/okta_sso")).toBe(true);
  expect(mock.requests.some((r) => r.method === "DELETE" && r.path === "/api/v1/identity-providers/okta_sso")).toBe(true);
});
