// 写路径：参数映射、写后失效重载、权限草稿提交、一次性凭据与失败 notice。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole, type RecordedRequest } from "./fixtures";

function bodyOf(request: RecordedRequest | undefined): Record<string, unknown> {
  return request?.body && typeof request.body === "object" && !Array.isArray(request.body)
    ? request.body as Record<string, unknown>
    : {};
}

test("创建用户写后重载列表，停用账号经二次确认后发送 suspended", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#users");
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();

  await page.getByRole("button", { name: "创建用户" }).click();
  const dialog = page.getByRole("dialog", { name: "创建用户" });
  await dialog.getByLabel("姓名").fill("Carol");
  await dialog.getByLabel("用户名").fill("carol");
  await dialog.getByLabel("邮箱").fill("carol@example.com");
  await dialog.getByLabel("初始密码").fill("Str0ng!Pass");
  await dialog.getByRole("button", { name: "创建" }).click();

  await expect(dialog).toHaveCount(0);
  await expect(page.locator(".row", { hasText: "Carol" })).toBeVisible();
  const created = mock.requests.find((request) => request.method === "POST" && request.path === "/api/v1/users");
  expect(bodyOf(created)).toMatchObject({
    username: "carol", display_name: "Carol", email: "carol@example.com",
  });
  await expect(page.locator(".notice", { hasText: "创建用户成功" })).toBeVisible();

  await page.locator(".row", { hasText: "Alice" }).first().click();
  await page.getByRole("button", { name: "停用账号" }).click();
  const confirm = page.getByRole("dialog", { name: "停用账号" });
  await expect(confirm).toContainText("Alice");
  await expect(confirm).toContainText("停用账号");
  await confirm.getByRole("button", { name: "取消" }).click();
  expect(mock.requests.some((request) => request.path === "/api/v1/users/u-alice/status")).toBe(false);

  await page.getByRole("button", { name: "停用账号" }).click();
  await page.getByRole("dialog", { name: "停用账号" }).getByRole("button", { name: "确认" }).click();
  const status = mock.requests.find((request) => request.method === "PATCH" && request.path === "/api/v1/users/u-alice/status");
  expect(bodyOf(status)).toEqual({ status: "suspended" });
  await expect(page.locator(".row", { hasText: "Alice" })).toContainText("已停用");
});

test("角色权限勾选只改草稿，保存才原子替换权限集合", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#roles");
  const panel = page.locator(".role-permissions");
  const read = panel.locator('input[aria-label="users:read"]');
  const write = panel.locator('input[aria-label="users:write"]');
  await expect(read).toBeChecked();
  await expect(write).not.toBeChecked();

  await write.check();
  await read.uncheck();
  const writesBeforeSave = mock.requests.filter((request) =>
    ["POST", "PUT", "PATCH", "DELETE"].includes(request.method) && request.path.startsWith("/api/v1/roles/"));
  expect(writesBeforeSave).toEqual([]);

  await panel.getByRole("button", { name: "保存权限" }).click();
  await expect.poll(() => mock.requests.some((request) =>
    request.method === "PUT" && request.path === "/api/v1/roles/r-1/permissions")).toBe(true);
  const saved = mock.requests.find((request) =>
    request.method === "PUT" && request.path === "/api/v1/roles/r-1/permissions");
  expect(bodyOf(saved)).toEqual({
    current_permission_ids: ["p-read"],
    permission_ids: ["p-write"],
  });
  expect(mock.requests.filter((request) =>
    ["POST", "DELETE"].includes(request.method) && request.path.startsWith("/api/v1/roles/"))).toEqual([]);

  await expect(write).toBeChecked();
  await expect(read).not.toBeChecked();
});

test("角色信息编辑提交完整字段并在保存后刷新展示", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#roles");
  const info = page.locator(".role-info");
  await expect(info).toContainText("管理员");

  await info.getByRole("button", { name: "编辑" }).click();
  const dialog = page.getByRole("dialog", { name: "编辑角色信息" });
  await dialog.getByLabel("角色名称").fill("高级管理员");
  await dialog.getByLabel("描述").fill("更新后的说明");
  await dialog.getByRole("button", { name: "保存" }).click();

  await expect(dialog).toHaveCount(0);
  const patched = mock.requests.find((request) =>
    request.method === "PATCH" && request.path === "/api/v1/roles/r-1");
  expect(bodyOf(patched)).toEqual({
    code: "admin", name: "高级管理员", description: "更新后的说明", parent_id: "", scope_type: "tenant",
  });
  await expect(page.locator(".role-info")).toContainText("高级管理员");
});

test("SCIM Token 明文只在创建后展示一次，关闭即清空", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#integrations");
  await page.getByRole("button", { name: "创建 Token" }).click();
  const createDialog = page.getByRole("dialog", { name: "创建 SCIM Token" });
  await createDialog.getByLabel("名称").fill("hr-sync");
  await createDialog.getByRole("button", { name: "创建" }).click();

  const credential = page.getByRole("dialog", { name: "SCIM Token" });
  await expect(credential.locator(".credential-plain")).toHaveText("plain-t-1-secret");
  await credential.getByRole("button", { name: "取消" }).click();
  await expect(credential).toHaveCount(0);
  await expect(page.getByText("plain-t-1-secret")).toHaveCount(0);
  expect(mock.requests.some((request) => request.method === "POST" && request.path === "/api/v1/scim-tokens")).toBe(true);
});

test("Webhook 创建、启停与删除走真实 admin API", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#integrations");
  await expect(page.locator(".row", { hasText: "hooks.example.com/iam" })).toBeVisible();

  await page.getByRole("button", { name: "添加 Webhook" }).click();
  const dialog = page.getByRole("dialog", { name: "创建 Webhook" });
  await dialog.getByLabel("回调地址").fill("https://hooks.example.com/new");
  await dialog.getByRole("checkbox", { name: /测试投递/ }).check();
  await dialog.getByRole("button", { name: "创建" }).click();

  await expect(dialog).toHaveCount(0);
  const row = page.locator(".row", { hasText: "hooks.example.com/new" });
  await expect(row).toBeVisible();
  const created = mock.requests.find((request) => request.method === "POST" && request.path === "/api/v1/webhooks");
  expect(bodyOf(created)).toMatchObject({
    url: "https://hooks.example.com/new",
    events: ["user.changed", "webhook.deliver"],
    status: "active",
  });

  await row.getByRole("button", { name: "停用" }).click();
  await expect.poll(() => mock.requests.some((request) =>
    request.method === "PUT" &&
    request.path === "/api/v1/webhooks/wh-2" &&
    bodyOf(request).status === "inactive")).toBe(true);
  await expect(row).toContainText("已停用");

  await row.getByRole("button", { name: "删除" }).click();
  const confirm = page.getByRole("dialog", { name: /删除/ });
  await confirm.getByLabel(/请输入/).fill("https://hooks.example.com/new");
  await confirm.getByRole("button", { name: "确认" }).click();
  await expect(row).toHaveCount(0);
  expect(mock.requests.some((request) => request.method === "DELETE" && request.path === "/api/v1/webhooks/wh-2")).toBe(true);
});

test("新建组织：中文名生成拼音建议值，可编辑，提交值与展示一致", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#orgs");
  await page.getByRole("button", { name: "新建组织" }).first().click();
  const dialog = page.getByRole("dialog", { name: "新建组织" });

  await dialog.getByLabel("组织名称").fill("算法团队");
  const codeInput = dialog.getByLabel("标识 code（必填）");
  await expect(codeInput).toHaveValue("suan-fa-tuan-dui");
  await expect(dialog).toContainText("最终提交 code：suan-fa-tuan-dui");

  await codeInput.fill("algo-team");
  await expect(dialog).toContainText("最终提交 code：algo-team");
  await dialog.getByRole("button", { name: "创建" }).click();

  await expect(dialog).toHaveCount(0);
  const created = mock.requests.find((request) => request.method === "POST" && request.path === "/api/v1/orgs");
  expect(bodyOf(created)).toMatchObject({ name: "算法团队", code: "algo-team" });
});

test("新建组织：重复或非法 code 提前提示并禁用创建", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#orgs");
  await page.getByRole("button", { name: "新建组织" }).first().click();
  const dialog = page.getByRole("dialog", { name: "新建组织" });
  const codeInput = dialog.getByLabel("标识 code（必填）");

  await dialog.getByLabel("组织名称").fill("算法组");
  await codeInput.fill("algo");
  await expect(dialog.getByText("标识 code 已存在，请修改")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "创建" })).toBeDisabled();

  await codeInput.fill("算法组");
  await expect(dialog.getByText("code 需为 1–64 位小写字母、数字、- 或 _，且以字母或数字开头")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "创建" })).toBeDisabled();
});

test("写失败展示服务端错误文案，且不把未提交数据显示成已保存", async ({ page }) => {
  const mock = await mockConsole(page, { fail: ["/api/v1/orgs"] });
  await gotoConsole(page, "#orgs");
  await page.getByRole("button", { name: "新建组织" }).first().click();
  const dialog = page.getByRole("dialog", { name: "新建组织" });
  await dialog.getByLabel("组织名称").fill("临时组织");
  await dialog.getByRole("button", { name: "创建" }).click();

  await expect(page.locator(".notice", { hasText: "创建组织失败：注入失败" })).toBeVisible();
  expect(mock.requests.some((request) => request.method === "POST" && request.path === "/api/v1/orgs")).toBe(true);
  await expect(page.getByText("临时组织")).toHaveCount(0);
});

test("应用 OIDC 策略完整往返，客户端类型与认证方式只读", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");
  await page.getByRole("button", { name: "编辑策略" }).click();
  const dialog = page.getByRole("dialog", { name: /OIDC 策略/ });

  await expect(dialog.getByLabel("客户端类型")).toHaveValue("public");
  await expect(dialog.getByLabel("Token Endpoint 认证方式")).toHaveValue("none");
  await dialog.getByLabel("重定向 URI（每行一个）").fill("https://example.com/cb\nhttps://example.com/cb2");
  await dialog.getByLabel("Scopes（每行一个：openid / profile / email / phone）").fill("openid\nprofile\nemail");
  await dialog.getByLabel("允许的浏览器来源（每行一个，可选）").fill("https://example.com");
  await dialog.getByRole("button", { name: "保存策略" }).click();

  await expect(page.locator(".notice", { hasText: "更新应用成功" })).toBeVisible();
  const put = mock.requests.find((request) => request.method === "PATCH" && request.path === "/api/v1/apps/app-1");
  expect(bodyOf(put)).toMatchObject({
    redirect_uris: ["https://example.com/cb", "https://example.com/cb2"],
    scopes: ["openid", "profile", "email"],
    grant_types: ["authorization_code", "refresh_token"],
    resource_audiences: ["iam-userinfo"],
    allowed_origins: ["https://example.com"],
  });
  expect(bodyOf(put)).not.toHaveProperty("client_type");
  expect(bodyOf(put)).not.toHaveProperty("client_secret");
});

test("应用策略中的非法 scope 在请求前被拦截并保留草稿", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");
  await page.getByRole("button", { name: "编辑策略" }).click();
  const dialog = page.getByRole("dialog", { name: /OIDC 策略/ });
  const scopes = dialog.getByLabel("Scopes（每行一个：openid / profile / email / phone）");
  await scopes.fill("openid\nadmin");
  await dialog.getByRole("button", { name: "保存策略" }).click();

  await expect(dialog.getByRole("alert")).toContainText("scope");
  await expect(scopes).toHaveValue("openid\nadmin");
  expect(mock.requests.some((request) => request.method === "PATCH" && request.path === "/api/v1/apps/app-1")).toBe(false);
});

test("内置应用不能删除或停用", async ({ page }) => {
  const mock = await mockConsole(page);
  const builtin = { ...mock.state.apps[0], id: "app-builtin", name: "内置控制台", client_id: "console", is_builtin: true };
  mock.state.apps.push(builtin);
  await gotoConsole(page, "#apps");

  const row = page.locator(".row", { hasText: "内置控制台" });
  await expect(row).toContainText("内置");
  await expect(row.getByRole("button", { name: "停用" })).toBeDisabled();
  await expect(row.getByRole("button", { name: "删除" })).toBeDisabled();
  expect(mock.requests.some((request) => request.path.endsWith("/api/v1/apps/app-builtin"))).toBe(false);
});

test("删除应用先二次确认，取消不发请求，确认才删除", async ({ page }) => {
  const mock = await mockConsole(page);
  await gotoConsole(page, "#apps");
  const row = page.locator(".row", { hasText: "Demo" });

  await row.getByRole("button", { name: "删除" }).click();
  const confirm = page.getByRole("dialog", { name: "删除 · Demo" });
  await expect(confirm).toContainText("Demo");
  await confirm.getByRole("button", { name: "取消" }).click();
  await expect(row).toBeVisible();
  expect(mock.requests.some((request) => request.method === "DELETE" && request.path === "/api/v1/apps/app-1")).toBe(false);

  await row.getByRole("button", { name: "删除" }).click();
  await page.getByRole("dialog", { name: "删除 · Demo" }).getByRole("button", { name: "确认" }).click();
  await expect(row).toHaveCount(0);
  expect(mock.requests.some((request) => request.method === "DELETE" && request.path === "/api/v1/apps/app-1")).toBe(true);
});
