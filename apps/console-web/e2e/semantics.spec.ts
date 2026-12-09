// 页面语义：作用域只含直接归属、切页清空 scope、localOnly 入口禁用。
import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { gotoConsole, mockConsole } from "./fixtures";

test("组织作用域只显示直接归属成员，切换页面后清空作用域", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#users");
  await expect(page.getByText("仅显示直接归属所选组织的用户；子组织成员请从左侧选择。")).toBeVisible();

  // 作用域提示的文字左边应与搜索框、列表列对齐，而不是贴住 split 左侧边框。
  const hintTextLeft = await page.locator(".split-main .main-hint").evaluate((el) =>
    el.getBoundingClientRect().left + parseFloat(getComputedStyle(el).paddingLeft));
  const searchLeft = (await page.getByRole("searchbox", { name: "搜索姓名或邮箱" }).boundingBox())!.x;
  expect(Math.abs(hintTextLeft - searchLeft)).toBeLessThanOrEqual(1);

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

test("卡片之间保留间距，面板内表单有内边距", async ({ page }) => {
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
  // 品牌页的表单面板沿用统一 .panel-body 内边距，预览区不占用该选择器。
  const paddingLeft = await page.locator(".panel-body").evaluate((el) => getComputedStyle(el).paddingLeft);
  expect(parseInt(paddingLeft, 10)).toBeGreaterThanOrEqual(12);
});

test("不可逆操作提示使用带标签的常驻提示并与列表保持间距", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#permissions");

  const callout = page.getByRole("note").filter({ hasText: "权限点注册后不可编辑" });
  await expect(callout).toContainText("注意");
  const marginBottom = await callout.evaluate((el) => parseFloat(getComputedStyle(el).marginBottom));
  expect(marginBottom).toBeGreaterThanOrEqual(16);

  const panel = page.locator(".panel").filter({ has: page.locator(".row.head") });
  const calloutBox = await callout.boundingBox();
  const panelBox = await panel.boundingBox();
  expect(panelBox!.y - (calloutBox!.y + calloutBox!.height)).toBeGreaterThanOrEqual(16);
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

  // 顶栏只有一个租户芯片；它展示部署配置固定的当前租户，不是租户下拉菜单。
  await expect(page.locator(".console-chip")).toHaveCount(1);
  await expect(page.locator(".console-chip")).toHaveText(/t-bootstrap/);
  await expect(page.locator(".console-chip")).not.toContainText("▾");
  await page.locator(".console-chip").click();
  const dialog = page.getByRole("dialog", { name: "已登录 IAM" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "退出登录" })).toHaveCount(0);
  await expect(dialog.getByRole("textbox")).toHaveCount(0);
  await expect(dialog).toContainText("t-bootstrap");
  await expect(dialog).toContainText("同源 /api 代理");
  await expect(dialog).toContainText("只读");
});

test("连接配置忽略浏览器中的旧租户/API 地址覆盖", async ({ page }) => {
  await mockConsole(page);
  // 模拟历史版本留在 localStorage 的用户级配置，必须不生效。
  await page.addInitScript(() => {
    localStorage.setItem("iam_console_tenant", "t-spoofed");
    localStorage.setItem("iam_console_base", "http://spoofed.invalid");
  });
  await gotoConsole(page);

  await page.locator(".console-chip").first().click();
  const dialog = page.getByRole("dialog", { name: "已登录 IAM" });
  await expect(dialog).toContainText("t-bootstrap");
  await expect(dialog).toContainText("同源 /api 代理");
  await expect(dialog).not.toContainText("t-spoofed");
  await expect(dialog).not.toContainText("spoofed.invalid");
});

test("localOnly 功能入口保持禁用，Webhook 管理已启用", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);

  await page.locator(".console-nav a", { hasText: "身份来源" }).click();
  await expect(page.getByRole("button", { name: "测试连接（暂不可用）" })).toBeDisabled();

  await page.locator(".console-nav a", { hasText: "集成" }).click();
  await expect(page.getByRole("button", { name: "添加 Webhook" })).toBeEnabled();
});

test("审计行保留原始 action，账号事件可筛选", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#audit");

  const verifyRow = page.locator(".row.c5d", { hasText: "account.verification_requested" });
  await expect(verifyRow).toContainText("账号事件");
  await expect(verifyRow).toContainText("成功");
  await expect(verifyRow).toContainText("u-bootstrap-admin");

  await page.getByLabel("事件类型").selectOption("account");
  await page.getByRole("button", { name: "筛选" }).click();
  await expect(verifyRow).toBeVisible();
  await expect(page.locator(".row.c5d", { hasText: "登录" })).toHaveCount(0);
});

test("审计导出按当前操作者/时间过滤请求服务端 CSV 并触发下载", async ({ page }) => {
  await mockConsole(page);
  const seen: { url: URL; tenant: string }[] = [];
  const csv = "id,sequence,event_id\n1,1,e-1\n";
  await page.route(
    (url) => url.pathname === "/api/v1/audit-logs/export",
    async (route) => {
      seen.push({
        url: new URL(route.request().url()),
        tenant: route.request().headers()["x-tenant-id"] ?? "",
      });
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="audit-logs.csv"',
        },
        body: csv,
      });
    },
  );
  await gotoConsole(page, "#audit");

  await page.getByLabel("操作者").fill("u-bootstrap-admin");
  await page.getByRole("button", { name: "筛选" }).click();

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "导出 CSV" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("audit-logs.csv");
  expect(await readFile((await download.path())!, "utf8")).toBe(csv);

  // 导出必须与列表同一套服务端过滤和租户头，而不是只导出已加载的一页。
  expect(seen).toHaveLength(1);
  expect(seen[0].url.searchParams.get("actor_like")).toBe("u-bootstrap-admin");
  expect(seen[0].tenant).toBe("t-bootstrap");
  await expect(page.getByRole("button", { name: "导出 CSV" })).toBeEnabled();
});

test("主题切换是管理员左侧的图标按钮，并按三态循环", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);

  const header = page.locator(".console-header");
  const toggle = header.getByRole("button", { name: "切换主题" });
  const tenantChip = header.locator(".console-chip");
  const adminChip = page.locator(".console-user-chip");

  await expect(toggle).toBeVisible();
  await expect(toggle).toHaveText("");
  await expect(toggle.locator("svg")).toHaveCount(1);

  const [toggleBox, tenantBox, adminBox] = await Promise.all([
    toggle.boundingBox(), tenantChip.boundingBox(), adminChip.boundingBox(),
  ]);
  expect(toggleBox!.x).toBeGreaterThan(tenantBox!.x);
  expect(toggleBox!.x).toBeLessThan(adminBox!.x);

  await expect(toggle).toHaveAttribute("title", "主题：跟随系统，点击切换到浅色");
  await toggle.click();
  await expect(toggle).toHaveAttribute("title", "主题：浅色，点击切换到深色");
  await toggle.click();
  await expect(toggle).toHaveAttribute("title", "主题：深色，点击切换到跟随系统");
  await toggle.click();
  await expect(toggle).toHaveAttribute("title", "主题：跟随系统，点击切换到浅色");
});

test("审计列表高度受限，加载更多按游标追加", async ({ page }) => {
  await mockConsole(page);
  const rows = [1, 2, 3, 4].map((n) => ({
    event_id: `a-${n}`,
    created_at: `2026-12-06T12:0${n}:00.000Z`,
    action: n === 4 ? "account.verification_requested" : "login",
    actor_id: `u-${n}`,
    ip: "127.0.0.1",
    metadata: '{"outcome":"success"}',
  }));
  await page.route(
    (url) => url.pathname === "/api/v1/audit-logs",
    async (route) => {
      const cursor = Number(new URL(route.request().url()).searchParams.get("cursor") ?? "0");
      const items = cursor === 0 ? rows.slice(0, 2) : rows.slice(2);
      await route.fulfill({ json: { success: true, data: {
        items, next_cursor: cursor === 0 ? 2 : 0, count: items.length,
      } } });
    },
  );
  await gotoConsole(page, "#audit");

  const list = page.locator(".audit-list-scroll");
  const dataRows = list.locator(".row.c5d:not(.head)");
  await expect(dataRows).toHaveCount(2);
  const style = await list.evaluate((el) => {
    const computed = getComputedStyle(el);
    return { overflowY: computed.overflowY, maxHeight: computed.maxHeight };
  });
  expect(style.overflowY).toBe("auto");
  expect(style.maxHeight).toBe("420px");

  await page.getByRole("button", { name: "加载更多" }).click();
  await expect(dataRows).toHaveCount(4);
  await expect(page.getByRole("button", { name: "加载更多" })).toHaveCount(0);
});

test("应用行的状态与三个操作保持同一行", async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await mockConsole(page);
  await gotoConsole(page, "#apps");
  const row = page.locator(".row", { hasText: "Demo" }).last();
  const centers: number[] = [];
  for (const label of ["正常", "编辑策略", "停用", "删除"]) {
    const box = await row.getByText(label, { exact: true }).first().boundingBox();
    expect(box, `${label} should be visible`).not.toBeNull();
    centers.push(box!.y + box!.height / 2);
  }
  // 窄屏下「删除」曾掉到状态下方，形成两行；四者必须同排。
  expect(Math.max(...centers) - Math.min(...centers)).toBeLessThan(2);
});
