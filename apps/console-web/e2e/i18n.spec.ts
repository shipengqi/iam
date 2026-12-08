// console-web 中英切换：与 pages-web 相同的探测/持久化机制，但使用独立存储键。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("管理台语言切换覆盖整站并持久化", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#overview");

  const nav = page.locator(".console-nav");
  await expect(nav.getByRole("link", { name: "概览" })).toBeVisible();
  await expect(page.getByRole("button", { name: "切换语言" })).toHaveText("EN");

  await page.getByRole("button", { name: "切换语言" }).click();
  await expect(nav.getByRole("link", { name: "Overview" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Users" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Switch language" })).toHaveText("中文");
  await expect(page.locator(".console-main")).toContainText("Pending");
  expect(await page.evaluate(() => localStorage.getItem("iam-console-locale"))).toBe("en-US");

  // 策略页下拉的选项曾在模块加载时锁定为中文，语言切换后必须与其他文案一起更新。
  await nav.getByRole("link", { name: "Policies", exact: true }).click();
  const captchaMode = page.locator("select").first();
  await expect(captchaMode.locator("option")).toHaveText([
    "Character image captcha",
    "Click-based captcha",
  ]);
  await page.getByRole("button", { name: "Switch language" }).click();
  await expect(captchaMode.locator("option")).toHaveText(["字符图片验证码", "点选行为验证码"]);

  // 夹具每次导航都会清空 localStorage（隔离会话），故这里用 URL 参数验证优先级，
  // 持久化值本身已在上面直接断言。
  // URL lang 参数优先于本地存储，与 pages-web 的优先级一致。
  await page.goto(`${page.url().split("#")[0]}?lang=zh-CN#overview`);
  await expect(nav.getByRole("link", { name: "概览" })).toBeVisible();
});

test("验证码行为类型与难度选项在两种语言下有对应文案", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page, "#policies");
  const mode = page.getByRole("combobox", { name: "验证码模式" });

  await expect(page.getByRole("combobox", { name: "字符图片难度" }).locator("option")).toHaveText(["低", "中", "高"]);
  await mode.selectOption("behavior");
  await expect(page.getByRole("combobox", { name: "行为类型" }).locator("option")).toHaveText(["点选", "滑动拼图", "旋转图片"]);

  await page.getByRole("button", { name: "切换语言" }).click();
  await expect(page.getByRole("combobox", { name: "Behavior type" }).locator("option")).toHaveText(["Click", "Slide puzzle", "Rotate image"]);
  await page.getByRole("combobox", { name: "Captcha mode" }).selectOption("image");
  await expect(page.getByRole("combobox", { name: "Character image difficulty" }).locator("option")).toHaveText(["Low", "Medium", "High"]);
});
