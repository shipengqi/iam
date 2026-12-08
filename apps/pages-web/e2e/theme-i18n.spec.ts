// 主题切换与中英文切换：要求在每个页面都真实生效，并且刷新后保持。
import { expect, test } from "@playwright/test";
import { gotoPage, mockBackend, PAGES } from "./fixtures";

test.describe("主题切换", () => {
  for (const path of PAGES) {
    test(`${path} 切换深色并持久化`, async ({ page }) => {
      await gotoPage(page, path);
      const html = page.locator("html");
      await expect(html).toHaveAttribute("data-iam-theme", "light");

      await page.getByRole("button", { name: "切换主题" }).click();
      await expect(html).toHaveAttribute("data-iam-theme", "dark");
      await expect(page.getByRole("button", { name: "切换主题" })).toHaveText("浅色");
      expect(await page.evaluate(() => localStorage.getItem("iam-theme"))).toBe("dark");

      await page.reload();
      await expect(html).toHaveAttribute("data-iam-theme", "dark");
    });
  }

  test("深色模式下品牌定制仍生效", async ({ page }) => {
    await gotoPage(page, "/login", { productName: "暗夜 ID", primaryColor: "#123456" });
    await page.getByRole("button", { name: "切换主题" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-iam-theme", "dark");
    await expect(page.locator(".iam-brand-top span")).toHaveText("暗夜 ID");
    const primary = await page.evaluate(() => document.documentElement.style.getPropertyValue("--brand-primary").trim());
    expect(primary.toLowerCase()).toBe("#123456");
    // 表单卡片在深色下仍使用深色表面变量
    const cardBg = await page.evaluate(() =>
      getComputedStyle(document.documentElement).getPropertyValue("--iam-card").trim(),
    );
    expect(cardBg).toBe("#1c1c1e");
  });
});

test.describe("中英文切换", () => {
  for (const path of PAGES) {
    test(`${path} 切换英文并持久化`, async ({ page }) => {
      await gotoPage(page, path);
      await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
      await expect(page).toHaveTitle("IAM 通用页面");

      await page.getByRole("button", { name: "切换语言" }).click();
      await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
      await expect(page).toHaveTitle("IAM Hosted Pages");
      expect(await page.evaluate(() => localStorage.getItem("iam-locale"))).toBe("en-US");

      await page.reload();
      await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
      await expect(page).toHaveTitle("IAM Hosted Pages");
    });
  }

  test("英文模式下页面文案全部切换（登录页）", async ({ page }) => {
    await gotoPage(page, "/login");
    await page.getByRole("button", { name: "切换语言" }).click();

    await expect(page.locator(".iam-brand-title")).toContainText("Welcome back");
    await expect(page.locator(".iam-title")).toHaveText("Sign in");
    await expect(page.locator(".iam-subtitle").first()).toContainText("phone, email, or username");
    await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Create an account" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Forgot password?" })).toBeVisible();
    // 不应残留中文正文（品牌定制文案除外）
    const bodyText = await page.locator(".iam-card").first().innerText();
    expect(bodyText).not.toMatch(/[\u4e00-\u9fa5]/);
  });

  test("各页面英文标题正确", async ({ page }) => {
    const expected: Record<string, string> = {
      "/login": "Sign in",
      "/register": "Create account",
      "/forgot-password": "Reset password",
      "/mfa": "Two-step verification",
      "/passkey": "Passkey sign-in",
    };
    for (const [path, title] of Object.entries(expected)) {
      // 用 URL 参数强制中文起点，避免上一页切到英文后 localStorage 影响断言。
      await gotoPage(page, `${path}?lang=zh-CN`);
      await page.getByRole("button", { name: "切换语言" }).click();
      await expect(page.locator(".iam-title")).toHaveText(title);
    }
  });

  test("URL lang 参数优先于 localStorage", async ({ page }) => {
    await mockBackend(page);
    await page.goto("/login?lang=en-US");
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    // 手动切回中文会写入 localStorage
    await page.getByRole("button", { name: "Switch language" }).click();
    expect(await page.evaluate(() => localStorage.getItem("iam-locale"))).toBe("zh-CN");
    // 但 URL 参数仍优先
    await page.goto("/login?lang=en-US");
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
  });

  test("租户 locale 配置决定默认语言", async ({ page }) => {
    await mockBackend(page, { branding: { locale: ["en-US", "zh-CN"] } });
    await page.goto("/login");
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
  });

  test("只声明一种语言时不显示切换按钮", async ({ page }) => {
    await gotoPage(page, "/login", { locale: ["en-US"] });
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    await expect(page.getByRole("button", { name: /切换语言|Switch language/ })).toHaveCount(0);
  });

  test("声明多种语言时只在声明集合内轮转", async ({ page }) => {
    await gotoPage(page, "/login", { locale: ["en-US", "zh-CN"] });
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    const switcher = page.getByRole("button", { name: /切换语言|Switch language/ });
    await expect(switcher).toHaveCount(1);
    await switcher.click();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
  });
});
