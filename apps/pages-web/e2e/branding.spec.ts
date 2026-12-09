// 核心目标：租户定制的品牌配置必须在每个托管页面真实生效。
// 品牌来自 /branding 端点，覆盖产品名、Logo、版权、主色（渐变）、favicon 与登录页链接开关。
import { expect, test } from "@playwright/test";
import { gotoPage, mockBackend, PAGES, type BrandingOverride } from "./fixtures";

const CUSTOM: BrandingOverride = {
  productName: "星辰身份中心",
  organizationName: "星辰科技",
  logoUrl: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='32' height='32'%3E%3Ccircle cx='16' cy='16' r='14' fill='%230071e3'/%3E%3C/svg%3E",
  faviconUrl: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16'%3E%3Crect width='16' height='16' fill='%23ff0000'/%3E%3C/svg%3E",
  copyright: "© 2026 星辰科技 · 保留所有权利",
  primaryColor: "#ff0000",
  locale: ["zh-CN", "en-US"],
};

test.describe("品牌定制在各页面生效", () => {
  for (const path of PAGES) {
    test(`${path} 应用产品名 / Logo / 版权 / 主色 / favicon`, async ({ page }) => {
      await gotoPage(page, path, CUSTOM);

      // 产品名（左上角）
      await expect(page.locator(".iam-brand-top span")).toHaveText("星辰身份中心");
      // 定制 Logo 替换默认 "ID" 标记
      await expect(page.locator(".iam-brand-logo")).toHaveAttribute("src", CUSTOM.logoUrl!);
      await expect(page.locator(".iam-brand-mark")).toHaveCount(0);
      // 底部版权：品牌区必然展示，且是定制文案
      await expect(page.locator(".iam-brand-foot")).toContainText("© 2026 星辰科技");
      // 主色写入 CSS 变量（品牌区渐变依赖它）
      const primary = await page.evaluate(() =>
        document.documentElement.style.getPropertyValue("--brand-primary").trim(),
      );
      expect(primary.toLowerCase()).toBe("#ff0000");
      // favicon 注入到 head
      const href = await page.getAttribute("link[rel='icon']", "href");
      expect(href).toBe(CUSTOM.faviconUrl);
    });
  }

  test("未配置品牌 favicon 时使用 console-web 的 IAM 默认图标", async ({ page }) => {
    await gotoPage(page, "/login", { faviconUrl: "" });

    await expect(page.locator("link[rel='icon']")).toHaveAttribute("href", "/favicon.svg");
    const response = await page.request.get("/favicon.svg");
    expect(response.status()).toBe(200);
    expect(response.headers()["content-type"]).toContain("image/svg+xml");
  });

  test("未配置 Logo 时回退到默认产品图标", async ({ page }) => {
    await gotoPage(page, "/login", { productName: "无 Logo 租户", logoUrl: "" });
    await expect(page.locator(".iam-brand-mark")).toHaveAttribute("src", "/favicon.svg");
    await expect(page.locator(".iam-brand-logo")).toHaveCount(0);
  });

  test("登录链接开关隐藏注册与忘记密码", async ({ page }) => {
    await mockBackend(page, {
      branding: { login: { showRegister: false, showForgotPassword: false } },
    });
    await page.goto("/login");
    await expect(page.locator(".iam-brand-top span")).toBeVisible();
    await expect(page.getByRole("button", { name: "注册账号" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "忘记密码" })).toHaveCount(0);
    // Passkey 入口不受这两个开关影响
    await expect(page.getByRole("button", { name: "Passkey 登录" })).toBeVisible();
  });

  test("租户关闭注册时，即使品牌开启也不显示注册链接", async ({ page }) => {
    await mockBackend(page, {
      branding: { login: { showRegister: true } },
      config: {
        auth: { sso_enabled: false, allow_register: false, captcha_image_enabled: false, captcha_behavior_enabled: true },
        password: { min_length: 8, max_length: 128, require_upper: false, require_lower: false, require_digit: false, require_symbol: false },
        login: { max_failures: 5 },
      },
    });
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "注册账号" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "忘记密码" })).toBeVisible();
  });

  // 标语按语言取自品牌配置；没配的语言必须回到内置文案，而不是显示空白。
  test("标语按语言渲染，未配置的语言回落默认文案", async ({ page }) => {
    await mockBackend(page, {
      branding: {
        locale: ["zh-CN", "en-US"],
        login: {
          copy: {
            "zh-CN": { headline: "星辰通行证\n一个账号通行", desc: "星辰科技统一身份入口。" },
            "en-US": { headline: "Star Pass\none account, all apps" },
          },
        },
      },
    });
    await page.goto("/login");
    const headline = page.locator(".iam-brand-title");
    const desc = page.locator(".iam-brand-desc");
    // 用 textContent 断言换行：toHaveText 会归一化空白，看不出标语是否真的分了两行。
    // poll 等品牌配置到达，textContent 本身不会自动重试。
    await expect.poll(() => headline.textContent()).toBe("星辰通行证\n一个账号通行");
    await expect(desc).toHaveText("星辰科技统一身份入口。");

    // 切到英文：标语取 en-US，副标语未配置则回落内置英文文案。
    await page.getByRole("button", { name: "切换语言" }).click();
    await expect.poll(() => headline.textContent()).toBe("Star Pass\none account, all apps");
    await expect(desc).toHaveText("One sign-in for all your authorized apps.");
  });

  test("未配置标语时沿用默认文案", async ({ page }) => {
    await gotoPage(page, "/login", { productName: "无标语租户" });
    await expect(page.locator(".iam-brand-top span")).toHaveText("无标语租户");
    expect(await page.locator(".iam-brand-title").textContent()).toBe("欢迎回到\n你的工作空间");
    await expect(page.locator(".iam-brand-desc")).toHaveText("一次登录，进入全部已授权应用。");
  });
});
