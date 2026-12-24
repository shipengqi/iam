import { expect, test } from "@playwright/test";
import { gotoPage } from "./fixtures";

test("认证布局适配宽窄屏、深浅色与 200% 文字，不裁切内容", async ({ page }) => {
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
    for (const width of [1440, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      await gotoPage(page, "/login", { primaryColor: "#ff0000", copyright: "© 2026 Identity Workspace" });
      await expect(page.locator(".iam-brand-foot")).toContainText("Identity Workspace");
      await expect(page.locator("html")).toHaveAttribute("data-iam-theme", colorScheme);
      const form = page.locator("form.iam-card");
      await expect(form).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      // 200% 文字缩放；不改变根元素默认值的其它验收场景。
      await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
      await expect(form.getByRole("button", { name: "登录", exact: true })).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      await page.evaluate(() => { document.documentElement.style.fontSize = ""; });
      const input = form.locator("input").first();
      await input.focus();
      expect(await input.evaluate((el) => getComputedStyle(el).outlineStyle)).toBe("solid");
      const box = await form.getByRole("button", { name: "登录", exact: true }).boundingBox();
      expect(box!.height).toBeGreaterThanOrEqual(44);
      expect(await page.locator(".iam-card").evaluate((el) => getComputedStyle(el).animationName)).toBe("none");
      expect(await page.locator(".iam-brand").evaluate((el) => getComputedStyle(el).backgroundImage)).toContain("linear-gradient");
      expect(await page.locator(".iam-brand").evaluate((el) => getComputedStyle(el).backgroundImage)).toContain("rgb(255, 0, 0)");
      if (width !== 320) await page.screenshot({ path: test.info().outputPath(`hosted-${colorScheme}-${width}.png`), fullPage: true });
    }
  }
});

test("保留原默认渐变背景、装饰圆环与右侧柔光", async ({ page }) => {
  await gotoPage(page, "/login");
  const gradient = await page.locator(".iam-brand").evaluate((el) => getComputedStyle(el).backgroundImage);
  expect(gradient).toContain("rgb(221, 235, 255)");
  expect(gradient).toContain("rgb(233, 228, 255)");
  expect(gradient).toContain("rgb(255, 227, 214)");
  expect(await page.locator(".iam-brand").evaluate((el) => getComputedStyle(el, "::after").backgroundColor)).toBe("rgba(0, 0, 0, 0)");
  expect(await page.locator(".iam-stage").evaluate((el) => getComputedStyle(el).backgroundImage)).toContain("radial-gradient");
  await expect(page.locator(".iam-ring")).toHaveCount(2);
  await page.screenshot({ path: test.info().outputPath("hosted-original-background.png"), fullPage: true });
});

test("默认动效可感知、切换页面重播，减少动态效果时全部关闭", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await gotoPage(page, "/login");

  await expect.poll(() => page.locator(".iam-card").evaluate((el) => getComputedStyle(el).animationName)).toBe("iam-card-in");
  await page.locator(".iam-card").evaluate(async (el) => {
    await Promise.all(el.getAnimations().map((animation) => animation.finished));
  });
  expect(await page.locator(".iam-card").evaluate((el) => getComputedStyle(el).transform)).toBe("none");
  // 圆环保持静态，品牌区动效集中在 Logo/产品名与主标题。
  expect(await page.locator(".iam-ring-a").evaluate((el) => getComputedStyle(el).animationName)).toBe("none");
  expect(await page.locator(".iam-ring-b").evaluate((el) => getComputedStyle(el).animationName)).toBe("none");

  // 切换托管子页面时卡片重新挂载并播放入场，品牌外壳保持稳定。
  await page.locator(".iam-card").evaluate((el) => { (el as HTMLElement & { __motionProbe?: boolean }).__motionProbe = true; });
  await page.getByRole("button", { name: "注册账号", exact: true }).click();
  await expect(page).toHaveURL(/\/register/);
  await expect(page.locator("form.iam-card")).toBeVisible();
  expect(await page.locator(".iam-card").evaluate((el) => (el as HTMLElement & { __motionProbe?: boolean }).__motionProbe)).toBeUndefined();
  expect(await page.locator(".iam-card").evaluate((el) => getComputedStyle(el).animationName)).toBe("iam-card-in");

  // 减少动态效果是运行期偏好，无需刷新即可停掉入场动画与过渡。
  await page.emulateMedia({ reducedMotion: "reduce" });
  expect(await page.locator(".iam-card").evaluate((el) => getComputedStyle(el).animationName)).toBe("none");
  const durations = await page.locator(".iam-button").first().evaluate((el) => getComputedStyle(el).transitionDuration);
  expect(durations.split(",").every((value) => value.trim() === "0s")).toBe(true);
});
