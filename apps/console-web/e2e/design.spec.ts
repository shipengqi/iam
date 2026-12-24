import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures";

test("窄屏保留状态与行操作，页面无横向溢出", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockConsole(page);
  await gotoConsole(page, "#apps");
  const row = page.locator(".row", { hasText: "Demo" });
  await expect(row).toBeVisible();
  await expect(row.getByRole("button", { name: "编辑策略" })).toBeVisible();
  for (const cell of await row.locator(":scope > *").all()) await expect(cell).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const box = await row.getByRole("button", { name: "编辑策略" }).boundingBox();
  expect(box!.height).toBeGreaterThanOrEqual(44);
  await page.screenshot({ path: test.info().outputPath("console-mobile.png"), fullPage: true });
});

test("键盘可跳过导航，浅深色与减少透明度保持清晰", async ({ page }) => {
  await mockConsole(page);
  await gotoConsole(page);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "跳到主要内容" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#console-content")).toBeFocused();
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce", contrast: "more" });
    await expect(page.locator("html")).toHaveAttribute("data-iam-theme", colorScheme);
    await expect.poll(() => page.locator(".console-header").evaluate((el) => getComputedStyle(el).backdropFilter)).toBe("none");
    await page.screenshot({ path: test.info().outputPath(`console-${colorScheme}.png`), fullPage: true });
  }
});
