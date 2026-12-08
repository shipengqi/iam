// 响应式：品牌区与表单卡片在桌面与移动尺寸下都不能溢出、遮挡。
// 本项目 playwright.config 已配置 desktop / mobile 两个 project，所有用例自动双端运行。
import { expect, test } from "@playwright/test";
import { gotoPage, PAGES } from "./fixtures";

test.describe("响应式布局", () => {
  for (const path of PAGES) {
    test(`${path} 无横向溢出且表单可见`, async ({ page }) => {
      await gotoPage(page, path);

      const overflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.clientWidth + 1);

      await expect(page.locator(".iam-card")).toBeVisible();
      await expect(page.locator(".iam-brand")).toBeVisible();
      // 主题/语言工具按钮不被品牌区遮挡，且在视口内
      const tools = page.locator(".iam-tools");
      await expect(tools).toBeVisible();
      const box = await tools.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.x).toBeGreaterThanOrEqual(0);
      expect(box!.x + box!.width).toBeLessThanOrEqual(overflow.clientWidth + 1);
    });
  }

  test("桌面端品牌区与表单并排，移动端堆叠", async ({ page, isMobile }) => {
    await gotoPage(page, "/login");
    const brandBox = (await page.locator(".iam-brand").boundingBox())!;
    const cardBox = (await page.locator(".iam-card").boundingBox())!;

    if (isMobile) {
      // 移动断点 860px：品牌区在表单上方
      expect(brandBox.y + brandBox.height).toBeLessThanOrEqual(cardBox.y + 1);
    } else {
      // 桌面端：品牌区在左、表单在右
      expect(brandBox.x + brandBox.width).toBeLessThanOrEqual(cardBox.x + 1);
    }
  });
});
