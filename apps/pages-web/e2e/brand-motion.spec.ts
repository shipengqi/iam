import { expect, test, type Page } from "@playwright/test";
import { mockBackend } from "./fixtures";

interface MotionRecord {
  className: string;
  frames: Array<{ transform?: string; opacity?: number; offset?: number | null }>;
  options: { duration: number; delay: number; fill: string };
  canceled: boolean;
}

async function installMotionRecorder(page: Page) {
  await page.addInitScript(() => {
    const records: Array<{
      className: string;
      frames: Array<{ transform?: string; opacity?: number; offset?: number | null }>;
      options: { duration: number; delay: number; fill: string };
      canceled: boolean;
    }> = [];
    (window as unknown as { __brandMotionCalls: typeof records }).__brandMotionCalls = records;
    const originalAnimate = Element.prototype.animate;
    Element.prototype.animate = function (keyframes, options) {
      const animation = originalAnimate.call(this, keyframes, options);
      const element = this as HTMLElement;
      if (element.closest(".iam-brand")) {
        const timing = typeof options === "number" ? { duration: options } : (options ?? {});
        const record = {
          className: element.getAttribute("class") || "",
          frames: Array.isArray(keyframes) ? keyframes.map((frame) => ({ ...frame })) : [],
          options: {
            duration: Number(timing.duration ?? 0),
            delay: Number(timing.delay ?? 0),
            fill: String(timing.fill ?? ""),
          },
          canceled: false,
        };
        const originalCancel = animation.cancel.bind(animation);
        animation.cancel = () => {
          record.canceled = true;
          originalCancel();
        };
        records.push(record);
      }
      return animation;
    };
  });
}

function readCalls(page: Page): Promise<MotionRecord[]> {
  return page.evaluate(() => (window as unknown as { __brandMotionCalls: MotionRecord[] }).__brandMotionCalls);
}

async function clearCalls(page: Page) {
  await page.evaluate(() => {
    (window as unknown as { __brandMotionCalls: MotionRecord[] }).__brandMotionCalls.length = 0;
  });
}

async function moveToCenter(page: Page, selector: string) {
  const box = await page.locator(selector).boundingBox();
  if (!box) throw new Error(`missing bounding box for ${selector}`);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
}

test("品牌首屏 Logo 与产品名从顶部落下回弹、主标题逐行出场且保留原始文案", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await installMotionRecorder(page);
  await mockBackend(page, {
    branding: {
      productName: "Acme Identity",
      locale: ["zh-CN", "en-US"],
      login: { copy: { "zh-CN": { headline: "欢迎回到\n你的工作空间" } } },
    },
  });
  await page.goto("/login");

  await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 880 && !c.canceled).length).toBe(2);
  const entranceCalls = (await readCalls(page)).filter((c) => c.options.duration === 880 && !c.canceled);
  const logoEntrance = entranceCalls.find((c) => c.className.includes("iam-brand-mark"))!;
  expect(logoEntrance.frames[0].transform).toContain("-44px");
  expect(logoEntrance.frames.map((frame) => frame.transform)).toEqual([
    "translate3d(0px, -44px, 0px)",
    "translate3d(0px, 0px, 0px)",
    "translate3d(0px, -14px, 0px)",
    "translate3d(0px, 0px, 0px)",
    "translate3d(0px, -5px, 0px)",
    "translate3d(0px, 0px, 0px)",
    "translate3d(0px, -1.5px, 0px)",
    "translate3d(0px, 0px, 0px)",
  ]);
  expect(logoEntrance.options.fill).toBe("backwards");

  const nameEntrance = entranceCalls.filter((c) => c.className === "iam-brand-name-inner");
  expect(nameEntrance).toHaveLength(1);
  expect(nameEntrance[0].options.delay).toBe(40);

  const calls = await readCalls(page);
  const lineEntrance = calls.filter((c) => c.className === "iam-brand-line-inner" && c.options.duration === 600 && !c.canceled);
  expect(lineEntrance.map((c) => c.options.delay)).toEqual([180, 275]);
  expect(lineEntrance[0].frames[0].transform).toContain("105%");
  expect(lineEntrance[0].frames[1].transform).toContain("-4%");

  const headline = page.locator(".iam-brand-title");
  await expect.poll(() => headline.textContent()).toBe("欢迎回到\n你的工作空间");
  await expect(headline).toHaveAttribute("aria-label", "欢迎回到\n你的工作空间");
  await expect(page.locator(".iam-brand-top span")).toHaveText("Acme Identity");
  const lockupAccessibility = await page.locator(".iam-brand-top").ariaSnapshot();
  expect(lockupAccessibility).toContain("Acme Identity");
  expect(lockupAccessibility).not.toContain("A c m e");
});

test("Logo+产品名与主标题 hover 可重触发、快速重入连续接管，移出后不跳断", async ({ page, isMobile }) => {
  test.skip(isMobile, "桌面鼠标 hover 专项，移动触控不触发悬停波浪");
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await installMotionRecorder(page);
  await mockBackend(page, { branding: { productName: "Acme ID" } });
  await page.goto("/login");
  await page.locator(".iam-brand-top span").waitFor();
  await page.waitForTimeout(1100);
  await moveToCenter(page, ".iam-card");

  // 第一次 hover：Logo 回弹 + 非空格字符逐字波浪。
  await clearCalls(page);
  await moveToCenter(page, ".iam-brand-top");
  await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 360).length)
    .toBe(await page.locator(".iam-brand-char").count());
  const waveCalls = (await readCalls(page)).filter((c) => c.options.duration === 360);
  for (let index = 1; index < waveCalls.length; index++) {
    expect(waveCalls[index].options.delay).toBeGreaterThan(waveCalls[index - 1].options.delay);
  }
  expect(waveCalls.at(-1)!.options.delay).toBeLessThanOrEqual(260);
  expect((await readCalls(page)).some((c) => c.options.duration === 540)).toBe(true);
  await page.waitForTimeout(800);
  expect(await page.locator(".iam-brand-mark, .iam-brand-logo").evaluate((el) => getComputedStyle(el).transform)).toBe("none");

  // 快速移出再移入：旧动画被取消接管，新动画从非零当前姿态起步而不是跳回 0。
  await clearCalls(page);
  await moveToCenter(page, ".iam-card");
  await moveToCenter(page, ".iam-brand-top");
  await page.waitForTimeout(50);
  await moveToCenter(page, ".iam-card");
  await moveToCenter(page, ".iam-brand-top");
  await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 540).length).toBeGreaterThanOrEqual(2);
  const rapidLogoCalls = (await readCalls(page)).filter((c) => c.options.duration === 540);
  const lastLogo = rapidLogoCalls.at(-1)!;
  expect(lastLogo.canceled).toBe(false);
  expect(lastLogo.frames[0].transform).not.toBe("translate3d(0px, 0px, 0px)");
  expect(rapidLogoCalls.slice(0, -1).some((c) => c.canceled)).toBe(true);
  await page.waitForTimeout(800);

  // 主标题 hover：两行错峰轻抬；鼠标立即移出也不取消当前动画，让其自然播完回正。
  await clearCalls(page);
  await moveToCenter(page, ".iam-card");
  await moveToCenter(page, ".iam-brand-title");
  await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 480).length).toBe(2);
  const titleCalls = (await readCalls(page)).filter((c) => c.options.duration === 480);
  expect(titleCalls.map((c) => c.options.delay)).toEqual([0, 70]);
  await page.waitForTimeout(30);
  await moveToCenter(page, ".iam-card");
  await page.waitForTimeout(700);
  expect(titleCalls.every((c) => !c.canceled)).toBe(true);
  const transforms = await page.locator(".iam-brand-line-inner").evaluateAll((els) => els.map((el) => getComputedStyle(el).transform));
  expect(transforms.every((value) => value === "none")).toBe(true);
});

test("多行与空行自定义标语保持排版高度，语言切换只走短过渡且不重弹 Logo", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await installMotionRecorder(page);
  await mockBackend(page, {
    branding: {
      locale: ["zh-CN", "en-US"],
      login: {
        copy: {
          "zh-CN": { headline: "第一行\n\n第三行" },
          "en-US": { headline: "Star Pass\none account, all apps" },
        },
      },
    },
  });
  await page.goto("/login");
  const headline = page.locator(".iam-brand-title");
  await expect.poll(() => headline.textContent()).toBe("第一行\n\n第三行");
  await expect(page.locator(".iam-brand-line")).toHaveCount(3);
  await expect(headline).toHaveAttribute("aria-label", "第一行\n\n第三行");
  const emptyBox = await page.locator(".iam-brand-line").nth(1).boundingBox();
  expect(emptyBox!.height).toBeGreaterThan(10);

  await page.waitForTimeout(1100);
  await clearCalls(page);
  await page.locator(".iam-tool").last().click();
  await page.waitForTimeout(100);
  expect((await readCalls(page)).filter((c) => c.options.duration === 880 || c.options.duration === 250)).toHaveLength(0);

  await clearCalls(page);
  await page.getByRole("button", { name: "切换语言" }).click();
  await expect.poll(() => headline.textContent()).toBe("Star Pass\none account, all apps");
  await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 250 && !c.canceled).length).toBeGreaterThanOrEqual(4);
  expect((await readCalls(page)).some((c) => c.options.duration === 880)).toBe(false);
});

test("首屏减少动态效果不创建任何 WAAPI，运行中开启会立即取消在途 hover", async ({ page }) => {
  await installMotionRecorder(page);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await mockBackend(page);
  await page.goto("/login");
  await page.locator(".iam-brand-top span").waitFor();
  await moveToCenter(page, ".iam-brand-top");
  await moveToCenter(page, ".iam-brand-title");
  await page.waitForTimeout(120);
  expect(await readCalls(page)).toHaveLength(0);
  expect(await page.locator(".iam-brand-title").evaluate((el) => getComputedStyle(el).opacity)).toBe("1");
  expect(await page.locator(".iam-brand-line-inner").first().evaluate((el) => getComputedStyle(el).transform)).toBe("none");

  if ((page.viewportSize()?.width ?? 0) > 860) {
    await page.emulateMedia({ reducedMotion: "no-preference" });
    await page.waitForTimeout(1100);
    await clearCalls(page);
    await moveToCenter(page, ".iam-card");
    await moveToCenter(page, ".iam-brand-title");
    await expect.poll(async () => (await readCalls(page)).filter((c) => c.options.duration === 480).length).toBe(2);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await expect.poll(() => page.locator(".iam-brand-line-inner").first().evaluate((el) => el.getAnimations().length)).toBe(0);
    const transforms = await page.locator(".iam-brand-line-inner").evaluateAll((els) => els.map((el) => getComputedStyle(el).transform));
    expect(transforms.every((value) => value === "none")).toBe(true);
  }
});
