// 首登强制绑定：login 返回受限挑战后自动进入绑定页，二维码与恢复码真实渲染。
import { expect, test } from "@playwright/test";
import { mockBackend } from "./fixtures";

const SECRET = "JBSWY3DPEHPK3PXP";
const CODES = ["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"];

test("绑定页展示可扫描二维码与恢复码，并可用首码确认", async ({ page }) => {
  await mockBackend(page, {
    mfaEnrollment: {
      secret: SECRET,
      provision_uri: `otpauth://totp/Acme:alice@example.com?secret=${SECRET}&issuer=Acme&algorithm=SHA1&digits=6&period=30`,
      recovery_codes: CODES,
    },
  });

  await page.goto("/login");
  // 用非邮箱标识，避免触发租户发现改写 URL（本用例只验证绑定流程）。
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("alice");
  await page.getByPlaceholder("输入密码").fill("Str0ng!Pass");
  await page.getByRole("button", { name: "登录", exact: true }).click();

  await expect(page).toHaveURL(/\/mfa$/);
  await expect(page.locator(".iam-title")).toHaveText("绑定认证器");
  await page.getByRole("button", { name: "生成绑定密钥" }).click();

  // 二维码由 otpauth URI 生成的 SVG data URL，直接放进 <img>。
  const qr = page.getByRole("img", { name: "认证器绑定二维码" });
  await expect(qr).toBeVisible();
  const src = await qr.getAttribute("src");
  expect(src?.startsWith("data:image/svg+xml,")).toBe(true);
  expect(decodeURIComponent(src ?? "").length).toBeGreaterThan(1000);
  await expect(page.getByText(SECRET, { exact: true })).toBeVisible();

  for (const code of CODES) await expect(page.getByText(code, { exact: true })).toBeVisible();

  // 首码确认走受限事务：这里只验证页面把输入交给状态机，不伪造后端成功。
  await page.getByLabel("动态码").fill("123456");
  await expect(page.getByRole("button", { name: "确认首码并继续" })).toBeEnabled();
});
