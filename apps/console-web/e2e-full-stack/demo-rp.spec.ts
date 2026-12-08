// 第三方接入 e2e：一个不属于 IAM 仓库的应用（apps/demo-rp，独立源 4184），
// 只用 @iam/sdk-js 的公开 API，走完整授权码流：
//   点击登录 → 托管登录页(4183) → /oauth2/authorize → 回调带 code → /oauth2/token → userinfo
// 这是「外部应用能不能接进来」的唯一真实证据：不依赖 console-web 的任何私有拼装逻辑。
import { expect, test } from "@playwright/test";
import {
  ADMIN_PASSWORD, AUTH, DEMO, DEMO_CLIENT, PAGES,
  decodeJWTPayload, expectOn, routeDemoConfig,
} from "./fixture";

const TENANT = "t-e2e-full";

test("第三方应用经托管登录页完成登录，并用换到的 token 读到自己的身份", async ({ page }) => {
  await routeDemoConfig(page, TENANT);
  await page.goto(DEMO + "/");
  await expect(page.getByTestId("signed-out")).toBeVisible();

  await page.getByTestId("sign-in").click();

  // 1. 真的跳到托管登录页，且握手参数指向本应用的回调地址与 PKCE challenge。
  await expectOn(page, PAGES, "/login");
  const handshake = new URL(page.url());
  expect(handshake.searchParams.get("tenant_id")).toBe(TENANT);
  expect(handshake.searchParams.get("client_id")).toBe(DEMO_CLIENT);
  expect(handshake.searchParams.get("redirect_uri")).toBe(`${DEMO}/callback`);
  expect(handshake.searchParams.get("code_challenge_method")).toBe("S256");
  expect(handshake.searchParams.get("code_challenge"), "必须带 PKCE challenge").toBeTruthy();
  expect(handshake.searchParams.get("state"), "必须带 state 防 CSRF").toBeTruthy();
  // 安全不变量：verifier 留在应用本域，绝不进入跳转 URL。
  expect(page.url()).not.toContain("verifier");

  // 2. 在托管页完成真实认证（账密由 auth-service 校验）。
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("admin");
  await page.getByPlaceholder("输入密码").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "登录", exact: true }).click();

  // 3. 授权码回到应用 → SDK 换 token → 带 Bearer 调 userinfo 渲染身份。
  await expectOn(page, DEMO, "/");
  await expect(page.getByTestId("signed-in")).toBeVisible();
  await expect(page.getByTestId("subject")).not.toBeEmpty();
  // 回调 URL 上的 code 必须已被消费清理，刷新不会重放授权码。
  expect(new URL(page.url()).searchParams.get("code")).toBeNull();

  // 4. 应用手里的 token 确实由 auth-service 签发，受众是本应用申请的 iam-userinfo。
  const token = await page.evaluate(() => sessionStorage.getItem("demo_rp_access_token") || "");
  expect(token, "示例应用必须持有换到的 access token").not.toBe("");
  const claims = decodeJWTPayload(token);
  expect(String(claims.iss)).toContain(AUTH);
  expect(JSON.stringify(claims.aud)).toContain("iam-userinfo");

  // 5. 刷新后身份仍在（token 在本域会话存储里，不依赖 URL 参数）。
  await page.reload();
  await expect(page.getByTestId("signed-in")).toBeVisible();
});

test("伪造回调的 state 不被接受：应用不认账、不持有 token", async ({ page }) => {
  await routeDemoConfig(page, TENANT);
  await page.goto(`${DEMO}/callback?code=forged&state=forged-state`);
  await expect(page.getByTestId("error")).toBeVisible();
  await expect(page.getByTestId("signed-in")).toHaveCount(0);
  expect(await page.evaluate(() => sessionStorage.getItem("demo_rp_access_token"))).toBeNull();
});

test("认证失败时停在托管登录页，不会带 code 回到应用", async ({ page }) => {
  await routeDemoConfig(page, TENANT);
  await page.goto(DEMO + "/");
  await page.getByTestId("sign-in").click();
  await expectOn(page, PAGES, "/login");

  // 用不存在的账号：真实后端返回通用失败，且不消耗 admin 的失败次数（避免触发锁定）。
  await page.getByPlaceholder("手机号 / 邮箱 / 用户名").fill("ghost-user");
  await page.getByPlaceholder("输入密码").fill("Not!ThePassword1");
  await page.getByRole("button", { name: "登录", exact: true }).click();

  await expect(page.locator(".iam-error")).toBeVisible({ timeout: 20_000 });
  await expectOn(page, PAGES, "/login");
  expect(await page.evaluate(() => sessionStorage.getItem("demo_rp_access_token"))).toBeNull();
});
