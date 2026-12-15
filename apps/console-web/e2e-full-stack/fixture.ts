// 全栈 e2e 的运行配置适配：只注入同源 /config.json，所有 API 与 OIDC 流程都走真实服务。
import { expect, type Page } from "@playwright/test";

export const AUTH = "http://127.0.0.1:8080";
export const CONSOLE = "http://127.0.0.1:4182";
export const PAGES = "http://127.0.0.1:4183";
export const DEMO = "http://127.0.0.1:4184";
export const DEMO_CLIENT = "demo-rp";
export const ADMIN_PASSWORD = "E2e!Admin2026#x";

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** 断言页面真的落在某个源的某个路径上——证明发生了跳转，而不是被本地表单兜住。 */
export async function expectOn(
  page: Page, origin: string, path: string, timeout = 20_000,
): Promise<void> {
  await expect(page).toHaveURL(new RegExp(`^${escapeRegExp(origin)}${escapeRegExp(path)}`), { timeout });
}

/** 解出 JWT payload；只用于断言签发方，不做验签（验签由 SDK 在应用内完成）。 */
export function decodeJWTPayload(token: string): Record<string, unknown> {
  const part = (token.split(".")[1] || "").replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(Buffer.from(part, "base64").toString("utf8")) as Record<string, unknown>;
}

/** console 持有的 access token 声明：为空说明管理台是「假登录」，断言必须失败。 */
export async function consoleTokenClaims(page: Page): Promise<Record<string, unknown>> {
  const token = await page.evaluate(() => {
    try { return sessionStorage.getItem("iam_console_access_token") || ""; } catch { return ""; }
  });
  expect(token, "console 必须持有真实签发的 access token").not.toBe("");
  return decodeJWTPayload(token);
}

/** 两端共用一份运行配置：各应用只投影自己声明的字段。 */
export async function routeRuntimeConfig(page: Page, tenantID: string): Promise<void> {
  await page.route("**/config.json", (route) => route.fulfill({
    contentType: "application/json",
    body: JSON.stringify({
      tenant: tenantID,
      tenantID,
      loginBase: PAGES,
      authBase: AUTH,
      adminBase: "http://127.0.0.1:8081",
      issuer: AUTH,
      baseURL: AUTH,
      clientID: "console",
      redirectURI: `${CONSOLE}/`,
    }),
  }));
}

/** 走真实 OIDC 授权码流：console -> 托管登录页 -> auth-service -> console 回调。 */
export async function loginConsole(page: Page, tenantID: string): Promise<void> {
  await routeRuntimeConfig(page, tenantID);
  await page.goto(CONSOLE + "/");
  // 未登录必须真的落到托管登录页：console 自身不渲染登录表单。
  await expectOn(page, PAGES, "/login");
  const login = page.locator("input[placeholder='手机号 / 邮箱 / 用户名']");
  await login.waitFor({ timeout: 20_000 });
  await login.fill("admin");
  await page.locator("input[placeholder='输入密码']").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await page.locator(".console-nav").waitFor({ timeout: 20_000 });

  // 授权码已回到 console 并被消费：URL 上不留 code / state，token 由 auth-service 签发。
  await expectOn(page, CONSOLE, "/");
  expect(new URL(page.url()).searchParams.get("code"), "回调参数必须被清理").toBeNull();
  const claims = await consoleTokenClaims(page);
  expect(String(claims.iss), "access token 的签发方必须是 auth-service").toContain(AUTH);
}

/** 打开托管登录页；只注入运行配置，品牌/策略仍由真实公开端点提供。 */
export async function openHostedLogin(page: Page, tenantID: string): Promise<void> {
  await routeRuntimeConfig(page, tenantID);
  await page.goto(`${PAGES}/login?tenant_id=${tenantID}`);
  await page.locator(".iam-brand-top span").waitFor({ timeout: 20_000 });
}

/** 注入第三方示例应用的运行配置：只给部署地址，不给任何登录态。 */
export async function routeDemoConfig(page: Page, tenantID: string): Promise<void> {
  await page.route("**/config.json", (route) => route.fulfill({
    contentType: "application/json",
    // 同一个 page 会先访问 4184（示例应用）再跳到 4183（托管页），两个源各投影自己的字段：
    // 示例应用读 loginBase/authBase，托管页读 issuer/baseURL。
    body: JSON.stringify({
      tenantID,
      clientID: DEMO_CLIENT,
      loginBase: PAGES,
      authBase: AUTH,
      redirectURI: `${DEMO}/callback`,
      issuer: AUTH,
      baseURL: AUTH,
    }),
  }));
}

