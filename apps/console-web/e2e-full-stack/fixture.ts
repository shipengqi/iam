// 全栈 e2e 的运行配置适配：只注入同源 /config.json，所有 API 与 OIDC 流程都走真实服务。
import type { Page } from "@playwright/test";

export const AUTH = "http://127.0.0.1:8080";
export const CONSOLE = "http://127.0.0.1:4182";
export const PAGES = "http://127.0.0.1:4183";
export const ADMIN_PASSWORD = "E2e!Admin2026#x";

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
  const login = page.locator("input[placeholder='手机号 / 邮箱 / 用户名']");
  await login.waitFor({ timeout: 20_000 });
  await login.fill("admin");
  await page.locator("input[placeholder='输入密码']").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await page.locator(".console-nav").waitFor({ timeout: 20_000 });
}

/** 打开托管登录页；只注入运行配置，品牌/策略仍由真实公开端点提供。 */
export async function openHostedLogin(page: Page, tenantID: string): Promise<void> {
  await routeRuntimeConfig(page, tenantID);
  await page.goto(`${PAGES}/login?tenant_id=${tenantID}`);
  await page.locator(".iam-brand-top span").waitFor({ timeout: 20_000 });
}
