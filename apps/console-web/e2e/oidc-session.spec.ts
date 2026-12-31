// Browser coverage for the shared SDK session: storage, navigation and callback delivery.
import { expect, test, type Page } from "@playwright/test";
import { oidcFixture } from "../../../packages/sdk-js/test-support/oidc";
import { mockConsole } from "./fixtures";

async function credentials(page: Page) {
  return page.evaluate(() => ({
    access: sessionStorage.getItem("iam_console_access_token"),
    refresh: sessionStorage.getItem("iam_console_refresh_token"),
    requestID: sessionStorage.getItem("iam_console_refresh_request_id"),
    returnTo: sessionStorage.getItem("iam_console_return_to"),
    verifier: sessionStorage.getItem("iam_pkce_console_verifier"),
    state: sessionStorage.getItem("iam_pkce_console_state"),
    nonce: sessionStorage.getItem("iam_pkce_console_nonce"),
    persistentAccess: localStorage.getItem("iam_console_access_token"),
    persistentRefresh: localStorage.getItem("iam_console_refresh_token"),
  }));
}

test("Userinfo 401 后刷新成功，控制台使用轮换凭据且不跳登录", async ({ page }) => {
  await mockConsole(page, { preserveSession: true });
  const checks: string[] = [];
  const refreshes: URLSearchParams[] = [];
  const managementTokens: string[] = [];
  let logins = 0;
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/v1/")) managementTokens.push(request.headers().authorization);
    if (path.startsWith("/mock-login/")) logins++;
  });
  await page.route("**/oauth2/userinfo", route => {
    const bearer = route.request().headers().authorization;
    checks.push(bearer);
    return bearer === "Bearer e2e-access-token"
      ? route.fulfill({ status: 401, json: { error: "invalid_token" } })
      : route.fulfill({ json: { sub: "e2e-admin", tid: "t-bootstrap" } });
  });
  await page.route("**/oauth2/token", route => {
    refreshes.push(new URLSearchParams(route.request().postData() ?? ""));
    return route.fulfill({ json: {
      access_token: "rotated-access", refresh_token: "rotated-refresh", expires_in: 900, token_type: "Bearer",
    } });
  });

  await page.goto("/#users");
  await expect(page.locator(".console-nav a", { hasText: "用户" })).toHaveAttribute("aria-current", "page");
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
  expect(checks).toEqual(["Bearer e2e-access-token", "Bearer rotated-access"]);
  expect(refreshes).toHaveLength(1);
  expect(refreshes[0].get("grant_type")).toBe("refresh_token");
  expect(refreshes[0].get("refresh_token")).toBe("e2e-refresh-token");
  expect(refreshes[0].get("request_id")).toBeTruthy();
  expect(managementTokens.length).toBeGreaterThan(0);
  expect(managementTokens.every(token => token === "Bearer rotated-access")).toBe(true);
  expect(logins).toBe(0);
  expect(await credentials(page)).toMatchObject({
    access: "rotated-access", refresh: "rotated-refresh", requestID: null,
    persistentAccess: null, persistentRefresh: null,
  });
});

for (const failure of ["network", "503"] as const) {
  test(`刷新遇到 ${failure} 保留会话，重新加载沿用 request_id 并恢复`, async ({ page }) => {
    await mockConsole(page, { preserveSession: true });
    const refreshes: URLSearchParams[] = [];
    let logins = 0;
    page.on("request", request => { if (new URL(request.url()).pathname.startsWith("/mock-login/")) logins++; });
    await page.route("**/oauth2/userinfo", route => route.fulfill(
      route.request().headers().authorization === "Bearer e2e-access-token"
        ? { status: 401, json: { error: "invalid_token" } }
        : { json: { sub: "e2e-admin", tid: "t-bootstrap" } },
    ));
    await page.route("**/oauth2/token", route => {
      refreshes.push(new URLSearchParams(route.request().postData() ?? ""));
      if (refreshes.length === 1) {
        return failure === "network"
          ? route.abort("failed")
          : route.fulfill({ status: 503, json: { error: "temporarily_unavailable" } });
      }
      return route.fulfill({ json: {
        access_token: "recovered-access", refresh_token: "recovered-refresh", expires_in: 900, token_type: "Bearer",
      } });
    });

    await page.goto("/#users");
    await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
    const retained = await credentials(page);
    expect(retained).toMatchObject({ access: "e2e-access-token", refresh: "e2e-refresh-token" });
    expect(retained.requestID).toBeTruthy();
    expect(refreshes).toHaveLength(1);
    expect(logins).toBe(0);

    await page.reload();
    await expect(page.locator(".console-nav a", { hasText: "用户" })).toHaveAttribute("aria-current", "page");
    await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
    expect(refreshes).toHaveLength(2);
    expect(refreshes[0].toString()).toBe(refreshes[1].toString());
    expect(refreshes[1].get("request_id")).toBe(retained.requestID);
    expect(logins).toBe(0);
    expect(await credentials(page)).toMatchObject({
      access: "recovered-access", refresh: "recovered-refresh", requestID: null,
      persistentAccess: null, persistentRefresh: null,
    });
  });
}

test("刷新明确失效只跳一次过期登录，签名回调后恢复原页面", async ({ page }) => {
  await mockConsole(page, { preserveSession: true });
  const logins: URL[] = [];
  const tokenRequests: URLSearchParams[] = [];
  let signed: Awaited<ReturnType<typeof oidcFixture>>;
  await page.route("**/oauth2/userinfo", route => route.fulfill({ status: 401, json: { error: "invalid_token" } }));
  await page.route("**/oauth2/token", route => {
    const form = new URLSearchParams(route.request().postData() ?? "");
    tokenRequests.push(form);
    return form.get("grant_type") === "refresh_token"
      ? route.fulfill({ status: 400, json: { error: "invalid_grant" } })
      : route.fulfill({ json: signed.tokens });
  });
  await page.route("**/mock-login/**", route => {
    const login = new URL(route.request().url());
    logins.push(login);
    const callback = new URL(login.searchParams.get("redirect_uri")!);
    callback.search = new URLSearchParams({ code: "signed-code", state: login.searchParams.get("state")! }).toString();
    return route.fulfill({ contentType: "text/html; charset=utf-8", body:
      `<h1>mock login</h1><a href="${callback.toString().replaceAll("&", "&amp;")}">完成登录</a>`,
    });
  });

  await page.goto("/#users");
  await expect(page.getByRole("heading", { name: "mock login" })).toBeVisible();
  expect(logins).toHaveLength(1);
  const login = logins[0];
  expect(login.searchParams.get("session_expired")).toBe("1");
  expect(login.searchParams.get("tenant_id")).toBe("t-bootstrap");
  const pending = await credentials(page);
  expect(pending).toMatchObject({ access: null, refresh: null, requestID: null, returnTo: "users" });
  expect(pending.state).toBe(login.searchParams.get("state"));
  expect(pending.nonce).toBe(login.searchParams.get("nonce"));
  expect(pending.verifier).toBeTruthy();

  signed = await oidcFixture(`${login.origin}/t/t-bootstrap`, "console", pending.nonce!);
  signed.tokens.access_token = "signed-access";
  signed.tokens.refresh_token = "signed-refresh";
  for (const pattern of ["**/.well-known/openid-configuration", "**/oauth2/jwks"]) {
    await page.route(pattern, async route => {
      const response = await signed.fetcher(route.request().url());
      await route.fulfill({ status: response.status, contentType: "application/json", body: await response.text() });
    });
  }
  await page.getByRole("link", { name: "完成登录" }).click();
  await expect(page.locator(".console-nav a", { hasText: "用户" })).toHaveAttribute("aria-current", "page");
  await expect(page.locator(".row", { hasText: "Alice" })).toBeVisible();
  expect(new URL(page.url()).hash).toBe("#users");
  expect(new URL(page.url()).search).toBe("");
  expect(logins).toHaveLength(1);
  expect(tokenRequests.map(form => form.get("grant_type"))).toEqual(["refresh_token", "authorization_code"]);
  expect(tokenRequests[1].get("code_verifier")).toBe(pending.verifier);
  expect(await credentials(page)).toMatchObject({
    access: "signed-access", refresh: "signed-refresh", requestID: null, returnTo: null,
    verifier: null, state: null, nonce: null, persistentAccess: null, persistentRefresh: null,
  });
});

for (const [error, message] of [
  ["access_denied", "授权请求被拒绝或已取消"],
  ["server_error", "认证服务暂时不可用"],
] as const) {
  test(`失败回调 ${error} 清理一次性状态，不重登、不展示服务端描述`, async ({ page }) => {
    const mock = await mockConsole(page, { preserveSession: true });
    let logins = 0;
    let exchanges = 0;
    page.on("request", request => {
      const path = new URL(request.url()).pathname;
      if (path.startsWith("/mock-login/")) logins++;
      if (path.endsWith("/oauth2/token")) exchanges++;
    });
    // Prime the tab's storage without mounting the console, then deliver a failed callback.
    await page.goto("/mock-login/login");
    await page.evaluate(() => {
      sessionStorage.setItem("iam_pkce_console_state", "original-state");
      sessionStorage.setItem("iam_pkce_console_verifier", "original-verifier");
      sessionStorage.setItem("iam_pkce_console_nonce", "original-nonce");
    });
    const query = new URLSearchParams({
      error, error_description: "private upstream detail", error_uri: "https://private.acme.com",
      code: "ignored-code", state: "original-state",
    });
    await page.goto(`/?${query}#users`);
    await expect(page.getByRole("alert")).toContainText(message);
    await expect(page.getByRole("alert")).not.toContainText("private upstream detail");
    await expect(page.getByRole("button", { name: "重新登录" })).toBeVisible();
    await expect(page.locator(".console-nav")).toHaveCount(0);
    expect(new URL(page.url()).search).toBe("");
    expect(logins).toBe(1);
    expect(exchanges).toBe(0);
    expect(mock.requests).toHaveLength(0);
    expect(await credentials(page)).toMatchObject({ verifier: null, state: null, nonce: null });

    await page.getByRole("button", { name: "重新登录" }).click();
    await expect(page.getByRole("heading", { name: "mock login" })).toBeVisible();
    expect(logins).toBe(2);
    expect(new URL(page.url()).searchParams.has("session_expired")).toBe(false);
  });
}
