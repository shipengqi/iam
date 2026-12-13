// 最小第三方 RP：一个不属于 IAM 仓库的应用，只通过 @iam/sdk-js 的公开 API
// 接入托管登录页。整条链路不依赖 console-web 的任何私有代码：
//   点击登录 → client.hostedLoginURL() 跳托管页 → 登录完成 authorize 回调
//   → /callback 调 client.completeHostedLogin() 换 token → 带 Bearer 调 userinfo。
// 这个应用同时是 e2e 的验证对象：它能跑通，外部接入就是真的能跑通。

import { IAMClient, readIAMError } from "@iam/sdk-js";
import { CALLBACK_PATH, loadRuntimeConfig, type DemoRuntimeConfig } from "./runtime-config.ts";
import { renderError, renderSignedIn, renderSignedOut } from "./view.ts";

const TOKEN_KEY = "demo_rp_access_token";

function token(): string {
  try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}

function saveToken(value: string): void {
  try { sessionStorage.setItem(TOKEN_KEY, value); } catch { /* 存储不可用时退化为单页会话 */ }
}

function clearToken(): void {
  try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* 同上 */ }
}

function issuerOf(config: DemoRuntimeConfig): string {
  // authBase 为空表示同源部署（反代把 /t/... 转发到 auth-service）。
  const base = (config.authBase || window.location.origin).replace(/\/$/, "");
  return `${base}/t/${encodeURIComponent(config.tenantID)}`;
}

function client(config: DemoRuntimeConfig): IAMClient {
  return new IAMClient({
    tenantID: config.tenantID,
    clientID: config.clientID,
    baseURL: config.authBase,
    issuer: config.authBase,
    loginBase: config.loginBase,
    redirectURI: config.redirectURI,
    resource: "iam-userinfo",
    // 每个应用一套 PKCE 槽位：同源部署的多个应用不会互相覆盖授权状态。
    pkceOwner: "demo-rp",
  });
}

/** 回到未登录态：清掉本域 token 后重新加载，让页面从干净状态出发。 */
function leave(): void {
  clearToken();
  window.location.replace("/");
}

/** 用 access token 调 userinfo：身份只来自 IAM 签发的 token，不读 URL 里的任何 user_id。 */
async function fetchSubject(config: DemoRuntimeConfig, accessToken: string): Promise<string> {
  const response = await fetch(`${issuerOf(config)}/oauth2/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
    credentials: "omit",
  });
  if (!response.ok) throw new Error(`userinfo 返回 ${response.status}`);
  const body = await response.json() as { sub?: string; email?: string };
  return body.sub || body.email || "";
}

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return;
  const config = await loadRuntimeConfig();

  if (window.location.pathname === CALLBACK_PATH) {
    try {
      const tokens = await client(config).completeHostedLogin();
      saveToken(tokens.access_token);
      // 清掉 URL 上的 code / state，避免刷新时重放授权码。
      window.location.replace("/");
      return;
    } catch (error) {
      clearToken();
      renderError(root, readIAMError(error, "INVALID_GRANT", "登录未完成").message, leave);
      return;
    }
  }

  // 唯一的接入点：SDK 生成 PKCE 并拼好托管登录页握手 URL。
  const signIn = async (): Promise<void> => {
    try {
      window.location.assign(await client(config).hostedLoginURL());
    } catch (error) {
      renderError(root, readIAMError(error, "VALIDATION_ERROR", "无法发起登录").message, leave);
    }
  };

  const accessToken = token();
  if (!accessToken) {
    renderSignedOut(root, signIn);
    return;
  }
  try {
    const subject = await fetchSubject(config, accessToken);
    renderSignedIn(root, { subject, tenantID: config.tenantID, clientID: config.clientID }, leave);
  } catch {
    // 持有的 token 已失效：回到未登录态，用户可以重新发起登录。
    clearToken();
    renderSignedOut(root, signIn);
  }
}

void main();
