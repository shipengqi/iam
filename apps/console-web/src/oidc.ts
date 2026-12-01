// console-web 的 OIDC 会话层（P2-7）：console 是标准 OIDC RP，
// 登录 UI 完全由 pages-web 托管。链路：
//   console.login() → pages-web/login?{client_id,redirect_uri,PKCE…}
//   → 用户输入密码，pages-web 建 SSO Session 并经 authorizeURL()（代理模式复用
//     本模块生成的 PKCE 参数）跳 auth-service /oauth2/authorize
//   → authorize 用 SSO Cookie 签授权码，重定向回 console 的 redirect_uri
//   → console.completeLogin() 校验 state + 用自己持有的 verifier 换 token。
// 关键不变量：verifier 只存 console 的 sessionStorage，pages-web 不接触它；
// 身份只来自 auth-service 签发的 token，console 从不接受 URL 里的 user_id。

import { IAMClient, type TokenSet, type TokenSnapshot, type TokenStore } from "@iam/sdk-js";
import { consoleRuntimeConfig } from "./runtime-config.ts";

const ACCESS_KEY = "iam_console_access_token";
const REFRESH_KEY = "iam_console_refresh_token";
const IDTOKEN_KEY = "iam_console_id_token";
const EXPIRES_KEY = "iam_console_expires_at";
const VERIFIER_KEY = "iam_pkce_verifier";
const STATE_KEY = "iam_pkce_state";
const NONCE_KEY = "iam_pkce_nonce";

export interface OIDCConfig {
  /** 托管登录页根地址（pages-web），默认 http://localhost:5173。 */
  loginBase: string;
  /** auth-service 根地址，默认同源（走 vite /oauth2 代理）。 */
  authBase: string;
  /** 租户 ID。 */
  tenant: string;
  /** 注册的 OIDC client_id，默认 console。 */
  clientID: string;
  /** 授权回调地址，默认当前 origin 根路径。 */
  redirectURI: string;
}

function env(key: keyof ImportMetaEnv, fallback: string): string {
  const value = import.meta.env?.[key];
  return typeof value === "string" && value ? value : fallback;
}

export function oidcConfig(): OIDCConfig {
  const runtime = consoleRuntimeConfig();
  return {
    loginBase: (runtime.loginBase || env("VITE_IAM_LOGIN_BASE", "http://localhost:5173")).replace(/\/$/, ""),
    authBase: (runtime.authBase || env("VITE_IAM_AUTH_BASE", "")).replace(/\/$/, ""),
    tenant: runtime.tenant || env("VITE_IAM_TENANT", "t-bootstrap"),
    clientID: runtime.clientID || env("VITE_IAM_CLIENT_ID", "console"),
    redirectURI: runtime.redirectURI || env("VITE_IAM_REDIRECT_URI", `${window.location.origin}/`),
  };
}

function sdk(cfg: OIDCConfig): IAMClient {
  return new IAMClient({
    baseURL: cfg.authBase,
    issuer: cfg.authBase || window.location.origin,
    tenantID: cfg.tenant,
    clientID: cfg.clientID,
    resource: "iam-admin",
    redirectURI: cfg.redirectURI,
  });
}

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function random(count: number): string {
  return base64url(crypto.getRandomValues(new Uint8Array(count)));
}

/** 发起登录：生成 PKCE 参数存本域 sessionStorage，跳托管登录页。 */
export async function login(config: OIDCConfig = oidcConfig()): Promise<void> {
  const verifier = random(32);
  const challenge = base64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const state = random(16);
  const nonce = random(16);
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);
  sessionStorage.setItem(NONCE_KEY, nonce);
  const query = new URLSearchParams({
    tenant_id: config.tenant,
    client_id: config.clientID,
    redirect_uri: config.redirectURI,
    resource: "iam-admin",
    api_base: config.authBase,
    issuer: config.authBase || window.location.origin,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  window.location.assign(`${config.loginBase}/login?${query.toString()}`);
}

/** 是否处于授权回调（URL 带 code + state）。 */
export function isCallback(): boolean {
  const q = new URLSearchParams(window.location.search);
  return !!q.get("code") && !!q.get("state");
}

/**
 * 完成回调：校验 state 防 CSRF → 用本域 verifier 换 token → 存入 localStorage。
 * 返回是否成功；失败时清理 URL 参数并抛错（由调用方呈现）。
 */
export async function completeLogin(config: OIDCConfig = oidcConfig()): Promise<TokenSet> {
  const q = new URLSearchParams(window.location.search);
  const code = q.get("code") || "";
  const state = q.get("state") || "";
  const expectedState = sessionStorage.getItem(STATE_KEY) || "";
  const verifier = sessionStorage.getItem(VERIFIER_KEY) || "";
  const nonce = sessionStorage.getItem(NONCE_KEY) || "";
  // state 与 verifier 缺一不可：缺失意味着回调不是本域发起的（或会话已过期）。
  if (!code || !state || !expectedState || state !== expectedState || !verifier || !nonce) {
    clearCallbackURL();
    throw new Error("授权回调校验失败：state 不匹配或会话已过期");
  }
  // 先清一次性参数，再换 token：verifier/state 只应使用一次。
  sessionStorage.removeItem(STATE_KEY);
  sessionStorage.removeItem(VERIFIER_KEY);
    sessionStorage.removeItem(NONCE_KEY);
  clearCallbackURL();

  const tokens = await sdk(config).exchangeCode({ code, codeVerifier: verifier, nonce });
  // 与刷新链路共用同一写入逻辑（轮换写回的一致性收在一处）。
  if (!tokens.refresh_token) {
    throw new Error("授权响应缺少 refresh_token，无法建立可刷新的会话");
  }
  tokenStore().write({
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token,
    idToken: tokens.id_token,
    expiresAt: Date.now() + tokens.expires_in * 1000,
  });
  return tokens;
}

/** SDK TokenSession 的存储适配：读写 console 自己的 localStorage keys。 */
export function tokenStore(): TokenStore {
  return {
    read(): TokenSnapshot | null {
      try {
        const accessToken = localStorage.getItem(ACCESS_KEY) || "";
        const refreshToken = localStorage.getItem(REFRESH_KEY) || "";
        if (!accessToken || !refreshToken) return null; // 缺 refresh token 无法参与轮换
        return {
          accessToken,
          refreshToken,
          idToken: localStorage.getItem(IDTOKEN_KEY) || undefined,
          expiresAt: Number(localStorage.getItem(EXPIRES_KEY) || 0),
        };
      } catch { return null; }
    },
    write(snapshot: TokenSnapshot): void {
      localStorage.setItem(ACCESS_KEY, snapshot.accessToken);
      localStorage.setItem(REFRESH_KEY, snapshot.refreshToken);
      if (snapshot.idToken) localStorage.setItem(IDTOKEN_KEY, snapshot.idToken);
      localStorage.setItem(EXPIRES_KEY, String(snapshot.expiresAt));
    },
    clear(): void { clearLocalSession(); },
  };
}

/** 当前 access token（未登录返回空串）。 */
export function accessToken(): string {
  try { return localStorage.getItem(ACCESS_KEY) || ""; } catch { return ""; }
}

/** 是否已登录（有 access token）。 */
export function isAuthenticated(): boolean {
  return accessToken().length > 0;
}

/** 退出：清本地 token，跳 OIDC end_session 端点撤销服务端凭据并清 SSO Cookie。 */
export function logout(config: OIDCConfig = oidcConfig()): void {
  const idToken = localStorage.getItem(IDTOKEN_KEY) || "";
  clearLocalSession();
  const query = new URLSearchParams({
    id_token_hint: idToken,
    client_id: config.clientID,
    post_logout_redirect_uri: config.redirectURI,
  });
  const base = config.authBase || window.location.origin;
  window.location.assign(`${base}/oauth2/end_session?${query.toString()}`);
}

/** 仅清本地会话（测试/内部使用）。 */
export function clearLocalSession(): void {
  [ACCESS_KEY, REFRESH_KEY, IDTOKEN_KEY, EXPIRES_KEY].forEach((key) => {
    try { localStorage.removeItem(key); } catch { /* 忽略 */ }
  });
  try {
    sessionStorage.removeItem(STATE_KEY);
    sessionStorage.removeItem(VERIFIER_KEY);
    sessionStorage.removeItem(NONCE_KEY);
  } catch { /* 忽略 */ }
}

function clearCallbackURL(): void {
  try {
    const url = new URL(window.location.href);
    url.searchParams.delete("code");
    url.searchParams.delete("state");
    window.history.replaceState({}, "", url.toString());
  } catch { /* 忽略 */ }
}

/** 供测试注入的会话读写键（避免在测试中硬编码字符串）。 */
export const storageKeys = {
  access: ACCESS_KEY,
  refresh: REFRESH_KEY,
  idToken: IDTOKEN_KEY,
  expires: EXPIRES_KEY,
  verifier: VERIFIER_KEY,
  state: STATE_KEY,
  nonce: NONCE_KEY,
};
