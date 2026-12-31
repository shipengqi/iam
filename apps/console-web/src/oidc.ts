// console-web 的 OIDC 会话层（P2-7）：console 是标准 OIDC RP，
// 登录 UI 完全由 pages-web 托管。链路：
//   console.login() → pages-web/login?{client_id,redirect_uri,PKCE…}
//   → 用户输入密码，pages-web 建 SSO Session 并经 authorizeURL()（代理模式复用
//     本模块生成的 PKCE 参数）跳 auth-service /oauth2/authorize
//   → authorize 用 SSO Cookie 签授权码，重定向回 console 的 redirect_uri
//   → console.completeLogin() 校验 state + 用自己持有的 verifier 换 token。
// 关键不变量：verifier 只存 console 的 sessionStorage，pages-web 不接触它；
// 身份只来自 auth-service 签发的 token，console 从不接受 URL 里的 user_id。

import {
  IAMClient, IAMError, TokenSession, isCredentialFailure, mergeTokenSet, pkceKeys, readIAMError,
  readAuthorizationCallback,
  type PKCEStorage, type TokenSet, type TokenSnapshot, type TokenStore,
} from "@iam/sdk-js";
import { consoleRuntimeConfig } from "./runtime-config.ts";

const ACCESS_KEY = "iam_console_access_token";
const REFRESH_KEY = "iam_console_refresh_token";
const IDTOKEN_KEY = "iam_console_id_token";
const EXPIRES_KEY = "iam_console_expires_at";
/**
 * 未完成的刷新关联 ID（SDK TokenSession 的 refreshRequestID）。
 * 刷新请求发出前落盘、轮换成功后清除：响应在网络中丢失时，重试必须复用同一
 * request_id 才能取回服务端已提交结果；换新 ID 搭配已消费的 refresh token 会
 * 被重放检测判定，整条 token family 被撤销，用户被迫重新登录。
 */
const REFRESH_REQUEST_KEY = "iam_console_refresh_request_id";
/**
 * 特权会话凭据只存 sessionStorage（标签页级、关闭即清，不跨标签/重启持久化），
 * 避免 iam-admin token 以长期凭据形态留在 localStorage 被 XSS 或后续读取复用。
 * 若将来接入 BFF，可在此替换为 HttpOnly Cookie 会话。
 */
const TOKEN_KEYS = [ACCESS_KEY, REFRESH_KEY, IDTOKEN_KEY, EXPIRES_KEY, REFRESH_REQUEST_KEY] as const;

/** 清理旧版本留在 localStorage 的持久化 token，避免降级后仍被读取或长期残留。 */
function purgeLegacyLocalTokens(): void {
  for (const key of TOKEN_KEYS) {
    try { localStorage.removeItem(key); } catch { /* 存储不可用时忽略 */ }
  }
}

function tokenStorage(): Storage {
  return sessionStorage;
}
/** 重新登录前的所在页；回调成功后一次消费，避免把用户丢回 overview。 */
const RETURN_TO_KEY = "iam_console_return_to";
/** console 自己的键空间：同源的 pages-web / 其他 RP 不会覆盖本域授权状态。 */
const PKCE_OWNER = "console";
const KEYS = pkceKeys(PKCE_OWNER);

/** console 自己提供 PKCE 存储适配（本域 sessionStorage）。 */
function consolePKCEStorage(): PKCEStorage {
  return {
    get: (key) => sessionStorage.getItem(key),
    set: (key, value) => sessionStorage.setItem(key, value),
    remove: (key) => sessionStorage.removeItem(key),
  };
}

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

/** 登录触发原因：会话失效时托管登录页需要给出明确说明。 */
export type LoginReason = "user" | "session-expired";

/** 只接受单个页面键，绝不接受完整 URL：hash 不参与跨站导航，但仍需收窄写入面。 */
function isPageHash(value: string): boolean {
  return /^[A-Za-z0-9_-]{1,64}$/.test(value);
}

function rememberReturnTo(): void {
  try {
    const hash = window.location.hash.replace(/^#/, "");
    if (isPageHash(hash)) sessionStorage.setItem(RETURN_TO_KEY, hash);
  } catch { /* 存储不可用时只是不记忆页面，不影响登录 */ }
}

function restoreReturnTo(): void {
  try {
    const saved = sessionStorage.getItem(RETURN_TO_KEY);
    if (!saved) return;
    sessionStorage.removeItem(RETURN_TO_KEY);
    if (isPageHash(saved)) window.location.hash = `#${saved}`;
  } catch { /* 存储不可用时保持当前页 */ }
}

let auth: { config: OIDCConfig; client: IAMClient; session: TokenSession } | null = null;
let expiredLogin: Promise<void> | null = null;

/** Retire the shared session before installing new credentials or logging out. */
export function resetTokenSession(): void {
  auth?.session.invalidate();
  auth = null;
  expiredLogin = null;
}

function consoleAuth(config: OIDCConfig) {
  if (!auth || (Object.keys(config) as (keyof OIDCConfig)[]).some(key => auth!.config[key] !== config[key])) {
    resetTokenSession();
    const client = new IAMClient({
      baseURL: config.authBase,
      issuer: config.authBase || window.location.origin,
      tenantID: config.tenant,
      clientID: config.clientID,
      redirectURI: config.redirectURI,
      loginBase: config.loginBase,
      resource: "iam-admin",
      pkceOwner: PKCE_OWNER,
      pkceStorage: consolePKCEStorage(),
    });
    const session = new TokenSession(client, tokenStore(), {
      onExpired: () => {
        void login("session-expired", config).catch(() => { console.error("login redirect failed"); });
      },
    });
    auth = { config: { ...config }, client, session };
  }
  return auth;
}

/** Login checks and management reads share this exact refresh session. */
export function tokenSession(config: OIDCConfig = oidcConfig()): TokenSession {
  return consoleAuth(config).session;
}

/** The SDK owns the handshake; the console owns navigation and the return page. */
export function login(reason: LoginReason = "user", config: OIDCConfig = oidcConfig()): Promise<void> {
  const { client } = consoleAuth(config);
  const redirect = async () => {
    rememberReturnTo();
    const url = await client.hostedLoginURL({ sessionExpired: reason === "session-expired" });
    window.location.assign(url);
  };
  if (reason === "user") {
    expiredLogin = null;
    return redirect();
  }
  // The expiry callback and initial session check can request the same redirect.
  // Keep the successful promise until callback/logout, preserving its PKCE slot.
  expiredLogin ??= redirect().catch(error => { expiredLogin = null; throw error; });
  return expiredLogin;
}

/** 是否处于授权回调：成功与失败都是终态，两者都不能退回重新登录。 */
export function isCallback(): boolean {
  return readAuthorizationCallback(window.location.search).kind !== "none";
}

/** Complete the SDK callback before storing credentials and restoring the page. */
export async function completeLogin(config: OIDCConfig = oidcConfig()): Promise<TokenSet> {
  resetTokenSession();
  const pending = consoleAuth(config).client.completeHostedLogin(window.location.search);
  clearCallbackURL();
  const tokens = await pending;
  if (!tokens.refresh_token) throw new IAMError("Missing refresh token", "TOKEN_EXCHANGE_FAILED");
  tokenStore().write(mergeTokenSet(null, tokens, Date.now()));
  restoreReturnTo();
  return tokens;
}

/** SDK TokenSession 的存储适配：读写 console 自己的 sessionStorage keys。 */
export function tokenStore(): TokenStore {
  return {
    read(): TokenSnapshot | null {
      purgeLegacyLocalTokens();
      try {
        const storage = tokenStorage();
        const accessToken = storage.getItem(ACCESS_KEY) || "";
        const refreshToken = storage.getItem(REFRESH_KEY) || "";
        if (!accessToken || !refreshToken) return null; // 缺 refresh token 无法参与轮换
        return {
          accessToken,
          refreshToken,
          idToken: storage.getItem(IDTOKEN_KEY) || undefined,
          expiresAt: Number(storage.getItem(EXPIRES_KEY) || 0),
          // 未完成刷新的 ID 必须原样还给 SDK，否则重试会带新 ID 打已消费的 token。
          refreshRequestID: storage.getItem(REFRESH_REQUEST_KEY) || undefined,
        };
      } catch { return null; }
    },
    write(snapshot: TokenSnapshot): void {
      purgeLegacyLocalTokens();
      const storage = tokenStorage();
      storage.setItem(ACCESS_KEY, snapshot.accessToken);
      storage.setItem(REFRESH_KEY, snapshot.refreshToken);
      if (snapshot.idToken) storage.setItem(IDTOKEN_KEY, snapshot.idToken);
      storage.setItem(EXPIRES_KEY, String(snapshot.expiresAt));
      // 无 ID 表示本次刷新已落地，必须删键：残留旧 ID 会让下一次轮换带着过期
      // 关联 ID 请求，服务端按指纹回取不到结果，等同于丢失去了幂等保护。
      if (snapshot.refreshRequestID) {
        storage.setItem(REFRESH_REQUEST_KEY, snapshot.refreshRequestID);
      } else {
        storage.removeItem(REFRESH_REQUEST_KEY);
      }
    },
    clear(): void { clearLocalSession(); },
  };
}

/** 当前 access token（未登录返回空串）。 */
export function accessToken(): string {
  purgeLegacyLocalTokens();
  try { return tokenStorage().getItem(ACCESS_KEY) || ""; } catch { return ""; }
}

/** 是否已登录（有 access token）。 */
export function isAuthenticated(): boolean {
  return accessToken().length > 0;
}

/** Only a definite credential rejection clears a local session. */
export async function validateSession(config: OIDCConfig = oidcConfig()): Promise<boolean> {
  if (!isAuthenticated()) return false;
  try {
    const response = await tokenSession(config).requestRaw(
      `${config.authBase || window.location.origin}/oauth2/userinfo`, undefined,
      { "X-Tenant-ID": config.tenant }, "include",
    );
    if (response.body) await response.arrayBuffer();
    return true;
  } catch (error) {
    const failure = readIAMError(error, "REQUEST_FAILED", "");
    if (!isCredentialFailure(failure) && failure.status !== 401 && failure.status !== 403) return true;
    // Refresh expiry already cleared the store and may have started the handshake.
    if (isAuthenticated()) clearLocalSession();
    return false;
  }
}

/** The SDK owns RP-Initiated Logout; local logout succeeds even if IAM is unavailable. */
export async function logout(config: OIDCConfig = oidcConfig()): Promise<void> {
  resetTokenSession();
  const { client } = consoleAuth(config);
  let idToken = "";
  try { idToken = tokenStorage().getItem(IDTOKEN_KEY) || ""; } catch { /* storage unavailable */ }
  clearLocalSession();
  const target = config.redirectURI || `${window.location.origin}/`;
  try {
    await fetch(client.endSessionURL({ idTokenHint: idToken, postLogoutRedirectURI: target }), {
      credentials: "include", redirect: "manual",
    });
  } catch { /* local logout still completes */ }
  window.location.assign(target);
}

/** 仅清本地会话（测试/内部使用）。 */
export function clearLocalSession(): void {
  auth?.session.invalidate();
  for (const key of TOKEN_KEYS) {
    try { tokenStorage().removeItem(key); } catch { /* 忽略 */ }
  }
  purgeLegacyLocalTokens();
  for (const key of Object.values(KEYS)) {
    try { sessionStorage.removeItem(key); } catch { /* 忽略 */ }
  }
}

function clearCallbackURL(): void {
  try {
    const url = new URL(window.location.href);
    url.searchParams.delete("code");
    url.searchParams.delete("state");
    // 失败终态的痕迹同样必须清掉：留在地址栏会让刷新/分享的链接看起来仍是错误回调。
    url.searchParams.delete("error");
    url.searchParams.delete("error_description");
    url.searchParams.delete("error_uri");
    window.history.replaceState({}, "", url.toString());
  } catch { /* 忽略 */ }
}

/** 供测试注入的会话读写键（避免在测试中硬编码字符串）。 */
export const storageKeys = {
  access: ACCESS_KEY,
  refresh: REFRESH_KEY,
  idToken: IDTOKEN_KEY,
  expires: EXPIRES_KEY,
  refreshRequestID: REFRESH_REQUEST_KEY,
  returnTo: RETURN_TO_KEY,
  verifier: KEYS.verifier,
  state: KEYS.state,
  nonce: KEYS.nonce,
};
