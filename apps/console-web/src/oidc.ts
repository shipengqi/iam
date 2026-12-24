import { t } from "./i18n/index.ts";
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
  IAMClient, IAMError, TokenSession, createPKCESession, hostedLoginURL, pkceKeys, readIAMError,
  authorizationCallbackFailure, readAuthorizationCallback,
  type PKCEStorage, type TokenSet, type TokenSnapshot, type TokenStore,
} from "@iam/sdk-js";
import { consoleRuntimeConfig } from "./runtime-config.ts";
import { resetTokenSession } from "./api.ts";
import type { PageLinkErrorCode, PageLinkResult } from "./page-links.ts";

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

const pkce = createPKCESession(KEYS, consolePKCEStorage());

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

/** SDK 握手校验失败 → console 既有 PageLinkResult code（UI 文案映射保持不变）。 */
function hostedLoginFailure(error: unknown): PageLinkResult {
  const view = readIAMError(error, "VALIDATION_ERROR", "login redirect failed");
  const detail = (view.details as { code?: unknown } | undefined)?.code;
  const known: PageLinkErrorCode[] = [
    "base_missing", "base_invalid", "scheme", "credentials", "placeholder", "tenant_missing",
  ];
  const code = known.find((candidate) => candidate === detail) ?? "base_invalid";
  return { ok: false, code };
}

/**
 * 发起登录：共享 PKCE 模块生成并落盘，只把 challenge 交给托管登录页。
 * 握手 URL 由 SDK 的 hostedLoginURL 生成；api_base / issuer / verifier 不进入 URL，
 * 托管页从自己的部署配置解析认证地址。失败时返回 code，不跳转。
 */
export async function login(
  reason: LoginReason = "user",
  config: OIDCConfig = oidcConfig(),
): Promise<PageLinkResult> {
  rememberReturnTo();
  const { state, nonce, challenge } = await pkce.begin();
  let url: string;
  try {
    url = hostedLoginURL({
      loginBase: config.loginBase,
      tenantID: config.tenant,
      clientID: config.clientID,
      redirectURI: config.redirectURI,
      resource: "iam-admin",
    }, {
      state,
      nonce,
      challenge,
      sessionExpired: reason === "session-expired",
    });
  } catch (error) {
    return hostedLoginFailure(error);
  }
  window.location.assign(url);
  return { ok: true, url, host: new URL(url).host };
}

/** 是否处于授权回调：成功与失败都是终态，两者都不能退回重新登录。 */
export function isCallback(): boolean {
  return readAuthorizationCallback(window.location.search).kind !== "none";
}

/**
 * 回调失败时的用户文案：只按 OAuth 标准错误标识分类，服务端描述不进界面
 * （可能含上游细节），机器信息保留在错误的 code / details 里。
 */
const CALLBACK_ERROR_KEYS: Record<string, string> = {
  access_denied: "error.authorizationDenied",
  login_required: "error.authorizationDenied",
  consent_required: "error.authorizationDenied",
  server_error: "error.authorizationUnavailable",
  temporarily_unavailable: "error.authorizationUnavailable",
};

/**
 * 完成回调：校验 state 防 CSRF → 用本域 verifier 换 token → 存入 sessionStorage。
 * `?error=` 是授权服务的终态答复（用户拒绝、上游不可用等）：先清 URL 与一次性
 * PKCE 槽位，再把错误抛给界面。若把它当成「没有回调」，App 会立刻再发一次登录，
 * 带着同样的失败结果回到这里，形成无限跳转。
 */
export async function completeLogin(config: OIDCConfig = oidcConfig()): Promise<TokenSet> {
  resetTokenSession();
  const outcome = readAuthorizationCallback(window.location.search);
  if (outcome.kind === "error") {
    const failure = authorizationCallbackFailure(outcome);
    pkce.clear();
    clearCallbackURL();
    throw new IAMError(
      t(CALLBACK_ERROR_KEYS[outcome.error] ?? "error.authorizationFailed"),
      failure.code, failure.details,
    );
  }
  if (outcome.kind !== "code") {
    clearCallbackURL();
    throw new Error(t("error.stateMismatch"));
  }
  // state 校验 + verifier/nonce 取回与清理由 PKCE 模块收口：一次性，绝不重放。
  const consumed = pkce.take(outcome.state);
  if (!consumed) {
    clearCallbackURL();
    throw new Error(t("error.stateMismatch"));
  }
  clearCallbackURL();

  const tokens = await sdk(config).exchangeCode({
    code: outcome.code, codeVerifier: consumed.verifier, nonce: consumed.nonce,
  });
  // 与刷新链路共用同一写入逻辑（轮换写回的一致性收在一处）。
  if (!tokens.refresh_token) {
    throw new Error(t("error.missingRefreshToken"));
  }
  tokenStore().write({
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token,
    idToken: tokens.id_token,
    expiresAt: Date.now() + tokens.expires_in * 1000,
  });
  // 回调成功后才恢复所在页：失败路径保留目标，用户重新登录仍回原处。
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

/**
 * 校验本地 access token 是否仍被认证服务接受。
 * 只有明确的 401/403 才判定会话失效并清本地；网络故障或 5xx 不冒充用户已退出。
 */
export async function validateSession(config: OIDCConfig = oidcConfig()): Promise<boolean> {
  const snapshot = tokenStore().read();
  let token = accessToken();
  if (!token) return false;
  const base = config.authBase || window.location.origin;
  const check = async (bearer: string): Promise<Response | null> => {
    try {
      const response = await fetch(`${base}/oauth2/userinfo`, {
        headers: {
          Authorization: `Bearer ${bearer}`,
          "X-Tenant-ID": config.tenant,
        },
        credentials: "include",
      });
      // 必须读完响应体：未消费的 body 会让 Chromium 保持该请求未完成。
      if (response.body) {
        try {
          await response.arrayBuffer();
        } catch {
          // 忽略：状态码仍是唯一的会话判定依据。
        }
      }
      return response;
    } catch {
      return null;
    }
  };

  let response = await check(token);
  if (response === null) return true;
  // access_token 已过期但本地持有 refresh_token 时，先通过 TokenSession 轮换一次，
  // 避免 15 分钟后刷新页面销毁仍然有效的 7 天会话。
  if (response.status === 401 && snapshot?.refreshToken) {
    try {
      const session = new TokenSession(sdk(config), tokenStore());
      const refreshed = await session.refresh();
      token = refreshed.accessToken;
      response = await check(token);
      if (response === null) return true;
    } catch (err) {
      if (err instanceof IAMError && (err.code === "STATE_UNAVAILABLE" || err.code === "NETWORK_ERROR")) {
        return true;
      }
      clearLocalSession();
      return false;
    }
  }
  if (response.status === 401 || response.status === 403) {
    clearLocalSession();
    return false;
  }
  return true;
}

/**
 * 退出：先请认证服务撤销凭据并清 SSO Cookie，再回到 console 根路径。
 * end_session 的 hint 可能已过期（例如密钥轮换前的旧会话）；无论服务端是否接受，
 * 本地会话都必须清掉，用户必须落到登录页，而不是停在原始错误响应上。
 */
export async function logout(config: OIDCConfig = oidcConfig()): Promise<void> {
  resetTokenSession();
  let idToken = "";
  try { idToken = tokenStorage().getItem(IDTOKEN_KEY) || ""; } catch { /* 存储不可用时仍完成本地退出 */ }
  clearLocalSession();
  const target = config.redirectURI || `${window.location.origin}/`;
  const query = new URLSearchParams({
    client_id: config.clientID,
    post_logout_redirect_uri: target,
  });
  if (idToken) query.set("id_token_hint", idToken);
  const base = config.authBase || window.location.origin;
  const endpoint = !idToken && config.tenant
    ? `${base}/t/${encodeURIComponent(config.tenant)}/oauth2/end_session`
    : `${base}/oauth2/end_session`;
  try {
    await fetch(`${endpoint}?${query.toString()}`, {
      credentials: "include",
      redirect: "manual",
    });
  } catch { /* 认证服务不可用时仍按本地退出处理，不让用户停在错误页 */ }
  window.location.assign(target);
}

/** 仅清本地会话（测试/内部使用）。 */
export function clearLocalSession(): void {
  for (const key of TOKEN_KEYS) {
    try { tokenStorage().removeItem(key); } catch { /* 忽略 */ }
  }
  purgeLegacyLocalTokens();
  try { pkce.clear(); } catch { /* 忽略 */ }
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
