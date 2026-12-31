// 托管登录页（pages-web）的握手契约：应用 → 托管页 → /oauth2/authorize → 回调。
// 这一段过去只有 console-web 的 page-links.ts 一份私有实现，外部应用要接进来
// 必须抄它的参数集合与校验规则；本模块把它变成 SDK 的公开能力。
//
// 不变量：
//   - loginBase（托管页地址）只能来自部署配置，绝不来自 URL query——否则任意构造的
//     链接就能决定 identifier + password 投递到哪台主机。
//   - 握手 URL 只带白名单键；api_base / issuer / code_verifier 永不进入。
//   - verifier 由调用方持有的 PKCE 会话保存，本模块只接收 challenge。

import { IAMError } from "./envelope.ts";

/** 托管登录页的登录路径；与 pages-web 的路由一致。 */
export const HOSTED_LOGIN_PATH = "/login";

/**
 * 握手 URL 允许的全部键。与 console-web 的 LOGIN_REDIRECT_KEYS 同一份语义：
 * 托管页从自己的部署配置解析认证地址，不信任 URL 里的 api_base / issuer。
 */
export const HOSTED_LOGIN_KEYS = [
  "tenant_id", "client_id", "redirect_uri", "resource", "state", "nonce",
  "code_challenge", "code_challenge_method",
] as const;

/** 会话过期跳转才追加的可选键。 */
export const OPTIONAL_HOSTED_LOGIN_KEY = "session_expired";

export type LoginBaseErrorCode =
  | "base_missing"
  | "base_invalid"
  | "scheme"
  | "credentials"
  | "placeholder";

/** 全部握手校验失败原因。details.code 是调用方映射 UI 文案的稳定契约。 */
export type HostedLoginErrorCode =
  | LoginBaseErrorCode
  | "tenant_missing"
  | "client_missing"
  | "redirect_uri_missing"
  | "pkce_incomplete";

export type HostedPageErrorCode = LoginBaseErrorCode | "tenant_missing";

export interface HostedPageConfig {
  loginBase: string;
  tenantID: string;
}

/** Preview and email links carry only the tenant and optional one-time token.
 * path is a single hosted route such as /login or /reset-password. */
export function hostedPageURL(config: HostedPageConfig, path: string, token = ""): string {
  const invalid = validateLoginBase(config.loginBase);
  if (invalid) throw invalidHandshake(invalid, `loginBase 校验失败: ${invalid}`);
  const tenantID = config.tenantID.trim();
  if (!tenantID) throw invalidHandshake("tenant_missing", "tenantID 必填");
  if (!/^\/[a-z0-9-]+$/.test(path)) {
    throw invalidHandshake("base_invalid", "托管页面路径无效");
  }
  const url = new URL(config.loginBase.trim());
  url.pathname = url.pathname.replace(/\/+$/, "") + path;
  url.hash = "";
  url.search = new URLSearchParams({ tenant_id: tenantID }).toString();
  if (token) url.searchParams.set("token", token);
  return url.toString();
}

const PRIVATE_IPV4 = /^(?:10|0)\.|^127\.|^169\.254\.|^192\.168\.|^172\.(?:1[6-9]|2\d|3[01])\./;

function isPlaceholder(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return false;
  if (PRIVATE_IPV4.test(h)) return true;
  if (h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".test")) return true;
  const labels = h.split(".");
  if (labels.length >= 2 && labels[labels.length - 2] === "example") {
    return ["com", "org", "net", "test"].includes(labels[labels.length - 1]);
  }
  return false;
}

/** 托管页面链接 base 的唯一校验规则；邮件链接与登录握手共用。 */
export function validateLoginBase(base: string): LoginBaseErrorCode | null {
  const value = base.trim();
  if (!value) return "base_missing";
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return "base_invalid";
  }
  if (!parsed.host) return "base_invalid";
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "scheme";
  if (parsed.username || parsed.password) return "credentials";
  if (isPlaceholder(parsed.hostname)) return "placeholder";
  return null;
}

function invalidHandshake(code: HostedLoginErrorCode, message: string): IAMError {
  return new IAMError(message, "VALIDATION_ERROR", { code });
}

export interface HostedLoginConfig {
  /** 托管登录页根地址（部署配置），例如 https://login.acme.com。 */
  loginBase: string;
  tenantID: string;
  clientID: string;
  /** 授权码回调地址；必须已在 auth-service 登记为该 client 的 redirect_uri。 */
  redirectURI: string;
  /** 授权受众，默认 iam-userinfo。 */
  resource?: string;
}

export interface HostedLoginPKCE {
  state: string;
  nonce: string;
  challenge: string;
  /** 会话过期触发的跳转才带此标记。 */
  sessionExpired?: boolean;
}

/**
 * 生成托管登录页的握手 URL。纯函数：不生成也不保存 verifier。
 * 校验失败抛 IAMError(VALIDATION_ERROR)，调用方不跳转。
 */
export function hostedLoginURL(config: HostedLoginConfig, pkce: HostedLoginPKCE): string {
  const url = new URL(hostedPageURL(config, HOSTED_LOGIN_PATH));
  const tenantID = url.searchParams.get("tenant_id")!;
  const clientID = (config.clientID || "").trim();
  const redirectURI = (config.redirectURI || "").trim();
  if (!clientID) throw invalidHandshake("client_missing", "clientID 必填");
  if (!redirectURI) throw invalidHandshake("redirect_uri_missing", "redirectURI 必填");
  if (!pkce.state || !pkce.nonce || !pkce.challenge) {
    throw invalidHandshake("pkce_incomplete", "PKCE state / nonce / challenge 必填");
  }

  const params = new URLSearchParams({
    tenant_id: tenantID,
    client_id: clientID,
    redirect_uri: redirectURI,
    resource: config.resource || "iam-userinfo",
    state: pkce.state,
    nonce: pkce.nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
  });
  if (pkce.sessionExpired) params.set(OPTIONAL_HOSTED_LOGIN_KEY, "1");
  url.search = params.toString();
  return url.toString();
}
