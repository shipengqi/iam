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
}

/** 拼接登录路径：保留 loginBase 的路径前缀（反代部署在子路径下时同样成立）。 */
function loginPath(base: URL): string {
  return base.pathname.replace(/\/+$/, "") + HOSTED_LOGIN_PATH;
}

/**
 * 生成托管登录页的握手 URL。纯函数：不生成也不保存 verifier。
 * 校验失败抛 IAMError(VALIDATION_ERROR)，调用方不跳转。
 */
export function hostedLoginURL(config: HostedLoginConfig, pkce: HostedLoginPKCE): string {
  const rawBase = (config.loginBase || "").trim();
  if (!rawBase) throw new IAMError("loginBase 必填", "VALIDATION_ERROR");

  let base: URL;
  try {
    base = new URL(rawBase);
  } catch {
    throw new IAMError("loginBase 不是合法 URL", "VALIDATION_ERROR");
  }
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new IAMError("loginBase 必须是 http(s)", "VALIDATION_ERROR");
  }
  if (base.username || base.password) {
    throw new IAMError("loginBase 不得携带凭据", "VALIDATION_ERROR");
  }
  if (!base.host) throw new IAMError("loginBase 缺少主机名", "VALIDATION_ERROR");

  const tenantID = (config.tenantID || "").trim();
  const clientID = (config.clientID || "").trim();
  const redirectURI = (config.redirectURI || "").trim();
  if (!tenantID) throw new IAMError("tenantID 必填", "VALIDATION_ERROR");
  if (!clientID) throw new IAMError("clientID 必填", "VALIDATION_ERROR");
  if (!redirectURI) throw new IAMError("redirectURI 必填", "VALIDATION_ERROR");
  if (!pkce.state || !pkce.nonce || !pkce.challenge) {
    throw new IAMError("PKCE state / nonce / challenge 必填", "VALIDATION_ERROR");
  }

  const url = new URL(base.toString());
  url.pathname = loginPath(base);
  url.username = "";
  url.password = "";
  url.hash = "";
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
  url.search = params.toString();
  return url.toString();
}
