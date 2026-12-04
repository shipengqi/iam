// 托管页面链接的共享契约：与 packages/go/platform/pagelinks 使用同一份
// testdata/cases.json。auth-service 的邮件链接与 console 的登录页预览
// 都从这里取规则，不各自猜域名。

export type PageLinkErrorCode =
  | "base_missing"
  | "base_invalid"
  | "scheme"
  | "credentials"
  | "placeholder"
  | "tenant_missing";

export type PageLinkSuccess = {
  ok: true;
  url: string;
  host: string;
};

export type PageLinkFailure = {
  ok: false;
  code: PageLinkErrorCode;
};

export type PageLinkResult = PageLinkSuccess | PageLinkFailure;

const PRIVATE_IPV4 = /^(?:10|0)\.|^127\.|^169\.254\.|^192\.168\.|^172\.(?:1[6-9]|2\d|3[01])\./;

function isPlaceholder(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return false;
  if (PRIVATE_IPV4.test(h)) return true;
  if (
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".test")
  ) {
    return true;
  }
  const labels = h.split(".");
  if (labels.length >= 2 && labels[labels.length - 2] === "example") {
    return ["com", "org", "net", "test"].includes(labels[labels.length - 1]);
  }
  return false;
}

export function validatePageBase(base: string): PageLinkErrorCode | null {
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

/**
 * OIDC 握手跳转允许的全部键。api_base / issuer 不在此列：托管页必须从部署配置
 * 解析认证地址，否则任意构造的 URL 就能决定 identifier + password 发往何处。
 * PKCE verifier 从不进入这里，只有 challenge 出 console。
 */
export const LOGIN_REDIRECT_KEYS = [
  "tenant_id", "client_id", "redirect_uri", "resource", "state", "nonce",
  "code_challenge", "code_challenge_method",
] as const;

/** 只在会话过期跳转时追加的可选键。 */
export const OPTIONAL_LOGIN_REDIRECT_KEYS = ["session_expired"] as const;

export type LoginRedirectParams = {
  tenantID: string;
  clientID: string;
  redirectURI: string;
  resource: string;
  state: string;
  nonce: string;
  challenge: string;
  sessionExpired?: boolean;
};

/** 链接拼装的唯一实现：清 query/hash、保留路径前缀、只注入白名单键。 */
function assemble(
  base: string,
  path: string,
  tenantID: string,
  set: (params: URLSearchParams) => void,
): PageLinkResult {
  const invalid = validatePageBase(base);
  if (invalid) return { ok: false, code: invalid };
  const tenant = tenantID.trim();
  if (!tenant) return { ok: false, code: "tenant_missing" };
  if (!path.startsWith("/")) return { ok: false, code: "base_invalid" };

  const parsed = new URL(base.trim());
  parsed.pathname = `${parsed.pathname.replace(/\/+$/, "")}${path}`;
  parsed.search = "";
  parsed.hash = "";
  parsed.username = "";
  parsed.password = "";
  const params = new URLSearchParams();
  params.set("tenant_id", tenant);
  set(params);
  parsed.search = params.toString();
  return { ok: true, url: parsed.toString(), host: parsed.host };
}

/** 邮件链接与预览按钮：只带 tenant_id 与（有令牌时）token。 */
export function resolvePageURL(
  base: string,
  path: string,
  tenantID: string,
  token = "",
): PageLinkResult {
  return assemble(base, path, tenantID, (params) => {
    if (token) params.set("token", token);
  });
}

/** OIDC 握手跳转：与邮件链接共用校验与拼装，参数集合按 LOGIN_REDIRECT_KEYS 收窄。 */
export function resolveLoginRedirect(
  base: string,
  path: string,
  input: LoginRedirectParams,
): PageLinkResult {
  return assemble(base, path, input.tenantID, (params) => {
    params.set("client_id", input.clientID);
    params.set("redirect_uri", input.redirectURI);
    params.set("resource", input.resource);
    params.set("state", input.state);
    params.set("nonce", input.nonce);
    params.set("code_challenge", input.challenge);
    params.set("code_challenge_method", "S256");
    if (input.sessionExpired) params.set("session_expired", "1");
  });
}
