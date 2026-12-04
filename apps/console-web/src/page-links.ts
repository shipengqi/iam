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

export function resolvePageURL(
  base: string,
  path: string,
  tenantID: string,
  token = "",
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
  if (token) params.set("token", token);
  parsed.search = params.toString();
  return { ok: true, url: parsed.toString(), host: parsed.host };
}
