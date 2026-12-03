import { t } from "./i18n/index.ts";
// 托管登录页地址：唯一真相源是部署契约 CONSOLE_LOGIN_BASE → 同源 /config.json 的 loginBase，
// 与 console 自身发起 OIDC 登录（oidc.ts 的 `${loginBase}/login`）走的是同一个值，不另猜域名。
// 预览只查看已发布页面，不需要 PKCE 参数；但必须带 tenant_id，否则 pages-web 会按
// 自己 /config.json 的默认租户取品牌，看到的是别的租户（或默认品牌）。

import { oidcConfig, type OIDCConfig } from "./oidc.ts";

export interface LoginPageTarget {
  url: string;
  /** 供按钮 title 展示，让运维一眼确认目标站点。 */
  host: string;
}

export type LoginPageResolution =
  | { ok: true; target: LoginPageTarget }
  | { ok: false; reason: string };

/** Dockerfile.console / helm values 的未覆盖默认值，跳过去只会到不存在的站点。 */
const PLACEHOLDER_HOST = /(?:^|\.)example\.(?:com|org|net)$/i;

export function resolveLoginPage(config: OIDCConfig = oidcConfig()): LoginPageResolution {
  const base = config.loginBase?.trim();
  if (!base) return { ok: false, reason: t("error.loginBaseMissing") };

  let parsed: URL;
  try {
    parsed = new URL(base);
  } catch {
    return { ok: false, reason: t("error.loginBaseInvalid") };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: t("error.loginBaseScheme") };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: t("error.loginBaseCredentials") };
  }
  if (PLACEHOLDER_HOST.test(parsed.hostname)) {
    return { ok: false, reason: t("error.loginBasePlaceholder") };
  }
  const tenant = config.tenant?.trim();
  if (!tenant) return { ok: false, reason: t("error.noTenant") };

  // 与 oidc.ts 的 `${loginBase}/login` 完全一致：站点根或带前缀的路径都保留，
  // 同时清掉 loginBase 自带的 query/hash，只留下我们显式设置的 tenant_id。
  parsed.pathname = `${parsed.pathname.replace(/\/+$/, "")}/login`;
  parsed.search = "";
  parsed.hash = "";
  parsed.searchParams.set("tenant_id", tenant);
  return { ok: true, target: { url: parsed.toString(), host: parsed.host } };
}
