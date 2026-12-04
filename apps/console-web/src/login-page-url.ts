// 托管登录页地址：唯一真相源是部署契约 PAGES_BASE_URL → console /config.json 的 loginBase。
// 链接校验与拼装复用 page-links.ts，与 Go 端共享同一组契约用例，不另猜域名。

import { oidcConfig, type OIDCConfig } from "./oidc.ts";
import { resolvePageURL, type PageLinkErrorCode } from "./page-links.ts";

export interface LoginPageTarget {
  url: string;
  /** 供按钮 title 展示，让运维一眼确认目标站点。 */
  host: string;
}

export type LoginPageResolution =
  | { ok: true; target: LoginPageTarget }
  | { ok: false; code: PageLinkErrorCode };

/**
 * code → i18n key 的纯映射。翻译必须发生在渲染期：本模块不在加载期调用 t()。
 * 调用方各自 t(LOGIN_PAGE_ERROR_KEYS[code])。
 */
export const LOGIN_PAGE_ERROR_KEYS: Record<PageLinkErrorCode, string> = {
  base_missing: "error.loginBaseMissing",
  base_invalid: "error.loginBaseInvalid",
  scheme: "error.loginBaseScheme",
  credentials: "error.loginBaseCredentials",
  placeholder: "error.loginBasePlaceholder",
  tenant_missing: "error.noTenant",
};

export function resolveLoginPage(config: OIDCConfig = oidcConfig()): LoginPageResolution {
  const result = resolvePageURL(config.loginBase ?? "", "/login", config.tenant ?? "");
  if (!result.ok) return { ok: false, code: result.code };
  return { ok: true, target: { url: result.url, host: result.host } };
}
