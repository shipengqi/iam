import { t } from "./i18n/index.ts";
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
  | { ok: false; reason: string };

const reasons: Record<PageLinkErrorCode, string> = {
  base_missing: t("error.loginBaseMissing"),
  base_invalid: t("error.loginBaseInvalid"),
  scheme: t("error.loginBaseScheme"),
  credentials: t("error.loginBaseCredentials"),
  placeholder: t("error.loginBasePlaceholder"),
  tenant_missing: t("error.noTenant"),
};

export function resolveLoginPage(config: OIDCConfig = oidcConfig()): LoginPageResolution {
  const result = resolvePageURL(config.loginBase ?? "", "/login", config.tenant ?? "");
  if (!result.ok) return { ok: false, reason: reasons[result.code] };
  return { ok: true, target: { url: result.url, host: result.host } };
}
