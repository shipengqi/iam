import { t } from "./i18n/index.ts";
// 应用级 OIDC 策略的深模块：wire 列表 ↔ 可编辑文本、客户端校验与
// PATCH 负载都在这里。客户端类型/认证方式只读，secret 交付不在此模块。

import type { AppItem, AppPolicyPatch } from "./data.ts";

export const SCOPE_OPTIONS = ["openid", "profile", "email", "phone"] as const;
export const GRANT_OPTIONS = ["authorization_code", "refresh_token", "client_credentials"] as const;
export const AUDIENCE_OPTIONS = ["iam-userinfo", "iam-admin"] as const;

export interface AppPolicyDraft {
  name: string;
  redirectURIs: string;
  postLogoutRedirectURIs: string;
  backChannelLogoutURI: string;
  backChannelLogoutSessionRequired: boolean;
  grantTypes: string;
  scopes: string;
  resourceAudiences: string;
  allowedOrigins: string;
}

const lines = (values: string[] | undefined): string => (values ?? []).join("\n");

export function draftOf(app: AppItem): AppPolicyDraft {
  return {
    name: app.name,
    redirectURIs: lines(app.redirectURIs ?? (app.callback ? [app.callback] : [])),
    postLogoutRedirectURIs: lines(app.postLogoutRedirectURIs),
    backChannelLogoutURI: app.backChannelLogoutURI ?? "",
    backChannelLogoutSessionRequired: app.backChannelLogoutSessionRequired === true,
    grantTypes: lines(app.grantTypes),
    scopes: lines(app.scopes),
    resourceAudiences: lines(app.resourceAudiences),
    allowedOrigins: lines(app.allowedOrigins),
  };
}

function parseList(raw: string): string[] {
  return raw.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean);
}

function validAudience(value: string, allowAdminAudience = false): boolean {
  if (value === "iam-userinfo") return true;
  if (allowAdminAudience && value === "iam-admin") return true;
  if (value.toLowerCase().includes("admin")) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname !== "" &&
      !parsed.username && !parsed.password && !parsed.search && !parsed.hash;
  } catch {
    return false;
  }
}

function validRedirect(value: string): boolean {
  if (value.includes("*")) return false;
  try {
    const parsed = new URL(value);
    if (parsed.username || parsed.password || parsed.hash) return false;
    if (parsed.protocol === "https:") return true;
    if (parsed.protocol === "http:") {
      return ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
    }
    return false;
  } catch {
    return false;
  }
}

export function validateDraft(draft: AppPolicyDraft, options?: { allowAdminAudience?: boolean }): string | null {
  if (!draft.name.trim()) return t("apps.error.nameRequired");
  const grants = parseList(draft.grantTypes);
  const isM2M = grants.includes("client_credentials");
  if (!grants.length || grants.some((value) => !GRANT_OPTIONS.includes(value as typeof GRANT_OPTIONS[number]))) {
    return t("apps.error.grantInvalid");
  }
  // 与后端 ValidateAppPolicy 对齐：client_credentials 与 authorization_code/refresh_token 互斥；
  // 交互式应用必须包含 authorization_code 与至少一个合法 redirect_uri，M2M 应用 redirect_uris 可空。
  if (isM2M && grants.length > 1) {
    return t("apps.error.grantInvalid");
  }
  if (!isM2M && !grants.includes("authorization_code")) {
    return t("apps.error.grantInvalid");
  }
  const redirects = parseList(draft.redirectURIs);
  if ((!isM2M && !redirects.length) || redirects.some((value) => !validRedirect(value))) {
    return t("apps.error.redirectInvalid");
  }
  const postLogout = parseList(draft.postLogoutRedirectURIs);
  if (postLogout.some((value) => !validRedirect(value))) {
    return t("apps.error.postLogoutInvalid");
  }
  const backChannel = parseList(draft.backChannelLogoutURI);
  if (backChannel.length > 1 || backChannel.some((value) => !validRedirect(value))) {
    return t("apps.error.backChannelInvalid");
  }
  const scopes = parseList(draft.scopes);
  if (!isM2M && scopes.some((value) => !SCOPE_OPTIONS.includes(value as typeof SCOPE_OPTIONS[number]))) {
    return t("apps.error.scopeInvalid");
  }
  const audiences = parseList(draft.resourceAudiences);
  if (audiences.some((value) => !validAudience(value, options?.allowAdminAudience))) {
    return t("apps.error.audienceInvalid");
  }
  return null;
}

/** 只产出后端白名单字段；显式空数组表示清空，服务端仍是规则权威。 */
export function toPatch(draft: AppPolicyDraft): AppPolicyPatch {
  return {
    name: draft.name.trim(),
    redirect_uris: parseList(draft.redirectURIs),
    post_logout_redirect_uris: parseList(draft.postLogoutRedirectURIs),
    back_channel_logout_uri: draft.backChannelLogoutURI.trim(),
    back_channel_logout_session_required: draft.backChannelLogoutSessionRequired,
    grant_types: parseList(draft.grantTypes),
    scopes: parseList(draft.scopes),
    resource_audiences: parseList(draft.resourceAudiences),
    allowed_origins: parseList(draft.allowedOrigins),
  };
}
