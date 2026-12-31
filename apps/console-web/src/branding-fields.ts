import { t } from "./i18n/index.ts";
import type { LoginCopy } from "@iam/ui";

export const HEADLINE_MAX = 60;
export const DESC_MAX = 120;
export const COPY_LOCALES_MAX = 10;
const COLOR = /^#[0-9A-Fa-f]{6}$/;

function safeURL(value: string | undefined): boolean {
  if (!value) return true;
  return value.startsWith("https://") || (value.startsWith("/") && !value.startsWith("//"));
}

/** Immediate field feedback; the server remains authoritative for asset host restrictions. */
export function validateBrandFields(fields: {
  productName?: string; primaryColor?: string; logoUrl?: string; faviconUrl?: string;
  login?: { copy?: Record<string, LoginCopy> };
}): string | null {
  if ((fields.productName ?? "").length > 80) return t("branding.error.productNameTooLong");
  if (fields.primaryColor && !COLOR.test(fields.primaryColor)) return t("branding.error.primaryColor");
  if (!safeURL(fields.logoUrl)) return t("branding.error.logoUrl");
  if (!safeURL(fields.faviconUrl)) return t("branding.error.faviconUrl");
  const copy = Object.entries(fields.login?.copy ?? {});
  if (copy.length > COPY_LOCALES_MAX) return t("branding.error.tooManyCopyLocales");
  for (const [tag, entry] of copy) {
    if (!tag.trim()) return t("branding.error.emptyCopyLocale");
    if ((entry.headline ?? "").length > HEADLINE_MAX) return t("branding.error.headlineTooLong");
    if ((entry.desc ?? "").length > DESC_MAX) return t("branding.error.descTooLong");
  }
  return null;
}
