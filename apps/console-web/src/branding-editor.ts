import { t } from "./i18n/index.ts";
// 品牌草稿的纯深模块：字段白名单、默认值补齐、校验与 dirty 判定都在这里。
// 组件和 hook 只看到 Branding 形状，不需要知道哪些字段可编辑、哪些是版本元数据，
// 也不需要重复一遍后端的 URL / 色值约束。

import { DEFAULT_BRAND } from "@iam/ui";
import type { Branding } from "./data.ts";

export type BrandingFields = Omit<Branding, "tenantId" | "draftVersion" | "publishedAt">;

const COLOR = /^#[0-9A-Fa-f]{6}$/;

const EDITABLE_FIELDS = new Set<keyof BrandingFields>([
  "productName", "organizationName", "copyright", "primaryColor",
  "logoUrl", "faviconUrl", "locale", "login",
]);

function safeURL(value: string | undefined): boolean {
  if (!value) return true;
  return value.startsWith("https://") || (value.startsWith("/") && !value.startsWith("//"));
}

function fieldsOf(value: Branding): BrandingFields {
  return {
    productName: value.productName,
    organizationName: value.organizationName,
    copyright: value.copyright,
    primaryColor: value.primaryColor,
    ...(value.logoUrl ? { logoUrl: value.logoUrl } : {}),
    ...(value.faviconUrl ? { faviconUrl: value.faviconUrl } : {}),
    ...(value.locale?.length ? { locale: value.locale } : {}),
    ...(value.login ? { login: value.login } : {}),
  };
}

export function createBrandingEditor() {
  return {
    /** 把后端 wire 补成完整可编辑形状；未知字段不进入草稿。 */
    normalize(value: Branding): Branding {
      const merged = {
        ...DEFAULT_BRAND,
        ...value,
        productName: value.productName || DEFAULT_BRAND.productName,
        organizationName: value.organizationName || DEFAULT_BRAND.organizationName,
        copyright: value.copyright || DEFAULT_BRAND.copyright,
        primaryColor: value.primaryColor || DEFAULT_BRAND.primaryColor,
        login: value.login ?? { showRegister: true, showForgotPassword: true },
      };
      return {
        tenantId: value.tenantId,
        ...fieldsOf(merged),
        draftVersion: value.draftVersion ?? 0,
        publishedAt: value.publishedAt ?? "",
      };
    },

    /** 只接受可编辑字段；版本与租户元数据无法从表单误改。 */
    update(current: Branding, patch: Partial<BrandingFields>): Branding {
      const next = { ...current };
      for (const key of Object.keys(patch) as (keyof BrandingFields)[]) {
        if (!EDITABLE_FIELDS.has(key)) continue;
        (next as unknown as Record<string, unknown>)[key] = patch[key];
      }
      return next;
    },

    validate(current: Branding): string | null {
      if (!current.productName.trim()) return t("branding.error.productNameRequired");
      if (current.productName.length > 80) return t("branding.error.productNameTooLong");
      if ((current.organizationName ?? "").length > 120) return t("orgs.error.nameTooLong");
      if ((current.copyright ?? "").length > 200) return t("branding.error.copyrightTooLong");
      if (!COLOR.test(current.primaryColor)) return t("branding.error.primaryColor");
      if (!safeURL(current.logoUrl)) return t("branding.error.logoUrl");
      if (!safeURL(current.faviconUrl)) return t("branding.error.faviconUrl");
      if (current.locale && current.locale.length > 10) return t("branding.error.tooManyLocales");
      if (current.locale?.some((tag) => !tag.trim())) return t("branding.error.emptyLocale");
      return null;
    },

    /** 比较范围只含可编辑字段；草稿版本变化不代表用户改了内容。 */
    dirty(current: Branding, baseline: Branding): boolean {
      return JSON.stringify(fieldsOf(current)) !== JSON.stringify(fieldsOf(baseline));
    },

    /** 表单里的逗号分隔输入统一投影为 wire 数组。 */
    parseLocales(value: string): string[] {
      return value.split(/[,，]/).map((tag) => tag.trim()).filter(Boolean);
    },
  };
}

export type BrandingEditor = ReturnType<typeof createBrandingEditor>;
