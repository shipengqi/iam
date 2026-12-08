import { t } from "./i18n/index.ts";
// 品牌草稿的纯深模块：字段白名单、默认值补齐、校验与 dirty 判定都在这里。
// 组件和 hook 只看到 Branding 形状，不需要知道哪些字段可编辑、哪些是版本元数据，
// 也不需要重复一遍后端的 URL / 色值约束。

import { declaredLocales, DEFAULT_BRAND, DEFAULT_LOCALE, LOCALES, type Locale, type LoginCopy } from "@iam/ui";
import type { Branding } from "./data.ts";

export type BrandingFields = Omit<Branding, "tenantId" | "draftVersion" | "publishedAt">;

const COLOR = /^#[0-9A-Fa-f]{6}$/;

/** 与后端 configwire 的上限一致；表单 maxlength 直接用这两个常量。 */
export const HEADLINE_MAX = 60;
export const DESC_MAX = 120;
export const COPY_LOCALES_MAX = 10;

const EDITABLE_FIELDS = new Set<keyof BrandingFields>([
  "productName", "organizationName", "copyright", "primaryColor",
  "logoUrl", "faviconUrl", "locale", "login",
]);

function safeURL(value: string | undefined): boolean {
  if (!value) return true;
  return value.startsWith("https://") || (value.startsWith("/") && !value.startsWith("//"));
}

/** 标语表按语言排序后再比较：键序不同不代表内容变化，不能让 dirty 误报。 */
function stableCopy(copy: Record<string, LoginCopy>): Record<string, LoginCopy> {
  return Object.fromEntries(Object.keys(copy).sort().map((tag) => [tag, copy[tag]]));
}

function fieldsOf(value: Branding): BrandingFields {
  const login = value.login;
  return {
    productName: value.productName,
    organizationName: value.organizationName,
    copyright: value.copyright,
    primaryColor: value.primaryColor,
    ...(value.logoUrl ? { logoUrl: value.logoUrl } : {}),
    ...(value.faviconUrl ? { faviconUrl: value.faviconUrl } : {}),
    ...(value.locale?.length ? { locale: value.locale } : {}),
    ...(login ? { login: { ...login, ...(login.copy ? { copy: stableCopy(login.copy) } : {}) } } : {}),
  };
}

/**
 * 表单只编辑「支持语言集合 + 主语言」两件事，wire 上仍是 locale 数组、首项为主语言。
 * 声明为空时表单展示默认语言，与实际生效行为一致，但不写进草稿。
 */
function supportedLocales(current: Branding): Locale[] {
  const declared = declaredLocales(current);
  return declared.length ? declared : [DEFAULT_LOCALE];
}

/** 主语言永远是集合首项，与登录页初始语言、系统邮件语言的读法一致。 */
function primaryLocale(current: Branding): Locale {
  return supportedLocales(current)[0];
}

/** 主语言固定排首位，其余按平台顺序：同一集合只有一种写法，dirty 才不会误报。 */
function orderLocales(tags: Locale[], primary: Locale): Locale[] {
  return [primary, ...LOCALES.filter((tag) => tag !== primary && tags.includes(tag))];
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
      // 语言在草稿里只保留平台支持的语言，表单展示什么就保存什么，不留下无法生效的标签。
      const declared = declaredLocales(value);
      merged.locale = declared.length ? declared : undefined;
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
      const copy = Object.entries(current.login?.copy ?? {});
      if (copy.length > COPY_LOCALES_MAX) return t("branding.error.tooManyCopyLocales");
      for (const [tag, entry] of copy) {
        if (!tag.trim()) return t("branding.error.emptyCopyLocale");
        if ((entry.headline ?? "").length > HEADLINE_MAX) return t("branding.error.headlineTooLong");
        if ((entry.desc ?? "").length > DESC_MAX) return t("branding.error.descTooLong");
      }
      return null;
    },

    /** 比较范围只含可编辑字段；草稿版本变化不代表用户改了内容。 */
    dirty(current: Branding, baseline: Branding): boolean {
      return JSON.stringify(fieldsOf(current)) !== JSON.stringify(fieldsOf(baseline));
    },

    /** 表单上的支持语言集合；未声明时按默认语言展示，但不写进草稿。 */
    supportedLocales(current: Branding): Locale[] {
      return supportedLocales(current);
    },

    /** 表单上的默认语言，即 wire 数组首项。 */
    primaryLocale(current: Branding): Locale {
      return primaryLocale(current);
    },

    /** 勾选/取消语言：主语言若被保留则继续排首位，否则落到剩余语言的第一项。至少保留一种。 */
    setSupported(current: Branding, tags: Locale[]): Branding {
      const checked = LOCALES.filter((tag) => tags.includes(tag));
      if (!checked.length) return current;
      const preferred = primaryLocale(current);
      return { ...current, locale: orderLocales(checked, checked.includes(preferred) ? preferred : checked[0]) };
    },

    /** 改默认语言只调整数组顺序，不改变集合，也不会动标语表。 */
    setPrimary(current: Branding, tag: Locale): Branding {
      const declared = supportedLocales(current);
      if (!declared.includes(tag)) return current;
      return { ...current, locale: orderLocales(declared, tag) };
    },

    /**
     * 表单要编辑哪几组标语：租户声明的语言 ∪ 已有标语的语言，都没有时给默认语言一组。
     * 保留已配置但已从语言列表移除的键，避免编辑时静默丢数据。
     */
    copyLocales(current: Branding): string[] {
      const configured = Object.keys(current.login?.copy ?? {});
      const tags = [...new Set([...supportedLocales(current), ...configured].map((tag) => tag.trim()).filter(Boolean))];
      return tags.length ? tags : [DEFAULT_LOCALE];
    },

    /** 只改一个 locale 的一组标语，返回新的 Branding；空串保留在草稿里，由后端归一化时丢弃。 */
    setCopy(current: Branding, locale: string, patch: LoginCopy): Branding {
      const copy = { ...(current.login?.copy ?? {}), [locale]: { ...current.login?.copy?.[locale], ...patch } };
      return { ...current, login: { ...current.login, copy } };
    },
  };
}

export type BrandingEditor = ReturnType<typeof createBrandingEditor>;
