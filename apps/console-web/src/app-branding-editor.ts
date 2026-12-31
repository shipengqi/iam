// 应用品牌的纯深模块：字段白名单、校验与变更判定都在这里。
// 这里没有租户事实和登录策略入口；空串保留给后端归一化，不在此悄悄改写。

import type { AppBrandingOverlay, AppBrandingView } from "./data.ts";

import { validateBrandFields } from "./branding-fields.ts";
export { HEADLINE_MAX, DESC_MAX, COPY_LOCALES_MAX } from "./branding-fields.ts";

const EDITABLE_FIELDS = new Set<keyof AppBrandingOverlay>([
  "productName", "logoUrl", "faviconUrl", "primaryColor", "login",
]);



function stableCopy(overlay: AppBrandingOverlay): AppBrandingOverlay {
  const copy = overlay.login?.copy;
  if (!copy) return overlay;
  return {
    ...overlay,
    login: { copy: Object.fromEntries(Object.keys(copy).sort().map((tag) => [tag, copy[tag]])) },
  };
}

function whitelisted(input: AppBrandingOverlay): AppBrandingOverlay {
  const out: AppBrandingOverlay = {};
  if (input.productName !== undefined) out.productName = input.productName;
  if (input.logoUrl !== undefined) out.logoUrl = input.logoUrl;
  if (input.faviconUrl !== undefined) out.faviconUrl = input.faviconUrl;
  if (input.primaryColor !== undefined) out.primaryColor = input.primaryColor;
  if (input.login?.copy !== undefined) out.login = { copy: { ...input.login.copy } };
  return out;
}

export function createAppBrandingEditor() {
  return {
    /** 只取可覆盖字段；后端返回的其他内容不进入编辑状态。 */
    normalize(view: AppBrandingView): AppBrandingOverlay {
      return whitelisted(view.overlay ?? {});
    },

    /** 只接受白名单字段的改动，避免表单误改租户事实或登录策略。 */
    update(current: AppBrandingOverlay, patch: Partial<AppBrandingOverlay>): AppBrandingOverlay {
      const next: AppBrandingOverlay = { ...whitelisted(current) };
      const clean = whitelisted(patch as AppBrandingOverlay);
      for (const key of Object.keys(clean) as (keyof AppBrandingOverlay)[]) {
        if (!EDITABLE_FIELDS.has(key)) continue;
        (next as Record<string, unknown>)[key] = (clean as Record<string, unknown>)[key];
      }
      return next;
    },

    /** 提交给服务端的稀疏内容；空串照原样发送，由服务端按空 = 未设置处理。 */
    overlayOf(draft: AppBrandingOverlay): AppBrandingOverlay {
      return whitelisted(draft);
    },

    validate(draft: AppBrandingOverlay): string | null {
      return validateBrandFields(draft);
    },

    dirty(current: AppBrandingOverlay, baseline: AppBrandingOverlay): boolean {
      return JSON.stringify(stableCopy(whitelisted(current))) !==
        JSON.stringify(stableCopy(whitelisted(baseline)));
    },

    /** 表单展示租户语言与已有标语语言的并集，避免切换语言时丢内容。 */
    copyLocales(draft: AppBrandingOverlay, tenantLocales: string[]): string[] {
      return [...new Set([...(tenantLocales ?? []), ...Object.keys(draft.login?.copy ?? {})])]
        .map((tag) => tag.trim()).filter(Boolean);
    },

    setCopy(
      current: AppBrandingOverlay, locale: string, patch: { headline?: string; desc?: string },
    ): AppBrandingOverlay {
      const copy = { ...(current.login?.copy ?? {}) };
      copy[locale] = { ...copy[locale], ...patch };
      return { ...current, login: { copy } };
    },
  };
}

export type AppBrandingEditor = ReturnType<typeof createAppBrandingEditor>;
