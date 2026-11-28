// 共享 UI token：托管页面与管理台共用的主题与品牌注入工具。
// 设计方向：Apple 风格 —— 系统字族、柔和渐变品牌区、320px 窄表单卡片。

export type ThemeMode = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";

export interface BrandTheme {
  tenantId: string;
  productName: string;
  organizationName: string;
  logoUrl?: string;
  faviconUrl?: string;
  copyright: string;
  primaryColor: string;
  locale?: string[];
  login?: {
    showRegister?: boolean;
    showForgotPassword?: boolean;
    captcha?: string;
  };
}

export const DEFAULT_BRAND: BrandTheme = {
  tenantId: "",
  productName: "Workforce ID",
  organizationName: "IAM",
  copyright: "© 2026 IAM",
  primaryColor: "#FFE3D6",
};

export function systemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || !window.matchMedia) return "light";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  return mode === "system" ? systemTheme() : mode;
}

export function watchSystemTheme(onChange: (theme: ResolvedTheme) => void): () => void {
  if (typeof window === "undefined" || !window.matchMedia) return () => {};
  const query = window.matchMedia("(prefers-color-scheme: dark)");
  const handler = (event: MediaQueryListEvent) => onChange(event.matches ? "dark" : "light");
  query.addEventListener?.("change", handler);
  return () => query.removeEventListener?.("change", handler);
}

/** 把主题与品牌写入根元素 CSS 变量，布局结构与对比度基线不受品牌影响。 */
export function applyTheme(mode: ThemeMode, brand?: BrandTheme): ResolvedTheme {
  if (typeof document === "undefined") return resolveTheme(mode);
  const resolved = resolveTheme(mode);
  const root = document.documentElement;
  root.dataset.iamTheme = resolved;
  root.style.setProperty("--brand-primary", brand?.primaryColor || DEFAULT_BRAND.primaryColor);
  if (brand?.faviconUrl) {
    let link = document.querySelector<HTMLLinkElement>("link[rel='icon']");
    if (!link) {
      link = document.createElement("link");
      link.rel = "icon";
      document.head.appendChild(link);
    }
    link.href = brand.faviconUrl;
  }
  return resolved;
}

export const UI_PACKAGE = "@iam/ui" as const;
