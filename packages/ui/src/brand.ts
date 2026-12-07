// 运行时品牌/主题的唯一模块：wire 形状、展示主题、主题模式解析与存储适配都在这里。
// 管理端的草稿/发布是另一个领域，只消费这里的 Branding，不另立一份形状。

export type ThemeMode = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";

/** tenant_brandings.config_json 的公开视图；sdk-js / pages-web / console-web 共用。 */
export interface Branding {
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
  };
}

export const DEFAULT_BRAND: Branding = {
  tenantId: "",
  productName: "Workforce ID",
  organizationName: "IAM",
  copyright: "© 2026 IAM",
  primaryColor: "#FFE3D6",
};

/** 产品默认图标：favicon 与未配置 logo 时的回退标记共用同一份静态资源。 */
export const DEFAULT_MARK_URL = "/favicon.svg";

/** wire → 展示模型：字段补齐一次，调用方不再逐字段复制。 */
export function brandingFromWire(wire: Branding, tenantId?: string): Branding {
  return { ...DEFAULT_BRAND, ...wire, tenantId: tenantId ?? wire.tenantId };
}

/** 租户声明的语言列表决定视图默认文案；未声明或不支持时回落简体中文。 */
export function brandingLocale(brand: Branding = DEFAULT_BRAND): "zh-CN" | "en-US" {
  const first = brand.locale?.[0]?.toLowerCase();
  return first?.startsWith("en") ? "en-US" : "zh-CN";
}

export interface PresentationTheme {
  resolved: ResolvedTheme;
  primaryColor: string;
  faviconUrl?: string;
}

export function presentationTheme(mode: ThemeMode, brand: Branding = DEFAULT_BRAND): PresentationTheme {
  return {
    resolved: resolveTheme(mode),
    primaryColor: brand.primaryColor || DEFAULT_BRAND.primaryColor,
    ...(brand.faviconUrl ? { faviconUrl: brand.faviconUrl } : {}),
  };
}

export function systemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || !window.matchMedia) return "light";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** system/light/dark 的唯一解析点。 */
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

/** 主题模式存储适配：key 由宿主应用给定，同源多应用不会互相覆盖。 */
export interface ThemeStorage {
  read(): ThemeMode;
  write(mode: ThemeMode): void;
}

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function createThemeStorage(key: string, storage?: KeyValueStorage): ThemeStorage {
  const target = storage ?? (typeof localStorage === "undefined" ? undefined : localStorage);
  return {
    read() {
      const value = target?.getItem(key);
      return value === "light" || value === "dark" || value === "system" ? value : "system";
    },
    write(mode) {
      try { target?.setItem(key, mode); } catch { /* 存储不可用时保持内存态 */ }
    },
  };
}

/** 纯函数：品牌驱动的变量表。视图把它写到自己的容器，宿主根节点不受影响。 */
export function themeVars(brand: Branding = DEFAULT_BRAND): Record<string, string> {
  return { "--brand-primary": brand.primaryColor || DEFAULT_BRAND.primaryColor };
}

/** 把主题与品牌写入根元素；.iam-view 作用域内的视图另用 themeVars 写自己的容器。 */
export function applyTheme(mode: ThemeMode, brand: Branding = DEFAULT_BRAND): ResolvedTheme {
  const theme = presentationTheme(mode, brand);
  if (typeof document === "undefined") return theme.resolved;
  const root = document.documentElement;
  root.dataset.iamTheme = theme.resolved;
  for (const [name, value] of Object.entries(themeVars(brand))) {
    root.style.setProperty(name, value);
  }
  if (theme.faviconUrl) {
    let link = document.querySelector<HTMLLinkElement>("link[rel='icon']");
    if (!link) {
      link = document.createElement("link");
      link.rel = "icon";
      document.head.appendChild(link);
    }
    link.href = theme.faviconUrl;
  }
  return theme.resolved;
}

export const UI_PACKAGE = "@iam/ui" as const;
