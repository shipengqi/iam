import type { ReactNode } from "react";
import type { BrandTheme, ResolvedTheme } from "@iam/ui";
import { useI18n, type Locale } from "../i18n";

interface BrandShellProps {
  brand: BrandTheme;
  resolved: ResolvedTheme;
  onToggleTheme: () => void;
  children: ReactNode;
}

export function BrandShell({ brand, resolved, onToggleTheme, children }: BrandShellProps) {
  const { locale, setLocale, t } = useI18n();

  function toggleLocale() {
    const next: Locale = locale === "zh-CN" ? "en-US" : "zh-CN";
    setLocale(next);
  }

  return (
    <div className="iam-shell">
      <aside className="iam-brand">
        <div className="iam-ring iam-ring-a" />
        <div className="iam-ring iam-ring-b" />
        <div className="iam-brand-top">
          {brand.logoUrl ? (
            <img className="iam-brand-logo" src={brand.logoUrl} alt="" />
          ) : (
            <div className="iam-brand-mark">ID</div>
          )}
          <span>{brand.productName}</span>
        </div>
        <div className="iam-brand-main">
          <h1 className="iam-brand-title">{t("brand.headline1")}<br />{t("brand.headline2")}</h1>
          <p className="iam-brand-desc">{t("brand.desc")}</p>
        </div>
        <div className="iam-brand-foot">
          <span>{brand.tenantId || t("brand.defaultTenant")}</span>
          <span>{brand.copyright}</span>
        </div>
      </aside>
      <main className="iam-stage">
        <div className="iam-tools">
          <button type="button" className="iam-tool iam-locale" onClick={toggleLocale} aria-label={t("locale.switch")} title={t("locale.switch")}>
            {locale === "zh-CN" ? "EN" : "中文"}
          </button>
          <button type="button" className="iam-tool" onClick={onToggleTheme} aria-label={t("theme.toggle")} title={t("theme.toggle")}>
            {resolved === "light" ? t("theme.dark") : t("theme.light")}
          </button>
        </div>
        {children}
      </main>
    </div>
  );
}
