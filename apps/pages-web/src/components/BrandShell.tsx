import type { ReactNode } from "react";
import type { BrandTheme, ResolvedTheme } from "@iam/ui";

interface BrandShellProps {
  brand: BrandTheme;
  resolved: ResolvedTheme;
  onToggleTheme: () => void;
  children: ReactNode;
}

export function BrandShell({ brand, resolved, onToggleTheme, children }: BrandShellProps) {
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
          <h1 className="iam-brand-title">欢迎回到<br />你的工作空间</h1>
          <p className="iam-brand-desc">一次登录，进入全部已授权应用。</p>
        </div>
        <div className="iam-brand-foot">
          <span>{brand.tenantId || "默认租户"}</span>
          <span>{brand.copyright}</span>
        </div>
      </aside>
      <main className="iam-stage">
        <button type="button" className="iam-theme" onClick={onToggleTheme} aria-label="切换主题">
          {resolved === "light" ? "深色" : "浅色"}
        </button>
        {children}
      </main>
    </div>
  );
}
