import { t, useI18n } from "./i18n/index.ts";
// IAM 管理台外壳：顶栏 + 导航 + 页面容器。

import { memo, useEffect, useRef, useState } from "react";
import { DEFAULT_MARK_URL, type ThemeMode } from "@iam/ui";
import * as session from "./oidc.ts";
import { enterConsole, LoginRedirectError } from "./console-session.ts";
import { LOGIN_PAGE_ERROR_KEYS } from "./login-page-url.ts";
import { ConnectionDialog, Notice, OneTimeCredentialModal } from "./components";
import { ConsoleProvider, useConsole, useConsoleUI } from "./store";
import type { MessageKey } from "./i18n/messages.ts";
import { ErrorBoundary } from "./error-boundary.tsx";
import type { PageKey } from "./data";
import { ABACPage } from "./pages/abac-page.tsx";
import { AppsPage } from "./pages/apps-page.tsx";
import { AuditPage } from "./pages/audit-page.tsx";
import { BrandingPage } from "./pages/branding-page.tsx";
import { PoliciesPage } from "./pages/policies-page.tsx";
import { IdentityPage } from "./pages/identity-page.tsx";
import { IntegrationsPage } from "./pages/integrations-page.tsx";
import { PermissionsPage } from "./pages/permissions-page.tsx";
import { RolesPage } from "./pages/roles-page.tsx";
import { OrgsPage } from "./pages/orgs-page.tsx";
import { OverviewPage } from "./pages/overview-page.tsx";
import { UsersPage } from "./pages/users-page.tsx";

// 翻译必须发生在渲染期：模块加载时取一次 t() 会让语言切换后导航仍是旧语言。
const NAV: { key: PageKey; labelKey: MessageKey }[] = [
  { key: "overview", labelKey: "nav.overview" },
  { key: "orgs", labelKey: "nav.orgs" },
  { key: "users", labelKey: "nav.users" },
  { key: "roles", labelKey: "nav.roles" },
  { key: "permissions", labelKey: "nav.permissions" },
  { key: "identity", labelKey: "nav.identity" },
  { key: "integrations", labelKey: "nav.integrations" },
  { key: "apps", labelKey: "nav.apps" },
  { key: "branding", labelKey: "nav.branding" },
  { key: "policies", labelKey: "nav.policies" },
  { key: "abac", labelKey: "nav.abac" },
  { key: "audit", labelKey: "nav.audit" },
];

function nextThemeMode(mode: ThemeMode): ThemeMode {
  return mode === "light" ? "dark" : mode === "dark" ? "system" : "light";
}

function themeModeLabel(mode: ThemeMode): string {
  return mode === "light" ? t("theme.light") : mode === "dark" ? t("theme.dark") : t("theme.system");
}

function ThemeIcon({ mode }: { mode: ThemeMode }) {
  const glyph = {
    width: 16,
    height: 16,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };

  if (mode === "dark") {
    return <svg {...glyph}><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" /></svg>;
  }
  if (mode === "system") {
    return <svg {...glyph}><rect x="3" y="4" width="18" height="13" rx="2" /><path d="M8 21h8M12 17v4" /></svg>;
  }
  return <svg {...glyph}><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.42 1.42M17.65 17.65l1.42 1.42M2 12h2M20 12h2M4.93 19.07l1.42-1.42M17.65 6.35l1.42-1.42" /></svg>;
}

const Page = memo(function Page() {
  const { page } = useConsole();
  // Subscribe to locale changes so React.memo never skips re-rendering pages
  // that call the module-level t() adapter after a language toggle.
  useI18n();
  switch (page) {
    case "overview": return <OverviewPage />;
    case "orgs": return <OrgsPage />;
    case "users": return <UsersPage />;
    case "roles": return <RolesPage />;
    case "permissions": return <PermissionsPage />;
    case "identity": return <IdentityPage />;
    case "integrations": return <IntegrationsPage />;
    case "apps": return <AppsPage />;
    case "branding": return <BrandingPage />;
    case "policies": return <PoliciesPage />;
    case "abac": return <ABACPage />;
    case "audit": return <AuditPage />;
  }
});

function ConsoleShell() {
  const { page, setPage, data, disconnect, setScope } = useConsole();
  const { themeMode, setThemeMode } = useConsoleUI();
  const { locale, setLocale, t } = useI18n();
  const [connecting, setConnecting] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const navCenteredOnce = useRef(false);

  useEffect(() => {
    const syncHash = () => {
      const hash = window.location.hash.replace("#", "") as PageKey;
      if (NAV.some((item) => item.key === hash)) setPage(hash);
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [setPage]);

  // 窄屏下导航变成横向滚动条：切换页面后把当前项滚到可视区中间，避免选中项落在屏幕外。
  useEffect(() => {
    const nav = navRef.current;
    if (!nav || !window.matchMedia("(max-width: 820px)").matches) return;
    const active = nav.querySelector<HTMLAnchorElement>('a[aria-current="page"]');
    if (!active) return;
    const navBox = nav.getBoundingClientRect();
    const activeBox = active.getBoundingClientRect();
    const left = Math.max(
      0,
      nav.scrollLeft + activeBox.left - navBox.left - (nav.clientWidth - activeBox.width) / 2,
    );
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    nav.scrollTo({ left, behavior: reduceMotion || !navCenteredOnce.current ? "auto" : "smooth" });
    navCenteredOnce.current = true;
  }, [page, locale]);

  useEffect(() => {
    if (!userMenuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (!userMenuRef.current?.contains(event.target as Node)) setUserMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setUserMenuOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [userMenuOpen]);

  const selectPage = (key: PageKey) => {
    setPage(key);
    setScope(null);
    window.location.hash = key;
  };

  const nextMode = nextThemeMode(themeMode);
  const themeTitle = t("header.themeTitle", {
    current: themeModeLabel(themeMode), next: themeModeLabel(nextMode),
  });

  return (
    <div className="console-shell">
      <header className="console-header">
        <div className="console-brand-group">
          <img className="console-mark" src={DEFAULT_MARK_URL} alt="" />
          <span className="console-brand">IAM Console</span>
        </div>
        <button className="console-chip" onClick={() => setConnecting(true)} title={t("header.connectionStatus")}>{data.tenant.key}</button>
        <span className="console-spacer" />
        <div className="console-header-actions">
          <button
            type="button"
            className="console-icon-btn console-locale-btn"
            onClick={() => setLocale(locale === "zh-CN" ? "en-US" : "zh-CN")}
            aria-label={t("header.toggleLocale")}
            title={t("header.toggleLocale")}
          >
            {locale === "zh-CN" ? "EN" : "中文"}
          </button>
          <button
            type="button"
            className="console-icon-btn"
            onClick={() => setThemeMode(nextMode)}
            aria-label={t("header.toggleTheme")}
            title={themeTitle}
          >
            <ThemeIcon mode={themeMode} />
          </button>
          <div className="console-user-menu" ref={userMenuRef}>
            <button
              className="console-user-chip"
              aria-haspopup="menu"
              aria-expanded={userMenuOpen}
              onClick={() => setUserMenuOpen((open) => !open)}
            >
              <span className="console-user">{t("header.admin")}</span>
              <span className="console-avatar" aria-hidden="true">{t("header.avatarInitial")}</span>
            </button>
            {userMenuOpen ? (
              <div className="console-menu" role="menu">
                <button className="console-menu-item" role="menuitem" onClick={() => { setUserMenuOpen(false); disconnect(); }}>{t("header.signOut")}</button>
              </div>
            ) : null}
          </div>
        </div>
      </header>
      <div className="console-layout">
        <nav ref={navRef} className="console-nav" aria-label={t("nav.ariaLabel")}>
          {NAV.map((item) => (
            <a key={item.key} href={`#${item.key}`} className={page === item.key ? "active" : ""}
              aria-current={page === item.key ? "page" : undefined}
              onClick={(event) => { event.preventDefault(); selectPage(item.key); }}>
              {t(item.labelKey)}
            </a>
          ))}
        </nav>
        <main className="console-main" aria-live="polite"><Page /></main>
      </div>
      <Notice />
      <OneTimeCredentialModal />
      {connecting ? <ConnectionDialog onClose={() => setConnecting(false)} /> : null}
    </div>
  );
}

export function App() {
  const { t } = useI18n();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showFallback, setShowFallback] = useState(false);
  // StrictMode replays effects; an authorization code must only be consumed once.
  const entry = useRef<Promise<boolean> | null>(null);
  useEffect(() => {
    let active = true;
    entry.current ??= enterConsole(session);
    void entry.current.then((authenticated) => {
      if (active) setReady(authenticated);
    }).catch((reason: unknown) => {
      if (!active) return;
      setError(reason instanceof LoginRedirectError
        ? t(LOGIN_PAGE_ERROR_KEYS[reason.code] as MessageKey)
        : reason instanceof Error ? reason.message : t("error.consoleLoginFailed"));
    });
    return () => { active = false; };
  }, []);

  // 浏览器拦截跳转或网络卡住时给出手动入口，避免用户停在空白中间态。
  useEffect(() => {
    if (ready || error) return;
    const timer = window.setTimeout(() => setShowFallback(true), 2500);
    return () => window.clearTimeout(timer);
  }, [ready, error]);

  const retryLogin = () => {
    setError(null);
    void session.login().then((result) => {
      if (!result.ok) setError(t(LOGIN_PAGE_ERROR_KEYS[result.code] as MessageKey));
    }).catch((reason: unknown) => {
      setError(reason instanceof Error ? reason.message : t("error.loginRedirectFailed"));
    });
  };

  if (!ready) return (
    <main className="entry-stage" role={error ? "alert" : "status"}>
      <div className={`entry-card${error ? " entry-card-error" : ""}`}>
        <div className="entry-mark" aria-hidden="true">IAM</div>
        {error ? <>
          <h1 className="entry-title">{t("app.loginFailed")}</h1>
          <p className="entry-desc">{error}</p>
          <div className="entry-actions"><button className="btn primary" onClick={retryLogin}>{t("app.relogin")}</button></div>
        </> : <>
          <span className="entry-spinner" aria-hidden="true" />
          <h1 className="entry-title">{t("app.redirecting")}</h1>
          <p className="entry-desc">{t("app.redirectingHint")}</p>
          {showFallback ? <div className="entry-actions"><button className="btn" onClick={retryLogin}>{t("app.manualRedirect")}</button></div> : null}
        </>}
      </div>
    </main>
  );
  return <ErrorBoundary><ConsoleProvider><ConsoleShell /></ConsoleProvider></ErrorBoundary>;
}
