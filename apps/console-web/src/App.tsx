// IAM 管理台外壳：顶栏 + 导航 + 页面容器。

import { useEffect, useRef, useState } from "react";
import type { ThemeMode } from "@iam/ui";
import * as session from "./oidc.ts";
import { enterConsole } from "./console-session.ts";
import { ConnectionDialog, Notice, OneTimeCredentialModal } from "./components";
import { ConsoleProvider, useConsole } from "./store";
import type { PageKey } from "./data";
import { AppsPage, AuditPage, BrandingPage, PoliciesPage } from "./pages-config";
import { IdentityPage, IntegrationsPage, PermissionsPage, RolesPage } from "./pages-access";
import { OrgsPage, OverviewPage, UsersPage } from "./pages-basic";

const NAV: { key: PageKey; label: string }[] = [
  { key: "overview", label: "概览" },
  { key: "orgs", label: "组织" },
  { key: "users", label: "用户" },
  { key: "roles", label: "角色" },
  { key: "permissions", label: "权限" },
  { key: "identity", label: "身份来源" },
  { key: "integrations", label: "集成" },
  { key: "apps", label: "应用" },
  { key: "branding", label: "品牌" },
  { key: "policies", label: "策略" },
  { key: "audit", label: "审计" },
];

function nextThemeMode(mode: ThemeMode): ThemeMode {
  return mode === "light" ? "dark" : mode === "dark" ? "system" : "light";
}

function themeModeLabel(mode: ThemeMode): string {
  return mode === "light" ? "浅色" : mode === "dark" ? "深色" : "跟随系统";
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

function Page() {
  const { page } = useConsole();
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
    case "audit": return <AuditPage />;
  }
}

function ConsoleShell() {
  const { page, setPage, data, themeMode, setThemeMode, connected, disconnect, setScope } = useConsole();
  const [connecting, setConnecting] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const syncHash = () => {
      const hash = window.location.hash.replace("#", "") as PageKey;
      if (NAV.some((item) => item.key === hash)) setPage(hash);
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [setPage]);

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
  const themeTitle = `主题：${themeModeLabel(themeMode)}，点击切换到${themeModeLabel(nextMode)}`;

  return (
    <div className="console-shell">
      <header className="console-header">
        <span className="console-brand">IAM Console</span>
        <button className="console-chip" onClick={() => setConnecting(true)} title="连接状态（只读）">{data.tenant.key} ▾</button>
        <button className="console-chip" onClick={() => setConnecting(true)} title="连接状态（只读）">{connected ? "已登录" : "未登录"}</button>
        <span className="console-spacer" />
        <div className="console-header-actions">
          <button
            type="button"
            className="console-icon-btn"
            onClick={() => setThemeMode(nextMode)}
            aria-label="切换主题"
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
              <span className="console-user">管理员</span>
              <span className="console-avatar" aria-hidden="true">管</span>
            </button>
            {userMenuOpen ? (
              <div className="console-menu" role="menu">
                <button className="console-menu-item" role="menuitem" onClick={() => { setUserMenuOpen(false); disconnect(); }}>退出登录</button>
              </div>
            ) : null}
          </div>
        </div>
      </header>
      <div className="console-layout">
        <nav className="console-nav" aria-label="主导航">
          {NAV.map((item) => (
            <a key={item.key} href={`#${item.key}`} className={page === item.key ? "active" : ""}
              aria-current={page === item.key ? "page" : undefined}
              onClick={(event) => { event.preventDefault(); selectPage(item.key); }}>
              {item.label}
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
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // StrictMode replays effects; an authorization code must only be consumed once.
  const entry = useRef<Promise<boolean> | null>(null);
  useEffect(() => {
    let active = true;
    entry.current ??= enterConsole(session);
    void entry.current.then((authenticated) => {
      if (active) setReady(authenticated);
    }).catch((reason: unknown) => {
      if (active) setError(reason instanceof Error ? reason.message : "无法完成登录");
    });
    return () => { active = false; };
  }, []);

  if (!ready) return (
    <main className="panel" role={error ? "alert" : "status"}>
      <h1>{error ? "登录失败" : "正在跳转登录…"}</h1>
      {error ? <>
        <p>{error}</p>
        <button className="btn primary" onClick={() => {
          setError(null);
          void session.login().catch((reason: unknown) => {
            setError(reason instanceof Error ? reason.message : "无法跳转登录");
          });
        }}>重新登录</button>
      </> : null}
    </main>
  );
  return <ConsoleProvider><ConsoleShell /></ConsoleProvider>;
}
