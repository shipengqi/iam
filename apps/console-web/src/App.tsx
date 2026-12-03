// IAM 管理台外壳：顶栏 + 导航 + 页面容器。

import { useEffect, useRef, useState } from "react";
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
  const { page, setPage, data, theme, themeMode, setThemeMode, connected, disconnect, setScope } = useConsole();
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

  return (
    <div className="console-shell">
      <header className="console-header">
        <span className="console-brand">IAM Console</span>
        <button className="console-chip" onClick={() => setConnecting(true)} title="登录 / 连接设置">{data.tenant.key} ▾</button>
        <button className="console-chip" onClick={() => setConnecting(true)} title="登录 / 连接设置">{connected ? "已登录" : "未登录"}</button>
        <span className="console-spacer" />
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
        <button
          className="btn"
          onClick={() => setThemeMode(themeMode === "light" ? "dark" : themeMode === "dark" ? "system" : "light")}
          aria-label="切换主题"
          title={`当前主题：${theme}`}
        >{themeMode === "light" ? "浅色" : themeMode === "dark" ? "深色" : "跟随系统"}</button>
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
