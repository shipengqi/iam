import { useEffect, useMemo, useState, type ReactNode } from "react";
import { IAMClient, type PublicTenantConfig } from "@iam/sdk-js";
import { IamProvider } from "@iam/sdk-react";
import {
  applyTheme,
  brandingFromWire,
  createThemeStorage,
  DEFAULT_BRAND,
  resolveTheme,
  switchableLocales,
  watchSystemTheme,
  type Branding,
  type ResolvedTheme,
  type ThemeMode,
} from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
import { AccountPage } from "./pages/Account";
import { ConsentPage } from "./pages/Consent";
import { LoginPage } from "./pages/Login";
import { RegisterPage } from "./pages/Register";
import { ForgotPasswordPage } from "./pages/ForgotPassword";
import { ResetPasswordPage } from "./pages/ResetPassword";
import { VerifyEmailPage } from "./pages/VerifyEmail";
import { MfaPage } from "./pages/Mfa";
import { PasskeyPage } from "./pages/Passkey";
import { I18nProvider, useI18n } from "./i18n";
import { zhCN, type MessageKey } from "./i18n/messages";
import type { PageKey } from "./types";
import { resolvePagesOptions, type PagesRuntimeConfig } from "./runtime-config";
import { ErrorBoundary, ErrorState } from "./error-state.tsx";
import { navigationErrorKind } from "./error-state.ts";
import { resolvePage } from "./page-route.ts";
import { pageNavigationURL } from "./page-navigation.ts";

/** 把 pages-web 的 i18n / 主题适配到共享视图。App 在 I18nProvider 之外，故单独一层适配器。 */
function HostedShell({ brand, resolved, onToggleTheme, children }: {
  brand: Branding;
  resolved: ResolvedTheme;
  onToggleTheme: () => void;
  children: ReactNode;
}) {
  const { locale, setLocale, t } = useI18n();
  // 切换器只在租户声明了多种语言时出现，且只在声明集合内轮转；
  // 未声明视为不限制，可切换平台支持的所有语言。
  const switchable = switchableLocales(brand);
  const nextLocale = switchable[(switchable.indexOf(locale) + 1) % switchable.length];
  return (
    <BrandingView
      brand={brand}
      theme={resolved}
      locale={locale}
      t={(key) => (key in zhCN ? t(key as MessageKey) : undefined)}
      onToggleTheme={onToggleTheme}
      onToggleLocale={switchable.length > 1 ? () => setLocale(nextLocale) : undefined}
    >
      {children}
    </BrandingView>
  );
}

/** null 表示未知地址：由调用方渲染显式错误态，不冒充「未登录」。 */
function currentPage(): PageKey | null {
  return resolvePage(window.location.pathname, window.location.search);
}

/** 运行配置由 bootstrap 先落定再注入：App 不再自读配置，首帧就有正确的认证地址。 */
export function App({ runtime }: { runtime: PagesRuntimeConfig }) {
  const themeStore = useMemo(() => createThemeStorage("iam-theme"), []);
  const params = useMemo(() => new URLSearchParams(window.location.search), []);
  const [discoveredTenantID, setDiscoveredTenantID] = useState<string | null>(null);
  // 认证地址只从部署配置读；query 只提供 OIDC 握手参数。
  const options = useMemo(
    () => resolvePagesOptions(params, runtime, window.location.origin, discoveredTenantID ?? undefined),
    [params, runtime, discoveredTenantID],
  );
  const explicitTenantID = params.get("tenant_id") || "";
  const client = useMemo(() => new IAMClient(options), [options]);

  const [page, setPage] = useState<PageKey | null>(currentPage);
  const [brand, setBrand] = useState<Branding>({ ...DEFAULT_BRAND, tenantId: options.tenantID });
  const [config, setConfig] = useState<PublicTenantConfig | null>(null);
  // 安全策略（public/config）加载失败时显式呈现不可用态，禁止用空配置继续渲染登录页：
  // 空配置会让登录表单按「默认策略」渲染，而后端此刻实际是 503 fail-closed，用户提交必失败。
  const [configFailed, setConfigFailed] = useState(false);
  // 品牌是非关键资源：仅在配置成功、页面可正常渲染时提示并提供重试；
  // 致命的配置错误优先级更高，避免两张错误卡并排挤在一起。
  const [brandFailed, setBrandFailed] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => themeStore.read());
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveTheme(themeStore.read()));

  useEffect(() => {
    const onPopState = () => setPage(currentPage());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.allSettled([client.getBranding(options.clientID), client.getTenantConfig()]).then(([branding, tenantConfig]) => {
      if (!active) return;
      if (branding.status === "fulfilled") {
        setBrand(brandingFromWire(branding.value, options.tenantID));
        setBrandFailed(false);
      } else {
        setBrandFailed(true);
      }
      if (tenantConfig.status === "fulfilled") {
        setConfig(tenantConfig.value);
        setConfigFailed(false);
      } else {
        // 无显式 tenant_id 且尚未通过邮箱发现租户时，默认兜底租户可能并不存在（404/TENANT_NOT_FOUND）；
        // 此时不应阻断登录页渲染，让用户通过输入邮箱触发域名租户发现。503 服务故障仍显式告知不可用。
        const err = tenantConfig.reason as { status?: number; code?: string } | undefined;
        const missingFallbackTenant = !explicitTenantID && !discoveredTenantID &&
          (err?.status === 404 || err?.code === "NOT_FOUND" || err?.code === "TENANT_NOT_FOUND" || err?.code === "TENANT_MISSING");
        if (missingFallbackTenant) {
          setConfig(null);
          setConfigFailed(false);
        } else {
          // 503（地域/租户状态不可用、后端故障）必须显式告知，不能静默按空配置渲染。
          setConfigFailed(true);
        }
      }
    });
    return () => { active = false; };
  }, [client, options.tenantID, options.clientID, reloadKey]);

  useEffect(() => {
    themeStore.write(themeMode);
    const next = applyTheme(themeMode, brand);
    setResolved(next);
    return watchSystemTheme((theme) => {
      if (themeMode === "system") {
        setResolved(theme);
        applyTheme("system", brand);
      }
    });
  }, [themeMode, brand, themeStore]);

  function onTenantResolved(tenantID: string) {
    // 显式 tenant_id 是 console 登录链接的锁定契约，不能被邮箱域名覆盖。
    if (explicitTenantID || tenantID === discoveredTenantID) return;
    setDiscoveredTenantID(tenantID);
    const url = new URL(window.location.href);
    url.searchParams.set("tenant_id", tenantID);
    window.history.replaceState({}, "", url);
  }

  function navigate(next: PageKey) {
    const url = pageNavigationURL(window.location.href, next);
    window.history.pushState({}, "", url);
    setPage(next);
  }

  const pageProps = {
    client, brand, config, navigate,
  };

  return (
    <I18nProvider brandLocales={brand.locale}>
      <ErrorBoundary>
        <HostedShell
          brand={brand}
          resolved={resolved}
          onToggleTheme={() => setThemeMode(resolved === "light" ? "dark" : "light")}
        >
          <IamProvider
            client={client}
            navigate={navigate}
            screen={page ?? "unknown"}
            onTenantResolved={explicitTenantID ? undefined : onTenantResolved}
          >
            {page === "error" ? (
              <ErrorState kind={navigationErrorKind(window.location.search)} />
            ) : configFailed ? (
              <ErrorState kind="config" onRetry={() => setReloadKey((k) => k + 1)} />
            ) : page === null ? (
              <ErrorState kind="unknown-page" onRetry={() => navigate("login")} />
            ) : (
              <>
                {brandFailed ? <ErrorState kind="branding" onRetry={() => setReloadKey((key) => key + 1)} /> : null}
                {page === "register" ? <RegisterPage {...pageProps} /> : null}
                {page === "forgot-password" ? <ForgotPasswordPage {...pageProps} /> : null}
                {page === "reset-password" ? <ResetPasswordPage {...pageProps} /> : null}
                {page === "verify-email" ? <VerifyEmailPage {...pageProps} /> : null}
                {page === "mfa" ? <MfaPage {...pageProps} /> : null}
                {page === "passkey" ? <PasskeyPage {...pageProps} /> : null}
                {page === "consent" ? <ConsentPage {...pageProps} /> : null}
                {page === "account" ? <AccountPage {...pageProps} /> : null}
                {page === "login" ? <LoginPage {...pageProps} /> : null}
              </>
            )}
          </IamProvider>
        </HostedShell>
      </ErrorBoundary>
    </I18nProvider>
  );
}
