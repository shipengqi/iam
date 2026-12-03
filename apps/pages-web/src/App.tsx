import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { IAMClient, type PublicTenantConfig } from "@iam/sdk-js";
import { IamProvider } from "@iam/sdk-react";
import {
  applyTheme,
  brandingFromWire,
  createThemeStorage,
  DEFAULT_BRAND,
  resolveTheme,
  watchSystemTheme,
  type Branding,
  type ResolvedTheme,
  type ThemeMode,
} from "@iam/ui";
import { BrandingView } from "@iam/ui/branding-view";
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
import { loadPagesRuntimeConfig, type PagesRuntimeConfig } from "./runtime-config";

/** 把 i18n 的 MessageKey 字典适配成 AuthEffects.t 的 (key, fallback) 签名。 */
function BoundAuth({ client, navigate, children }: {
  client: IAMClient;
  navigate: (screen: "mfa" | "login" | "verify-email") => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const translate = useCallback((key: string, fallback?: string): string => {
    if (!(key in zhCN)) return fallback ?? key;
    return t(key as MessageKey);
  }, [t]);
  return <IamProvider client={client} navigate={navigate} t={translate}>{children}</IamProvider>;
}

/** 把 pages-web 的 i18n / 主题适配到共享视图。App 在 I18nProvider 之外，故单独一层适配器。 */
function HostedShell({ brand, resolved, onToggleTheme, children }: {
  brand: Branding;
  resolved: ResolvedTheme;
  onToggleTheme: () => void;
  children: ReactNode;
}) {
  const { locale, setLocale, t } = useI18n();
  return (
    <BrandingView
      brand={brand}
      theme={resolved}
      locale={locale}
      t={(key) => (key in zhCN ? t(key as MessageKey) : undefined)}
      onToggleTheme={onToggleTheme}
      onToggleLocale={() => setLocale(locale === "zh-CN" ? "en-US" : "zh-CN")}
    >
      {children}
    </BrandingView>
  );
}

const PAGE_KEYS: PageKey[] = ["login", "register", "forgot-password", "reset-password", "verify-email", "mfa", "passkey"];

/** public/config 503 时的显式不可用态。放在 I18nProvider 内以取到文案。 */
function ServiceUnavailable({ onRetry }: { onRetry: () => void }) {
  const { t } = useI18n();
  return (
    <section className="iam-card" role="alert">
      <h1>{t("service.unavailable.title")}</h1>
      <p>{t("service.unavailable.detail")}</p>
      <button type="button" onClick={onRetry}>{t("service.unavailable.retry")}</button>
    </section>
  );
}

function currentPage(): PageKey {
  const params = new URLSearchParams(window.location.search);
  const path = window.location.pathname.replace(/^\/+/, "").split("/")[0];
  const fromPath = PAGE_KEYS.find((key) => key === path);
  if (fromPath) return fromPath;
  const fromQuery = params.get("page");
  return PAGE_KEYS.find((key) => key === fromQuery) || "login";
}

export function App() {
  const themeStore = useMemo(() => createThemeStorage("iam-theme"), []);
  const queryOptions = useMemo(() => {
    const params = new URLSearchParams(window.location.search);
    return {
      tenantID: params.get("tenant_id") || "",
      baseURL: params.get("api_base") || "",
      issuer: params.get("issuer") || "",
      clientID: params.get("client_id") || "",
      redirectURI: params.get("redirect_uri") || "",
    };
  }, []);
  const [runtime, setRuntime] = useState<PagesRuntimeConfig>({});
  useEffect(() => {
    let active = true;
    void loadPagesRuntimeConfig().then((config) => {
      if (active) setRuntime(config);
    });
    return () => { active = false; };
  }, []);
  const options = useMemo(() => ({
    tenantID: queryOptions.tenantID || runtime.tenantID || "t-bootstrap",
    baseURL: queryOptions.baseURL || runtime.baseURL || "",
    issuer: queryOptions.issuer || queryOptions.baseURL || runtime.issuer ||
      runtime.baseURL || window.location.origin,
    clientID: queryOptions.clientID || runtime.clientID || "console",
    redirectURI: queryOptions.redirectURI || runtime.redirectURI || window.location.origin + "/",
  }), [queryOptions, runtime]);
  const client = useMemo(() => new IAMClient(options), [options]);

  const [page, setPage] = useState<PageKey>(currentPage);
  const [brand, setBrand] = useState<Branding>({ ...DEFAULT_BRAND, tenantId: options.tenantID });
  const [config, setConfig] = useState<PublicTenantConfig | null>(null);
  // 安全策略（public/config）加载失败时显式呈现不可用态，禁止用空配置继续渲染登录页：
  // 空配置会让登录表单按「默认策略」渲染，而后端此刻实际是 503 fail-closed，用户提交必失败。
  const [configFailed, setConfigFailed] = useState(false);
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
    void Promise.allSettled([client.getBranding(), client.getTenantConfig()]).then(([branding, tenantConfig]) => {
      if (!active) return;
      if (branding.status === "fulfilled") {
        setBrand(brandingFromWire(branding.value, options.tenantID));
      }
      if (tenantConfig.status === "fulfilled") {
        setConfig(tenantConfig.value);
        setConfigFailed(false);
      } else {
        // 503（地域/租户状态不可用、后端故障）必须显式告知，不能静默按空配置渲染。
        setConfigFailed(true);
      }
    });
    return () => { active = false; };
  }, [client, options.tenantID, reloadKey]);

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

  function navigate(next: PageKey) {
    const url = new URL(window.location.href);
    url.pathname = "/" + next;
    window.history.pushState({}, "", url);
    setPage(next);
  }

  const pageProps = { client, brand, config, navigate };

  return (
    <I18nProvider brandLocales={brand.locale}>
      <HostedShell
        brand={brand}
        resolved={resolved}
        onToggleTheme={() => setThemeMode(resolved === "light" ? "dark" : "light")}
      >
        <BoundAuth client={client} navigate={navigate}>
          {configFailed ? (
            <ServiceUnavailable onRetry={() => setReloadKey((k) => k + 1)} />
          ) : (
            <>
              {page === "register" ? <RegisterPage {...pageProps} /> : null}
              {page === "forgot-password" ? <ForgotPasswordPage {...pageProps} /> : null}
              {page === "reset-password" ? <ResetPasswordPage {...pageProps} /> : null}
              {page === "verify-email" ? <VerifyEmailPage {...pageProps} /> : null}
              {page === "mfa" ? <MfaPage {...pageProps} /> : null}
              {page === "passkey" ? <PasskeyPage {...pageProps} /> : null}
              {page === "login" ? <LoginPage {...pageProps} /> : null}
            </>
          )}
        </BoundAuth>
      </HostedShell>
    </I18nProvider>
  );
}
