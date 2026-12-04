// 品牌登录视图：托管登录页与管理台预览共用的唯一渲染实现。
// Interface 只有 brand 是必需的；主题、文案、运行时策略与表单行为都是可选注入。
// 不注入 form 时自动成为只读预览，宿主应用无需（也不应）再拼一份登录页 DOM。

import type { CSSProperties, FormEvent, ReactNode } from "react";
import { brandingLocale, DEFAULT_BRAND, themeVars, type Branding, type ResolvedTheme } from "./brand.ts";
import { sharedMessage } from "./messages.ts";

export type LoginLink = "passkey" | "register" | "forgot-password";

export interface BrandingRuntime {
  /** 租户策略里的 allow_register；缺省视为允许。 */
  allowRegister?: boolean;
  /** 只影响预览验证码占位文案，真实挑战由宿主注入。 */
  captchaMode?: "image" | "behavior";
}

/** live 模式的行为注入；视图本身不认识 SDK、不发起请求。 */
export interface LoginFormState {
  identifier: string;
  password: string;
  onIdentifierChange: (value: string) => void;
  onPasswordChange: (value: string) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  busy?: boolean;
  /** 非错误提示（如会话过期）；与 error 分开，避免把流程信息当提交失败。 */
  notice?: string;
  error?: string;
}

export interface LoginFormViewProps {
  brand: Branding;
  locale?: string;
  t?: (key: string) => string | undefined;
  runtime?: BrandingRuntime;
  form?: LoginFormState;
  captcha?: ReactNode;
  onNavigate?: (page: LoginLink) => void;
}

/** 登录卡片的完整 DOM。传 form/captcha/onNavigate 即 live，不传即只读预览。 */
export function LoginFormView({ brand, locale = brandingLocale(brand), t, runtime, form, captcha, onNavigate }: LoginFormViewProps) {
  const tr = (key: string) => sharedMessage(locale, key, t);
  const readOnly = !form;
  const showRegister = brand.login?.showRegister !== false && runtime?.allowRegister !== false;
  const showForgot = brand.login?.showForgotPassword !== false;
  const links: Array<{ key: LoginLink; label: string }> = [
    { key: "passkey", label: tr("login.passkey") },
    ...(showRegister ? [{ key: "register" as const, label: tr("login.register") }] : []),
    ...(showForgot ? [{ key: "forgot-password" as const, label: tr("login.forgot") }] : []),
  ];

  return (
    <form
      className="iam-card"
      onSubmit={form?.onSubmit ?? ((event) => event.preventDefault())}
      aria-label={tr("login.title")}
    >
      <div className="iam-title">{tr("login.title")}</div>
      <p className="iam-subtitle">{tr("login.subtitle")}</p>
      <div className="iam-stack">
        <label className="iam-label">{tr("common.identifier")}
          <input
            className="iam-input" autoComplete="username" name="identifier"
            value={form?.identifier ?? ""} readOnly={readOnly}
            onChange={(event) => form?.onIdentifierChange(event.target.value)}
            placeholder={tr("common.identifierPlaceholder")}
          />
        </label>
        <label className="iam-label">{tr("common.password")}
          <input
            className="iam-input" type="password" autoComplete="current-password" name="password"
            value={form?.password ?? ""} readOnly={readOnly}
            onChange={(event) => form?.onPasswordChange(event.target.value)}
            placeholder={tr("common.passwordPlaceholder")}
          />
        </label>
        {captcha ?? (
          <div className="iam-captcha-placeholder">
            {runtime?.captchaMode === "behavior" ? tr("captcha.behaviorPreview") : tr("captcha.preview")}
          </div>
        )}
        {form?.notice ? <div className="iam-notice" role="status">{form.notice}</div> : null}
        {form?.error ? <div className="iam-error" role="alert">{form.error}</div> : null}
        <button className="iam-button" type="submit" disabled={readOnly || form?.busy}>
          {form?.busy ? tr("login.submitting") : tr("login.submit")}
        </button>
      </div>
      <div className="iam-links">
        {links.map((link) => onNavigate ? (
          <button key={link.key} className="iam-link" type="button" onClick={() => onNavigate(link.key)}>{link.label}</button>
        ) : (
          <span key={link.key} className="iam-link iam-link-static">{link.label}</span>
        ))}
      </div>
    </form>
  );
}

export interface BrandingViewProps extends LoginFormViewProps {
  theme?: ResolvedTheme;
  onToggleTheme?: () => void;
  onToggleLocale?: () => void;
  /** true 时收紧高度并关闭入场动画，供管理台窄栏嵌入。 */
  preview?: boolean;
  /** 传入时替换默认登录卡片，供托管页面的注册 / MFA / Passkey 等页面复用同一外壳。 */
  children?: ReactNode;
}

/** 品牌外壳 + 登录卡片。brand 是唯一必需输入，其余都是宿主适配。 */
export function BrandingView({
  brand = DEFAULT_BRAND, theme = "light", locale = brandingLocale(brand), t, runtime, form, captcha, onNavigate,
  onToggleTheme, onToggleLocale, preview = false, children,
}: BrandingViewProps) {
  const tr = (key: string) => sharedMessage(locale, key, t);
  const style = themeVars(brand) as CSSProperties;
  const tools = onToggleTheme || onToggleLocale;

  return (
    <div
      className={`iam-view${preview ? " branding-preview" : ""}`}
      data-iam-theme={theme}
      style={style}
    >
      <div className="iam-shell">
        <aside className="iam-brand">
          <div className="iam-ring iam-ring-a" />
          <div className="iam-ring iam-ring-b" />
          <div className="iam-brand-top">
            {brand.logoUrl ? (
              <img className="iam-brand-logo" src={brand.logoUrl} alt="" data-branding-field="logoUrl" />
            ) : (
              <div className="iam-brand-mark">ID</div>
            )}
            <span data-branding-field="productName">{brand.productName}</span>
            {preview && brand.faviconUrl ? (
              <img className="iam-brand-favicon" src={brand.faviconUrl} alt="" data-branding-field="faviconUrl" title="favicon" />
            ) : null}
          </div>
          <div className="iam-brand-main">
            <h1 className="iam-brand-title">{tr("brand.headline1")}<br />{tr("brand.headline2")}</h1>
            <p className="iam-brand-desc">{tr("brand.desc")}</p>
            <p className="iam-brand-org" data-branding-field="organizationName">{brand.organizationName}</p>
          </div>
          <div className="iam-brand-foot">
            <span data-branding-field="tenantId">{brand.tenantId || tr("brand.defaultTenant")}</span>
            <span data-branding-field="copyright">{brand.copyright}</span>
          </div>
        </aside>
        <main className="iam-stage">
          {tools ? (
            <div className="iam-tools">
              {onToggleLocale ? (
                <button type="button" className="iam-tool iam-locale" onClick={onToggleLocale} aria-label={tr("locale.switch")} title={tr("locale.switch")}>
                  {locale === "zh-CN" ? "EN" : "中文"}
                </button>
              ) : null}
              {onToggleTheme ? (
                <button type="button" className="iam-tool" onClick={onToggleTheme} aria-label={tr("theme.toggle")} title={tr("theme.toggle")}>
                  {theme === "light" ? tr("theme.dark") : tr("theme.light")}
                </button>
              ) : null}
            </div>
          ) : null}
          {children ?? (
            <LoginFormView brand={brand} locale={locale} t={t} runtime={runtime} form={form} captcha={captcha} onNavigate={onNavigate} />
          )}
        </main>
      </div>
    </div>
  );
}
