// 品牌登录视图：托管登录页与管理台预览共用的唯一渲染实现。
// Interface 只有 brand 是必需的；主题、文案、运行时策略与表单行为都是可选注入。
// 不注入 form 时自动成为只读预览，宿主应用无需（也不应）再拼一份登录页 DOM。
// 卡片内部只使用 card-view 语义原语；外壳类名来自 view-classes 声明，不散成裸字符串。

import { Fragment, useCallback, useLayoutEffect, useMemo, useRef, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { brandingLocale, DEFAULT_BRAND, DEFAULT_MARK_URL, loginCopy, themeVars, type Branding, type ResolvedTheme } from "./brand.ts";
import { Card } from "./card-view.tsx";
import { sharedMessage } from "./messages.ts";
import { VIEW_CLASS } from "./view-classes.ts";
import { brandLightOverlay } from "./brand-contrast.ts";
import {
  LOCKUP_DROP_MS,
  copyEntranceDurationMs,
  copyTransitionDurationMs,
  graphemesOf,
  motionAllowed,
  playCharWave,
  playCopyTransition,
  playLineEntrance,
  playLogoEntrance,
  playLogoHover,
  playNameEntrance,
  playSupportEntrance,
  playTitleHover,
  splitHeadlineLines,
  type MotionAnimation,
} from "./brand-motion.ts";

export type LoginLink = "passkey" | "register" | "forgot-password";

export interface BrandingRuntime {
  /** 租户策略里的 allow_register；缺省视为允许。 */
  allowRegister?: boolean;
  /** 只影响预览验证码占位文案，真实挑战由宿主注入。 */
  captchaKind?: "image" | "behavior";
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
    <Card.Form onSubmit={form?.onSubmit ?? ((event) => event.preventDefault())} aria-label={tr("login.title")}>
      <Card.Title>{tr("login.title")}</Card.Title>
      <Card.Subtitle>{tr("login.subtitle")}</Card.Subtitle>
      <Card.Stack>
        <Card.Field>{tr("common.identifier")}
          <Card.Input
            autoComplete="username" name="identifier"
            value={form?.identifier ?? ""} readOnly={readOnly}
            onChange={(event) => form?.onIdentifierChange(event.target.value)}
            placeholder={tr("common.identifierPlaceholder")}
          />
        </Card.Field>
        <Card.Field>{tr("common.password")}
          <Card.Input
            type="password" autoComplete="current-password" name="password"
            value={form?.password ?? ""} readOnly={readOnly}
            onChange={(event) => form?.onPasswordChange(event.target.value)}
            placeholder={tr("common.passwordPlaceholder")}
          />
        </Card.Field>
        {/* 只读预览展示验证码占位；live 表单没有 captcha 时不占位——behavior 模式由宿主在弹窗里按需呈现。 */}
        {!readOnly && !captcha ? null : (
          captcha ?? (
            <Card.CaptchaPlaceholder>
              {runtime?.captchaKind === "behavior" ? tr("captcha.behaviorPreview") : tr("captcha.preview")}
            </Card.CaptchaPlaceholder>
          )
        )}
        {form?.notice ? <Card.Notice role="status">{form.notice}</Card.Notice> : null}
        {form?.error ? <Card.Error role="alert">{form.error}</Card.Error> : null}
        <Card.Button type="submit" disabled={readOnly || form?.busy}>
          {form?.busy ? tr("login.submitting") : tr("login.submit")}
        </Card.Button>
      </Card.Stack>
      <Card.Links>
        {links.map((link) => onNavigate ? (
          <Card.Link key={link.key} type="button" onClick={() => onNavigate(link.key)}>{link.label}</Card.Link>
        ) : (
          <Card.StaticLink key={link.key}>{link.label}</Card.StaticLink>
        ))}
      </Card.Links>
    </Card.Form>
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

function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function readComputedTransform(element: HTMLElement): string {
  const value = typeof getComputedStyle === "function" ? getComputedStyle(element).transform : "none";
  return !value || value === "none" ? "translate3d(0px, 0px, 0px)" : value;
}

function cancelRefAnimations(ref: { current: MotionAnimation[] }) {
  for (const animation of ref.current) animation.cancel();
  ref.current = [];
}

function clearTimerRef(ref: { current: number | null }) {
  if (ref.current !== null && typeof window !== "undefined") window.clearTimeout(ref.current);
  ref.current = null;
}

/** 品牌外壳 + 登录卡片。brand 是唯一必需输入，其余都是宿主适配。 */
export function BrandingView({
  brand = DEFAULT_BRAND, theme = "light", locale = brandingLocale(brand), t, runtime, form, captcha, onNavigate,
  onToggleTheme, onToggleLocale, preview = false, children,
}: BrandingViewProps) {
  const logoRef = useRef<HTMLImageElement>(null);
  const nameInnerRef = useRef<HTMLElement>(null);
  const lineInnerRefs = useRef<Array<HTMLSpanElement | null>>([]);
  const descRef = useRef<HTMLParagraphElement>(null);
  const orgRef = useRef<HTMLParagraphElement>(null);

  const logoIntroAnimations = useRef<MotionAnimation[]>([]);
  const copyAnimations = useRef<MotionAnimation[]>([]);
  const lockupHoverAnimations = useRef<MotionAnimation[]>([]);
  const titleHoverAnimations = useRef<MotionAnimation[]>([]);
  const logoTimerRef = useRef<number | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const logoBusyRef = useRef(false);
  const copyBusyRef = useRef(false);
  const logoIntroDoneRef = useRef(false);
  const copyIntroDoneRef = useRef(false);
  const lastCopyRef = useRef({ locale, headline: "", productName: brand.productName });

  const stopLogoIntro = useCallback(() => {
    cancelRefAnimations(logoIntroAnimations);
    clearTimerRef(logoTimerRef);
    logoBusyRef.current = false;
  }, []);
  const stopCopyAnimations = useCallback(() => {
    cancelRefAnimations(copyAnimations);
    clearTimerRef(copyTimerRef);
    copyBusyRef.current = false;
  }, []);
  const stopHoverAnimations = useCallback(() => {
    cancelRefAnimations(lockupHoverAnimations);
    cancelRefAnimations(titleHoverAnimations);
  }, []);
  const stopAllAnimations = useCallback(() => {
    stopLogoIntro();
    stopCopyAnimations();
    stopHoverAnimations();
  }, [stopCopyAnimations, stopHoverAnimations, stopLogoIntro]);

  const tr = (key: string) => sharedMessage(locale, key, t);
  const style = { ...themeVars(brand), "--iam-overlay-light": brandLightOverlay(brand.primaryColor) } as CSSProperties;
  const tools = onToggleTheme || onToggleLocale;
  // 租户标语逐字段回落：留空的字段仍用内置文案，允许只覆盖其中一段。
  const copy = loginCopy(brand, locale);
  const headline = copy?.headline?.trim() || tr("brand.headline");
  const desc = copy?.desc?.trim() || tr("brand.desc");
  const headlineLines = useMemo(() => splitHeadlineLines(headline), [headline]);
  const productChars = useMemo(() => graphemesOf(brand.productName), [brand.productName]);

  // Logo 与文案入场分开管理：品牌接口晚到时只更新文案过渡，不重弹 Logo。
  // 动画只走 WAAPI，不受 CSS reduced-motion 规则控制，所以监听媒体查询显式取消。
  useLayoutEffect(() => {
    if (preview || prefersReducedMotion()) {
      logoIntroDoneRef.current = true;
      return;
    }
    const logo = logoRef.current;
    if (!logo) return;
    logoIntroAnimations.current = [playLogoEntrance(logo)];
    logoBusyRef.current = true;
    logoTimerRef.current = window.setTimeout(() => {
      logoBusyRef.current = false;
      logoIntroDoneRef.current = true;
      logoTimerRef.current = null;
    }, LOCKUP_DROP_MS + 20);
    return stopLogoIntro;
  }, [preview, stopLogoIntro]);

  useLayoutEffect(() => {
    const previous = lastCopyRef.current;
    lastCopyRef.current = { locale, headline, productName: brand.productName };
    if (preview || prefersReducedMotion()) {
      copyIntroDoneRef.current = true;
      return;
    }
    const lines = lineInnerRefs.current.filter((line): line is HTMLSpanElement => line !== null);
    const nameInner = nameInnerRef.current;

    if (!copyIntroDoneRef.current) {
      const animations: MotionAnimation[] = [];
      if (nameInner) animations.push(playNameEntrance(nameInner));
      lines.forEach((line, index) => animations.push(playLineEntrance(line, index)));
      if (descRef.current) animations.push(playSupportEntrance(descRef.current, 0, lines.length));
      if (orgRef.current) animations.push(playSupportEntrance(orgRef.current, 1, lines.length));
      copyAnimations.current = animations;
      copyBusyRef.current = true;
      copyTimerRef.current = window.setTimeout(() => {
        copyBusyRef.current = false;
        copyIntroDoneRef.current = true;
        copyTimerRef.current = null;
      }, copyEntranceDurationMs(lines.length) + 20);
      return stopCopyAnimations;
    }

    const nameChangedOnly = previous.locale === locale && previous.headline === headline &&
      previous.productName !== brand.productName;
    const targets = (nameChangedOnly ? [nameInner] : [nameInner, ...lines, descRef.current])
      .filter((target): target is HTMLElement => target !== null);
    if (!targets.length) return;
    copyAnimations.current = targets.map((target, index) => playCopyTransition(target, index, targets.length));
    copyBusyRef.current = true;
    copyTimerRef.current = window.setTimeout(() => {
      copyBusyRef.current = false;
      copyTimerRef.current = null;
    }, copyTransitionDurationMs(targets.length) + 20);
    return stopCopyAnimations;
  }, [brand.productName, headline, locale, preview, stopCopyAnimations]);

  useLayoutEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onChange = () => {
      if (!query.matches) return;
      logoIntroDoneRef.current = true;
      copyIntroDoneRef.current = true;
      stopAllAnimations();
    };
    query.addEventListener?.("change", onChange);
    return () => {
      query.removeEventListener?.("change", onChange);
      stopHoverAnimations();
    };
  }, [stopAllAnimations, stopHoverAnimations]);

  function onLockupHover(event: { pointerType: string }) {
    if (!motionAllowed(preview, prefersReducedMotion(), event.pointerType) || logoBusyRef.current || copyBusyRef.current) return;
    const logo = logoRef.current;
    const nameInner = nameInnerRef.current;
    const chars = nameInner ? Array.from(nameInner.querySelectorAll<HTMLElement>(`.${VIEW_CLASS.brandChar}`)) : [];
    const targets = logo ? [logo, ...chars] : chars;
    if (!targets.length) return;
    const starts = targets.map(readComputedTransform);
    cancelRefAnimations(lockupHoverAnimations);
    const animations: MotionAnimation[] = [];
    if (logo) animations.push(playLogoHover(logo, starts[0]));
    animations.push(...playCharWave(chars, logo ? starts.slice(1) : starts));
    lockupHoverAnimations.current = animations;
  }

  function onTitleHover(event: { pointerType: string }) {
    if (!motionAllowed(preview, prefersReducedMotion(), event.pointerType) || copyBusyRef.current) return;
    const lines = lineInnerRefs.current.filter((line): line is HTMLSpanElement => line !== null);
    if (!lines.length) return;
    const starts = lines.map(readComputedTransform);
    cancelRefAnimations(titleHoverAnimations);
    titleHoverAnimations.current = playTitleHover(lines, starts);
  }

  return (
    <div
      className={`${VIEW_CLASS.view}${preview ? ` ${VIEW_CLASS.preview}` : ""}`}
      data-iam-theme={theme}
      style={style}
    >
      <div className={VIEW_CLASS.shell}>
        <aside className={VIEW_CLASS.brand}>
          <div className={`${VIEW_CLASS.ring} ${VIEW_CLASS.ringA}`} aria-hidden="true" />
          <div className={`${VIEW_CLASS.ring} ${VIEW_CLASS.ringB}`} aria-hidden="true" />
          <div className={VIEW_CLASS.brandTop} onPointerEnter={onLockupHover}>
            {brand.logoUrl ? (
              <img ref={logoRef} className={VIEW_CLASS.brandLogo} src={brand.logoUrl} alt="" data-branding-field="logoUrl" />
            ) : (
              <img ref={logoRef} className={VIEW_CLASS.brandMark} src={DEFAULT_MARK_URL} alt="" />
            )}
            <span data-branding-field="productName" className={VIEW_CLASS.brandSrOnly}>{brand.productName}</span>
            <div className={VIEW_CLASS.brandName}>
              <b ref={nameInnerRef} className={VIEW_CLASS.brandNameInner} aria-hidden="true">
                {productChars.map((char, index) => char.trim() === ""
                  ? char
                  : <i key={`${index}:${char}`} className={VIEW_CLASS.brandChar}>{char}</i>)}
              </b>
            </div>
            {preview && brand.faviconUrl ? (
              <img className={VIEW_CLASS.brandFavicon} src={brand.faviconUrl} alt="" data-branding-field="faviconUrl" title="favicon" />
            ) : null}
          </div>
          <div className={VIEW_CLASS.brandMain}>
            <h1 className={VIEW_CLASS.brandTitle} data-branding-field="headline" aria-label={headline} onPointerEnter={onTitleHover}>
              {headlineLines.map((line, index) => (
                <Fragment key={index}>
                  <span className={VIEW_CLASS.brandLine} aria-hidden="true">
                    <span
                      ref={(element) => { lineInnerRefs.current[index] = element; }}
                      className={VIEW_CLASS.brandLineInner}
                    >
                      {line}
                    </span>
                  </span>
                  {index < headlineLines.length - 1 ? "\n" : null}
                </Fragment>
              ))}
            </h1>
            <p ref={descRef} className={VIEW_CLASS.brandDesc} data-branding-field="desc">{desc}</p>
            <p ref={orgRef} className={VIEW_CLASS.brandOrg} data-branding-field="organizationName">{brand.organizationName}</p>
          </div>
          <footer className={VIEW_CLASS.brandFoot}>
            <span data-branding-field="tenantId">{brand.tenantId || tr("brand.defaultTenant")}</span>
            <span data-branding-field="copyright">{brand.copyright}</span>
          </footer>
        </aside>
        <main className={VIEW_CLASS.stage}>
          {tools ? (
            <div className={VIEW_CLASS.tools}>
              {onToggleLocale ? (
                <button
                  type="button" className={`${VIEW_CLASS.tool} ${VIEW_CLASS.locale}`}
                  onClick={onToggleLocale} aria-label={tr("locale.switch")} title={tr("locale.switch")}
                >
                  {locale === "zh-CN" ? "EN" : "中文"}
                </button>
              ) : null}
              {onToggleTheme ? (
                <button
                  type="button" className={VIEW_CLASS.tool}
                  onClick={onToggleTheme} aria-label={tr("theme.toggle")} title={tr("theme.toggle")}
                >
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
