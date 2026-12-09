// E2E 公共 mock：拦截所有后端 API，让页面在纯前端环境下完整渲染。
// 关键点：品牌 logo / copyright / 主色 / 注册与忘记密码开关都来自 branding 端点，
// 因此 e2e 必须 mock 这些字段并断言它们真的落到 DOM / CSS 上。
import type { Page } from "@playwright/test";

export interface BrandingOverride {
  productName?: string;
  organizationName?: string;
  logoUrl?: string;
  faviconUrl?: string;
  copyright?: string;
  primaryColor?: string;
  locale?: string[];
  login?: {
    showRegister?: boolean;
    showForgotPassword?: boolean;
    copy?: Record<string, { headline?: string; desc?: string }>;
  };
}

const DEFAULT_BRANDING = {
  tenantId: "t_test",
  productName: "Acme ID",
  organizationName: "Acme Inc",
  logoUrl: "",
  faviconUrl: "",
  copyright: "© 2026 Acme Inc",
  primaryColor: "#FFE3D6",
  locale: ["zh-CN", "en-US"],
  login: { showRegister: true, showForgotPassword: true },
};

const DEFAULT_CONFIG = {
  auth: { sso_enabled: false, allow_register: true, captcha_mode: "image", require_mfa: false, require_verified_email: true },
  password: {
    min_length: 8,
    max_length: 128,
    require_upper: false,
    require_lower: false,
    require_digit: false,
    require_symbol: false,
  },
  login: { captcha_after: 3, max_failures: 5 },
};

// 1x1 透明 PNG，作为验证码图片的 data。
const PIXEL_PNG =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8AAAwAB/AF+gAAAAABJRU5ErkJggg==";

function envelope<T>(data: T) {
  return { success: true, data };
}

/** 首登强制绑定时 login 的挑战与 enroll 的密钥；供 MFA 绑定页 e2e 使用。 */
export interface MfaEnrollmentMock {
  secret: string;
  provision_uri: string;
  recovery_codes: string[];
}

export interface MockOptions {
  branding?: BrandingOverride;
  config?: typeof DEFAULT_CONFIG;
  captchaMode?: "image" | "behavior";
  /** behavior 模式下的子类型；缺省 click，按 behavior 生成对应挑战形状。 */
  captchaBehavior?: "click" | "slide" | "rotate";
  /** 让指定端点返回失败，用于测错误态。 */
  fail?: string[];
  /** 配置后 login 返回受限绑定挑战，mfa/enroll 返回绑定密钥。 */
  mfaEnrollment?: MfaEnrollmentMock;
}

export async function mockBackend(page: Page, options: MockOptions = {}) {
  const branding = { ...DEFAULT_BRANDING, ...options.branding, login: { ...DEFAULT_BRANDING.login, ...options.branding?.login } };
  // 页面根据 config.auth.captcha_mode 决定渲染哪种验证码，mock 必须同步该字段。
  const config = options.config ?? {
    ...DEFAULT_CONFIG,
    auth: { ...DEFAULT_CONFIG.auth, captcha_mode: options.captchaMode ?? "image" },
  };
  const mode = options.captchaMode ?? "image";
  const fail = options.fail ?? [];

  await page.route("**/api/v1/public/tenants/**/branding", async (route) => {
    if (fail.includes("branding")) return route.fulfill({ status: 500, json: { success: false, error: { code: "E", message: "boom" } } });
    await route.fulfill({ json: envelope(branding) });
  });

  await page.route("**/api/v1/public/tenants/**/config", async (route) => {
    if (fail.includes("config")) return route.fulfill({ status: 500, json: { success: false, error: { code: "E", message: "boom" } } });
    await route.fulfill({ json: envelope(config) });
  });

  await page.route("**/api/v1/captcha**", async (route) => {
    const behavior = options.captchaBehavior ?? "click";
    const challenge: Record<string, unknown> =
      mode === "image"
        ? { id: "cap-1", mode: "image", data: PIXEL_PNG, expires_in: 120 }
        : { id: "cap-2", mode: "behavior", behavior, image: PIXEL_PNG, thumb: PIXEL_PNG, prompt: "请依次点击图片中的图标", expires_in: 120 };
    if (behavior === "slide") Object.assign(challenge, { width: 300, height: 160, tile_y: 47 });
    if (behavior === "rotate") Object.assign(challenge, { width: 220, height: 220 });
    await route.fulfill({ json: envelope(challenge) });
  });

  await page.route("**/api/v1/captcha/verify", async (route) => {
    await route.fulfill({ json: envelope(true) });
  });

  await page.route("**/api/v1/auth/**", async (route) => {
    const url = route.request().url();
    if (fail.some((f) => url.includes(f))) {
      return route.fulfill({ status: 400, json: { success: false, error: { code: "INVALID", message: "服务端错误提示" } } });
    }
    if (url.includes("register")) return route.fulfill({ json: envelope({ user_id: "u-1" }) });
    if (url.includes("forgot-password")) return route.fulfill({ json: envelope(true) });
    if (url.includes("email-verification")) return route.fulfill({ json: envelope({ message: "ok" }) });
    if (options.mfaEnrollment && url.includes("/auth/login")) {
      return route.fulfill({
        status: 401,
        json: {
          success: false,
          error: {
            code: "MFA_ENROLLMENT_REQUIRED",
            message: "需要先绑定认证器",
            details: { mfa_token: "tk_enroll", purpose: "enroll", available_factors: ["totp", "webauthn"] },
          },
        },
      });
    }
    if (options.mfaEnrollment && url.includes("/auth/mfa/enroll")) {
      return route.fulfill({ json: envelope(options.mfaEnrollment) });
    }
    await route.fulfill({ json: envelope({ user_id: "u-1" }) });
  });

  await page.route("**/api/v1/webauthn/credentials", async (route) => {
    await route.fulfill({ json: envelope({ credentials: [] }) });
  });

  await page.route("**/oauth2/authorize**", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: "<html><body>authorized</body></html>" });
  });
}

/** 打开某页面并等待品牌接口返回完成（DOM 出现品牌名）。 */
export async function gotoPage(page: Page, path: string, branding?: BrandingOverride) {
  await mockBackend(page, { branding });
  await page.goto(path);
  await page.locator(".iam-brand-top span").waitFor();
}

// 共享页面清单：品牌、主题/i18n、响应式都按每个路径逐一断言。
// reset-password 不传 token 时会渲染「链接无效」卡片，但品牌外壳与表单卡片的样式路径一致，仍是可覆盖的合法渲染态。
export const PAGES = ["/login", "/register", "/forgot-password", "/reset-password", "/verify-email", "/mfa", "/passkey"] as const;
