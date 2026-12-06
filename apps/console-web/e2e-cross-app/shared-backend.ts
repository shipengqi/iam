// 跨应用契约夹具：管理台与托管页共用同一份租户状态。
// 管理端 PUT config/branding 落到 state；托管页只能读到公开投影——
// 品牌必须 publish 后才可见，这正是真实 auth-service public 端点的语义。
import type { Page, Route } from "@playwright/test";
import {
  mockConsole, seedState, stripBrandingMeta,
  type ConsoleMock, type ConsoleMockState,
} from "../e2e/fixtures";

type Row = Record<string, unknown>;

const PIXEL_PNG =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8AAAwAB/AF+gAAAAABJRU5ErkJggg==";

function obj(value: unknown): Row {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Row : {};
}

/** 与 auth-service PublicRouter.config 的字段投影保持一致。 */
export function publicConfig(state: ConsoleMockState): Row {
  const auth = obj(state.tenantConfig.auth);
  const password = obj(state.tenantConfig.password);
  const login = obj(state.tenantConfig.login);
  return {
    auth: {
      sso_enabled: auth.sso_enabled ?? true,
      allow_register: auth.allow_register ?? true,
      captcha_mode: auth.captcha_mode ?? "image",
      require_mfa: auth.require_mfa ?? false,
      require_verified_email: auth.require_verified_email ?? true,
      features: auth.features ?? {},
    },
    password: {
      min_length: password.min_length ?? 8,
      max_length: password.max_length ?? 128,
      require_upper: password.require_upper ?? true,
      require_lower: password.require_lower ?? true,
      require_digit: password.require_digit ?? true,
      require_symbol: password.require_symbol ?? true,
    },
    login: {
      captcha_after: login.captcha_after ?? 3,
      max_failures: login.max_failures ?? 5,
    },
  };
}

/** 与 tenantbranding.Config wire 一致；公开端点只输出已发布列。 */
export function publicBranding(state: ConsoleMockState): Row {
  return stripBrandingMeta(state.publishedBranding);
}

export interface SharedBackend {
  state: ConsoleMockState;
  mountConsole: (page: Page) => Promise<ConsoleMock>;
  mountPages: (page: Page, origin: string) => Promise<void>;
}

/** 每个测试用例调用一次；状态在 worker 进程内隔离，不跨测试共享。 */
export function createSharedBackend(): SharedBackend {
  const state = seedState();
  return {
    state,
    mountConsole: (page) => mockConsole(page, { state }),
    mountPages: async (page, origin) => {
      await page.route("**/config.json", (route: Route) => route.fulfill({
        json: {
          tenantID: "t-bootstrap",
          clientID: "pages",
          baseURL: origin,
          redirectURI: `${origin}/`,
        },
      }));
      await page.route("**/api/v1/public/tenants/**/branding", (route) =>
        route.fulfill({ json: { success: true, data: publicBranding(state) } }));
      await page.route("**/api/v1/public/tenants/**/config", (route) =>
        route.fulfill({ json: { success: true, data: publicConfig(state) } }));
      await page.route("**/api/v1/captcha/verify", (route) =>
        route.fulfill({ json: { success: true, data: true } }));
      await page.route("**/api/v1/captcha**", (route) => {
        const mode = String(obj(state.tenantConfig.auth).captcha_mode ?? "image");
        const challenge = mode === "behavior"
          ? { id: "cap-b", mode, image: PIXEL_PNG, prompt: "点击圆形", expires_in: 120 }
          : { id: "cap-i", mode, data: PIXEL_PNG, expires_in: 120 };
        return route.fulfill({ json: { success: true, data: challenge } });
      });
      await page.route("**/api/v1/auth/**", (route) =>
        route.fulfill({ json: { success: true, data: { user_id: "u-e2e" } } }));
      await page.route("**/api/v1/webauthn/credentials", (route) =>
        route.fulfill({ json: { success: true, data: { credentials: [] } } }));
      await page.route("**/oauth2/authorize**", (route) => route.fulfill({
        status: 200, contentType: "text/html", body: "<html><body>authorized</body></html>",
      }));
    },
  };
}
