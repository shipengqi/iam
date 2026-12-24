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
      captcha_image_enabled: auth.captcha_image_enabled ?? true,
      captcha_behavior_enabled: auth.captcha_behavior_enabled ?? true,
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
      behavior_captcha_after: login.behavior_captcha_after ?? 3,
      max_failures: login.max_failures ?? 5,
    },
  };
}

/** 与 tenantbranding.Config wire 一致；公开端点只输出已发布列，并叠加已发布的应用级覆盖。 */
export function publicBranding(state: ConsoleMockState, clientID?: string | null): Row {
  const base = stripBrandingMeta(state.publishedBranding);
  if (!clientID) return base;
  const app = state.apps.find((item) => item.client_id === clientID);
  if (!app) return base;
  const record = state.appBrandings[String(app.id)];
  if (!record || !record.publishedAt) return base;
  const overlay = record.publishedOverlay;
  return {
    ...base,
    ...(typeof overlay.productName === "string" && overlay.productName ? { productName: overlay.productName } : {}),
    ...(typeof overlay.primaryColor === "string" && overlay.primaryColor ? { primaryColor: overlay.primaryColor } : {}),
    ...(typeof overlay.logoUrl === "string" && overlay.logoUrl ? { logoUrl: overlay.logoUrl } : {}),
    ...(typeof overlay.faviconUrl === "string" && overlay.faviconUrl ? { faviconUrl: overlay.faviconUrl } : {}),
  };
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
      await page.route("**/api/v1/public/tenants/**/branding*", (route) => {
        const clientID = new URL(route.request().url()).searchParams.get("client_id");
        return route.fulfill({ json: { success: true, data: publicBranding(state, clientID) } });
      });
      await page.route("**/api/v1/public/tenants/**/config*", (route) =>
        route.fulfill({ json: { success: true, data: publicConfig(state) } }));
      await page.route("**/api/v1/terms/active*", (route) =>
        route.fulfill({ json: { success: true, data: [] } }));
      await page.route("**/api/v1/federation/providers*", (route) =>
        route.fulfill({ json: { success: true, data: [] } }));
      await page.route("**/api/v1/captcha/verify", (route) =>
        route.fulfill({ json: { success: true, data: true } }));
      await page.route("**/api/v1/captcha**", (route) => {
        const kind = new URL(route.request().url()).searchParams.get("kind") ?? "image";
        const challenge = kind === "behavior"
          ? { id: "cap-b", kind: "behavior", behavior: "click", image: PIXEL_PNG, thumb: PIXEL_PNG, prompt: "点击圆形", expires_in: 120 }
          : { id: "cap-i", kind: "image", data: PIXEL_PNG, expires_in: 120 };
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
