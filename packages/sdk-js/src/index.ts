// 浏览器端 IAM SDK：品牌/配置读取、认证 API、OIDC PKCE 跳转。
// 只依赖 fetch 与 WebCrypto，便于 pages-web 与自有应用复用。

import type { Branding } from "@iam/ui";

export type CaptchaMode = "image" | "behavior";

/** 页面与 SDK 之间传递的验证码答案；服务端按租户配置决定校验方式。 */
export interface CaptchaAnswer {
  id: string;
  mode: CaptchaMode;
  text?: string;
  x?: number;
  y?: number;
}

export interface ForgotPasswordInput {
  identifier: string;
  captcha?: CaptchaAnswer;
}

/** getBranding 的 wire 形状由 @iam/ui 独占，SDK 只透出，不再复制一份。 */
export type { Branding } from "@iam/ui";

export interface PublicTenantConfig {
  auth: {
    sso_enabled: boolean;
    allow_register: boolean;
    captcha_mode: CaptchaMode;
    require_mfa?: boolean;
  };
  password: {
    min_length: number;
    max_length: number;
    require_upper: boolean;
    require_lower: boolean;
    require_digit: boolean;
    require_symbol: boolean;
  };
  login: { captcha_after: number; max_failures: number };
}

export interface CaptchaChallenge {
  id: string;
  mode: CaptchaMode;
  data?: string;
  image?: string;
  thumb?: string;
  prompt?: string;
  expires_in: number;
}

import { IAMError, requestEnvelope } from "./envelope.ts";
import { requestOAuth, verifyIDToken } from "./oauth.ts";
import {
  base64url, createPKCESession, pkceKeys,
  type PKCESession, type PKCEStorage,
} from "./pkce.ts";
export { verifyIDToken } from "./oauth.ts";
export {
  base64url, challengeFor, createPKCE, createPKCESession, pkceKeys,
  type PKCE, type PKCEKeys, type PKCESession, type PKCEStorage,
} from "./pkce.ts";

export { IAMError, readIAMError, requestEnvelope } from "./envelope.ts";
export type { IAMErrorView } from "./envelope.ts";
// token 自动刷新深模块（刷新算法 + 并发单飞 + 401 重试）；app 注入存储与重登回调。
export { TokenSession, mergeTokenSet } from "./session.ts";
export type { TokenSnapshot, TokenStore, TokenSessionOptions } from "./session.ts";


export interface WebAuthnCeremony {
  session_id: string;
  options: Record<string, any>;
}

export interface WebAuthnCredentialInfo {
  credential_id: string;
  transports?: string[];
  sign_count: number;
}

export interface MfaEnrollment {
  secret: string;
  provision_uri: string;
  recovery_codes: string[];
}

/** login / ssoLogin 成功交付；SSO 关闭时服务端返回一次性授权 URL。 */
export interface LoginDelivery {
  user_id: string;
  expires_at?: string;
  authorization_url?: string;
  expires_in?: number;
}

/** 集中鉴权决策结果（auth-service 为唯一决策点）。 */
export interface IntrospectDecision {
  allowed: boolean;
  user_id: string;
  tenant_id: string;
  roles: string[];
  policy_version: number;
}

export interface IAMClientOptions {
  resource?: string;
  baseURL?: string;
  tenantID: string;
  clientID?: string;
  redirectURI?: string;
  issuer?: string;
  /** PKCE 存储命名空间；同源多应用必须各用不同 owner。 */
  pkceOwner?: string;
  /** 直接模式的存储适配；默认浏览器 sessionStorage。 */
  pkceStorage?: PKCEStorage;
}

export class IAMClient {
  readonly baseURL: string;
  readonly tenantID: string;
  private readonly clientID: string;
  private readonly redirectURI: string;
  private readonly issuer: string;
  private readonly resource: string;
  private readonly pkce: PKCESession;

  constructor(options: IAMClientOptions) {
    this.baseURL = (options.baseURL || "").replace(/\/$/, "");
    this.tenantID = options.tenantID;
    this.clientID = options.clientID || "console";
    this.redirectURI = options.redirectURI || window.location.origin + "/";
    const baseIssuer = (options.issuer || this.baseURL || window.location.origin).replace(/\/$/, "");
    const domain = "/t/" + encodeURIComponent(this.tenantID);
    this.issuer = baseIssuer.endsWith(domain) ? baseIssuer : baseIssuer + domain;
    this.resource = options.resource || "iam-userinfo";
    this.pkce = createPKCESession(
      pkceKeys(options.pkceOwner || "sdk-js"),
      options.pkceStorage || browserSessionStorage(),
    );
  }

  private request<T>(path: string, init?: RequestInit): Promise<T> {
    // SDK adapter：公共端点走 SSO Cookie（credentials: include），Envelope 解析与
    // 错误语义交给共享 module。
    const headers = new Headers(init?.headers);
    headers.set("X-Tenant-ID", this.tenantID);
    return requestEnvelope<T>({
      url: this.baseURL + path,
      init,
      headers,
      credentials: "include",
    });
  }

  /**
   * 集中鉴权：把 token + 资源模板 + 动作交给 auth-service 判定（P1-6）。
   * 身份由服务端从 token 解析，请求体不接受 user_id——调用方无法伪造身份。
   * 策略拒绝返回 allowed=false（不抛错），认证失败抛 IAMError（401）。
   */
  introspect(input: {
    token: string;
    resource: string;
    action: string;
    orgID?: string;
    attrs?: Record<string, string>;
  }): Promise<IntrospectDecision> {
    if (!input.token || !input.resource || !input.action) {
      return Promise.reject(new IAMError("token, resource and action are required", "VALIDATION_ERROR"));
    }
    const headers = new Headers({ "Content-Type": "application/json", Authorization: `Bearer ${input.token}` });
    headers.set("X-Tenant-ID", this.tenantID);
    return requestEnvelope<IntrospectDecision>({
      url: this.baseURL + "/api/v1/introspect",
      headers,
      init: {
        method: "POST",
        body: JSON.stringify({
          token: input.token, resource: input.resource, action: input.action,
          org_id: input.orgID, attrs: input.attrs,
        }),
      },
      credentials: "include",
    });
  }

  getBranding(): Promise<Branding> {
    return this.request<Branding>(`/api/v1/public/tenants/${encodeURIComponent(this.tenantID)}/branding`);
  }

  getTenantConfig(): Promise<PublicTenantConfig> {
    return this.request<PublicTenantConfig>(`/api/v1/public/tenants/${encodeURIComponent(this.tenantID)}/config`);
  }

  getCaptcha(mode?: CaptchaMode): Promise<CaptchaChallenge> {
    const query = mode ? `?mode=${encodeURIComponent(mode)}` : "";
    return this.request<CaptchaChallenge>(`/api/v1/captcha${query}`);
  }

  login(input: {
    identifier: string;
    password: string;
    captcha?: { id: string; mode: CaptchaMode; text?: string; x?: number; y?: number };
    /** SSO 关闭时的一次性授权绑定；必须与随后 /authorize 参数逐项一致。 */
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        captcha_id: input.captcha?.id,
        captcha_mode: input.captcha?.mode,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  ssoLogin(input: {
    identifier: string;
    password: string;
    captcha?: { id: string; mode: CaptchaMode; text?: string; x?: number; y?: number };
    authorization?: Record<string, unknown>;
  }): Promise<LoginDelivery> {
    // 与非 SSO login 完全一致：风控阈值命中后服务端要求 captcha，
    // SSO 分支若丢弃验证码会让用户输错几次密码后永久无法登录。
    return this.request("/api/v1/sso/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        password: input.password,
        captcha_id: input.captcha?.id,
        captcha_mode: input.captcha?.mode,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
        ...(input.authorization ? { authorization: input.authorization } : {}),
      }),
    });
  }

  register(input: { phone?: string; email?: string; password: string; display_name?: string }): Promise<{ user_id: string }> {
    return this.request("/api/v1/auth/register", { method: "POST", body: JSON.stringify(input) });
  }

  forgotPassword(input: ForgotPasswordInput): Promise<{ message: string }> {
    return this.request("/api/v1/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({
        identifier: input.identifier,
        captcha_id: input.captcha?.id,
        captcha_answer: input.captcha?.text,
        captcha_x: input.captcha?.x,
        captcha_y: input.captcha?.y,
      }),
    });
  }

  resetPassword(token: string, password: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, password }),
    });
  }

  verifyEmail(token: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/email-verification", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
  }

  resendEmailVerification(identifier: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/email-verification/resend", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    });
  }

  verifyMfa(code: string, mfaToken?: string): Promise<{ verified: boolean }> {
    return this.request("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code, ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  enrollMfa(mfaToken?: string): Promise<MfaEnrollment> {
    return this.request("/api/v1/auth/mfa/enroll", {
      method: "POST",
      body: JSON.stringify({ ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  confirmMfa(code: string, mfaToken?: string): Promise<LoginDelivery> {
    return this.request("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code, ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
    });
  }

  webAuthnRegisterBegin(): Promise<WebAuthnCeremony> {
    return this.request("/api/v1/webauthn/register/begin", { method: "POST" });
  }

  webAuthnRegisterFinish(sessionID: string, credential: unknown): Promise<{ message: string }> {
    return this.request("/api/v1/webauthn/register/finish", {
      method: "POST", body: JSON.stringify({ session_id: sessionID, credential }),
    });
  }

  webAuthnLoginBegin(identifier: string): Promise<WebAuthnCeremony> {
    return this.request("/api/v1/webauthn/login/begin", {
      method: "POST", body: JSON.stringify({ identifier }),
    });
  }

  webAuthnLoginFinish(sessionID: string, credential: unknown): Promise<{ user_id: string }> {
    return this.request("/api/v1/webauthn/login/finish", {
      method: "POST", body: JSON.stringify({ session_id: sessionID, credential }),
    });
  }

  webAuthnCredentials(): Promise<{ credentials: WebAuthnCredentialInfo[] }> {
    return this.request("/api/v1/webauthn/credentials");
  }

  webAuthnDeleteCredential(credentialID: string): Promise<{ message: string }> {
    return this.request(`/api/v1/webauthn/credentials/${encodeURIComponent(credentialID)}`, { method: "DELETE" });
  }

  /**
   * 生成 OIDC 授权 URL。
   *
   * 两种模式：
   * - 直接模式（默认）：自己生成 PKCE verifier/state/nonce，verifier 存 sessionStorage，
   *   适合 pages-web 这类自身持有回调的登录页。
   * - 代理模式：当前页 URL 带 state/nonce/code_challenge（由上游 app 生成），则复用之，
   *   **不生成也不存 verifier**——verifier 留在上游 app，code 回到上游后由它换 token。
   *   这支撑「console 跳托管登录页 → 登录后授权回调回 console」的集中鉴权链路。
   */
  async authorizeURL(): Promise<string> {
    const external = externalPKCEParams();
    let state: string;
    let nonce: string;
    let challenge: string;
    if (external) {
      // 代理模式：参数来自上游 app，这里不生成也不存任何 PKCE 状态。
      ({ state, nonce, challenge } = external);
    } else {
      ({ state, nonce, challenge } = await this.pkce.begin());
    }
    const query = new URLSearchParams({
      client_id: this.clientID,
      redirect_uri: this.redirectURI,
      response_type: "code",
      scope: "openid profile",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
      tenant_id: this.tenantID,
      resource: external?.resource || this.resource,
    });
    return `${this.issuer}/oauth2/authorize?${query.toString()}`;
  }

  /** 用 refresh token 轮换新 token（RFC 6749 refresh_token grant）。 */
  async refreshToken(refreshToken: string, requestID?: string): Promise<TokenSet> {
    if (!refreshToken) {
      return Promise.reject(new IAMError("refresh token is required", "VALIDATION_ERROR"));
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: this.clientID,
    });
    // 同一次刷新的重试必须保留原 request_id；参数指纹一致才能回取已提交结果。
    if (requestID) body.set("request_id", requestID);
    const tokens = await requestOAuth<TokenSet>({
      url: `${this.issuer}/oauth2/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Tenant-ID": this.tenantID },
      init: { method: "POST", body: body.toString() },
    });
    if (tokens.id_token) await verifyIDToken(tokens.id_token, this.issuer, this.clientID);
    return tokens;
  }

  /**
   * 用授权码换取 token（form 编码，走 OIDC 标准端点而非 Envelope）。
   * 用于「上游 app 持有 verifier」的代理授权模式：code 回到上游后，
   * 上游用自己 sessionStorage 里的 verifier 调本方法完成换发。
   */
  async exchangeCode(input: {
    code: string;
    codeVerifier: string;
    nonce?: string;
    redirectURI?: string;
    clientID?: string;
  }): Promise<TokenSet> {
    if (!input.code || !input.codeVerifier) {
      return Promise.reject(new IAMError("code 与 codeVerifier 必填", "VALIDATION_ERROR"));
    }
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: input.code,
      code_verifier: input.codeVerifier,
      client_id: input.clientID || this.clientID,
      redirect_uri: input.redirectURI || this.redirectURI,
    });
    // Standard protocol response; verify the ID Token before accepting login.
    const tokens = await requestOAuth<TokenSet>({
      url: `${this.issuer}/oauth2/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Tenant-ID": this.tenantID },
      init: { method: "POST", body: body.toString() },
    });
    const nonce = input.nonce ?? this.pkce.takeNonce() ?? "";
    if (!tokens.id_token || !nonce) throw new IAMError("Missing ID Token or authorization nonce", "INVALID_ID_TOKEN");
    await verifyIDToken(tokens.id_token, this.issuer, input.clientID || this.clientID, nonce);
    return tokens;
  }
}

/** OIDC token 响应（标准 OAuth2 字段）。 */
export interface TokenSet {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

/** 若当前 URL 带外部 PKCE 参数（托管登录页代理授权），返回之；否则 null。 */
function externalPKCEParams(): { state: string; nonce: string; challenge: string; resource: string } | null {
  const q = new URLSearchParams(window.location.search);
  const state = q.get("state") || "";
  const nonce = q.get("nonce") || "";
  const challenge = q.get("code_challenge") || "";
  // 三个参数必须齐全才进入代理模式，避免半截参数破坏授权流程。
  return state && nonce && challenge ? { state, nonce, challenge, resource:q.get("resource") || "iam-userinfo" } : null;
}

/** SDK 直接模式的存储适配宿主：sessionStorage 由应用环境提供。 */
function browserSessionStorage(): PKCEStorage {
  return {
    get: (key) => sessionStorage.getItem(key),
    set: (key, value) => sessionStorage.setItem(key, value),
    remove: (key) => sessionStorage.removeItem(key),
  };
}

function fromBase64URL(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function toBase64URL(buffer: ArrayBuffer): string {
  return base64url(new Uint8Array(buffer));
}

/** 把服务端返回的 JSON 选项交给浏览器认证器，并把结果序列化回服务端期望的 JSON。 */
export async function createPasskey(options: Record<string, any>): Promise<Record<string, unknown>> {
  const publicKey = {
    ...options,
    challenge: fromBase64URL(options.challenge),
    user: { ...options.user, id: fromBase64URL(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((item: any) => ({
      ...item, id: fromBase64URL(item.id),
    })),
  };
  const credential = await navigator.credentials.create({ publicKey } as unknown as CredentialCreationOptions);
  if (!credential) throw new IAMError("认证器未返回凭据", "WEBAUTHN_CANCELLED");
  const pk = credential as PublicKeyCredential;
  const response = pk.response as AuthenticatorAttestationResponse;
  return {
    id: pk.id,
    rawId: toBase64URL(pk.rawId),
    type: pk.type,
    response: {
      clientDataJSON: toBase64URL(response.clientDataJSON),
      attestationObject: toBase64URL(response.attestationObject),
    },
    clientExtensionResults: pk.getClientExtensionResults(),
  };
}

export async function getPasskey(options: Record<string, any>): Promise<Record<string, unknown>> {
  const publicKey = {
    ...options,
    challenge: fromBase64URL(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((item: any) => ({
      ...item, id: fromBase64URL(item.id),
    })),
  };
  const credential = await navigator.credentials.get({ publicKey } as unknown as CredentialRequestOptions);
  if (!credential) throw new IAMError("认证器未返回凭据", "WEBAUTHN_CANCELLED");
  const pk = credential as PublicKeyCredential;
  const response = pk.response as AuthenticatorAssertionResponse;
  return {
    id: pk.id,
    rawId: toBase64URL(pk.rawId),
    type: pk.type,
    response: {
      clientDataJSON: toBase64URL(response.clientDataJSON),
      authenticatorData: toBase64URL(response.authenticatorData),
      signature: toBase64URL(response.signature),
      userHandle: response.userHandle ? toBase64URL(response.userHandle) : null,
    },
    clientExtensionResults: pk.getClientExtensionResults(),
  };
}

export const SDK_JS_PACKAGE = "@iam/sdk-js" as const;
