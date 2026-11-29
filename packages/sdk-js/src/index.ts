// 浏览器端 IAM SDK：品牌/配置读取、认证 API、OIDC PKCE 跳转。
// 只依赖 fetch 与 WebCrypto，便于 pages-web 与自有应用复用。

export type CaptchaMode = "image" | "behavior";

export interface Branding {
  tenantId: string;
  productName: string;
  organizationName: string;
  logoUrl?: string;
  faviconUrl?: string;
  copyright: string;
  primaryColor: string;
  locale?: string[];
  login?: { showRegister?: boolean; showForgotPassword?: boolean; captcha?: string };
}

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

export class IAMError extends Error {
  constructor(message: string, readonly code: string) {
    super(message);
    this.name = "IAMError";
  }
}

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

interface Envelope<T> {
  success: boolean;
  data?: T;
  error?: { code: string; message: string; details?: unknown };
}

export interface IAMClientOptions {
  baseURL?: string;
  tenantID: string;
  clientID?: string;
  redirectURI?: string;
  issuer?: string;
}

export class IAMClient {
  readonly baseURL: string;
  readonly tenantID: string;
  private readonly clientID: string;
  private readonly redirectURI: string;
  private readonly issuer: string;

  constructor(options: IAMClientOptions) {
    this.baseURL = (options.baseURL || "").replace(/\/$/, "");
    this.tenantID = options.tenantID;
    this.clientID = options.clientID || "console";
    this.redirectURI = options.redirectURI || window.location.origin + "/";
    this.issuer = (options.issuer || this.baseURL).replace(/\/$/, "");
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const headers = new Headers(init?.headers);
    headers.set("X-Tenant-ID", this.tenantID);
    if (init?.body) headers.set("Content-Type", "application/json");
    const response = await fetch(this.baseURL + path, { ...init, headers, credentials: "include" });
    const body = (await response.json()) as Envelope<T>;
    if (!response.ok || !body.success || body.data === undefined) {
      throw new IAMError(body.error?.message || `请求失败 (${response.status})`, body.error?.code || "REQUEST_FAILED");
    }
    return body.data;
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

  verifyCaptcha(id: string, mode: CaptchaMode, answer: { text?: string; x?: number; y?: number }): Promise<boolean> {
    return this.request<boolean>("/api/v1/captcha/verify", {
      method: "POST",
      body: JSON.stringify({ id, mode, ...answer }),
    });
  }

  login(input: {
    identifier: string;
    password: string;
    captcha?: { id: string; mode: CaptchaMode; text?: string; x?: number; y?: number };
  }): Promise<{ user_id: string }> {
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
      }),
    });
  }

  ssoLogin(input: { identifier: string; password: string }): Promise<{ user_id: string }> {
    return this.request("/api/v1/sso/login", { method: "POST", body: JSON.stringify(input) });
  }

  register(input: { phone?: string; email?: string; password: string; display_name?: string }): Promise<{ user_id: string }> {
    return this.request("/api/v1/auth/register", { method: "POST", body: JSON.stringify(input) });
  }

  forgotPassword(identifier: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    });
  }

  resetPassword(token: string, password: string): Promise<{ message: string }> {
    return this.request("/api/v1/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, password }),
    });
  }

  verifyMfa(code: string, _recovery = false): Promise<{ verified: boolean }> {
    return this.request("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  }

  enrollMfa(): Promise<MfaEnrollment> {
    return this.request("/api/v1/auth/mfa/enroll", { method: "POST", body: JSON.stringify({}) });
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

  /** 生成 OIDC 授权 URL，并把 PKCE verifier 存入 sessionStorage。 */
  async authorizeURL(): Promise<string> {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
    sessionStorage.setItem("iam_pkce_verifier", verifier);
    sessionStorage.setItem("iam_pkce_state", state);
    const query = new URLSearchParams({
      client_id: this.clientID,
      redirect_uri: this.redirectURI,
      response_type: "code",
      scope: "openid profile",
      state,
      nonce: base64url(crypto.getRandomValues(new Uint8Array(16))),
      code_challenge: challenge,
      code_challenge_method: "S256",
      tenant_id: this.tenantID,
    });
    return `${this.issuer}/oauth2/authorize?${query.toString()}`;
  }
}

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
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
